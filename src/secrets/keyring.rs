use tracing::warn;

use super::{ProfileName, Secret, SecretKey, SecretKind, SecretStore, SecretStoreError};

mod backend;
#[cfg(test)]
use backend::MockKeyringBackend;
pub(crate) use backend::{KeychainAccount, KeychainService, KeyringBackend};

// Also compiled under `test` so its pure parsing/quoting tests run on every OS.
#[cfg(any(target_os = "macos", test))]
mod security_cli;
#[cfg(target_os = "macos")]
pub use security_cli::SecurityCli as OsKeyring;

#[cfg(not(target_os = "macos"))]
mod keyring_crate;
#[cfg(not(target_os = "macos"))]
pub use keyring_crate::KeyringCrate as OsKeyring;

/// Strict decoding: a lossy conversion would hand a silently mangled secret
/// to the caller.
fn utf8(bytes: Vec<u8>) -> Result<String, SecretStoreError> {
    String::from_utf8(bytes).map_err(|e| SecretStoreError::InvalidKeyStoreFormat {
        reason: format!("secret is not valid UTF-8: {e}"),
    })
}

/// Keeps every value of a secret as its own item in the keyring of the OS.
pub struct KeyringSecretStore<B = OsKeyring> {
    backend: B,
}

impl KeyringSecretStore {
    /// `None` when the keyring of the OS cannot be reached.
    pub fn new() -> Option<Self> {
        Self::with_backend(OsKeyring)
    }
}

impl<B: KeyringBackend> KeyringSecretStore<B> {
    /// `None` when `backend` cannot be reached. Like the Go Atlas CLI, it
    /// probes for an item of the default profile.
    pub(crate) fn with_backend(backend: B) -> Option<Self> {
        backend
            .is_available(
                &KeychainService::for_profile(&ProfileName::default()),
                KeychainAccount::PROBE,
            )
            .then_some(Self { backend })
    }
}

impl<B: KeyringBackend> SecretStore for KeyringSecretStore<B> {
    fn get(
        &self,
        profile_name: &ProfileName,
        kind: SecretKind,
    ) -> Result<Option<Secret>, SecretStoreError> {
        let service = KeychainService::for_profile(profile_name);
        Secret::from_entries(kind, |key| self.backend.get(&service, key.into()))
    }

    fn set(&mut self, profile_name: &ProfileName, secret: Secret) -> Result<(), SecretStoreError> {
        let service = KeychainService::for_profile(profile_name);
        let entries = secret.entries();
        // Clear stale values before writing the new ones: if a delete fails
        // midway we must not leave a fresh client_id paired with the previous
        // account's access token.
        for (key, value) in &entries {
            if value.is_none() {
                self.backend.delete(&service, (*key).into())?;
            }
        }
        for (key, value) in &entries {
            if let Some(value) = value {
                self.backend.set(&service, (*key).into(), value)?;
            }
        }
        Ok(())
    }

    fn delete(&mut self, profile_name: &ProfileName) -> Result<(), SecretStoreError> {
        let service = KeychainService::for_profile(profile_name);
        // Attempt every key so one failure doesn't leave the rest behind.
        let mut first_error = None;
        for key in SecretKey::ALL {
            if let Err(e) = self.backend.delete(&service, (*key).into()) {
                warn!(key = key.as_str(), error = %e, "failed to delete keyring entry");
                first_error.get_or_insert(e);
            }
        }
        first_error.map_or(Ok(()), Err)
    }
}

#[cfg(test)]
mod tests;
