use tracing::warn;

use super::{ProfileName, Secret, SecretKey, SecretKind, SecretStore, SecretStoreError};
use crate::secrets::encoding::{decode_password, encode_password};

mod backend;
#[cfg(test)]
use backend::MockKeyringBackend;
pub(crate) use backend::{KeychainService, KeyringBackend};

// Also compiled under `test` so its pure parsing/quoting tests run on every OS.
#[cfg(any(target_os = "macos", test))]
mod security_cli;
#[cfg(target_os = "macos")]
pub use security_cli::SecurityCli as OsKeyring;

#[cfg(not(target_os = "macos"))]
mod keyring_crate;
#[cfg(not(target_os = "macos"))]
pub use keyring_crate::KeyringCrate as OsKeyring;

// Same probe the Go Atlas CLI's secure store uses to decide between the
// keyring and the config file.
const PROBE_PROFILE: &str = "default";
const PROBE_PROPERTY: &str = "test";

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
    /// `None` when `backend` cannot be reached.
    pub(crate) fn with_backend(backend: B) -> Option<Self> {
        backend
            .is_available(&KeychainService::new(PROBE_PROFILE), PROBE_PROPERTY)
            .then_some(Self { backend })
    }

    fn get_value(
        &self,
        profile_name: &ProfileName,
        key: SecretKey,
    ) -> Result<Option<String>, SecretStoreError> {
        let service = KeychainService::for_profile(profile_name);
        match self.backend.get(&service, key.as_str())? {
            Some(value) => Ok(Some(decode_password(value)?)),
            None => Ok(None),
        }
    }

    fn set_value(
        &self,
        profile_name: &ProfileName,
        key: SecretKey,
        value: &str,
    ) -> Result<(), SecretStoreError> {
        let service = KeychainService::for_profile(profile_name);
        self.backend
            .set(&service, key.as_str(), &encode_password(value))
    }

    fn delete_value(
        &self,
        profile_name: &ProfileName,
        key: SecretKey,
    ) -> Result<(), SecretStoreError> {
        let service = KeychainService::for_profile(profile_name);
        self.backend.delete(&service, key.as_str())
    }
}

impl<B: KeyringBackend> SecretStore for KeyringSecretStore<B> {
    fn get(
        &self,
        profile_name: &ProfileName,
        kind: SecretKind,
    ) -> Result<Option<Secret>, SecretStoreError> {
        Secret::from_entries(kind, |key| self.get_value(profile_name, key))
    }

    fn set(&mut self, profile_name: &ProfileName, secret: Secret) -> Result<(), SecretStoreError> {
        let entries = secret.entries();
        // Clear stale values before writing the new ones: if a delete fails
        // midway we must not leave a fresh client_id paired with the previous
        // account's access token.
        for (key, value) in &entries {
            if value.is_none() {
                self.delete_value(profile_name, *key)?;
            }
        }
        for (key, value) in &entries {
            if let Some(value) = value {
                self.set_value(profile_name, *key, value)?;
            }
        }
        Ok(())
    }

    fn delete(&mut self, profile_name: &ProfileName) -> Result<(), SecretStoreError> {
        // Attempt every key so one failure doesn't leave the rest behind.
        let mut first_error = None;
        for key in SecretKey::ALL {
            if let Err(e) = self.delete_value(profile_name, *key) {
                warn!(key = key.as_str(), error = %e, "failed to delete keyring entry");
                first_error.get_or_insert(e);
            }
        }
        first_error.map_or(Ok(()), Err)
    }
}

#[cfg(test)]
mod tests;
