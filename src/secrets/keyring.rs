use tracing::warn;

use super::{ProfileName, Secret, SecretKey, SecretKind, SecretStore, SecretStoreError};
use crate::secrets::encoding::{decode_password, encode_password};

// Also compiled under `test` so its pure parsing/quoting tests run on every OS.
#[cfg(any(target_os = "macos", test))]
mod security_cli;
#[cfg(target_os = "macos")]
use security_cli as backend;

#[cfg(not(target_os = "macos"))]
mod keyring_crate;
#[cfg(not(target_os = "macos"))]
use keyring_crate as backend;

// Same probe the Go Atlas CLI's secure store uses to decide between the
// keyring and the config file.
const PROBE_PROFILE: &str = "default";
const PROBE_PROPERTY: &str = "test";

/// Keychain service name shared with the Go Atlas CLI: `atlascli_<profile>`.
pub(crate) struct KeychainService(String);

impl KeychainService {
    pub(crate) fn for_profile(profile_name: &ProfileName) -> Self {
        Self::new(profile_name.as_str())
    }

    fn new(profile_name: &str) -> Self {
        Self(format!("atlascli_{profile_name}"))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

pub struct KeyringSecretStore {}

impl KeyringSecretStore {
    pub fn new() -> Option<Self> {
        if backend::is_available(&KeychainService::new(PROBE_PROFILE), PROBE_PROPERTY) {
            Some(Self {})
        } else {
            None
        }
    }
}

fn get_keyring_value(
    profile_name: &ProfileName,
    key: SecretKey,
) -> Result<Option<String>, SecretStoreError> {
    match backend::get(&KeychainService::for_profile(profile_name), key.as_str())? {
        Some(value) => Ok(decode_password(value)?),
        None => Ok(None),
    }
}

fn delete_keyring_value(
    profile_name: &ProfileName,
    key: SecretKey,
) -> Result<(), SecretStoreError> {
    backend::delete(&KeychainService::for_profile(profile_name), key.as_str())
}

fn set_keyring_value(
    profile_name: &ProfileName,
    key: SecretKey,
    value: &str,
) -> Result<(), SecretStoreError> {
    backend::set(
        &KeychainService::for_profile(profile_name),
        key.as_str(),
        &encode_password(value),
    )
}

impl SecretStore for KeyringSecretStore {
    fn get(
        &self,
        profile_name: &ProfileName,
        kind: SecretKind,
    ) -> Result<Option<Secret>, SecretStoreError> {
        Secret::from_entries(kind, |key| get_keyring_value(profile_name, key))
    }

    fn set(&mut self, profile_name: &ProfileName, secret: Secret) -> Result<(), SecretStoreError> {
        let entries = secret.into_entries();

        // Clear stale entries before writing the new ones: if a delete fails
        // midway we must not leave a fresh client_id paired with the previous
        // account's access token.
        for (key, value) in &entries {
            if value.is_none() {
                delete_keyring_value(profile_name, *key)?;
            }
        }
        for (key, value) in &entries {
            if let Some(value) = value {
                set_keyring_value(profile_name, *key, value)?;
            }
        }
        Ok(())
    }

    fn delete(&mut self, profile_name: &ProfileName) -> Result<(), SecretStoreError> {
        // Attempt every key so one failure doesn't leave the rest behind.
        let mut first_error = None;
        for key in SecretKey::ALL {
            if let Err(e) = delete_keyring_value(profile_name, key) {
                warn!(key = key.as_str(), error = %e, "failed to delete keyring entry");
                first_error.get_or_insert(e);
            }
        }
        first_error.map_or(Ok(()), Err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keychain_service_matches_go_atlas_cli_naming() {
        let service = KeychainService::for_profile(&ProfileName::new("default").unwrap());
        assert_eq!(service.as_str(), "atlascli_default");
    }
}
