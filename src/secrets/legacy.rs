use std::path::PathBuf;

use toml::{Table, Value};

use super::{Secret, SecretKey, SecretKind, SecretStore, SecretStoreError};
use crate::profile_name::ProfileName;
use crate::toml_file::{self, ReadTomlFileError, UpdateTomlFileError, WriteTomlFileError};

/// Keeps the secrets in the profile tables of the config file, in plain text.
pub struct LegacySecretStore {
    path: PathBuf,
}

impl LegacySecretStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

impl SecretStore for LegacySecretStore {
    fn get(
        &self,
        profile_name: &ProfileName,
        kind: SecretKind,
    ) -> Result<Option<Secret>, SecretStoreError> {
        // A file or profile that does not exist holds no secrets.
        let Some(config) = toml_file::read(&self.path)? else {
            return Ok(None);
        };
        let Some(Value::Table(profile)) = config.get(profile_name.as_str()) else {
            return Ok(None);
        };

        Secret::from_entries(kind, |key| string_of(profile, key))
    }

    fn set(&mut self, profile_name: &ProfileName, secret: Secret) -> Result<(), SecretStoreError> {
        toml_file::update(&self.path, |config| {
            let mut config = config.unwrap_or_default();
            let Some(profile) = toml_file::table_mut(&mut config, profile_name.as_str()) else {
                return Err(SecretStoreError::InvalidKeyStoreFormat {
                    reason: format!("Profile {profile_name} is not a table"),
                });
            };
            for (key, value) in secret.entries() {
                toml_file::set_or_remove(profile, key.as_str(), value);
            }
            Ok(Some(config))
        })?;
        Ok(())
    }

    fn delete(&mut self, profile_name: &ProfileName) -> Result<(), SecretStoreError> {
        // The lock needs a directory that can be written, so it is only taken
        // when there is something to delete.
        if without_secrets(toml_file::read(&self.path)?, profile_name).is_none() {
            return Ok(());
        }
        toml_file::update(&self.path, |config| {
            Ok::<_, SecretStoreError>(without_secrets(config, profile_name))
        })?;
        Ok(())
    }
}

/// The config file without the secrets of the profile. `None` when it holds
/// none: saving re-serialises the whole file and drops its comments and
/// formatting, so that is only done when it removes a secret.
fn without_secrets(config: Option<Table>, profile_name: &ProfileName) -> Option<Table> {
    let mut config = config?;
    let Some(Value::Table(profile)) = config.get_mut(profile_name.as_str()) else {
        return None;
    };
    // Only the secrets: the rest of the profile is not ours to delete.
    // `client_id` is a secret next to a `client_secret`; without one,
    // or next to a cleared one, it is the client id override of a
    // device-flow login.
    let is_service_account = match string_of(profile, SecretKey::ClientSecret) {
        Ok(stored) => stored.is_some_and(|secret| !secret.is_empty()),
        // Not text: still a stored value.
        Err(_) => true,
    };
    let mut held_a_secret = false;
    for key in SecretKey::ALL {
        if *key == SecretKey::ClientId && !is_service_account {
            continue;
        }
        held_a_secret |= profile.remove(key.as_str()).is_some();
    }
    held_a_secret.then_some(config)
}

/// The string stored under `key`. An empty table is how the Go Atlas CLI
/// marks a secret it moved to the keyring: it holds no value.
fn string_of(profile: &Table, key: SecretKey) -> Result<Option<String>, SecretStoreError> {
    match profile.get(key.as_str()) {
        None => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        Some(Value::Table(moved)) if moved.is_empty() => Ok(None),
        Some(_) => Err(SecretStoreError::InvalidKeyStoreFormat {
            reason: format!("Key {} is not a string", key.as_str()),
        }),
    }
}

impl From<UpdateTomlFileError<SecretStoreError>> for SecretStoreError {
    fn from(error: UpdateTomlFileError<SecretStoreError>) -> Self {
        match error {
            UpdateTomlFileError::Lock(..) => SecretStoreError::KeyStoreUnavailable {
                reason: error.to_string(),
            },
            UpdateTomlFileError::Read(e) => e.into(),
            UpdateTomlFileError::Change(e) => e,
            UpdateTomlFileError::Write(e) => e.into(),
        }
    }
}

impl From<ReadTomlFileError> for SecretStoreError {
    fn from(error: ReadTomlFileError) -> Self {
        match error {
            ReadTomlFileError::Read(..) => SecretStoreError::KeyStoreUnavailable {
                reason: error.to_string(),
            },
            ReadTomlFileError::NotUtf8(_) | ReadTomlFileError::Parse { .. } => {
                SecretStoreError::InvalidKeyStoreFormat {
                    reason: error.to_string(),
                }
            }
        }
    }
}

impl From<WriteTomlFileError> for SecretStoreError {
    fn from(error: WriteTomlFileError) -> Self {
        match error {
            WriteTomlFileError::Serialize(..) => SecretStoreError::Serialization {
                reason: error.to_string(),
            },
            WriteTomlFileError::Write(..) => SecretStoreError::KeyStoreUnavailable {
                reason: error.to_string(),
            },
        }
    }
}

// WASI has no temp directory: `tempfile::tempdir()` and `NamedTempFile::new()` panic there.
#[cfg(all(test, not(target_os = "wasi")))]
mod tests;
