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
        toml_file::update(&self.path, |config| {
            let Some(mut config) = config else {
                return Ok(None);
            };
            let Some(Value::Table(profile)) = config.get_mut(profile_name.as_str()) else {
                return Ok(None);
            };
            // Only the secrets: the rest of the profile is not ours to delete.
            let mut held_a_secret = false;
            for key in SecretKey::ALL {
                held_a_secret |= profile.remove(key.as_str()).is_some();
            }
            // Saving re-serialises the whole file and drops its comments and
            // formatting, so only save when this profile held a secret.
            Ok::<_, SecretStoreError>(held_a_secret.then_some(config))
        })?;
        Ok(())
    }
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

/// Whether a profile of the config file holds a value for `key`.
///
/// The Go Atlas CLI clears a secret by writing an empty string, or an empty
/// table when it moved the secret to the keyring.
pub(crate) fn is_set(profile: &Table, key: SecretKey) -> bool {
    match profile.get(key.as_str()) {
        None => false,
        Some(Value::String(value)) => !value.is_empty(),
        Some(Value::Table(value)) => !value.is_empty(),
        Some(_) => true,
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
            ReadTomlFileError::Parse(..) => SecretStoreError::InvalidKeyStoreFormat {
                reason: error.to_string(),
            },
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
