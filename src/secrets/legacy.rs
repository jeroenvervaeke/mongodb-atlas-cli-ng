use std::path::PathBuf;

use toml::{Table, Value};

use super::{ProfileName, Secret, SecretKey, SecretKind, SecretStore, SecretStoreError};
use crate::toml_file::{self, ReadTomlFileError, WriteTomlFileError};

/// Keeps the secrets in the profile tables of the config file, in plain text.
pub struct LegacySecretStore {
    path: PathBuf,
}

impl LegacySecretStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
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
        let mut config = toml_file::read(&self.path)?.unwrap_or_default();
        let profile = config
            .entry(profile_name.as_str())
            .or_insert_with(|| Value::Table(Table::new()));
        let Value::Table(profile) = profile else {
            return Err(SecretStoreError::InvalidKeyStoreFormat {
                reason: format!("Profile {profile_name} is not a table"),
            });
        };

        for (key, value) in secret.entries() {
            toml_file::set_or_remove(profile, key.as_str(), value);
        }

        Ok(toml_file::write(&self.path, &config)?)
    }

    fn delete(&mut self, profile_name: &ProfileName) -> Result<(), SecretStoreError> {
        let Some(mut config) = toml_file::read(&self.path)? else {
            return Ok(());
        };
        let Some(Value::Table(profile)) = config.get_mut(profile_name.as_str()) else {
            return Ok(());
        };
        // Only the secrets: the rest of the profile is not ours to delete.
        let mut held_a_secret = false;
        for key in SecretKey::ALL {
            held_a_secret |= profile.remove(key.as_str()).is_some();
        }
        // Saving re-serialises the whole file and drops its comments and
        // formatting, so only save when this profile held a secret.
        if held_a_secret {
            toml_file::write(&self.path, &config)?;
        }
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
