use std::{
    io::ErrorKind,
    path::{Path, PathBuf},
};

use toml::{Table, Value};

use super::{ProfileName, Secret, SecretKey, SecretKind, SecretStore, SecretStoreError};
use crate::toml_file::{
    self, ReadTomlFileError, UpdateProfileError, WriteTomlFileError, update_profile,
};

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
        let Some(toml_table) = find_toml_table(&self.path)? else {
            return Ok(None);
        };
        let Some(Value::Table(profile_table)) = toml_table.get(profile_name.as_str()) else {
            return Ok(None);
        };

        Secret::from_entries(kind, |key| get_optional_string(profile_table, key))
    }

    fn set(&mut self, profile_name: &ProfileName, secret: Secret) -> Result<(), SecretStoreError> {
        let entries = secret.into_entries();
        let entries = entries
            .into_iter()
            .map(|(key, value)| (key.as_str(), value));
        Ok(update_profile(&self.path, profile_name.as_str(), entries)?)
    }

    fn delete(&mut self, profile_name: &ProfileName) -> Result<(), SecretStoreError> {
        let Some(mut toml_table) = find_toml_table(&self.path)? else {
            return Ok(());
        };
        let Some(Value::Table(profile_table)) = toml_table.get_mut(profile_name.as_str()) else {
            return Ok(());
        };
        // Only the secrets: the rest of the profile is not ours to delete.
        let mut held_a_secret = false;
        for key in SecretKey::ALL {
            held_a_secret |= profile_table.remove(key.as_str()).is_some();
        }
        // Saving re-serialises the whole file and drops its comments and
        // formatting, so only save when this profile held a secret.
        if held_a_secret {
            toml_file::write(&self.path, &toml_table)?;
        }
        Ok(())
    }
}

/// `None` for a file that does not exist: it holds no secrets.
fn find_toml_table(path: &Path) -> Result<Option<Table>, SecretStoreError> {
    match toml_file::read(path) {
        Ok(table) => Ok(Some(table)),
        Err(ReadTomlFileError::ReadFile(_, e)) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn get_optional_string(table: &Table, key: SecretKey) -> Result<Option<String>, SecretStoreError> {
    if !key.is_set_in(table) {
        return Ok(None);
    }

    match table.get(key.as_str()) {
        Some(Value::String(value)) => Ok(Some(value.clone())),
        _ => Err(SecretStoreError::InvalidKeyStoreFormat {
            reason: format!("Key {} is not a string", key.as_str()),
        }),
    }
}

impl From<ReadTomlFileError> for SecretStoreError {
    fn from(error: ReadTomlFileError) -> Self {
        let reason = error.to_string();
        match error {
            ReadTomlFileError::ReadFile(..) => Self::KeyStoreUnavailable { reason },
            ReadTomlFileError::ParseFile(_) => Self::InvalidKeyStoreFormat { reason },
        }
    }
}

impl From<WriteTomlFileError> for SecretStoreError {
    fn from(error: WriteTomlFileError) -> Self {
        let reason = error.to_string();
        match error {
            WriteTomlFileError::SerializeFile(_) => Self::Serialization { reason },
            WriteTomlFileError::WriteFile(..) => Self::KeyStoreUnavailable { reason },
        }
    }
}

impl From<UpdateProfileError> for SecretStoreError {
    fn from(error: UpdateProfileError) -> Self {
        match error {
            UpdateProfileError::Read(error) => error.into(),
            UpdateProfileError::ProfileNotATable(error) => Self::InvalidKeyStoreFormat {
                reason: error.to_string(),
            },
            UpdateProfileError::Write(error) => error.into(),
        }
    }
}
