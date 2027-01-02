use std::{
    fs::read_to_string,
    io::ErrorKind,
    path::{Path, PathBuf},
};

use toml::{Table, Value};

use super::{ProfileName, Secret, SecretKey, SecretKind, SecretStore, SecretStoreError};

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
        let mut toml_table = get_toml_table(&self.path)?;
        let profile = toml_table
            .entry(profile_name.as_str())
            .or_insert(Value::Table(Table::new()));
        let Value::Table(profile_table) = profile else {
            return Err(SecretStoreError::InvalidKeyStoreFormat {
                reason: format!("Profile {profile_name} is not a table"),
            });
        };

        for (key, value) in secret.into_entries() {
            match value {
                Some(value) => {
                    profile_table.insert(key.as_str().to_string(), value.into());
                }
                None => {
                    profile_table.remove(key.as_str());
                }
            }
        }

        save_toml_table(&self.path, toml_table)?;

        Ok(())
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
            save_toml_table(&self.path, toml_table)?;
        }
        Ok(())
    }
}

fn get_toml_table(path: impl AsRef<Path>) -> Result<Table, SecretStoreError> {
    let file_content = read_to_string(path).map_err(unavailable)?;
    parse_toml_table(&file_content)
}

/// Like [`get_toml_table`], with `None` for a file that does not exist: it
/// holds no secrets.
fn find_toml_table(path: &Path) -> Result<Option<Table>, SecretStoreError> {
    match read_to_string(path) {
        Ok(file_content) => parse_toml_table(&file_content).map(Some),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(unavailable(e)),
    }
}

fn unavailable(error: std::io::Error) -> SecretStoreError {
    SecretStoreError::KeyStoreUnavailable {
        reason: error.to_string(),
    }
}

fn parse_toml_table(file_content: &str) -> Result<Table, SecretStoreError> {
    toml::from_str(file_content).map_err(|e| SecretStoreError::InvalidKeyStoreFormat {
        reason: e.to_string(),
    })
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

fn save_toml_table(path: impl AsRef<Path>, table: Table) -> Result<(), SecretStoreError> {
    let file_content = toml::to_string(&table).map_err(|e| SecretStoreError::Serialization {
        reason: e.to_string(),
    })?;
    std::fs::write(path, file_content).map_err(unavailable)?;

    Ok(())
}
