//! The config file as a TOML document, for the code that changes it.

use std::path::{Path, PathBuf};

use toml::{Table, Value};

#[derive(thiserror::Error, Debug)]
pub enum ReadTomlFileError {
    #[error("Failed to read config file {0}: {1}")]
    ReadFile(PathBuf, std::io::Error),

    #[error("Failed to parse config file: {0}")]
    ParseFile(#[from] toml::de::Error),
}

#[derive(thiserror::Error, Debug)]
pub enum WriteTomlFileError {
    #[error("Failed to serialize config file: {0}")]
    SerializeFile(#[from] toml::ser::Error),

    #[error("Failed to write config file {0}: {1}")]
    WriteFile(PathBuf, std::io::Error),
}

#[derive(thiserror::Error, Debug)]
pub enum UpdateProfileError {
    #[error(transparent)]
    Read(#[from] ReadTomlFileError),

    #[error(transparent)]
    ProfileNotATable(#[from] ProfileNotATable),

    #[error(transparent)]
    Write(#[from] WriteTomlFileError),
}

#[derive(thiserror::Error, Debug, PartialEq, Eq)]
#[error("Profile {0} is not a table")]
pub struct ProfileNotATable(pub(crate) String);

pub(crate) fn read(path: &Path) -> Result<Table, ReadTomlFileError> {
    let content = std::fs::read_to_string(path)
        .map_err(|e| ReadTomlFileError::ReadFile(path.to_path_buf(), e))?;
    Ok(toml::from_str(&content)?)
}

/// Replaces the file. This drops its comments and formatting.
pub(crate) fn write(path: &Path, root: &Table) -> Result<(), WriteTomlFileError> {
    let content = toml::to_string(root)?;
    std::fs::write(path, content).map_err(|e| WriteTomlFileError::WriteFile(path.to_path_buf(), e))
}

/// Sets the entries that have a value in the table of a profile and removes
/// the ones that have none. A profile that is not in the file is added.
pub(crate) fn update_profile<'a>(
    path: &Path,
    profile_name: &str,
    entries: impl IntoIterator<Item = (&'a str, Option<String>)>,
) -> Result<(), UpdateProfileError> {
    let mut root = read(path)?;
    update(&mut root, profile_name, entries)?;
    Ok(write(path, &root)?)
}

fn update<'a>(
    root: &mut Table,
    profile_name: &str,
    entries: impl IntoIterator<Item = (&'a str, Option<String>)>,
) -> Result<(), ProfileNotATable> {
    let profile = root
        .entry(profile_name)
        .or_insert_with(|| Value::Table(Table::new()));
    let Value::Table(profile) = profile else {
        return Err(ProfileNotATable(profile_name.to_string()));
    };

    for (key, value) in entries {
        match value {
            Some(value) => {
                profile.insert(key.to_string(), value.into());
            }
            None => {
                profile.remove(key);
            }
        }
    }
    Ok(())
}

// The file itself is covered by the tests of the stores in `tests/`: the unit
// tests also run on WASI, which has no temporary files.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn update_sets_and_removes_entries_and_keeps_the_rest() {
        let mut root = toml::toml! {
            [default]
            kept = "k"
            replaced = "old"
            removed = "r"
            [other]
            a = 1
        };

        let entries = [
            ("replaced", Some("new".to_string())),
            ("removed", None),
            ("added", Some("a".to_string())),
        ];
        update(&mut root, "default", entries).unwrap();

        let expected = toml::toml! {
            [default]
            kept = "k"
            replaced = "new"
            added = "a"
            [other]
            a = 1
        };
        assert_eq!(root, expected);
    }

    #[test]
    fn update_adds_a_profile_that_is_not_in_the_file() {
        let mut root = Table::new();

        update(&mut root, "new", [("key", Some("value".to_string()))]).unwrap();

        let expected = toml::toml! {
            [new]
            key = "value"
        };
        assert_eq!(root, expected);
    }

    #[test]
    fn update_rejects_a_profile_that_is_not_a_table() {
        let mut root = toml::toml! { default = "cloud" };

        let result = update(&mut root, "default", [("key", None)]);

        assert_eq!(result, Err(ProfileNotATable("default".to_string())));
    }
}
