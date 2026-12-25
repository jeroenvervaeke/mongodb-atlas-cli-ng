//! Reads a config file of any supported version.

use std::{
    fmt,
    path::{Path, PathBuf},
};

use config::{ConfigError, Map, Source, Value, ValueKind};
use toml::Table;

use super::{
    migrate,
    version::{ConfigVersion, InvalidConfigVersion},
};

const VERSION: &str = "version";
const GLOBAL_ORIGIN: &str = "global";

/// A parsed config file and the version it was written in.
///
/// No `Debug`: the file can hold credentials.
pub(super) struct ConfigFile {
    version: ConfigVersion,
    root: Table,
}

#[derive(thiserror::Error, Debug)]
pub enum ReadConfigFileError {
    #[error("Failed to read config file {0}: {1}")]
    ReadFile(PathBuf, std::io::Error),

    #[error(transparent)]
    Parse(#[from] ParseConfigFileError),
}

#[derive(thiserror::Error, Debug)]
pub enum ParseConfigFileError {
    #[error("Failed to parse config file: {0}")]
    InvalidToml(#[from] toml::de::Error),

    #[error(transparent)]
    InvalidVersion(#[from] InvalidConfigVersion),
}

#[derive(thiserror::Error, Debug, PartialEq, Eq)]
#[error("Profile {0} is not a table")]
pub struct ProfileNotATable(String);

impl ConfigFile {
    pub(super) fn read(path: &Path) -> Result<Self, ReadConfigFileError> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| ReadConfigFileError::ReadFile(path.to_path_buf(), e))?;
        Ok(Self::parse(&content)?)
    }

    fn parse(content: &str) -> Result<Self, ParseConfigFileError> {
        let root: Table = toml::from_str(content)?;
        let version = ConfigVersion::from_property(root.get(VERSION))?;
        Ok(Self { version, root })
    }

    /// The properties that apply to every profile: everything at the top
    /// level that is not a profile. The profiles are left out here, so their
    /// credentials are not copied along.
    pub(super) fn global(&self) -> Properties {
        let global = self
            .root
            .iter()
            .filter(|(_, value)| !value.is_table())
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        Properties::new(GLOBAL_ORIGIN, global)
    }

    /// The properties of one profile, in the latest format. A profile that
    /// is not in the file has none.
    pub(super) fn profile(&self, profile_name: &str) -> Result<Properties, ProfileNotATable> {
        let mut profile = match self.root.get(profile_name) {
            None => Table::new(),
            Some(toml::Value::Table(profile)) => profile.clone(),
            Some(_) => return Err(ProfileNotATable(profile_name.to_string())),
        };
        migrate::to_latest(self.version, &mut profile);
        Ok(Properties::new(profile_name, profile))
    }
}

/// The properties of one table of a config file, as a source of the
/// `config` crate.
#[derive(Clone)]
pub(super) struct Properties {
    origin: String,
    table: Table,
}

impl Properties {
    fn new(origin: &str, table: Table) -> Self {
        Self {
            origin: origin.to_string(),
            table,
        }
    }
}

/// Only the names: a profile can hold credentials.
impl fmt::Debug for Properties {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Properties")
            .field("origin", &self.origin)
            .field("keys", &self.table.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl Source for Properties {
    fn clone_into_box(&self) -> Box<dyn Source + Send + Sync> {
        Box::new(self.clone())
    }

    fn collect(&self) -> Result<Map<String, Value>, ConfigError> {
        Ok(self
            .table
            .iter()
            .filter_map(|(key, value)| {
                let kind = match value {
                    toml::Value::String(s) => ValueKind::String(s.clone()),
                    toml::Value::Integer(i) => ValueKind::I64(*i),
                    toml::Value::Float(f) => ValueKind::Float(*f),
                    toml::Value::Boolean(b) => ValueKind::Boolean(*b),
                    // Unsupported by the CLI
                    toml::Value::Array(_) | toml::Value::Datetime(_) | toml::Value::Table(_) => {
                        return None;
                    }
                };
                Some((key.clone(), Value::new(Some(&self.origin), kind)))
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn auth_type(file: &str, profile_name: &str) -> Option<String> {
        let profile = ConfigFile::parse(file)
            .unwrap()
            .profile(profile_name)
            .unwrap();
        profile
            .collect()
            .unwrap()
            .remove("auth_type")
            .map(|value| value.into_string().unwrap())
    }

    #[test]
    fn a_profile_is_converted_from_the_version_of_its_file() {
        let profile = "[default]\nauth_type = 'user_account'";

        assert_eq!(
            auth_type(&format!("version = 2\n{profile}"), "default").as_deref(),
            Some("user_account_legacy")
        );
        assert_eq!(
            auth_type(&format!("version = 3\n{profile}"), "default").as_deref(),
            Some("user_account")
        );
    }

    #[test]
    fn a_profile_that_is_not_in_the_file_has_no_properties() {
        let file = ConfigFile::parse("version = 3").unwrap();

        assert!(
            file.profile("default")
                .unwrap()
                .collect()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn rejects_a_profile_that_is_not_a_table() {
        let file = ConfigFile::parse("default = 'cloud'").unwrap();

        assert_eq!(
            file.profile("default").unwrap_err(),
            ProfileNotATable("default".to_string())
        );
    }

    #[test]
    fn debug_output_leaves_out_the_values() {
        let file = ConfigFile::parse("[default]\nprivate_api_key = 'S3CR3T'").unwrap();

        let debug = format!("{:?}", file.profile("default").unwrap());

        assert!(debug.contains("private_api_key"), "{debug}");
        assert!(!debug.contains("S3CR3T"), "{debug}");
    }

    #[test]
    fn global_properties_leave_out_the_profiles() {
        let file = ConfigFile::parse("skip_update_check = true\n[default]\norg_id = 'a'").unwrap();

        let global = file.global().collect().unwrap();

        assert_eq!(global.keys().collect::<Vec<_>>(), ["skip_update_check"]);
    }
}
