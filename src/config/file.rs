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
use crate::profile_name::{CONFIG_VERSION_PROPERTY, ProfileName};
use crate::toml_file::{self, ReadTomlFileError};

const GLOBAL_ORIGIN: &str = "global";

/// A parsed config file and the version it was written in.
///
/// No `Debug`: the file can hold credentials.
pub(super) struct ConfigFile {
    version: ConfigVersion,
    root: Table,
}

/// Why a config file could not be read.
#[derive(thiserror::Error, Debug)]
pub enum ReadConfigFileError {
    #[error("Failed to read config file {0}: {1}")]
    ReadFile(PathBuf, std::io::Error),

    /// The source is boxed: the TOML crate stays out of the public API.
    #[error("Failed to parse config file: {0}")]
    InvalidToml(#[source] Box<dyn std::error::Error + Send + Sync>),

    #[error(transparent)]
    InvalidVersion(#[from] InvalidConfigVersion),
}

impl From<ReadTomlFileError> for ReadConfigFileError {
    fn from(error: ReadTomlFileError) -> Self {
        match error {
            ReadTomlFileError::Read(path, e) => ReadConfigFileError::ReadFile(path, e),
            error @ (ReadTomlFileError::NotUtf8(_) | ReadTomlFileError::Parse { .. }) => {
                ReadConfigFileError::InvalidToml(error.into())
            }
        }
    }
}

/// The config file holds something else than a table under the name of the profile.
#[derive(thiserror::Error, Debug, PartialEq, Eq)]
#[error("Profile {0} is not a table")]
pub struct ProfileNotATable(String);

impl ConfigFile {
    pub(super) fn read(path: &Path) -> Result<Self, ReadConfigFileError> {
        let root = toml_file::read(path)?.ok_or_else(|| {
            ReadConfigFileError::ReadFile(path.to_path_buf(), std::io::ErrorKind::NotFound.into())
        })?;
        Ok(Self::from_root(root)?)
    }

    pub(super) fn from_root(root: Table) -> Result<Self, InvalidConfigVersion> {
        let version = ConfigVersion::from_property(root.get(CONFIG_VERSION_PROPERTY))?;
        Ok(Self { version, root })
    }

    /// The properties that apply to every profile: everything at the top
    /// level that is not a profile. The profiles are left out here, so their
    /// credentials are not copied along. An empty text is left out too, so
    /// it does not hide the property of a profile. The Go Atlas CLI does the
    /// same, except for `service`. Like a profile, they are in the latest
    /// format.
    pub(super) fn global(&self) -> Properties {
        let mut global = self
            .root
            .iter()
            .filter(|(_, value)| !value.is_table() && value.as_str() != Some(""))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        migrate::global_to_latest(self.version, &mut global);
        Properties::new(GLOBAL_ORIGIN, global)
    }

    /// The properties of one profile, in the latest format. A profile that
    /// is not in the file has none.
    pub(super) fn profile(
        &self,
        profile_name: &ProfileName,
    ) -> Result<Properties, ProfileNotATable> {
        let mut profile = match self.root.get(profile_name.as_str()) {
            None => Table::new(),
            Some(toml::Value::Table(profile)) => profile.clone(),
            Some(_) => return Err(ProfileNotATable(profile_name.to_string())),
        };
        migrate::to_latest(self.version, &mut profile);
        Ok(Properties::new(profile_name.as_str(), profile))
    }
}

/// The properties of one table of a config file, as a source of the
/// `config` crate.
#[derive(Clone)]
pub(super) struct Properties {
    /// Where the values come from, for the error of the `config` crate:
    /// "global" or the name of the profile.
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

/// Whether the `config` crate reads the name of a property as a path into
/// another property (`a.b`, `a[0]`). Such a name would change or break that
/// other property, so it is left out.
pub(super) fn is_path(name: &str) -> bool {
    name.contains(['.', '['])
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
                if is_path(key) {
                    return None;
                }
                let kind = match value {
                    toml::Value::String(s) => ValueKind::String(s.clone()),
                    toml::Value::Integer(i) => ValueKind::I64(*i),
                    toml::Value::Float(f) => ValueKind::Float(*f),
                    toml::Value::Boolean(b) => ValueKind::Boolean(*b),
                    // Not a property the CLI has. It is left out and not an error:
                    // the Go Atlas CLI leaves an empty table where it moved a secret
                    // to the keyring, under a key that is also a property (`client_id`).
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
    use rstest::rstest;

    use super::*;

    fn parse(content: &str) -> ConfigFile {
        ConfigFile::from_root(toml::from_str(content).unwrap()).unwrap()
    }

    /// Left out, a wrong `org_id` would be absent instead of an error.
    #[test]
    fn a_property_that_is_a_number_is_kept() {
        let global = parse("org_id = 1\nservice = 1.5")
            .global()
            .collect()
            .unwrap();

        assert_eq!(global["org_id"].kind, ValueKind::I64(1));
        assert_eq!(global["service"].kind, ValueKind::Float(1.5));
    }

    fn auth_type(file: &str, profile_name: &str) -> Option<String> {
        let profile = parse(file).profile(&profile_name.parse().unwrap()).unwrap();
        profile
            .collect()
            .unwrap()
            .remove("auth_type")
            .map(|value| value.into_string().unwrap())
    }

    #[cfg(not(target_os = "wasi"))]
    #[test]
    fn a_missing_file_is_a_read_error() {
        let directory = tempfile::tempdir().unwrap();

        let result = ConfigFile::read(&directory.path().join("config.toml"));

        assert!(matches!(result, Err(ReadConfigFileError::ReadFile(..))));
    }

    #[cfg(not(target_os = "wasi"))]
    #[test]
    fn a_file_that_is_not_toml_is_an_invalid_toml_error() {
        let file = crate::test_files::file_with("version = ");

        let result = ConfigFile::read(file.path());

        assert!(matches!(result, Err(ReadConfigFileError::InvalidToml(_))));
    }

    #[cfg(not(target_os = "wasi"))]
    #[test]
    fn an_invalid_toml_error_shows_nothing_of_the_file() {
        let file = crate::test_files::file_with(crate::test_files::NOT_TOML_WITH_A_SECRET);

        let Err(error) = ConfigFile::read(file.path()) else {
            panic!("the file is not TOML");
        };

        assert!(!crate::test_files::shows_the_secret(&error));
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
        let file = parse("version = 3");

        assert!(
            file.profile(&ProfileName::default())
                .unwrap()
                .collect()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn rejects_a_profile_that_is_not_a_table() {
        let file = parse("default = 'cloud'");

        assert_eq!(
            file.profile(&ProfileName::default()).unwrap_err(),
            ProfileNotATable("default".to_string())
        );
    }

    /// The Go Atlas CLI leaves an empty table where it moved a secret to the
    /// keyring, and such a key can also be a property of the config.
    #[test]
    fn a_property_that_is_not_a_scalar_is_left_out() {
        let file =
            parse("[default]\norg_id = 'a'\ntags = ['x']\nsince = 2024-01-01\n[default.client_id]");

        let properties = file
            .profile(&ProfileName::default())
            .unwrap()
            .collect()
            .unwrap();

        assert_eq!(properties.keys().collect::<Vec<_>>(), ["org_id"]);
    }

    #[test]
    fn a_property_with_a_name_that_is_a_path_is_left_out() {
        let file = parse("[default]\norg_id = 'a'\n\"org_id[0]\" = 'b'\n\"org_id.x\" = 'c'");

        let properties = file
            .profile(&ProfileName::default())
            .unwrap()
            .collect()
            .unwrap();

        assert_eq!(properties.keys().collect::<Vec<_>>(), ["org_id"]);
    }

    #[rstest]
    #[case(2, "user_account_legacy")]
    #[case(3, "user_account")]
    fn a_global_auth_type_is_converted_from_the_version_of_its_file(
        #[case] version: u8,
        #[case] expected: &str,
    ) {
        let file = parse(&format!("version = {version}\nauth_type = 'user_account'"));

        let global = file.global().collect().unwrap();

        assert_eq!(global["auth_type"].clone().into_string().unwrap(), expected);
    }

    #[test]
    fn debug_output_leaves_out_the_values() {
        let file = parse("[default]\nprivate_api_key = 'S3CR3T'");

        let debug = format!("{:?}", file.profile(&ProfileName::default()).unwrap());

        assert!(debug.contains("private_api_key"), "{debug}");
        assert!(!debug.contains("S3CR3T"), "{debug}");
    }

    #[test]
    fn global_properties_leave_out_the_profiles_and_empty_texts() {
        let file = parse("skip_update_check = true\nservice = ''\n[default]\norg_id = 'a'");

        let global = file.global().collect().unwrap();

        assert_eq!(global.keys().collect::<Vec<_>>(), ["skip_update_check"]);
    }

    /// The secret stores do not read them, so they must not decide how every
    /// profile authenticates.
    #[test]
    fn credentials_at_the_top_level_give_no_auth_type() {
        let file = parse("public_api_key = 'a'\nprivate_api_key = 'b'");

        let global = file.global().collect().unwrap();

        assert!(!global.contains_key("auth_type"));
    }

    #[test]
    fn a_property_knows_the_table_it_comes_from() {
        let file = parse("org_id = 'a'\n[prod]\norg_id = 'b'");

        let global = file.global().collect().unwrap();
        let profile = file.profile(&"prod".parse().unwrap()).unwrap();

        assert_eq!(global["org_id"].origin(), Some("global"));
        assert_eq!(profile.collect().unwrap()["org_id"].origin(), Some("prod"));
    }
}
