//! Loading the config of a profile: the profile, under the global properties
//! of the file, under the environment.

use std::collections::HashSet;
use std::path::Path;

use config::{Config, Environment};

use super::AtlasCLIConfig;
use super::file::{ConfigFile, ProfileNotATable, ReadConfigFileError, is_path};
use crate::path::GetCLICfgFilePathError;
use crate::profile_name::ProfileName;

/// Why [`load_config_from_file`] failed.
#[derive(thiserror::Error, Debug)]
pub enum LoadCLIConfigError {
    #[error(transparent)]
    FailedToReadConfigFile(#[from] ReadConfigFileError),

    #[error(transparent)]
    InvalidProfile(#[from] ProfileNotATable),

    /// A property has a value of the wrong type, or one that is not valid.
    /// The source is boxed: the crate that reads the properties stays out of
    /// the public API.
    #[error("Failed to build config: {0}")]
    FailedToBuildConfig(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// Why [`load_config`] failed.
#[derive(thiserror::Error, Debug)]
pub enum LoadDefaultConfigError {
    #[error("Failed to get config file path: {0}")]
    ConfigFilePath(#[from] GetCLICfgFilePathError),

    #[error(transparent)]
    Load(#[from] LoadCLIConfigError),
}

/// Load the config from the default file and environment variables for a given profile
pub fn load_config(profile_name: &ProfileName) -> Result<AtlasCLIConfig, LoadDefaultConfigError> {
    // Get the default path to the config file
    let config_file_path = crate::path::config_file()?;

    // Load the config from the file
    Ok(load_config_from_file(
        config_file_path,
        EnvironmentVariables::Load,
        profile_name,
    )?)
}

/// Whether the environment variables of the process are a layer of the
/// config.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnvironmentVariables {
    /// The variables win over the file: those that start with
    /// `MONGODB_ATLAS_`, or only those that start with `MCLI_` when any
    /// variable has a name that starts with `MCLI`.
    /// `MONGODB_ATLAS_AUTH_SERVER_URL` and `MONGODB_ATLAS_AUTH_CLIENT_ID` are
    /// always read, and never from `MCLI_`.
    Load,
    /// Only the file counts.
    Ignore,
}

/// Load the config for a given file and profile, optionally loading environment variables
///
/// A file of an older config version is converted to the latest version in
/// memory. The file itself is left as it is.
pub fn load_config_from_file(
    config_file_path: impl AsRef<Path>,
    environment_variables: EnvironmentVariables,
    profile_name: &ProfileName,
) -> Result<AtlasCLIConfig, LoadCLIConfigError> {
    let config_file = ConfigFile::read(config_file_path.as_ref())?;
    let environment = match environment_variables {
        EnvironmentVariables::Load => Some(environment_source(process_environment())),
        EnvironmentVariables::Ignore => None,
    };

    build(&config_file, profile_name, environment)
}

/// Layers the config the way the Go Atlas CLI does, from lowest to highest
/// precedence:
///
/// 1. the properties of the profile
/// 2. the global properties of the file
/// 3. `environment`
fn build(
    config_file: &ConfigFile,
    profile_name: &ProfileName,
    environment: Option<Environment>,
) -> Result<AtlasCLIConfig, LoadCLIConfigError> {
    let mut builder = Config::builder()
        .add_source(config_file.profile(profile_name)?)
        .add_source(config_file.global());
    if let Some(source) = environment {
        builder = builder.add_source(source);
    }

    builder
        .build()
        .and_then(Config::try_deserialize)
        .map_err(|e| LoadCLIConfigError::FailedToBuildConfig(e.into()))
}

/// The prefix of the variables the Atlas CLI reads.
const PREFIX: &str = "MONGODB_ATLAS";
/// The prefix of the variables of its predecessor, the MongoDB CLI.
const LEGACY_PREFIX: &str = "MCLI";
/// The properties the Go Atlas CLI only reads from `MONGODB_ATLAS_*`, whatever
/// the other variables are.
const NEVER_LEGACY: [&str; 2] = ["AUTH_SERVER_URL", "AUTH_CLIENT_ID"];

/// The environment variables of one prefix, as the Go Atlas CLI reads them:
/// `MONGODB_ATLAS_*`, unless a variable whose name starts with `MCLI` is
/// set. Then only `MCLI_*` is read. An empty variable sets no property, but an
/// empty `MCLI` one still switches the prefix. The properties of
/// [`NEVER_LEGACY`] are always read from `MONGODB_ATLAS_*`.
///
/// A variable whose name the `config` crate would read as a path into
/// another property is left out, as in the config file. Of two names that
/// only differ in case, the upper-case one is read.
///
/// `variables` is the environment of the process.
fn environment_source(mut variables: config::Map<String, String>) -> Environment {
    let has_legacy_variables = variables.keys().any(|name| name.starts_with(LEGACY_PREFIX));
    let prefix = if has_legacy_variables {
        LEGACY_PREFIX
    } else {
        PREFIX
    };
    if has_legacy_variables {
        // The source below reads one prefix, `MCLI` here, so the value of the
        // `MONGODB_ATLAS_*` variable takes the place of the `MCLI_*` one.
        for property in NEVER_LEGACY {
            let legacy_name = format!("{LEGACY_PREFIX}_{property}");
            variables.retain(|name, _| !name.eq_ignore_ascii_case(&legacy_name));
            if let Some(value) = variables.remove(&format!("{PREFIX}_{property}")) {
                variables.insert(legacy_name, value);
            }
        }
    }
    variables.retain(|name, _| !is_path(name));
    keep_one_spelling(&mut variables);

    Environment::with_prefix(prefix)
        .ignore_empty(true)
        .source(Some(variables))
}

/// Keeps one of the names that only differ in case: the `config` crate
/// lowercases every name, and which of them it reads last depends on the
/// order of the map. The first in byte order stays, which is the upper-case
/// one.
fn keep_one_spelling(variables: &mut config::Map<String, String>) {
    let mut names: Vec<String> = variables.keys().cloned().collect();
    names.sort();
    let mut read = HashSet::new();
    for name in names {
        if !read.insert(name.to_lowercase()) {
            variables.remove(&name);
        }
    }
}

/// The variables of the process whose name and value are text. The `config`
/// crate cannot read any other.
fn process_environment() -> config::Map<String, String> {
    std::env::vars_os()
        .filter_map(|(name, value)| Some((name.into_string().ok()?, value.into_string().ok()?)))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use rstest::rstest;

    use super::*;
    use crate::config::Service;

    const GLOBAL: &str = "689eeba6559f4608e426b00a";
    const PROFILE: &str = "689eeba6559f4608e426b00b";
    const MCLI: &str = "689eeba6559f4608e426b00c";
    const MONGODB_ATLAS: &str = "689eeba6559f4608e426b00d";

    /// The config of a file with `org_id` at both levels, `project_id` only
    /// in the profile and an empty global `service` above the one of the
    /// profile, under these environment variables.
    fn built_under(variables: &[(&str, &str)]) -> AtlasCLIConfig {
        try_built_under(variables).unwrap()
    }

    fn try_built_under(variables: &[(&str, &str)]) -> Result<AtlasCLIConfig, LoadCLIConfigError> {
        let root = toml::from_str(&format!(
            "org_id = '{GLOBAL}'\nservice = ''\n[default]\norg_id = '{PROFILE}'\nproject_id = '{PROFILE}'\nservice = 'cloudgov'\n"
        ))
        .unwrap();
        let config_file = ConfigFile::from_root(root).unwrap();
        let variables: HashMap<_, _> = variables
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect();

        build(
            &config_file,
            &ProfileName::default(),
            Some(environment_source(variables)),
        )
    }

    #[test]
    fn a_variable_that_is_not_valid_fails_the_load() {
        let result = try_built_under(&[("MONGODB_ATLAS_SERVICE", "moon")]);

        assert!(matches!(
            result,
            Err(LoadCLIConfigError::FailedToBuildConfig(_))
        ));
    }

    /// The `config` crate would read such a name as a path into `service`.
    #[rstest]
    #[case::dot("MONGODB_ATLAS_SERVICE.X")]
    #[case::bracket("MONGODB_ATLAS_SERVICE[0]")]
    fn a_variable_whose_name_is_a_path_is_left_out(#[case] name: &str) {
        let config = try_built_under(&[(name, "1")]).unwrap();

        assert_eq!(config.service, Some(Service::CloudGov));
    }

    #[rstest]
    #[case::the_global_property_wins_over_the_profile(&[], GLOBAL)]
    #[case::mongodb_atlas_wins_over_the_file(
        &[("MONGODB_ATLAS_ORG_ID", MONGODB_ATLAS)],
        MONGODB_ATLAS
    )]
    #[case::mcli_wins_over_the_file(&[("MCLI_ORG_ID", MCLI)], MCLI)]
    #[case::only_mcli_is_read_when_both_prefixes_are_set(
        &[("MCLI_ORG_ID", MCLI), ("MONGODB_ATLAS_ORG_ID", MONGODB_ATLAS)],
        MCLI
    )]
    #[case::mongodb_atlas_is_not_read_next_to_any_mcli_variable(
        &[("MCLI_SKIP_UPDATE_CHECK", "true"), ("MONGODB_ATLAS_ORG_ID", MONGODB_ATLAS)],
        GLOBAL
    )]
    #[case::any_name_that_starts_with_mcli_counts(
        &[("MCLIENT", "x"), ("MONGODB_ATLAS_ORG_ID", MONGODB_ATLAS)],
        GLOBAL
    )]
    #[case::an_empty_mcli_variable_counts(
        &[("MCLI_ORG_ID", ""), ("MONGODB_ATLAS_ORG_ID", MONGODB_ATLAS)],
        GLOBAL
    )]
    #[case::a_lowercase_mcli_variable_does_not_count(
        &[("mcli_org_id", MCLI), ("MONGODB_ATLAS_ORG_ID", MONGODB_ATLAS)],
        MONGODB_ATLAS
    )]
    #[case::an_empty_variable_is_not_set(&[("MONGODB_ATLAS_ORG_ID", "")], GLOBAL)]
    fn the_highest_layer_that_sets_a_property_wins(
        #[case] variables: &[(&str, &str)],
        #[case] expected: &str,
    ) {
        assert_eq!(
            built_under(variables).org_id,
            Some(expected.parse().unwrap())
        );
    }

    #[test]
    fn the_auth_server_variables_are_read_next_to_any_mcli_variable() {
        let config = built_under(&[
            ("MCLI_SKIP_UPDATE_CHECK", "true"),
            ("MONGODB_ATLAS_AUTH_SERVER_URL", "https://auth.example.com"),
            ("MONGODB_ATLAS_AUTH_CLIENT_ID", "auth-client"),
        ]);

        assert_eq!(
            config.auth_server_issuer().as_str(),
            "https://auth.example.com"
        );
        assert_eq!(config.auth_code_client_id().as_str(), "auth-client");
    }

    #[test]
    fn the_auth_server_variables_are_not_read_from_the_mcli_ones() {
        let config = built_under(&[
            ("MCLI_AUTH_SERVER_URL", "https://auth.example.com"),
            ("mcli_auth_client_id", "auth-client"),
        ]);

        assert_eq!(config.auth_server_url, None);
        assert_eq!(config.auth_client_id, None);
    }

    /// The order of the variables is random, so one try could pass by luck.
    #[test]
    fn of_two_spellings_the_upper_case_one_is_read() {
        for _ in 0..64 {
            let config = built_under(&[
                ("MONGODB_ATLAS_ORG_ID", MONGODB_ATLAS),
                ("mongodb_atlas_org_id", MCLI),
            ]);

            assert_eq!(config.org_id, Some(MONGODB_ATLAS.parse().unwrap()));
        }
    }

    #[test]
    fn a_property_only_the_profile_sets_is_kept_under_the_other_layers() {
        let config = built_under(&[("MONGODB_ATLAS_ORG_ID", MONGODB_ATLAS)]);

        assert_eq!(config.project_id, Some(PROFILE.parse().unwrap()));
    }

    #[test]
    fn an_empty_global_property_does_not_hide_the_one_of_the_profile() {
        assert_eq!(built_under(&[]).service, Some(Service::CloudGov));
    }

    #[test]
    fn a_flag_in_the_environment_does_not_have_to_be_true_or_false() {
        let config = built_under(&[("MONGODB_ATLAS_SKIP_UPDATE_CHECK", "y")]);

        assert_eq!(config.skip_update_check, Some(true));
    }

    #[test]
    fn a_text_in_the_environment_that_looks_like_a_number_is_kept_as_it_is() {
        let config = built_under(&[("MONGODB_ATLAS_CLIENT_ID", "007")]);

        assert_eq!(config.client_id, Some("007".parse().unwrap()));
    }
}
