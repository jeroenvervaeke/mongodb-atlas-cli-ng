use std::path::{Path, PathBuf};
use std::str::FromStr;

use config::{Config, Environment};

use file::ConfigFile;
use serde::Deserialize;
use serde::de::IntoDeserializer;

use crate::{
    base_url::BaseUrl,
    https_url::HttpsUrl,
    path::GetCLICfgFilePathError,
    secrets::{ClientId, ProfileName, SecretKind},
};

pub mod auth_server;
mod file;
mod id;
mod migrate;
mod output;
mod property;
pub mod session;
mod version;

pub use file::{ProfileNotATable, ReadConfigFileError};
pub use id::{InvalidId, OrgId, ProjectId};
pub use output::{InvalidOutputFormat, OutputFormat};
pub use version::InvalidConfigVersion;

use property::{absent_if_empty, absent_if_no_auth, go_bool};
pub use session::{
    ConfigFileSessionStore, SaveUserAccountSessionError, UserAccountSession,
    UserAccountSessionStore, get_session_store,
};

/// The public OAuth2 client the Atlas CLI is registered as at the
/// Authorization Server. It is the same in every environment.
const AUTH_CODE_CLIENT_ID: &str = "https://mongodb.com/products/tools/atlas-cli";

/// Why [`load_config`] or [`load_config_from_file`] failed.
#[derive(thiserror::Error, Debug)]
pub enum LoadCLIConfigError {
    #[error("Failed to get config file path: {0}")]
    FailedToGetConfigFilePath(#[from] GetCLICfgFilePathError),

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

/// The settings of one profile: the global properties of the config file,
/// the properties of the profile and the environment variables, each
/// winning over the one before it.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
pub struct AtlasCLIConfig {
    /// The image to use for local deployments
    #[serde(default, deserialize_with = "absent_if_empty")]
    pub local_deployment_image: Option<String>,
    /// The path to the mongosh binary
    #[serde(default, deserialize_with = "absent_if_empty")]
    pub mongosh_path: Option<PathBuf>,
    /// Whether telemetry is enabled or not
    #[serde(default, deserialize_with = "go_bool")]
    pub telemetry_enabled: Option<bool>,
    /// Whether to skip the update check
    #[serde(default, deserialize_with = "go_bool")]
    pub skip_update_check: Option<bool>,

    /// The authentication type to use. Absent when the profile is not logged
    /// in (`no_auth`).
    #[serde(default, deserialize_with = "absent_if_no_auth")]
    pub auth_type: Option<AuthType>,
    /// The organization ID to use
    #[serde(default, deserialize_with = "absent_if_empty")]
    pub org_id: Option<OrgId>,
    /// The project ID to use
    #[serde(default, deserialize_with = "absent_if_empty")]
    pub project_id: Option<ProjectId>,
    /// The service to use
    #[serde(default, deserialize_with = "absent_if_empty")]
    pub service: Option<Service>,
    /// The output format to use
    #[serde(default, deserialize_with = "absent_if_empty")]
    pub output: Option<OutputFormat>,

    /// Custom base URL for the Atlas API
    ///
    /// When set, this overrides the default service-based URL for API
    /// requests and for the token endpoints of `user_account_legacy` and
    /// `service_account`. `user_account` tokens come from the Authorization
    /// Server (see `auth_server_url`). Used for dev/staging environments.
    #[serde(default, deserialize_with = "absent_if_empty")]
    pub ops_manager_url: Option<BaseUrl>,

    /// OAuth2 client ID override for `user_account_legacy` logins (the device
    /// flow). Dev/staging environments use a different client ID than
    /// production. When set, this takes priority over the
    /// hardcoded per-service defaults.
    #[serde(default, deserialize_with = "absent_if_empty")]
    pub client_id: Option<ClientId>,

    /// Authorization Server issuer for `user_account` logins that are not
    /// bound to an issuer yet. Set through `MONGODB_ATLAS_AUTH_SERVER_URL`.
    #[serde(default, deserialize_with = "absent_if_empty")]
    pub auth_server_url: Option<HttpsUrl>,

    /// OAuth2 client ID override for `user_account` logins. Set through
    /// `MONGODB_ATLAS_AUTH_CLIENT_ID`. Not `client_id`, which is also the
    /// service account client ID.
    #[serde(default, deserialize_with = "absent_if_empty")]
    pub auth_client_id: Option<ClientId>,

    /// What the profile records about the tokens of a `user_account` login.
    #[serde(flatten)]
    pub user_account_session: UserAccountSession,
}

/// How a profile authenticates: its `auth_type` property.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuthType {
    /// The Authorization Code flow against the dedicated Authorization Server.
    UserAccount,
    /// The device flow, which was `user_account` before config version 3.
    UserAccountLegacy,
    /// A public and a private API key, sent with HTTP Digest.
    ApiKeys,
    /// The OAuth2 client credentials grant.
    ServiceAccount,
}

/// A value that is not the name of a variant.
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct UnknownVariant(serde::de::value::Error);

/// Reads the type from the name serde knows it by, so the names are listed
/// once.
macro_rules! from_str_by_name {
    ($name:ty) => {
        impl FromStr for $name {
            type Err = UnknownVariant;

            fn from_str(name: &str) -> Result<Self, Self::Err> {
                Self::deserialize(name.into_deserializer()).map_err(UnknownVariant)
            }
        }
    };
}

from_str_by_name!(AuthType);
from_str_by_name!(Service);

impl From<AuthType> for SecretKind {
    fn from(auth_type: AuthType) -> Self {
        match auth_type {
            AuthType::ApiKeys => SecretKind::ApiKeys,
            AuthType::ServiceAccount => SecretKind::ServiceAccount,
            AuthType::UserAccount | AuthType::UserAccountLegacy => SecretKind::UserAccount,
        }
    }
}

/// The Atlas environment a profile talks to: commercial Atlas or Atlas for
/// Government.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Service {
    #[default]
    Cloud,
    CloudGov,
}

impl AtlasCLIConfig {
    /// Returns the base URL for API requests and for the token endpoints of
    /// `user_account_legacy` and `service_account`.
    ///
    /// Priority (matching the Go CLI):
    /// 1. `ops_manager_url` from the config (custom/dev environments)
    /// 2. Default URL derived from the `service` field
    pub fn base_url(&self) -> BaseUrl {
        self.ops_manager_url
            .clone()
            .unwrap_or_else(|| self.service.unwrap_or_default().default_base_url())
    }

    /// Returns the OAuth2 client ID for device-flow authentication.
    ///
    /// Priority:
    /// 1. `client_id` from the config (dev/staging environments)
    /// 2. Hardcoded per-service default (production Cloud / CloudGov)
    pub fn cli_client_id(&self) -> ClientId {
        self.client_id
            .clone()
            .unwrap_or_else(|| self.service.unwrap_or_default().cli_client_id())
    }

    /// Returns the Authorization Server issuer for a `user_account` login
    /// that is not bound to an issuer yet.
    ///
    /// Priority (matching the Go CLI):
    /// 1. `auth_server_url` from the config
    /// 2. Default issuer derived from the `service` field
    pub fn auth_server_issuer(&self) -> HttpsUrl {
        self.auth_server_url.clone().unwrap_or_else(|| {
            self.service
                .unwrap_or_default()
                .default_auth_server_issuer()
        })
    }

    /// Returns the OAuth2 client ID for `user_account` authentication.
    ///
    /// Priority (matching the Go CLI):
    /// 1. `auth_client_id` from the config
    /// 2. The registered public client of the Atlas CLI
    pub fn auth_code_client_id(&self) -> ClientId {
        self.auth_client_id.clone().unwrap_or_else(|| {
            ClientId::new(AUTH_CODE_CLIENT_ID).expect("the literal is not empty")
        })
    }
}

impl Service {
    /// The default base URL for this service environment.
    pub fn default_base_url(&self) -> BaseUrl {
        let base_url = match self {
            Service::Cloud => "https://cloud.mongodb.com",
            Service::CloudGov => "https://cloud.mongodbgov.com",
        };
        BaseUrl::new(base_url).expect("the literal is an absolute https URL")
    }

    /// The well-known OAuth2 client ID for the Atlas CLI device flow.
    ///
    /// This is the public client ID registered with MongoDB's identity
    /// provider specifically for the Atlas CLI. It is not a secret.
    pub fn cli_client_id(&self) -> ClientId {
        let client_id = match self {
            Service::Cloud => "0oabtxactgS3gHIR0297",
            Service::CloudGov => "0oabtyfelbTBdoucy297",
        };
        ClientId::new(client_id).expect("the literal is not empty")
    }

    /// The Authorization Server that issues `user_account` tokens for this
    /// service environment.
    pub fn default_auth_server_issuer(&self) -> HttpsUrl {
        let issuer = match self {
            Service::Cloud => "https://authorize.mongodb.com",
            Service::CloudGov => "https://authorize.mongodbgov.com",
        };
        HttpsUrl::new(issuer).expect("the literal is an absolute https URL")
    }
}

/// Load the config from the default file and environment variables for a given profile
pub fn load_config(profile_name: &ProfileName) -> Result<AtlasCLIConfig, LoadCLIConfigError> {
    // Get the default path to the config file
    let config_file_path = crate::path::config_file()?;

    // Load the config from the file
    load_config_from_file(config_file_path, EnvironmentVariables::Load, profile_name)
}

/// Whether the environment variables of the process are a layer of the
/// config.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnvironmentVariables {
    /// `MCLI_*` and `MONGODB_ATLAS_*` win over the file.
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
        EnvironmentVariables::Load => environment_sources(None),
        EnvironmentVariables::Ignore => Vec::new(),
    };

    build(&config_file, profile_name, environment)
}

/// Layers the config the way the Go Atlas CLI does, from lowest to highest
/// precedence:
///
/// 1. the global properties of the file
/// 2. the properties of the profile
/// 3. `environment`, in order
fn build(
    config_file: &ConfigFile,
    profile_name: &ProfileName,
    environment: Vec<Environment>,
) -> Result<AtlasCLIConfig, LoadCLIConfigError> {
    let mut builder = Config::builder()
        .add_source(config_file.global())
        .add_source(config_file.profile(profile_name)?);
    for source in environment {
        builder = builder.add_source(source);
    }

    builder
        .build()
        .and_then(Config::try_deserialize)
        .map_err(|e| LoadCLIConfigError::FailedToBuildConfig(e.into()))
}

/// The environment variables with the legacy prefix `MCLI_` and, above
/// those, with the prefix `MONGODB_ATLAS_`. An empty variable counts as not
/// set, as it does for the Go Atlas CLI.
///
/// `variables` stands in for the environment of the process, for tests.
fn environment_sources(variables: Option<config::Map<String, String>>) -> Vec<Environment> {
    ["MCLI", "MONGODB_ATLAS"]
        .into_iter()
        .map(|prefix| {
            Environment::with_prefix(prefix)
                .ignore_empty(true)
                .source(variables.clone())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use rstest::rstest;

    use super::*;

    const GLOBAL: &str = "689eeba6559f4608e426b00a";
    const PROFILE: &str = "689eeba6559f4608e426b00b";
    const MCLI: &str = "689eeba6559f4608e426b00c";
    const MONGODB_ATLAS: &str = "689eeba6559f4608e426b00d";

    fn config(toml: &str) -> Result<AtlasCLIConfig, toml::de::Error> {
        toml::from_str(toml)
    }

    #[rstest]
    #[case("org_id = ''")]
    #[case("project_id = ''")]
    #[case("client_id = ''")]
    #[case("auth_client_id = ''")]
    #[case("mongosh_path = ''")]
    #[case("local_deployment_image = ''")]
    #[case("ops_manager_url = ''")]
    #[case("auth_server_url = ''")]
    #[case("output = ''")]
    #[case("service = ''")]
    #[case("auth_type = ''")]
    fn a_cleared_property_is_absent(#[case] toml: &str) {
        assert_eq!(config(toml).unwrap(), AtlasCLIConfig::default());
    }

    #[test]
    fn a_profile_that_is_not_logged_in_has_no_auth_type() {
        assert_eq!(config("auth_type = 'no_auth'").unwrap().auth_type, None);
    }

    #[rstest]
    #[case("auth_type = 'password'")]
    #[case("service = 'moon'")]
    fn rejects_a_name_that_is_not_a_variant(#[case] toml: &str) {
        assert!(config(toml).is_err());
    }

    #[rstest]
    #[case("true", true)]
    #[case("false", false)]
    #[case("'y'", true)]
    #[case("'T'", true)]
    #[case("'1'", true)]
    #[case("'YES'", true)]
    #[case("'n'", false)]
    #[case("'false'", false)]
    #[case("'anything else'", false)]
    fn a_flag_is_read_the_way_the_go_cli_reads_it(#[case] value: &str, #[case] expected: bool) {
        let config = config(&format!("telemetry_enabled = {value}")).unwrap();

        assert_eq!(config.telemetry_enabled, Some(expected));
    }

    #[test]
    fn a_flag_in_the_environment_does_not_have_to_be_true_or_false() {
        let config = built_under(&[("MONGODB_ATLAS_SKIP_UPDATE_CHECK", "y")]);

        assert_eq!(config.skip_update_check, Some(true));
    }

    #[test]
    fn a_templated_output_is_read_from_its_prefix() {
        let config = config("output = 'json-path=$.name'").unwrap();

        assert_eq!(
            config.output,
            Some(OutputFormat::JsonPath("$.name".to_string()))
        );
    }

    #[rstest]
    #[case("org_id = 'org'")]
    #[case("project_id = '689eebca5ebb720663a2d12'")]
    fn rejects_an_id_that_is_not_24_hexadecimal_digits(#[case] toml: &str) {
        assert!(config(toml).is_err());
    }

    /// The config of a file with `org_id` at both levels and `project_id`
    /// only at the global one, under these environment variables.
    fn built_under(variables: &[(&str, &str)]) -> AtlasCLIConfig {
        let root = toml::from_str(&format!(
            "org_id = '{GLOBAL}'\nproject_id = '{GLOBAL}'\n[default]\norg_id = '{PROFILE}'\n"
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
            environment_sources(Some(variables)),
        )
        .unwrap()
    }

    #[rstest]
    #[case::the_profile_wins_over_the_file(&[], PROFILE)]
    #[case::mcli_wins_over_the_profile(&[("MCLI_ORG_ID", MCLI)], MCLI)]
    #[case::mongodb_atlas_wins_over_mcli(
        &[("MCLI_ORG_ID", MCLI), ("MONGODB_ATLAS_ORG_ID", MONGODB_ATLAS)],
        MONGODB_ATLAS
    )]
    #[case::an_empty_variable_is_not_set(
        &[("MCLI_ORG_ID", MCLI), ("MONGODB_ATLAS_ORG_ID", "")],
        MCLI
    )]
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
    fn a_property_only_the_file_sets_is_kept_under_the_environment() {
        let config = built_under(&[("MONGODB_ATLAS_ORG_ID", MONGODB_ATLAS)]);

        assert_eq!(config.project_id, Some(GLOBAL.parse().unwrap()));
    }

    #[test]
    fn an_empty_variable_of_an_enum_property_is_not_an_error() {
        assert_eq!(built_under(&[("MONGODB_ATLAS_SERVICE", "")]).service, None);
    }

    #[rstest]
    #[case(None, None, "https://cloud.mongodb.com")]
    #[case(None, Some(Service::Cloud), "https://cloud.mongodb.com")]
    #[case(None, Some(Service::CloudGov), "https://cloud.mongodbgov.com")]
    #[case(
        Some("http://localhost:8080/"),
        Some(Service::CloudGov),
        "http://localhost:8080"
    )]
    fn base_url_prefers_the_ops_manager_url_over_the_service_default(
        #[case] ops_manager_url: Option<&str>,
        #[case] service: Option<Service>,
        #[case] expected: &str,
    ) {
        let config = AtlasCLIConfig {
            ops_manager_url: ops_manager_url.map(|url| BaseUrl::new(url).unwrap()),
            service,
            ..Default::default()
        };

        assert_eq!(config.base_url().as_str(), expected);
    }

    #[rstest]
    #[case(None, None, "0oabtxactgS3gHIR0297")]
    #[case(None, Some(Service::Cloud), "0oabtxactgS3gHIR0297")]
    #[case(None, Some(Service::CloudGov), "0oabtyfelbTBdoucy297")]
    #[case(Some("custom-client"), Some(Service::CloudGov), "custom-client")]
    fn cli_client_id_prefers_the_configured_client_id_over_the_service_default(
        #[case] client_id: Option<&str>,
        #[case] service: Option<Service>,
        #[case] expected: &str,
    ) {
        let config = AtlasCLIConfig {
            client_id: client_id.map(|id| id.parse().unwrap()),
            service,
            ..Default::default()
        };

        assert_eq!(config.cli_client_id().as_str(), expected);
    }

    #[rstest]
    #[case(None, None, "https://authorize.mongodb.com")]
    #[case(None, Some(Service::Cloud), "https://authorize.mongodb.com")]
    #[case(None, Some(Service::CloudGov), "https://authorize.mongodbgov.com")]
    #[case(
        Some("https://authorize.example.com"),
        Some(Service::CloudGov),
        "https://authorize.example.com"
    )]
    fn auth_server_issuer_prefers_the_configured_url_over_the_service_default(
        #[case] auth_server_url: Option<&str>,
        #[case] service: Option<Service>,
        #[case] expected: &str,
    ) {
        let config = AtlasCLIConfig {
            auth_server_url: auth_server_url.map(|url| HttpsUrl::new(url).unwrap()),
            service,
            ..Default::default()
        };

        assert_eq!(config.auth_server_issuer().as_str(), expected);
    }

    #[rstest]
    #[case(AuthType::ApiKeys, SecretKind::ApiKeys)]
    #[case(AuthType::ServiceAccount, SecretKind::ServiceAccount)]
    #[case(AuthType::UserAccount, SecretKind::UserAccount)]
    #[case(AuthType::UserAccountLegacy, SecretKind::UserAccount)]
    fn each_auth_type_reads_its_own_kind_of_secret(
        #[case] auth_type: AuthType,
        #[case] expected: SecretKind,
    ) {
        assert_eq!(SecretKind::from(auth_type), expected);
    }

    #[test]
    fn auth_code_client_id_prefers_the_configured_client_id() {
        let default = AtlasCLIConfig::default();
        let configured = AtlasCLIConfig {
            auth_client_id: Some("custom-client".parse().unwrap()),
            ..Default::default()
        };

        assert_eq!(
            default.auth_code_client_id().as_str(),
            "https://mongodb.com/products/tools/atlas-cli"
        );
        assert_eq!(configured.auth_code_client_id().as_str(), "custom-client");
    }
}
