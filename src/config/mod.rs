use std::path::Path;

use config::{Config, ConfigError, Environment};

use file::ConfigFile;
use serde::Deserialize;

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
pub mod session;
mod version;

pub use file::{ProfileNotATable, ReadConfigFileError};
pub use id::{InvalidId, OrgId, ProjectId};
pub use version::InvalidConfigVersion;

use session::absent_if_empty;
pub use session::{
    ConfigFileSessionStore, SaveUserAccountSessionError, UserAccountSession,
    UserAccountSessionStore, get_session_store,
};

/// The public OAuth2 client the Atlas CLI is registered as at the
/// Authorization Server. It is the same in every environment.
const AUTH_CODE_CLIENT_ID: &str = "https://mongodb.com/products/tools/atlas-cli";

#[derive(thiserror::Error, Debug)]
pub enum LoadCLIConfigError {
    #[error("Failed to get config file path: {0}")]
    FailedToGetConfigFilePath(#[from] GetCLICfgFilePathError),

    #[error(transparent)]
    FailedToReadConfigFile(#[from] ReadConfigFileError),

    #[error(transparent)]
    InvalidProfile(#[from] ProfileNotATable),

    #[error("Failed to build config: {0}")]
    FailedToBuildConfig(#[from] ConfigError),
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
pub struct AtlasCLIConfig {
    /// The image to use for local deployments
    pub local_deployment_image: Option<String>,
    /// The path to the mongosh binary
    pub mongosh_path: Option<String>,
    /// Whether telemetry is enabled or not
    pub telemetry_enabled: Option<bool>,
    /// Whether to skip the update check
    pub skip_update_check: Option<bool>,

    /// The authentication type to use
    pub auth_type: Option<AuthType>,
    /// The organization ID to use
    #[serde(default, deserialize_with = "absent_if_empty")]
    pub org_id: Option<OrgId>,
    /// The project ID to use
    #[serde(default, deserialize_with = "absent_if_empty")]
    pub project_id: Option<ProjectId>,
    /// The service to use
    pub service: Option<Service>,
    /// The output format to use
    pub output: Option<OutputFormat>,

    /// Custom base URL for the Atlas API
    ///
    /// When set, this overrides the default service-based URL for both API
    /// requests and token endpoints. Used for dev/staging environments.
    pub ops_manager_url: Option<BaseUrl>,

    /// OAuth2 client ID override. Dev/staging environments use a different
    /// client ID than production. When set, this takes priority over the
    /// hardcoded per-service defaults.
    #[serde(default, deserialize_with = "absent_if_empty")]
    pub client_id: Option<ClientId>,

    /// Authorization Server issuer for `user_account` logins that are not
    /// bound to an issuer yet. Set through `MONGODB_ATLAS_AUTH_SERVER_URL`.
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

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuthType {
    /// The Authorization Code flow against the dedicated Authorization Server.
    UserAccount,
    /// The device flow, which was `user_account` before config version 3.
    UserAccountLegacy,
    ApiKeys,
    ServiceAccount,
}

impl From<AuthType> for SecretKind {
    fn from(auth_type: AuthType) -> Self {
        match auth_type {
            AuthType::ApiKeys => SecretKind::ApiKeys,
            AuthType::ServiceAccount => SecretKind::ServiceAccount,
            AuthType::UserAccount | AuthType::UserAccountLegacy => SecretKind::UserAccount,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Service {
    Cloud,
    CloudGov,
}

impl AtlasCLIConfig {
    /// Returns the base URL for API requests and token endpoints.
    ///
    /// Priority (matching the Go CLI):
    /// 1. `ops_manager_url` from the config (custom/dev environments)
    /// 2. Default URL derived from the `service` field
    pub fn base_url(&self) -> BaseUrl {
        self.ops_manager_url
            .clone()
            .unwrap_or_else(|| self.service.unwrap_or(Service::Cloud).default_base_url())
    }

    /// Returns the OAuth2 client ID for device-flow authentication.
    ///
    /// Priority:
    /// 1. `client_id` from the config (dev/staging environments)
    /// 2. Hardcoded per-service default (production Cloud / CloudGov)
    pub fn cli_client_id(&self) -> ClientId {
        self.client_id
            .clone()
            .unwrap_or_else(|| self.service.unwrap_or(Service::Cloud).cli_client_id())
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
                .unwrap_or(Service::Cloud)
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

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum OutputFormat {
    Json,
    Plaintext,
}

/// Load the config from the default file and environment variables for a given profile
pub fn load_config(profile_name: &ProfileName) -> Result<AtlasCLIConfig, LoadCLIConfigError> {
    // Get the default path to the config file
    let config_file_path = crate::path::config_file()?;

    // Load the config from the file
    load_config_from_file(config_file_path, true, profile_name)
}

/// Load the config for a given file and profile, optionally loading environment variables
///
/// A file of an older config version is converted to the latest version in
/// memory. The file itself is left as it is.
pub fn load_config_from_file(
    config_file_path: impl AsRef<Path>,
    load_environment_variables: bool,
    profile_name: &ProfileName,
) -> Result<AtlasCLIConfig, LoadCLIConfigError> {
    let config_file = ConfigFile::read(config_file_path.as_ref())?;

    // Build the config using the same logic as the current CLI implementation
    //
    // Layers (from lowest to highest precedence):
    // 1. Load the global config
    // 2. Load the profile config
    // 3. Environment variables with legacy prefix MCLI_ (optionally loaded for testing)
    // 4. Environment variables with new prefix "MONGODB_ATLAS_" (optionally loaded for testing)
    let mut config_builder = Config::builder()
        .add_source(config_file.global())
        .add_source(config_file.profile(profile_name)?);

    // Add the environment variables if enabled
    if load_environment_variables {
        config_builder = config_builder
            .add_source(environment("MCLI"))
            .add_source(environment("MONGODB_ATLAS"));
    }

    Ok(config_builder.build()?.try_deserialize()?)
}

/// The environment variables with a prefix. An empty variable counts as not
/// set, as it does for the Go Atlas CLI.
fn environment(prefix: &str) -> Environment {
    Environment::with_prefix(prefix).ignore_empty(true)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use rstest::rstest;

    use super::*;

    const FROM_FILE: &str = "689eeba6559f4608e426b000";
    const FROM_ENV: &str = "689eebca5ebb720663a2d123";

    fn config(toml: &str) -> Result<AtlasCLIConfig, toml::de::Error> {
        toml::from_str(toml)
    }

    #[rstest]
    #[case("org_id = ''")]
    #[case("project_id = ''")]
    #[case("client_id = ''")]
    #[case("auth_client_id = ''")]
    fn a_cleared_property_is_absent(#[case] toml: &str) {
        assert_eq!(config(toml).unwrap(), AtlasCLIConfig::default());
    }

    #[rstest]
    #[case("org_id = 'org'")]
    #[case("project_id = '689eebca5ebb720663a2d12'")]
    fn rejects_an_id_that_is_not_24_hexadecimal_digits(#[case] toml: &str) {
        assert!(config(toml).is_err());
    }

    #[test]
    fn empty_environment_variable_does_not_override_the_config() {
        let variables = HashMap::from([
            ("MONGODB_ATLAS_ORG_ID".to_string(), String::new()),
            ("MONGODB_ATLAS_SERVICE".to_string(), String::new()),
            ("MONGODB_ATLAS_PROJECT_ID".to_string(), FROM_ENV.to_string()),
        ]);

        let config: AtlasCLIConfig = Config::builder()
            .set_default("org_id", FROM_FILE)
            .unwrap()
            .add_source(environment("MONGODB_ATLAS").source(Some(variables)))
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();

        assert_eq!(config.org_id, Some(FROM_FILE.parse().unwrap()));
        assert_eq!(config.service, None);
        assert_eq!(config.project_id, Some(FROM_ENV.parse().unwrap()));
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

    #[test]
    fn auth_server_issuer_prefers_the_configured_url_over_the_service_default() {
        let configured = HttpsUrl::new("https://authorize.example.com").unwrap();

        for (auth_server_url, service, expected) in [
            (None, None, "https://authorize.mongodb.com"),
            (None, Some(Service::Cloud), "https://authorize.mongodb.com"),
            (
                None,
                Some(Service::CloudGov),
                "https://authorize.mongodbgov.com",
            ),
            (
                Some(configured),
                Some(Service::CloudGov),
                "https://authorize.example.com",
            ),
        ] {
            let config = AtlasCLIConfig {
                auth_server_url,
                service,
                ..Default::default()
            };
            assert_eq!(config.auth_server_issuer().as_str(), expected);
        }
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
