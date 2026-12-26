use std::path::PathBuf;

use serde::Deserialize;

use crate::{
    base_url::BaseUrl,
    https_url::Issuer,
    secrets::{AuthCodeClientId, ClientId, DeviceFlowClientId},
};

pub mod auth_server;
mod auth_type;
mod file;
mod id;
mod load;
mod migrate;
mod output;
mod property;
mod service;
pub mod session;
mod version;

pub use auth_type::AuthType;
pub use file::{ProfileNotATable, ReadConfigFileError};
pub use id::{InvalidId, OrgId, ProjectId};
pub use load::{
    EnvironmentVariables, LoadCLIConfigError, LoadDefaultConfigError, load_config,
    load_config_from_file,
};
pub use output::{InvalidOutputFormat, OutputFormat};
pub use property::UnknownVariant;
pub use service::Service;
pub use version::InvalidConfigVersion;

use auth_type::absent_if_no_auth;
pub(crate) use property::absent_if_empty;
use property::go_bool;
pub use session::{
    ConfigFileSessionStore, SaveUserAccountSessionError, UserAccountSession,
    UserAccountSessionStore, get_session_store,
};

/// The public OAuth2 client the Atlas CLI is registered as at the
/// Authorization Server. It is the same in every environment.
const AUTH_CODE_CLIENT_ID: &str = "https://mongodb.com/products/tools/atlas-cli";

/// The settings of one profile: the properties of the profile, the global
/// properties of the config file and the environment variables, each winning
/// over the one before it, as in the Go Atlas CLI.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct AtlasCLIConfig {
    /// The image to use for local deployments
    #[serde(deserialize_with = "absent_if_empty")]
    pub local_deployment_image: Option<String>,
    /// The path to the mongosh binary
    #[serde(deserialize_with = "absent_if_empty")]
    pub mongosh_path: Option<PathBuf>,
    /// Whether telemetry is enabled or not
    #[serde(deserialize_with = "go_bool")]
    pub telemetry_enabled: Option<bool>,
    /// Whether to skip the update check
    #[serde(deserialize_with = "go_bool")]
    pub skip_update_check: Option<bool>,

    /// The authentication type to use. Absent when it is not set or
    /// `no_auth`.
    #[serde(deserialize_with = "absent_if_no_auth")]
    pub auth_type: Option<AuthType>,
    /// The organization ID to use
    #[serde(deserialize_with = "absent_if_empty")]
    pub org_id: Option<OrgId>,
    /// The project ID to use
    #[serde(deserialize_with = "absent_if_empty")]
    pub project_id: Option<ProjectId>,
    /// The service to use
    #[serde(deserialize_with = "absent_if_empty")]
    pub service: Option<Service>,
    /// The output format to use
    #[serde(deserialize_with = "absent_if_empty")]
    pub output: Option<OutputFormat>,

    /// Custom base URL for the Atlas API
    ///
    /// When set, this overrides the default service-based URL for API
    /// requests and for the token endpoints of `user_account_legacy` and
    /// `service_account`. `user_account` tokens come from the Authorization
    /// Server (see `auth_server_url`). Used for dev/staging environments.
    #[serde(deserialize_with = "absent_if_empty")]
    pub ops_manager_url: Option<BaseUrl>,

    /// OAuth2 client ID override for `user_account_legacy` logins (the device
    /// flow). Dev/staging environments use a different client ID than
    /// production. When set, this takes priority over the
    /// hardcoded per-service defaults.
    ///
    /// The Go Atlas CLI uses the same key for the client ID of a service
    /// account, so a `service_account` profile that keeps its credentials in
    /// the config file has that ID here.
    /// [`cli_client_id`](Self::cli_client_id) decides which of the two it is.
    #[serde(deserialize_with = "absent_if_empty")]
    pub client_id: Option<ClientId>,

    /// Authorization Server issuer for `user_account` logins that are not
    /// bound to an issuer yet. Set through `MONGODB_ATLAS_AUTH_SERVER_URL`.
    #[serde(deserialize_with = "absent_if_empty")]
    pub auth_server_url: Option<Issuer>,

    /// OAuth2 client ID override for `user_account` logins. Set through
    /// `MONGODB_ATLAS_AUTH_CLIENT_ID`. Not `client_id`, which is also the
    /// service account client ID.
    #[serde(deserialize_with = "absent_if_empty")]
    pub auth_client_id: Option<AuthCodeClientId>,

    /// What the profile records about the tokens of a `user_account` login.
    #[serde(flatten)]
    pub user_account_session: UserAccountSession,
}

impl AtlasCLIConfig {
    /// Returns the base URL for API requests and for the token endpoints of
    /// `user_account_legacy` and `service_account`.
    ///
    /// Priority (matching the Go CLI, but its `account_url` is not read):
    /// 1. `ops_manager_url` from the config (custom/dev environments)
    /// 2. Default URL derived from the `service` field
    pub fn base_url(&self) -> BaseUrl {
        self.ops_manager_url
            .clone()
            .unwrap_or_else(|| self.service.unwrap_or_default().default_base_url())
    }

    /// Returns the OAuth2 client ID for device-flow authentication.
    ///
    /// Priority (matching the Go CLI, except for the service account rule):
    /// 1. `client_id` from the config, unless the profile is a service
    ///    account: there it is the client ID of the service account
    /// 2. The client of the environment `ops_manager_url` points at, when it
    ///    is one of the known MongoDB environments
    /// 3. Hardcoded per-service default (production Cloud / CloudGov)
    pub fn cli_client_id(&self) -> DeviceFlowClientId {
        self.client_id
            .clone()
            .filter(|_| self.auth_type != Some(AuthType::ServiceAccount))
            .map(DeviceFlowClientId::from)
            .or_else(|| {
                let base_url = self.ops_manager_url.as_ref()?;
                service::device_flow_client_id_of(base_url)
            })
            .unwrap_or_else(|| self.service.unwrap_or_default().cli_client_id())
    }

    /// Returns the Authorization Server issuer for a `user_account` login
    /// that is not bound to an issuer yet.
    ///
    /// Priority (the Go CLI reads the first only from the environment, and its
    /// login also derives an issuer from `ops_manager_url`):
    /// 1. `auth_server_url` from the config
    /// 2. Default issuer derived from the `service` field
    pub fn auth_server_issuer(&self) -> Issuer {
        self.auth_server_url.clone().unwrap_or_else(|| {
            self.service
                .unwrap_or_default()
                .default_auth_server_issuer()
        })
    }

    /// Returns the OAuth2 client ID for `user_account` authentication.
    ///
    /// Priority (the Go CLI reads the first only from the environment):
    /// 1. `auth_client_id` from the config
    /// 2. The registered public client of the Atlas CLI
    pub fn auth_code_client_id(&self) -> AuthCodeClientId {
        self.auth_client_id.clone().unwrap_or_else(|| {
            AuthCodeClientId::new(AUTH_CODE_CLIENT_ID).expect("the literal is not empty")
        })
    }
}

#[cfg(test)]
mod tests {

    use rstest::rstest;

    use super::*;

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
    #[case("'t'", true)]
    #[case("'true'", true)]
    #[case("'True'", true)]
    #[case("'TRUE'", true)]
    #[case("'y'", true)]
    #[case("'Y'", true)]
    #[case("'yes'", true)]
    #[case("'Yes'", true)]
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

    #[rstest]
    #[case("1")]
    #[case("0.5")]
    fn a_flag_that_is_neither_a_boolean_nor_text_is_ignored(#[case] value: &str) {
        let config = config(&format!("telemetry_enabled = {value}")).unwrap();

        assert_eq!(config.telemetry_enabled, None);
    }

    #[rstest]
    #[case("user_account", AuthType::UserAccount)]
    #[case("user_account_legacy", AuthType::UserAccountLegacy)]
    #[case("api_keys", AuthType::ApiKeys)]
    #[case("service_account", AuthType::ServiceAccount)]
    fn reads_every_auth_type_by_its_name(#[case] name: &str, #[case] expected: AuthType) {
        let config = config(&format!("auth_type = '{name}'")).unwrap();

        assert_eq!(config.auth_type, Some(expected));
    }

    #[rstest]
    #[case("cloud", Service::Cloud)]
    #[case("cloudgov", Service::CloudGov)]
    fn reads_every_service_by_its_name(#[case] name: &str, #[case] expected: Service) {
        let config = config(&format!("service = '{name}'")).unwrap();

        assert_eq!(config.service, Some(expected));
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
    #[case("https://localhost:8080", "0oadn4hoajpzxeSEy357")]
    #[case("http://cloud-local.mmscloudteam.com", "0oadn4hoajpzxeSEy357")]
    #[case("https://cloud-dev.mongodb.com/", "0oadn4hoajpzxeSEy357")]
    #[case("https://cloud-qa.mongodb.com", "0oadn4hoajpzxeSEy357")]
    #[case("https://cloud-internal.mongodb.com", "0oayl6fukpaL0ilPP297")]
    #[case("https://cloud-dev.mongodbgov.com", "0oafm2iv10KRawp5U357")]
    #[case("https://cloud-stage.mongodb.com", "0oabtxactgS3gHIR0297")]
    #[case("https://cloud.mongodb.com", "0oabtxactgS3gHIR0297")]
    #[case("https://cloud.mongodbgov.com", "0oabtyfelbTBdoucy297")]
    fn cli_client_id_follows_the_environment_of_the_ops_manager_url(
        #[case] ops_manager_url: &str,
        #[case] expected: &str,
        #[values(Service::Cloud, Service::CloudGov)] service: Service,
    ) {
        let config = AtlasCLIConfig {
            ops_manager_url: Some(BaseUrl::new(ops_manager_url).unwrap()),
            service: Some(service),
            ..Default::default()
        };

        assert_eq!(config.cli_client_id().as_str(), expected);
    }

    #[rstest]
    #[case(Service::Cloud, "0oabtxactgS3gHIR0297")]
    #[case(Service::CloudGov, "0oabtyfelbTBdoucy297")]
    fn an_unknown_ops_manager_url_leaves_the_cli_client_id_to_the_service(
        #[case] service: Service,
        #[case] expected: &str,
    ) {
        let config = AtlasCLIConfig {
            ops_manager_url: Some(BaseUrl::new("https://ops.example.com").unwrap()),
            service: Some(service),
            ..Default::default()
        };

        assert_eq!(config.cli_client_id().as_str(), expected);
    }

    #[test]
    fn cli_client_id_prefers_the_configured_client_id_over_the_ops_manager_url() {
        let config = AtlasCLIConfig {
            client_id: Some("custom-client".parse().unwrap()),
            ops_manager_url: Some(BaseUrl::new("https://cloud-dev.mongodb.com").unwrap()),
            ..Default::default()
        };

        assert_eq!(config.cli_client_id().as_str(), "custom-client");
    }

    #[test]
    fn the_client_id_of_a_service_account_is_not_the_device_flow_client() {
        let config = AtlasCLIConfig {
            auth_type: Some(AuthType::ServiceAccount),
            client_id: Some("service-account-client".parse().unwrap()),
            ..Default::default()
        };

        assert_eq!(config.cli_client_id().as_str(), "0oabtxactgS3gHIR0297");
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
            auth_server_url: auth_server_url.map(|url| Issuer::new(url).unwrap()),
            service,
            ..Default::default()
        };

        assert_eq!(config.auth_server_issuer().as_str(), expected);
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
