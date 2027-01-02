use http::{HeaderValue, header::USER_AGENT};
use tower::ServiceBuilder;
use tower_http::{decompression::DecompressionLayer, set_header::SetRequestHeaderLayer};

use super::execute::execute;
use super::{Operation, OperationError};
use crate::client::AuthenticationLayer;
use crate::config::{self, AtlasCLIConfig, UserAccountSessionStore};
use crate::secrets::{self, SecretStore};
#[cfg(not(target_os = "wasi"))]
pub use crate::transport::HttpClientError;
use crate::transport::{HttpClient, http_client};

/// `from_static` panics on an invalid value. In a const that is a compile
/// error, and it cannot happen in the running program.
const USER_AGENT_VALUE: HeaderValue =
    HeaderValue::from_static(concat!("mongodb-atlas-cli-ng/", env!("CARGO_PKG_VERSION")));

#[derive(thiserror::Error, Debug)]
pub enum AtlasClientError {
    #[error("failed to load config: {0}")]
    Config(#[from] config::LoadCLIConfigError),

    #[error("failed to locate config file: {0}")]
    ConfigFilePath(#[from] crate::path::GetCLICfgFilePathError),

    #[error("failed to open secret store: {0}")]
    SecretStore(#[from] secrets::SecretStoreError),

    #[error("failed to create auth layer: {0}")]
    Auth(#[from] crate::client::FromConfigError),

    #[cfg(not(target_os = "wasi"))]
    #[error("failed to create the HTTP client: {0}")]
    HttpClient(#[from] HttpClientError),
}

/// High-level client for the MongoDB Atlas Admin API.
///
/// Wraps the Tower middleware stack (HTTPS, auth, decompression)
/// so callers can pass an [`Operation`] and get back the typed response directly.
///
/// # Construction
///
/// Three constructors are available, from most to least configurable:
///
/// - [`AtlasClient::new`] — full control: caller provides config, profile, secret store and
///   session store.
/// - [`AtlasClient::with_profile`] — provide a profile name; config and secrets auto-loaded.
/// - [`AtlasClient::from_defaults`] — everything auto-detected using the `"default"` profile.
pub struct AtlasClient {
    config: AtlasCLIConfig,
    http_client: HttpClient,
    auth_layer: AuthenticationLayer,
}

impl AtlasClient {
    /// Build from explicit parts — nothing loaded from disk.
    pub fn new(
        config: AtlasCLIConfig,
        profile: &str,
        secret_store: Box<dyn SecretStore>,
        session_store: Box<dyn UserAccountSessionStore>,
    ) -> Result<Self, AtlasClientError> {
        let auth_layer =
            AuthenticationLayer::from_config(&config, profile, secret_store, session_store)?;
        Self::build(config, auth_layer)
    }

    /// Build using a named profile — config and secret store loaded from default paths.
    pub fn with_profile(profile: &str) -> Result<Self, AtlasClientError> {
        let config = config::load_config(Some(profile))?;
        Self::new(
            config,
            profile,
            secrets::get_secret_store()?,
            config::get_session_store(profile)?,
        )
    }

    /// Build with all defaults — `"default"` profile, default config path, auto-detected secrets.
    pub fn from_defaults() -> Result<Self, AtlasClientError> {
        Self::with_profile("default")
    }

    /// Execute an [`Operation`] and return its response.
    pub async fn execute<O>(&self, op: O) -> Result<O::Response, OperationError>
    where
        O: Operation + Send + 'static,
    {
        let service = ServiceBuilder::new()
            .layer(SetRequestHeaderLayer::overriding(
                USER_AGENT,
                USER_AGENT_VALUE,
            ))
            .layer(self.auth_layer.clone())
            .layer(DecompressionLayer::new())
            .service(self.http_client.clone());

        execute(op, self.config.base_url(), service).await
    }

    /// Returns the underlying config.
    pub fn config(&self) -> &AtlasCLIConfig {
        &self.config
    }

    fn build(
        config: AtlasCLIConfig,
        auth_layer: AuthenticationLayer,
    ) -> Result<Self, AtlasClientError> {
        #[cfg(not(target_os = "wasi"))]
        let http_client = http_client()?;
        #[cfg(target_os = "wasi")]
        let http_client = http_client();

        Ok(Self {
            config,
            http_client,
            auth_layer,
        })
    }
}
