use http::{HeaderValue, header::USER_AGENT};
use tower::{ServiceBuilder, ServiceExt};
use tower_http::{decompression::DecompressionLayer, set_header::SetRequestHeaderLayer};

use super::Operation;
use super::layer::{OperationError, OperationLayer};
use crate::client::AuthenticationLayer;
use crate::config::{self, AtlasCLIConfig, UserAccountSessionStore};
use crate::secrets::{self, ProfileName, SecretStore};
use crate::transport::{HttpClient, http_client};

#[derive(thiserror::Error, Debug)]
pub enum AtlasClientError {
    #[error("failed to load config: {0}")]
    Config(#[from] config::LoadCLIConfigError),

    #[error("failed to locate config file: {0}")]
    ConfigFilePath(#[from] crate::path::GetCLICfgFilePathError),

    #[error("failed to create auth layer: {0}")]
    Auth(#[from] crate::client::FromConfigError),
}

/// High-level client for the MongoDB Atlas Admin API.
///
/// Wraps the Tower middleware stack (HTTPS, auth, decompression, operation layer)
/// so callers can pass an [`Operation`] and get back the typed response directly.
///
/// On a native target the requests need a tokio runtime with the I/O and
/// time drivers (`enable_all`).
///
/// # Construction
///
/// Three constructors are available, from most to least configurable:
///
/// - [`AtlasClient::new`] — full control: caller provides config, profile, secret store and
///   session store.
/// - [`AtlasClient::with_profile`] — provide a profile name; config and secrets auto-loaded.
/// - [`AtlasClient::from_defaults`] — everything auto-detected using the default profile.
pub struct AtlasClient {
    config: AtlasCLIConfig,
    http_client: HttpClient,
    auth_layer: AuthenticationLayer,
}

impl AtlasClient {
    /// Build from explicit parts: no default path is used. The credentials are
    /// read from `secret_store` here.
    pub fn new(
        config: AtlasCLIConfig,
        profile: &ProfileName,
        secret_store: Box<dyn SecretStore>,
        session_store: Box<dyn UserAccountSessionStore>,
    ) -> Result<Self, AtlasClientError> {
        let auth_layer =
            AuthenticationLayer::from_config(&config, profile, secret_store, session_store)?;
        Ok(Self {
            config,
            http_client: http_client(),
            auth_layer,
        })
    }

    /// Build using a named profile — config and secret store loaded from default paths.
    pub fn with_profile(profile: &ProfileName) -> Result<Self, AtlasClientError> {
        let config = config::load_config(profile)?;
        Self::new(
            config,
            profile,
            secrets::get_secret_store()?,
            config::get_session_store(profile)?,
        )
    }

    /// Build with all defaults — default profile, default config path, auto-detected secrets.
    pub fn from_defaults() -> Result<Self, AtlasClientError> {
        Self::with_profile(&ProfileName::default())
    }

    /// Execute an [`Operation`] and return its response.
    pub async fn execute<O>(&self, op: O) -> Result<O::Response, OperationError>
    where
        O: Operation + Send + 'static,
    {
        let svc = ServiceBuilder::new()
            .layer(OperationLayer::new(self.config.base_url()))
            .layer(SetRequestHeaderLayer::overriding(
                USER_AGENT,
                HeaderValue::from_static(concat!(
                    "mongodb-atlas-cli-ng/",
                    env!("CARGO_PKG_VERSION")
                )),
            ))
            .layer(self.auth_layer.clone())
            .layer(DecompressionLayer::new())
            .service(self.http_client.clone());

        svc.oneshot(op).await
    }

    /// Returns the underlying config.
    pub fn config(&self) -> &AtlasCLIConfig {
        &self.config
    }
}
