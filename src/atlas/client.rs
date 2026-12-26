use bytes::Bytes;
use http::{HeaderValue, Request, Response, header::USER_AGENT};
use http_body::Body;
use http_body_util::Full;
use tower::{BoxError, Service, ServiceBuilder, ServiceExt};
use tower_http::{decompression::DecompressionLayer, set_header::SetRequestHeaderLayer};

use super::layer::OperationLayer;
use super::{Operation, OperationError};
use crate::client::{AuthError, AuthenticationLayer};
use crate::config::{
    self, AtlasCLIConfig, ConfigFileSessionStore, EnvironmentVariables, UserAccountSessionStore,
};
use crate::profile_name::ProfileName;
use crate::secrets::{self, SecretStore};
#[cfg(not(target_os = "wasi"))]
pub use crate::transport::HttpClientError;
pub use crate::transport::TransportError;
use crate::transport::{HttpClient, http_client};

/// Why an [`AtlasClient`] could not be built.
#[derive(thiserror::Error, Debug)]
pub enum AtlasClientError {
    #[error("failed to load config: {0}")]
    Config(#[from] config::LoadCLIConfigError),

    #[error("failed to locate config file: {0}")]
    ConfigFilePath(#[from] crate::path::GetCLICfgFilePathError),

    #[error("failed to create auth layer: {0}")]
    Auth(#[from] crate::client::FromConfigError),

    /// Not on WASI: the client of the host needs no building there.
    #[cfg(not(target_os = "wasi"))]
    #[error("failed to build the HTTP client: {0}")]
    HttpClient(#[from] HttpClientError),
}

/// High-level client for the MongoDB Atlas Admin API.
///
/// Wraps the Tower middleware stack (HTTPS, auth, decompression, operation layer)
/// so callers can pass an [`Operation`] and get back the typed response directly.
///
/// `S` is the service that sends the HTTP requests. On a native target the
/// default one:
///
/// - needs a tokio runtime with the I/O and time drivers (`enable_all`).
/// - belongs to one runtime. It keeps connections open, and each only makes
///   progress on the runtime that opened it: on another one a request can hang
///   until it times out, or fail.
/// - uses the proxy of the environment (`HTTPS_PROXY`, `HTTP_PROXY`,
///   `NO_PROXY`) and trusts what the system trusts, like the Go Atlas CLI. A
///   request that has to go through a proxy fails when its variable holds no
///   usable one.
///
/// # Construction
///
/// From most to least configurable:
///
/// - [`AtlasClient::with_service`] — the caller provides the config, the
///   [`AuthenticationLayer`] and the service that sends the requests, for
///   example one with its own retries or TLS setup, or an in-memory one in
///   a test.
/// - [`AtlasClient::new`] — caller provides config, profile, secret store and
///   session store.
/// - [`AtlasClient::with_profile`] — provide a profile name; config and secrets auto-loaded.
/// - [`AtlasClient::from_defaults`] — everything auto-detected using the default profile.
pub struct AtlasClient<S = HttpClient> {
    config: AtlasCLIConfig,
    http_client: S,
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
        #[cfg(not(target_os = "wasi"))]
        let http_client = http_client()?;
        #[cfg(target_os = "wasi")]
        let http_client = http_client();
        Ok(Self::with_service(config, auth_layer, http_client))
    }

    /// Build using a named profile — config and secret store loaded from default paths.
    pub fn with_profile(profile: &ProfileName) -> Result<Self, AtlasClientError> {
        let path = crate::path::config_file()?;
        let config = config::load_config_from_file(&path, EnvironmentVariables::Load, profile)?;
        Self::new(
            config,
            profile,
            secrets::secret_store_at(path.clone()),
            Box::new(ConfigFileSessionStore::new(path)),
        )
    }

    /// Build with all defaults — default profile, default config path, auto-detected secrets.
    pub fn from_defaults() -> Result<Self, AtlasClientError> {
        Self::with_profile(&ProfileName::default())
    }
}

impl<S> AtlasClient<S> {
    /// Build on top of `service`, which sends every HTTP request: the API
    /// requests, and the token and discovery requests of `auth_layer`.
    pub fn with_service(
        config: AtlasCLIConfig,
        auth_layer: AuthenticationLayer,
        service: S,
    ) -> Self {
        Self {
            config,
            http_client: service,
            auth_layer,
        }
    }

    /// Execute an [`Operation`] and return its response.
    ///
    /// A failure of the authentication layer or of the service below it is
    /// an [`OperationError::Service`] that holds the [`AuthError`]. When the
    /// default client gets no response, that is
    /// `OperationError::Service(AuthError::Inner(TransportError))`.
    pub async fn execute<O, ResBody>(
        &self,
        op: O,
    ) -> Result<O::Response, OperationError<AuthError<S::Error>>>
    where
        O: Operation + Send + 'static,
        S: Service<Request<Full<Bytes>>, Response = Response<ResBody>> + Clone + Send + 'static,
        S::Future: Send,
        S::Error: Send,
        ResBody: Body + Send + 'static,
        ResBody::Data: Send,
        ResBody::Error: Into<BoxError> + Send,
    {
        let svc = ServiceBuilder::new()
            .layer(OperationLayer::new(self.config.base_url()))
            .layer(self.auth_layer.clone())
            // Below the auth layer, so the token and discovery requests that
            // layer makes itself name the client too.
            .layer(SetRequestHeaderLayer::overriding(
                USER_AGENT,
                HeaderValue::from_static(concat!(
                    "mongodb-atlas-cli-ng/",
                    env!("CARGO_PKG_VERSION")
                )),
            ))
            .layer(DecompressionLayer::new())
            .service(self.http_client.clone());

        svc.oneshot(op).await
    }

    /// Returns the underlying config.
    pub fn config(&self) -> &AtlasCLIConfig {
        &self.config
    }
}

#[cfg(test)]
mod tests {
    use http::StatusCode;

    use crate::client::{OAuthError, TokenErrorCode};

    use super::*;
    use crate::atlas::Version;
    use crate::client::test_support::{api_keys, service_account};
    use crate::test_http::{MockHttpService, response};

    struct GetText;

    impl Operation for GetText {
        type Response = String;

        fn method(&self) -> http::Method {
            http::Method::GET
        }

        fn path(&self) -> String {
            "/api/atlas/v2/text".to_string()
        }

        fn version(&self) -> Version {
            Version::Preview
        }

        fn parse_response(bytes: Bytes) -> Result<String, serde_json::Error> {
            Ok(String::from_utf8_lossy(&bytes).into_owned())
        }
    }

    #[tokio::test]
    async fn an_operation_is_executed_through_the_given_service() {
        let keys = api_keys();
        // API keys send the request once without credentials: no challenge
        // comes back, so that answer is the response.
        let server = MockHttpService::new(vec![response(StatusCode::OK, "hello")]);
        let client = AtlasClient::with_service(
            AtlasCLIConfig::default(),
            AuthenticationLayer::api_keys(keys),
            server.clone(),
        );

        let text = client.execute(GetText).await.unwrap();

        assert_eq!(text, "hello");
        let requests = server.take_captured_requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0].uri,
            "https://cloud.mongodb.com/api/atlas/v2/text"
        );
    }

    #[tokio::test]
    async fn a_gzip_response_is_decompressed() {
        const GZIPPED_HELLO: [u8; 25] = [
            0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xff, 0xcb, 0x48, 0xcd, 0xc9,
            0xc9, 0x07, 0x00, 0x86, 0xa6, 0x10, 0x36, 0x05, 0x00, 0x00, 0x00,
        ];
        let keys = api_keys();
        let gzipped = Response::builder()
            .header(http::header::CONTENT_ENCODING, "gzip")
            .body(Full::new(Bytes::from_static(&GZIPPED_HELLO)))
            .unwrap();
        let client = AtlasClient::with_service(
            AtlasCLIConfig::default(),
            AuthenticationLayer::api_keys(keys),
            MockHttpService::new(vec![gzipped]),
        );

        let text = client.execute(GetText).await.unwrap();

        assert_eq!(text, "hello");
    }

    /// A service account without a token asks for one first, so the auth
    /// layer makes a request of its own before the API request.
    #[tokio::test]
    async fn every_request_names_the_client_in_its_user_agent() {
        let config = AtlasCLIConfig::default();
        let account = service_account();
        let server = MockHttpService::new(vec![
            response(StatusCode::OK, r#"{"access_token":"token"}"#),
            response(StatusCode::OK, "hello"),
        ]);
        let client = AtlasClient::with_service(
            config.clone(),
            AuthenticationLayer::service_account(account, None, &config.base_url(), None),
            server.clone(),
        );

        client.execute(GetText).await.unwrap();

        let user_agents: Vec<_> = server
            .take_captured_requests()
            .into_iter()
            .map(|request| request.headers[USER_AGENT].clone())
            .collect();
        let expected = concat!("mongodb-atlas-cli-ng/", env!("CARGO_PKG_VERSION"));
        assert_eq!(user_agents, [expected, expected]);
    }

    #[tokio::test]
    async fn a_refused_login_can_be_told_from_the_error() {
        let config = AtlasCLIConfig::default();
        let account = service_account();
        let refused = response(StatusCode::BAD_REQUEST, r#"{"error":"invalid_client"}"#);
        let client = AtlasClient::with_service(
            config.clone(),
            AuthenticationLayer::service_account(account, None, &config.base_url(), None),
            MockHttpService::new(vec![refused]),
        );

        let error = client.execute(GetText).await.unwrap_err();

        assert!(matches!(
            error,
            OperationError::Service(AuthError::TokenAcquisitionFailed(
                OAuthError::TokenEndpointError {
                    code: Some(TokenErrorCode::InvalidClient),
                    ..
                }
            ))
        ));
    }
}
