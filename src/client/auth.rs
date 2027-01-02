//! Tower middleware for adding authentication to HTTP requests.
//!
//! This module implements a [`Layer`] and [`Service`](tower::Service) pair that intercepts
//! outgoing HTTP requests and adds the appropriate authentication headers.
//! Four authentication methods are supported:
//!
//! - **UserAccount** (OAuth2 Bearer + refresh token): Uses an access token
//!   as a Bearer token, automatically refreshing it at the dedicated
//!   Authorization Server when expired.
//! - **UserAccountLegacy** (OAuth2 Bearer + refresh token): The same, with
//!   tokens of the device flow that predates config version 3.
//! - **ServiceAccount** (OAuth2 Client Credentials): Acquires an access token
//!   using client_id/client_secret, caching it until expiry.
//! - **ApiKeys** (HTTP Digest): Performs the digest challenge-response protocol
//!   using a public/private key pair.
//!
//! # Token Acquisition
//!
//! When an OAuth2 token needs refreshing, the middleware clones the inner
//! service and uses it to POST to the token endpoint. This means token
//! acquisition shares the same transport (TLS, proxies, connection pool)
//! as regular API requests, and no external token acquirer is needed.
//!
//! # Shared State
//!
//! All clones of an `Authentication<S>` service share the same token cache
//! via `Arc<Mutex<TokenSource>>`. API keys never change, so they are not
//! behind the lock. The lock is held while a token is refreshed. This means:
//! - Requests that need a token during a refresh wait for it, so a token is
//!   refreshed once.
//! - A token refreshed by one request is immediately available to all others.

use std::sync::Arc;

use jiff::Timestamp;
use tokio::sync::Mutex;
use tower::Layer;
use tracing::debug;

use crate::config::{AtlasCLIConfig, AuthType, UserAccountSession, UserAccountSessionStore};
use crate::https_url::HttpsUrl;
use crate::secrets::{ApiKeys, ProfileName, Secret, SecretStore, UserAccount};

use super::error::FromConfigError;
use super::oauth::CachedToken;

mod service;
mod token_source;

use service::AuthMethod;
pub use service::Authentication;
use token_source::TokenSource;

/// A Tower [`Layer`] that adds authentication to HTTP requests.
///
/// Create one using the constructor for your auth type, then apply it
/// to an HTTP client via [`ServiceBuilder`](tower::ServiceBuilder):
///
/// ```rust,ignore
/// use tower::ServiceBuilder;
///
/// let auth_layer = AuthenticationLayer::api_keys(
///     "my-public-key".into(),
///     "my-private-key".into(),
/// );
///
/// let client = ServiceBuilder::new()
///     .layer(auth_layer)
///     .service(http_client);
/// ```
///
/// Token acquisition for OAuth-based auth types is handled automatically
/// by the middleware — it uses the inner service to POST to the token endpoint.
/// No external token acquirer closure is needed.
///
/// All services created by this layer share the same token cache.
#[derive(Clone)]
pub struct AuthenticationLayer {
    method: AuthMethod,
}

impl AuthenticationLayer {
    /// Create a layer for **UserAccount** authentication.
    ///
    /// Uses OAuth2 Bearer tokens with refresh token support. When the
    /// access token expires, the middleware automatically refreshes it at
    /// the token endpoint of the Authorization Server, via the inner Tower
    /// service.
    ///
    /// # Arguments
    ///
    /// * `account` - The tokens from the secret store.
    /// * `session` - What the profile records about the tokens. Without a
    ///   token expiry the access token is used until the server rejects it.
    /// * `issuer` - The Authorization Server that issued the tokens. Its
    ///   metadata is discovered when `session` has no fresh copy of it.
    /// * `client_id` - The OAuth2 client the tokens were issued to (see
    ///   [`AtlasCLIConfig::auth_code_client_id`]).
    /// * `secret_store` - Persists refreshed tokens across CLI invocations.
    /// * `session_store` - Persists the session of refreshed tokens.
    /// * `profile_name` - CLI profile name (key for the secret store).
    pub fn user_account(
        account: UserAccount,
        session: UserAccountSession,
        issuer: HttpsUrl,
        client_id: String,
        secret_store: Box<dyn SecretStore>,
        session_store: Box<dyn UserAccountSessionStore>,
        profile_name: ProfileName,
    ) -> Self {
        Self::bearer(TokenSource::UserAccount {
            cached_token: Some(CachedToken::new(
                account.access_token.into(),
                session.token_expiry,
            )),
            refresh_token: account.refresh_token,
            issuer,
            metadata: session.auth_server_metadata.map(Box::new),
            client_id,
            secret_store,
            session_store,
            profile_name,
        })
    }

    /// Create a layer for **UserAccountLegacy** authentication.
    ///
    /// Uses OAuth2 Bearer tokens with refresh token support. When the
    /// access token expires, the middleware automatically refreshes it
    /// by POSTing the refresh token to the token endpoint via the inner
    /// Tower service.
    ///
    /// # Arguments
    ///
    /// * `access_token` - Current access token from the secret store, if any.
    ///   Pass `None` to force a refresh on the first request.
    /// * `refresh_token` - OAuth2 refresh token for acquiring new access tokens.
    /// * `token_endpoint` - URL of the device-flow token endpoint.
    /// * `client_id` - The OAuth2 client the tokens were issued to (see
    ///   [`AtlasCLIConfig::cli_client_id`]).
    /// * `secret_store` - Persists refreshed tokens across CLI invocations.
    /// * `profile_name` - CLI profile name (key for the secret store).
    pub fn user_account_legacy(
        access_token: Option<String>,
        refresh_token: String,
        token_endpoint: String,
        client_id: String,
        secret_store: Box<dyn SecretStore>,
        profile_name: ProfileName,
    ) -> Self {
        let cached_token = access_token.map(|token| CachedToken::new(token.into(), None));

        Self::bearer(TokenSource::UserAccountLegacy {
            cached_token,
            refresh_token,
            token_endpoint,
            client_id,
            secret_store,
            profile_name,
        })
    }

    /// Create a layer for **ServiceAccount** authentication.
    ///
    /// Uses the OAuth2 client credentials grant. The middleware acquires
    /// a Bearer token using Basic auth credentials, then caches it until expiry.
    /// Without a secret store, the token is only cached in memory for the
    /// duration of the process. Use [`from_config`](Self::from_config) to get
    /// cross-invocation persistence via the OS keychain.
    ///
    /// # Arguments
    ///
    /// * `access_token` - A pre-existing access token to seed the cache (avoids
    ///   a token endpoint round-trip on the first request).
    /// * `token_expires_at` - When `access_token` expires. Ignored when
    ///   `access_token` is `None`. Without it the token is used until the
    ///   server rejects it.
    /// * `client_id` / `client_secret` - OAuth2 client credentials.
    /// * `token_endpoint` - URL to POST to when acquiring or refreshing tokens.
    /// * `store` - Optional secret store for persisting acquired tokens, and
    ///   the profile to store them under.
    pub fn service_account(
        access_token: Option<String>,
        token_expires_at: Option<Timestamp>,
        client_id: String,
        client_secret: String,
        token_endpoint: String,
        store: Option<(Box<dyn SecretStore>, ProfileName)>,
    ) -> Self {
        let cached_token =
            access_token.map(|token| CachedToken::new(token.into(), token_expires_at));

        Self::bearer(TokenSource::ServiceAccount {
            cached_token,
            client_id,
            client_secret,
            token_endpoint,
            store,
        })
    }

    /// Create a layer for **ApiKeys** (HTTP Digest) authentication.
    ///
    /// Uses the HTTP Digest challenge-response protocol. No OAuth tokens
    /// are involved — each request may trigger a 401 → digest → retry cycle.
    pub fn api_keys(public_key: String, private_key: String) -> Self {
        AuthenticationLayer {
            method: AuthMethod::Digest(Arc::new(ApiKeys::new(public_key, private_key))),
        }
    }

    fn bearer(source: TokenSource) -> Self {
        AuthenticationLayer {
            method: AuthMethod::Bearer(Arc::new(Mutex::new(source))),
        }
    }

    /// Create an authentication layer automatically from the Atlas CLI config.
    ///
    /// This is the recommended constructor for CLI usage. It reads the
    /// `auth_type` from the config, looks up the matching credentials
    /// from the provided secret store, and wires everything together
    /// with the correct token endpoint.
    ///
    /// The caller is responsible for creating the secret store (via
    /// [`get_secret_store()`](crate::secrets::get_secret_store) or a
    /// custom implementation). This keeps `from_config` free of side
    /// effects and makes it easy to test with a mock store.
    ///
    /// # Arguments
    ///
    /// * `config` - The loaded CLI config (from [`load_config`](crate::config::load_config)).
    /// * `profile_name` - The CLI profile name (e.g., `"default"`).
    /// * `secret_store` - The secret store to read credentials from (and
    ///   to persist refreshed tokens into for `UserAccount` and
    ///   `UserAccountLegacy` auth).
    /// * `session_store` - Where `UserAccount` auth persists what the
    ///   profile records about refreshed tokens (see
    ///   [`get_session_store()`](crate::config::get_session_store)).
    ///
    /// # Errors
    ///
    /// Returns [`FromConfigError`] if:
    /// - `profile_name` is empty or contains a line break
    /// - `auth_type` is not set in the config
    /// - No credentials are found in the secret store for this profile
    /// - The secret type doesn't match the `auth_type`
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// use mongodb_atlas_cli::{
    ///     config,
    ///     client::AuthenticationLayer,
    ///     secrets::get_secret_store,
    /// };
    ///
    /// let config = config::load_config(Some("default")).unwrap();
    /// let secret_store = get_secret_store().unwrap();
    /// let session_store = config::get_session_store("default").unwrap();
    ///
    /// let auth_layer = AuthenticationLayer::from_config(
    ///     &config,
    ///     "default",
    ///     secret_store,
    ///     session_store,
    /// ).unwrap();
    /// ```
    pub fn from_config(
        config: &AtlasCLIConfig,
        profile_name: &str,
        secret_store: Box<dyn SecretStore>,
        session_store: Box<dyn UserAccountSessionStore>,
    ) -> Result<Self, FromConfigError> {
        let profile_name = ProfileName::new(profile_name)?;
        let auth_type = config.auth_type.ok_or(FromConfigError::MissingAuthType)?;

        let secret = secret_store
            .get(&profile_name, auth_type.into())?
            .ok_or(FromConfigError::SecretNotFound)?;

        let base_url = config.base_url();
        let client_id = config.cli_client_id();

        // Token endpoints are derived from the configured base URL so that
        // dev/staging environments work correctly.
        let user_account_token_endpoint =
            format!("{base_url}/api/private/unauth/account/device/token");
        let service_account_token_endpoint = format!("{base_url}/api/oauth/token");

        match (auth_type, secret) {
            (AuthType::UserAccount, Secret::UserAccount(ua)) => {
                // Tokens are refreshed where they were issued. Only a login
                // that is not bound to an issuer follows the config.
                let session = config.user_account_session.clone();
                let issuer = session
                    .auth_server_issuer
                    .clone()
                    .unwrap_or_else(|| config.auth_server_issuer());
                debug!(
                    issuer = %issuer,
                    token_expiry = ?session.token_expiry,
                    "loaded UserAccount credentials from secret store"
                );
                Ok(Self::user_account(
                    ua,
                    session,
                    issuer,
                    config.auth_code_client_id().to_string(),
                    secret_store,
                    session_store,
                    profile_name,
                ))
            }
            (AuthType::UserAccountLegacy, Secret::UserAccount(ua)) => {
                debug!(
                    access_token_len = ua.access_token.len(),
                    refresh_token_len = ua.refresh_token.len(),
                    token_endpoint = %user_account_token_endpoint,
                    client_id = %client_id,
                    base_url = %base_url,
                    "loaded UserAccountLegacy credentials from secret store"
                );
                Ok(Self::user_account_legacy(
                    Some(ua.access_token),
                    ua.refresh_token,
                    user_account_token_endpoint,
                    client_id.to_string(),
                    secret_store,
                    profile_name,
                ))
            }
            (AuthType::ServiceAccount, Secret::ServiceAccount(sa)) => Ok(Self::service_account(
                sa.access_token,
                sa.token_expires_at,
                sa.client_id,
                sa.client_secret,
                service_account_token_endpoint,
                Some((secret_store, profile_name)),
            )),
            (AuthType::ApiKeys, Secret::ApiKeys(keys)) => {
                Ok(Self::api_keys(keys.public_api_key, keys.private_api_key))
            }
            // Config says one auth type, but the stored secret is a different type.
            _ => Err(FromConfigError::AuthTypeMismatch),
        }
    }
}

impl<S> Layer<S> for AuthenticationLayer {
    type Service = Authentication<S>;

    fn layer(&self, service: S) -> Self::Service {
        Authentication {
            inner: service,
            method: self.method.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http::StatusCode;
    use http::header::{AUTHORIZATION, WWW_AUTHENTICATE};
    use http::{HeaderValue, Request, Response};
    use http_body_util::Full;
    use rstest::rstest;
    use std::collections::VecDeque;
    use std::convert::Infallible;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Mutex;
    use std::task::{Context, Poll};
    use std::time::Duration;
    use tower::{Service, ServiceExt as _};

    use crate::client::error::AuthError;
    use crate::config::auth_server::CachedAuthServerMetadata;

    use crate::secrets::{MockSecretStore, Secret};

    /// Records made by the mock HTTP service for later assertion.
    #[derive(Debug)]
    #[allow(dead_code)]
    struct CapturedRequest {
        method: http::Method,
        uri: http::Uri,
        headers: http::HeaderMap,
    }

    /// A mock Tower service that returns pre-configured responses
    /// and captures incoming requests for test assertions.
    ///
    /// We use a custom mock because it's simpler for our use case:
    /// we just need a queue of responses and a record of requests.
    #[derive(Clone)]
    struct MockHttpService {
        responses: Arc<Mutex<VecDeque<Response<Full<Bytes>>>>>,
        captured_requests: Arc<Mutex<Vec<CapturedRequest>>>,
    }

    impl MockHttpService {
        fn new(responses: Vec<Response<Full<Bytes>>>) -> Self {
            MockHttpService {
                responses: Arc::new(Mutex::new(VecDeque::from(responses))),
                captured_requests: Arc::new(Mutex::new(Vec::new())),
            }
        }

        /// Drain and return all captured requests.
        fn take_captured_requests(&self) -> Vec<CapturedRequest> {
            self.captured_requests.lock().unwrap().drain(..).collect()
        }
    }

    impl Service<Request<Full<Bytes>>> for MockHttpService {
        type Response = Response<Full<Bytes>>;
        type Error = Infallible;
        type Future =
            Pin<Box<dyn Future<Output = Result<Response<Full<Bytes>>, Infallible>> + Send>>;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, req: Request<Full<Bytes>>) -> Self::Future {
            self.captured_requests
                .lock()
                .unwrap()
                .push(CapturedRequest {
                    method: req.method().clone(),
                    uri: req.uri().clone(),
                    headers: req.headers().clone(),
                });

            let response = self
                .responses
                .lock()
                .unwrap()
                .pop_front()
                .expect("MockHttpService: ran out of configured responses");

            Box::pin(async move {
                // Like a real request, the response is not there yet: other
                // requests get to run in the meantime.
                tokio::task::yield_now().await;
                Ok(response)
            })
        }
    }

    fn ok_response() -> Response<Full<Bytes>> {
        Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::new()))
            .unwrap()
    }

    /// Build a mock token endpoint response with JSON body.
    fn token_endpoint_response(
        access_token: &str,
        refresh_token: Option<&str>,
        expires_in: Option<u64>,
    ) -> Response<Full<Bytes>> {
        let mut json = serde_json::json!({ "access_token": access_token });
        if let Some(rt) = refresh_token {
            json["refresh_token"] = serde_json::json!(rt);
        }
        if let Some(ei) = expires_in {
            json["expires_in"] = serde_json::json!(ei);
        }
        Response::builder()
            .status(StatusCode::OK)
            .header("Content-Type", "application/json")
            .body(Full::new(Bytes::from(serde_json::to_vec(&json).unwrap())))
            .unwrap()
    }

    fn unauthorized_response() -> Response<Full<Bytes>> {
        Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .body(Full::new(Bytes::new()))
            .unwrap()
    }

    fn digest_challenge_response() -> Response<Full<Bytes>> {
        Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header(
                WWW_AUTHENTICATE,
                r#"Digest realm="test@example.org", qop="auth", algorithm=MD5, nonce="test-nonce-123", opaque="test-opaque""#,
            )
            .body(Full::new(Bytes::new()))
            .unwrap()
    }

    fn get_request(uri: &str) -> Request<Full<Bytes>> {
        Request::builder()
            .method(http::Method::GET)
            .uri(uri)
            .body(Full::new(Bytes::new()))
            .unwrap()
    }

    #[tokio::test]
    async fn bearer_with_valid_cached_token_skips_refresh() {
        let layer = AuthenticationLayer::bearer(TokenSource::UserAccountLegacy {
            cached_token: Some(CachedToken::new("cached-access-token".into(), None)),
            refresh_token: "test-refresh-token".into(),
            token_endpoint: "https://example.com/token".into(),
            client_id: "test-client-id".into(),
            secret_store: Box::new(MockSecretStore::new()),
            profile_name: "default".parse().unwrap(),
        });

        // Only one response needed — no token refresh, just the API call.
        let mock_svc = MockHttpService::new(vec![ok_response()]);
        let mut svc = layer.layer(mock_svc.clone());

        let response = svc
            .ready()
            .await
            .unwrap()
            .call(get_request("http://api.example.com/test"))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);

        let captured = mock_svc.take_captured_requests();
        assert_eq!(
            captured.len(),
            1,
            "expected only the API request, no token refresh"
        );
        assert_eq!(
            captured[0].headers.get(AUTHORIZATION).unwrap(),
            "Bearer cached-access-token"
        );
    }

    #[tokio::test]
    async fn bearer_refreshes_expired_token_and_persists() {
        let expired_token = CachedToken::new(
            "old-token".into(),
            Some(Timestamp::now() - Duration::from_secs(60)),
        );

        let mut mock_store = MockSecretStore::new();
        mock_store
            .expect_set()
            .withf(|profile, secret| {
                profile == "default"
                    && match secret {
                        Secret::UserAccount(ua) => {
                            ua.access_token == "new-access-token"
                                && ua.refresh_token == "new-refresh-token"
                        }
                        _ => false,
                    }
            })
            .times(1)
            .returning(|_, _| Ok(()));

        let layer = AuthenticationLayer::bearer(TokenSource::UserAccountLegacy {
            cached_token: Some(expired_token),
            refresh_token: "old-refresh-token".into(),
            token_endpoint: "https://example.com/token".into(),
            client_id: "test-client-id".into(),
            secret_store: Box::new(mock_store),
            profile_name: "default".parse().unwrap(),
        });

        // Two responses: first for token refresh, then for the API call.
        let mock_svc = MockHttpService::new(vec![
            token_endpoint_response("new-access-token", Some("new-refresh-token"), Some(3600)),
            ok_response(),
        ]);
        let mut svc = layer.layer(mock_svc.clone());

        let response = svc
            .ready()
            .await
            .unwrap()
            .call(get_request("http://api.example.com/test"))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);

        let captured = mock_svc.take_captured_requests();
        assert_eq!(captured.len(), 2, "expected token refresh + API request");

        // First request: POST to token endpoint.
        assert_eq!(captured[0].method, http::Method::POST);
        assert_eq!(captured[0].uri, "https://example.com/token");

        // Second request: GET to API with the new Bearer token.
        assert_eq!(
            captured[1].headers.get(AUTHORIZATION).unwrap(),
            "Bearer new-access-token"
        );
    }

    #[tokio::test]
    async fn bearer_acquires_token_when_none_cached() {
        let mut mock_store = MockSecretStore::new();
        mock_store.expect_set().times(1).returning(|_, _| Ok(()));

        let layer = AuthenticationLayer::bearer(TokenSource::UserAccountLegacy {
            cached_token: None,
            refresh_token: "my-refresh-token".into(),
            token_endpoint: "https://example.com/token".into(),
            client_id: "test-client-id".into(),
            secret_store: Box::new(mock_store),
            profile_name: "default".parse().unwrap(),
        });

        // Two responses: token refresh + API call.
        let mock_svc = MockHttpService::new(vec![
            token_endpoint_response("fresh-token", None, Some(3600)),
            ok_response(),
        ]);
        let mut svc = layer.layer(mock_svc.clone());

        let response = svc
            .ready()
            .await
            .unwrap()
            .call(get_request("http://api.example.com/test"))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);

        let captured = mock_svc.take_captured_requests();
        assert_eq!(captured.len(), 2);
        assert_eq!(
            captured[1].headers.get(AUTHORIZATION).unwrap(),
            "Bearer fresh-token"
        );
    }

    #[tokio::test]
    async fn bearer_replaces_the_authorization_header_of_the_caller() {
        let layer = AuthenticationLayer::service_account(
            Some("cached-token".into()),
            None,
            "my-client-id".into(),
            "my-client-secret".into(),
            "http://auth.example.com/token".into(),
            None,
        );
        let mock_svc = MockHttpService::new(vec![ok_response()]);
        let mut request = get_request("http://api.example.com/test");
        request
            .headers_mut()
            .insert(AUTHORIZATION, HeaderValue::from_static("Bearer caller"));

        layer
            .layer(mock_svc.clone())
            .oneshot(request)
            .await
            .unwrap();

        let captured = mock_svc.take_captured_requests();
        let sent: Vec<_> = captured[0].headers.get_all(AUTHORIZATION).iter().collect();
        assert_eq!(sent, ["Bearer cached-token"]);
    }

    fn service_account_layer(cached_token: CachedToken) -> AuthenticationLayer {
        AuthenticationLayer::bearer(TokenSource::ServiceAccount {
            cached_token: Some(cached_token),
            client_id: "my-client-id".into(),
            client_secret: "my-client-secret".into(),
            token_endpoint: "https://example.com/token".into(),
            store: None,
        })
    }

    fn token_requests(captured: &[CapturedRequest]) -> usize {
        captured
            .iter()
            .filter(|request| request.uri == "https://example.com/token")
            .count()
    }

    #[tokio::test]
    async fn concurrent_requests_with_an_expired_token_refresh_it_once() {
        let expired = Timestamp::now() - Duration::from_secs(60);
        let layer = service_account_layer(CachedToken::new("old-token".into(), Some(expired)));
        let mock_svc = MockHttpService::new(vec![
            token_endpoint_response("new-token", None, Some(3600)),
            ok_response(),
            ok_response(),
        ]);

        let (first, second) =
            tokio::join!(call_api(&layer, &mock_svc), call_api(&layer, &mock_svc));

        assert_eq!(first.unwrap(), StatusCode::OK);
        assert_eq!(second.unwrap(), StatusCode::OK);
        let captured = mock_svc.take_captured_requests();
        assert_eq!(token_requests(&captured), 1);
        assert_eq!(captured[1].headers[AUTHORIZATION], "Bearer new-token");
        assert_eq!(captured[2].headers[AUTHORIZATION], "Bearer new-token");
    }

    #[tokio::test]
    async fn concurrent_requests_with_a_rejected_token_refresh_it_once() {
        let layer = service_account_layer(CachedToken::new("old-token".into(), None));
        let mock_svc = MockHttpService::new(vec![
            unauthorized_response(),
            unauthorized_response(),
            token_endpoint_response("new-token", None, Some(3600)),
            ok_response(),
            ok_response(),
        ]);

        let (first, second) =
            tokio::join!(call_api(&layer, &mock_svc), call_api(&layer, &mock_svc));

        assert_eq!(first.unwrap(), StatusCode::OK);
        assert_eq!(second.unwrap(), StatusCode::OK);
        let captured = mock_svc.take_captured_requests();
        assert_eq!(token_requests(&captured), 1);
        assert_eq!(captured[3].headers[AUTHORIZATION], "Bearer new-token");
        assert_eq!(captured[4].headers[AUTHORIZATION], "Bearer new-token");
    }

    #[rstest]
    #[case::digest(
        AuthenticationLayer::api_keys("my-public-key".into(), "my-private-key".into()),
        vec![digest_challenge_response(), ok_response()]
    )]
    #[case::bearer(
        AuthenticationLayer::service_account(
            Some("cached-token".into()),
            None,
            "my-client-id".into(),
            "my-client-secret".into(),
            "http://auth.example.com/token".into(),
            None,
        ),
        vec![
            unauthorized_response(),
            token_endpoint_response("new-token", None, Some(3600)),
            ok_response(),
        ]
    )]
    #[tokio::test]
    async fn retry_keeps_the_headers_of_the_caller(
        #[case] layer: AuthenticationLayer,
        #[case] responses: Vec<Response<Full<Bytes>>>,
    ) {
        let expected_requests = responses.len();
        let mock_svc = MockHttpService::new(responses);
        let mut request = get_request("http://api.example.com/test");
        request.headers_mut().insert(
            "use-effective-instance-fields",
            HeaderValue::from_static("true"),
        );

        layer
            .layer(mock_svc.clone())
            .oneshot(request)
            .await
            .unwrap();

        let captured = mock_svc.take_captured_requests();
        assert_eq!(captured.len(), expected_requests);
        let retry = captured.last().unwrap();
        assert_eq!(retry.headers["use-effective-instance-fields"], "true");
    }

    #[tokio::test]
    async fn client_credentials_acquires_token_when_none_cached() {
        let layer = AuthenticationLayer::bearer(TokenSource::ServiceAccount {
            cached_token: None,
            client_id: "my-client-id".into(),
            client_secret: "my-client-secret".into(),
            token_endpoint: "https://example.com/token".into(),
            store: None,
        });

        // Two responses: token acquisition + API call.
        let mock_svc = MockHttpService::new(vec![
            token_endpoint_response("service-token", None, Some(3600)),
            ok_response(),
        ]);
        let mut svc = layer.layer(mock_svc.clone());

        let response = svc
            .ready()
            .await
            .unwrap()
            .call(get_request("http://api.example.com/test"))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);

        let captured = mock_svc.take_captured_requests();
        assert_eq!(captured.len(), 2);

        // First request: POST to token endpoint with client credentials.
        assert_eq!(captured[0].method, http::Method::POST);
        assert_eq!(captured[0].uri, "https://example.com/token");

        // Second request: GET to API with the acquired Bearer token.
        assert_eq!(
            captured[1].headers.get(AUTHORIZATION).unwrap(),
            "Bearer service-token"
        );
    }

    #[tokio::test]
    async fn bearer_flow_marks_its_authorization_headers_as_sensitive() {
        let layer = AuthenticationLayer::bearer(TokenSource::ServiceAccount {
            cached_token: None,
            client_id: "my-client-id".into(),
            client_secret: "my-client-secret".into(),
            token_endpoint: "https://example.com/token".into(),
            store: None,
        });
        let mock_svc = MockHttpService::new(vec![
            token_endpoint_response("service-token", None, Some(3600)),
            ok_response(),
        ]);

        call_api(&layer, &mock_svc).await.unwrap();

        let captured = mock_svc.take_captured_requests();
        assert!(
            captured[0].headers[AUTHORIZATION].is_sensitive(),
            "client credentials of the token request"
        );
        assert!(
            captured[1].headers[AUTHORIZATION].is_sensitive(),
            "bearer token of the API request"
        );
    }

    #[tokio::test]
    async fn client_credentials_reuses_valid_cached_token() {
        let layer = AuthenticationLayer::bearer(TokenSource::ServiceAccount {
            cached_token: Some(CachedToken::new("cached-service-token".into(), None)),
            client_id: "my-client-id".into(),
            client_secret: "my-client-secret".into(),
            token_endpoint: "https://example.com/token".into(),
            store: None,
        });

        // Only one response — no token refresh needed.
        let mock_svc = MockHttpService::new(vec![ok_response()]);
        let mut svc = layer.layer(mock_svc.clone());

        let response = svc
            .ready()
            .await
            .unwrap()
            .call(get_request("http://api.example.com/test"))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);

        let captured = mock_svc.take_captured_requests();
        assert_eq!(captured.len(), 1, "expected only the API request");
        assert_eq!(
            captured[0].headers.get(AUTHORIZATION).unwrap(),
            "Bearer cached-service-token"
        );
    }

    #[tokio::test]
    async fn client_credentials_persists_the_token_with_its_expiry() {
        let before = Timestamp::now();
        let mut mock_store = MockSecretStore::new();
        mock_store
            .expect_set()
            .withf(move |profile, secret| {
                profile == "default"
                    && matches!(secret, Secret::ServiceAccount(account)
                        if account.access_token.as_deref() == Some("service-token")
                            && account
                                .token_expires_at
                                .is_some_and(|expiry| expiry >= before + Duration::from_secs(3600)))
            })
            .times(1)
            .returning(|_, _| Ok(()));
        let layer = AuthenticationLayer::service_account(
            None,
            None,
            "my-client-id".into(),
            "my-client-secret".into(),
            "https://example.com/token".into(),
            Some((Box::new(mock_store), "default".parse().unwrap())),
        );
        let mock_svc = MockHttpService::new(vec![
            token_endpoint_response("service-token", None, Some(3600)),
            ok_response(),
        ]);

        assert_eq!(call_api(&layer, &mock_svc).await.unwrap(), StatusCode::OK);
    }

    #[tokio::test]
    async fn digest_handles_challenge_response_flow() {
        let layer = AuthenticationLayer::api_keys("my-public-key".into(), "my-private-key".into());

        // First response: 401 with digest challenge
        // Second response: 200 OK (after successful digest auth)
        let mock_svc = MockHttpService::new(vec![digest_challenge_response(), ok_response()]);
        let mut svc = layer.layer(mock_svc.clone());

        let response = svc
            .ready()
            .await
            .unwrap()
            .call(get_request("http://api.example.com/api/atlas/v2/groups"))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);

        let captured = mock_svc.take_captured_requests();
        assert_eq!(captured.len(), 2, "expected probe + retry");

        // Probe request should have no Authorization header.
        assert!(
            captured[0].headers.get(AUTHORIZATION).is_none(),
            "probe should not have Authorization header"
        );

        // Retry request should have a Digest Authorization header.
        let auth_header = captured[1]
            .headers
            .get(AUTHORIZATION)
            .expect("retry should have Authorization header");
        let auth_str = auth_header.to_str().unwrap();
        assert!(
            auth_str.starts_with("Digest "),
            "expected Digest auth, got: {auth_str}"
        );
        assert!(
            auth_str.contains("username=\"my-public-key\""),
            "expected username in digest header, got: {auth_str}"
        );
    }

    #[tokio::test]
    async fn digest_flow_marks_its_authorization_header_as_sensitive() {
        let layer = AuthenticationLayer::api_keys("my-public-key".into(), "my-private-key".into());
        let mock_svc = MockHttpService::new(vec![digest_challenge_response(), ok_response()]);

        call_api(&layer, &mock_svc).await.unwrap();

        let captured = mock_svc.take_captured_requests();
        assert!(captured[1].headers[AUTHORIZATION].is_sensitive());
    }

    #[tokio::test]
    async fn digest_probe_drops_the_authorization_header_of_the_caller() {
        let layer = AuthenticationLayer::api_keys("my-public-key".into(), "my-private-key".into());
        let mock_svc = MockHttpService::new(vec![ok_response()]);
        let mut request = get_request("http://api.example.com/test");
        request
            .headers_mut()
            .insert(AUTHORIZATION, HeaderValue::from_static("Bearer caller"));

        layer
            .layer(mock_svc.clone())
            .oneshot(request)
            .await
            .unwrap();

        let captured = mock_svc.take_captured_requests();
        assert_eq!(captured[0].headers.get(AUTHORIZATION), None);
    }

    #[tokio::test]
    async fn digest_passes_through_non_401_response() {
        let layer = AuthenticationLayer::api_keys("my-public-key".into(), "my-private-key".into());

        let mock_svc = MockHttpService::new(vec![ok_response()]);
        let mut svc = layer.layer(mock_svc.clone());

        let response = svc
            .ready()
            .await
            .unwrap()
            .call(get_request("http://api.example.com/test"))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);

        let captured = mock_svc.take_captured_requests();
        assert_eq!(captured.len(), 1, "should not retry for non-401");
    }

    #[tokio::test]
    async fn digest_passes_through_401_without_digest_scheme() {
        // Server returns 401 but with Basic auth, not Digest.
        let basic_401 = Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header(WWW_AUTHENTICATE, "Basic realm=\"test\"")
            .body(Full::new(Bytes::new()))
            .unwrap();

        let layer = AuthenticationLayer::api_keys("my-public-key".into(), "my-private-key".into());

        let mock_svc = MockHttpService::new(vec![basic_401]);
        let mut svc = layer.layer(mock_svc.clone());

        let response = svc
            .ready()
            .await
            .unwrap()
            .call(get_request("http://api.example.com/test"))
            .await
            .unwrap();

        // Should pass through the 401 since it's not a Digest challenge.
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let captured = mock_svc.take_captured_requests();
        assert_eq!(captured.len(), 1, "should not retry for non-Digest 401");
    }

    #[tokio::test]
    async fn token_acquisition_failure_returns_error() {
        let mut mock_store = MockSecretStore::new();
        // set() should never be called since acquisition fails.
        mock_store.expect_set().never();

        let layer = AuthenticationLayer::bearer(TokenSource::UserAccountLegacy {
            cached_token: None,
            refresh_token: "my-refresh-token".into(),
            token_endpoint: "https://example.com/token".into(),
            client_id: "test-client-id".into(),
            secret_store: Box::new(mock_store),
            profile_name: "default".parse().unwrap(),
        });

        // Return a 400 error from the token endpoint.
        let error_response = Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(Full::new(Bytes::from(r#"{"error":"invalid_grant"}"#)))
            .unwrap();

        let mock_svc = MockHttpService::new(vec![error_response]);
        let mut svc = layer.layer(mock_svc);

        let result = svc
            .ready()
            .await
            .unwrap()
            .call(get_request("http://api.example.com/test"))
            .await;

        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            matches!(&err, AuthError::TokenAcquisitionFailed(msg) if msg.contains("400")),
            "expected TokenAcquisitionFailed with status 400, got: {err:?}"
        );
    }

    #[tokio::test]
    async fn digest_malformed_challenge_returns_error() {
        let malformed_response = Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header(WWW_AUTHENTICATE, "Digest this-is-not-valid")
            .body(Full::new(Bytes::new()))
            .unwrap();

        let layer = AuthenticationLayer::api_keys("my-public-key".into(), "my-private-key".into());

        let mock_svc = MockHttpService::new(vec![malformed_response]);
        let mut svc = layer.layer(mock_svc);

        let result = svc
            .ready()
            .await
            .unwrap()
            .call(get_request("http://api.example.com/test"))
            .await;

        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            matches!(&err, AuthError::DigestAuthFailed(_)),
            "expected DigestAuthFailed, got: {err:?}"
        );
    }

    use crate::config::session::MockUserAccountSessionStore;

    const ISSUER: &str = "https://authorize.example.com";

    fn issuer() -> HttpsUrl {
        HttpsUrl::new(ISSUER).unwrap()
    }

    fn metadata_document() -> serde_json::Value {
        serde_json::json!({
            "issuer": ISSUER,
            "authorization_endpoint": format!("{ISSUER}/authorize"),
            "token_endpoint": format!("{ISSUER}/token"),
        })
    }

    fn fresh_metadata() -> CachedAuthServerMetadata {
        CachedAuthServerMetadata {
            metadata: serde_json::from_value(metadata_document()).unwrap(),
            cache_expiry: Timestamp::now() + Duration::from_secs(24 * 60 * 60),
        }
    }

    fn discovery_response() -> Response<Full<Bytes>> {
        Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::from(metadata_document().to_string())))
            .unwrap()
    }

    fn not_found_response() -> Response<Full<Bytes>> {
        Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Full::new(Bytes::new()))
            .unwrap()
    }

    fn stored_tokens() -> UserAccount {
        UserAccount::new("old-access-token".into(), "old-refresh-token".into())
    }

    /// The session of a login whose access token expired an hour ago.
    fn expired(session: UserAccountSession) -> UserAccountSession {
        UserAccountSession {
            token_expiry: Some(Timestamp::now() - Duration::from_secs(60 * 60)),
            ..session
        }
    }

    fn with_metadata(metadata: CachedAuthServerMetadata) -> UserAccountSession {
        expired(UserAccountSession {
            auth_server_metadata: Some(metadata),
            ..Default::default()
        })
    }

    /// A secret store that expects one `set` with these tokens.
    fn store_expecting_tokens(
        access_token: &'static str,
        refresh_token: &'static str,
    ) -> MockSecretStore {
        let mut mock_store = MockSecretStore::new();
        mock_store
            .expect_set()
            .withf(move |profile, secret| {
                profile == "default"
                    && *secret
                        == Secret::UserAccount(UserAccount::new(
                            access_token.into(),
                            refresh_token.into(),
                        ))
            })
            .times(1)
            .returning(|_, _| Ok(()));
        mock_store
    }

    /// A session store that expects one `save` of a session accepted by `check`.
    fn session_store_expecting(
        check: impl Fn(&UserAccountSession) -> bool + Send + 'static,
    ) -> MockUserAccountSessionStore {
        let mut mock_store = MockUserAccountSessionStore::new();
        mock_store
            .expect_save()
            .withf(move |session| check(session))
            .times(1)
            .returning(|_| Ok(()));
        mock_store
    }

    fn user_account_layer(
        session: UserAccountSession,
        secret_store: MockSecretStore,
        session_store: MockUserAccountSessionStore,
    ) -> AuthenticationLayer {
        AuthenticationLayer::user_account(
            stored_tokens(),
            session,
            issuer(),
            "test-client-id".into(),
            Box::new(secret_store),
            Box::new(session_store),
            "default".parse().unwrap(),
        )
    }

    async fn call_api(
        layer: &AuthenticationLayer,
        mock_svc: &MockHttpService,
    ) -> Result<StatusCode, AuthError<Infallible>> {
        let response = layer
            .layer(mock_svc.clone())
            .ready()
            .await?
            .call(get_request("http://api.example.com/test"))
            .await?;
        Ok(response.status())
    }

    #[test]
    fn user_account_token_request_is_a_public_client_refresh() {
        let layer = user_account_layer(
            with_metadata(fresh_metadata()),
            MockSecretStore::new(),
            MockUserAccountSessionStore::new(),
        );

        let AuthMethod::Bearer(tokens) = &layer.method else {
            panic!("a user account uses a bearer token");
        };
        let request = tokens.blocking_lock().token_request();

        assert_eq!(
            request,
            (
                "grant_type=refresh_token&refresh_token=old-refresh-token&client_id=test-client-id"
                    .to_string(),
                None,
            )
        );
    }

    #[tokio::test]
    async fn user_account_with_unexpired_token_skips_refresh() {
        let session = UserAccountSession {
            token_expiry: Some(Timestamp::now() + Duration::from_secs(60 * 60)),
            ..Default::default()
        };
        let layer = user_account_layer(
            session,
            MockSecretStore::new(),
            MockUserAccountSessionStore::new(),
        );
        let mock_svc = MockHttpService::new(vec![ok_response()]);

        assert_eq!(call_api(&layer, &mock_svc).await.unwrap(), StatusCode::OK);

        let captured = mock_svc.take_captured_requests();
        assert_eq!(captured.len(), 1, "expected only the API request");
        assert_eq!(
            captured[0].headers.get(AUTHORIZATION).unwrap(),
            "Bearer old-access-token"
        );
    }

    #[tokio::test]
    async fn user_account_refreshes_at_cached_token_endpoint_and_persists() {
        let metadata = fresh_metadata();
        let before = Timestamp::now();
        let expected_metadata = metadata.clone();
        let session_store = session_store_expecting(move |session| {
            session.auth_server_issuer == Some(issuer())
                && session.auth_server_metadata.as_ref() == Some(&expected_metadata)
                && session
                    .token_expiry
                    .is_some_and(|expiry| expiry >= before + Duration::from_secs(60 * 60))
        });

        let layer = user_account_layer(
            with_metadata(metadata),
            store_expecting_tokens("new-access-token", "new-refresh-token"),
            session_store,
        );
        let mock_svc = MockHttpService::new(vec![
            token_endpoint_response("new-access-token", Some("new-refresh-token"), Some(3600)),
            ok_response(),
        ]);

        assert_eq!(call_api(&layer, &mock_svc).await.unwrap(), StatusCode::OK);

        let captured = mock_svc.take_captured_requests();
        assert_eq!(captured.len(), 2, "expected token refresh + API request");
        assert_eq!(captured[0].method, http::Method::POST);
        assert_eq!(captured[0].uri, "https://authorize.example.com/token");
        assert_eq!(
            captured[1].headers.get(AUTHORIZATION).unwrap(),
            "Bearer new-access-token"
        );
    }

    #[tokio::test]
    async fn user_account_keeps_refresh_token_when_it_is_not_rotated() {
        let layer = user_account_layer(
            with_metadata(fresh_metadata()),
            store_expecting_tokens("new-access-token", "old-refresh-token"),
            session_store_expecting(|_| true),
        );
        let mock_svc = MockHttpService::new(vec![
            token_endpoint_response("new-access-token", None, Some(3600)),
            ok_response(),
        ]);

        assert_eq!(call_api(&layer, &mock_svc).await.unwrap(), StatusCode::OK);
    }

    #[tokio::test]
    async fn user_account_discovers_auth_server_without_fresh_metadata() {
        let stale_metadata = CachedAuthServerMetadata {
            cache_expiry: Timestamp::now() - Duration::from_secs(1),
            ..fresh_metadata()
        };

        for cached in [None, Some(stale_metadata)] {
            let session_store = session_store_expecting(|session| {
                session
                    .auth_server_metadata
                    .as_ref()
                    .is_some_and(|metadata| metadata.cache_expiry > Timestamp::now())
            });
            let layer = user_account_layer(
                expired(UserAccountSession {
                    auth_server_metadata: cached,
                    ..Default::default()
                }),
                store_expecting_tokens("new-access-token", "old-refresh-token"),
                session_store,
            );
            let mock_svc = MockHttpService::new(vec![
                discovery_response(),
                token_endpoint_response("new-access-token", None, Some(3600)),
                ok_response(),
            ]);

            assert_eq!(call_api(&layer, &mock_svc).await.unwrap(), StatusCode::OK);

            let captured = mock_svc.take_captured_requests();
            assert_eq!(captured.len(), 3, "expected discovery + refresh + API");
            assert_eq!(captured[0].method, http::Method::GET);
            assert_eq!(
                captured[0].uri,
                "https://authorize.example.com/.well-known/oauth-authorization-server"
            );
            assert_eq!(captured[1].uri, "https://authorize.example.com/token");
        }
    }

    #[tokio::test]
    async fn user_account_discovery_failure_returns_error() {
        // Neither store expects a call: nothing was refreshed.
        let layer = user_account_layer(
            expired(UserAccountSession::default()),
            MockSecretStore::new(),
            MockUserAccountSessionStore::new(),
        );
        let mock_svc = MockHttpService::new(vec![not_found_response()]);

        let err = call_api(&layer, &mock_svc).await.unwrap_err();

        assert!(
            matches!(&err, AuthError::TokenAcquisitionFailed(msg) if msg.contains("404")),
            "expected TokenAcquisitionFailed with status 404, got: {err:?}"
        );
    }

    use crate::config::Service as AtlasService;

    fn config_with(auth_type: AuthType) -> AtlasCLIConfig {
        AtlasCLIConfig {
            auth_type: Some(auth_type),
            ..Default::default()
        }
    }

    fn layer_from_config(config: &AtlasCLIConfig) -> AuthenticationLayer {
        let mut mock_store = MockSecretStore::new();
        mock_store
            .expect_get()
            .withf(|profile, kind| {
                profile == "default" && *kind == crate::secrets::SecretKind::UserAccount
            })
            .times(1)
            .returning(|_, _| Ok(Some(Secret::UserAccount(stored_tokens()))));

        AuthenticationLayer::from_config(
            config,
            "default",
            Box::new(mock_store),
            Box::new(MockUserAccountSessionStore::new()),
        )
        .expect("from_config should succeed")
    }

    /// The first request a layer built by `from_config` makes.
    async fn first_request(config: &AtlasCLIConfig) -> CapturedRequest {
        // Any answer will do: only the request is of interest.
        let mock_svc = MockHttpService::new(vec![not_found_response()]);
        let _ = call_api(&layer_from_config(config), &mock_svc).await;
        mock_svc.take_captured_requests().remove(0)
    }

    #[tokio::test]
    async fn from_config_uses_an_unexpired_user_account_token() {
        let config = AtlasCLIConfig {
            user_account_session: UserAccountSession {
                token_expiry: Some(Timestamp::now() + Duration::from_secs(60 * 60)),
                ..Default::default()
            },
            ..config_with(AuthType::UserAccount)
        };

        let request = first_request(&config).await;

        assert_eq!(request.uri, "http://api.example.com/test");
        assert_eq!(
            request.headers.get(AUTHORIZATION).unwrap(),
            "Bearer old-access-token"
        );
    }

    #[tokio::test]
    async fn from_config_refreshes_user_account_at_the_issuer_of_its_tokens() {
        let config = AtlasCLIConfig {
            auth_server_url: Some(HttpsUrl::new("https://configured.example.com").unwrap()),
            user_account_session: expired(UserAccountSession {
                auth_server_issuer: Some(issuer()),
                ..Default::default()
            }),
            ..config_with(AuthType::UserAccount)
        };

        assert_eq!(
            first_request(&config).await.uri,
            "https://authorize.example.com/.well-known/oauth-authorization-server"
        );
    }

    #[tokio::test]
    async fn from_config_uses_the_configured_issuer_for_an_unbound_user_account() {
        let config = AtlasCLIConfig {
            service: Some(AtlasService::CloudGov),
            user_account_session: expired(UserAccountSession::default()),
            ..config_with(AuthType::UserAccount)
        };

        assert_eq!(
            first_request(&config).await.uri,
            "https://authorize.mongodbgov.com/.well-known/oauth-authorization-server"
        );
    }

    #[tokio::test]
    async fn from_config_ignores_the_session_of_a_user_account_legacy_login() {
        // A device-flow token has no known expiry: it is used until rejected.
        let config = AtlasCLIConfig {
            user_account_session: expired(UserAccountSession::default()),
            ..config_with(AuthType::UserAccountLegacy)
        };

        let request = first_request(&config).await;

        assert_eq!(request.uri, "http://api.example.com/test");
        assert_eq!(
            request.headers.get(AUTHORIZATION).unwrap(),
            "Bearer old-access-token"
        );
    }
}
