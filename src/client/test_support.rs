//! What the tests of the auth flows share: an inner service that plays the
//! server, and the requests and responses they use.

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use tower::{Layer, Service, ServiceExt};
use url::Url;

use crate::client::AuthenticationLayer;
use crate::client::error::AuthError;
use crate::config::auth_server::CachedAuthServerMetadata;
use crate::https_url::HttpsUrl;
use crate::secrets::{MockSecretStore, Secret, UserAccount};

pub(crate) const API_URL: &str = "http://api.example.com/test";
pub(crate) const TOKEN_ENDPOINT: &str = "https://example.com/token";
pub(crate) const ISSUER: &str = "https://authorize.example.com";

/// A request the mock service received.
#[derive(Debug)]
pub(crate) struct CapturedRequest {
    pub(crate) method: http::Method,
    pub(crate) uri: http::Uri,
    pub(crate) headers: http::HeaderMap,
    pub(crate) body: Bytes,
}

/// What [`MockHttpService`] fails with when it plays a broken connection.
pub(crate) type TransportError = &'static str;

/// What the server answers to one request.
type Answer = Result<Response<Full<Bytes>>, TransportError>;

/// An inner service that gives the given answers, in order, and records the
/// requests it gets.
#[derive(Clone)]
pub(crate) struct MockHttpService {
    answers: Arc<Mutex<VecDeque<Answer>>>,
    captured_requests: Arc<Mutex<Vec<CapturedRequest>>>,
}

impl MockHttpService {
    /// A server that answers every request.
    pub(crate) fn new(responses: Vec<Response<Full<Bytes>>>) -> Self {
        Self::with_results(responses.into_iter().map(Ok).collect())
    }

    /// A server whose connection breaks for every `Err`.
    pub(crate) fn with_results(answers: Vec<Answer>) -> Self {
        MockHttpService {
            answers: Arc::new(Mutex::new(VecDeque::from(answers))),
            captured_requests: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Drain and return all captured requests.
    pub(crate) fn take_captured_requests(&self) -> Vec<CapturedRequest> {
        self.captured_requests.lock().unwrap().drain(..).collect()
    }
}

impl Service<Request<Full<Bytes>>> for MockHttpService {
    type Response = Response<Full<Bytes>>;
    type Error = TransportError;
    type Future = Pin<Box<dyn Future<Output = Answer> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request<Full<Bytes>>) -> Self::Future {
        let answers = self.answers.clone();
        let captured_requests = self.captured_requests.clone();

        Box::pin(async move {
            let (parts, body) = req.into_parts();
            let body = http_body_util::BodyExt::collect(body)
                .await
                .unwrap()
                .to_bytes();
            captured_requests.lock().unwrap().push(CapturedRequest {
                method: parts.method,
                uri: parts.uri,
                headers: parts.headers,
                body,
            });

            // A real server does not answer at once: let other tasks run.
            tokio::task::yield_now().await;

            answers
                .lock()
                .unwrap()
                .pop_front()
                .expect("MockHttpService: ran out of configured answers")
        })
    }
}

pub(crate) fn response(status: StatusCode, body: impl Into<Bytes>) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .body(Full::new(body.into()))
        .unwrap()
}

pub(crate) fn ok_response() -> Response<Full<Bytes>> {
    response(StatusCode::OK, Bytes::new())
}

pub(crate) fn unauthorized_response() -> Response<Full<Bytes>> {
    response(StatusCode::UNAUTHORIZED, Bytes::new())
}

/// A token endpoint response.
pub(crate) fn token_endpoint_response(
    access_token: &str,
    refresh_token: Option<&str>,
    expires_in: Option<u64>,
) -> Response<Full<Bytes>> {
    let mut json = serde_json::json!({ "access_token": access_token });
    if let Some(refresh_token) = refresh_token {
        json["refresh_token"] = serde_json::json!(refresh_token);
    }
    if let Some(expires_in) = expires_in {
        json["expires_in"] = serde_json::json!(expires_in);
    }
    response(StatusCode::OK, json.to_string())
}

pub(crate) fn token_endpoint() -> Url {
    TOKEN_ENDPOINT.parse().unwrap()
}

/// The tokens of a login, as they come from the secret store.
pub(crate) fn stored_tokens() -> UserAccount {
    UserAccount::new(
        "old-access-token".parse().unwrap(),
        "old-refresh-token".parse().unwrap(),
    )
}

pub(crate) fn issuer() -> HttpsUrl {
    HttpsUrl::new(ISSUER).unwrap()
}

/// The discovery document of the Authorization Server `issuer`.
pub(crate) fn metadata_document(issuer: &str) -> serde_json::Value {
    serde_json::json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
    })
}

/// Metadata of the Authorization Server [`ISSUER`] that is not stale.
pub(crate) fn fresh_metadata() -> CachedAuthServerMetadata {
    CachedAuthServerMetadata {
        metadata: serde_json::from_value(metadata_document(ISSUER)).unwrap(),
        cache_expiry: chrono::Utc::now() + chrono::TimeDelta::days(1),
    }
}

/// A secret store that expects one `set` with these tokens, for the default
/// profile.
pub(crate) fn store_expecting_tokens(
    access_token: &'static str,
    refresh_token: &'static str,
) -> MockSecretStore {
    let mut store = MockSecretStore::new();
    store
        .expect_set()
        .withf(move |profile, secret| {
            profile == "default"
                && *secret
                    == Secret::UserAccount(UserAccount::new(
                        access_token.parse().unwrap(),
                        refresh_token.parse().unwrap(),
                    ))
        })
        .times(1)
        .returning(|_, _| Ok(()));
    store
}

/// Sends a GET to [`API_URL`] through `layer` on top of `mock_svc`.
pub(crate) async fn call_api(
    layer: &AuthenticationLayer,
    mock_svc: &MockHttpService,
) -> Result<StatusCode, AuthError<TransportError>> {
    call_url(layer, mock_svc, API_URL).await
}

/// Sends a GET to `url` through `layer` on top of `mock_svc`.
pub(crate) async fn call_url(
    layer: &AuthenticationLayer,
    mock_svc: &MockHttpService,
    url: &str,
) -> Result<StatusCode, AuthError<TransportError>> {
    let request = Request::get(url).body(Full::new(Bytes::new())).unwrap();
    let response = layer.layer(mock_svc.clone()).oneshot(request).await?;
    Ok(response.status())
}

/// The value of the `Authorization` header of `request`.
pub(crate) fn authorization(request: &CapturedRequest) -> &str {
    request.headers[http::header::AUTHORIZATION]
        .to_str()
        .unwrap()
}
