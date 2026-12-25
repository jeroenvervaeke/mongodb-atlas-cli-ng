//! What the tests of the auth flows share: an inner service that plays the
//! server, and the requests and responses they use.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use tower::{Layer, Service, ServiceExt};
use url::Url;

use super::AuthenticationLayer;
use crate::client::error::AuthError;
use crate::secrets::UserAccount;

pub(super) const API_URL: &str = "http://api.example.com/test";
pub(super) const TOKEN_ENDPOINT: &str = "https://example.com/token";

/// A request the mock service received.
#[derive(Debug)]
pub(super) struct CapturedRequest {
    pub(super) method: http::Method,
    pub(super) uri: http::Uri,
    pub(super) headers: http::HeaderMap,
    pub(super) body: Bytes,
}

/// An inner service that answers with the given responses, in order, and
/// records the requests it gets.
#[derive(Clone)]
pub(super) struct MockHttpService {
    responses: Arc<Mutex<VecDeque<Response<Full<Bytes>>>>>,
    captured_requests: Arc<Mutex<Vec<CapturedRequest>>>,
}

impl MockHttpService {
    pub(super) fn new(responses: Vec<Response<Full<Bytes>>>) -> Self {
        MockHttpService {
            responses: Arc::new(Mutex::new(VecDeque::from(responses))),
            captured_requests: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Drain and return all captured requests.
    pub(super) fn take_captured_requests(&self) -> Vec<CapturedRequest> {
        self.captured_requests.lock().unwrap().drain(..).collect()
    }
}

impl Service<Request<Full<Bytes>>> for MockHttpService {
    type Response = Response<Full<Bytes>>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Response<Full<Bytes>>, Infallible>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request<Full<Bytes>>) -> Self::Future {
        let responses = self.responses.clone();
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

            Ok(responses
                .lock()
                .unwrap()
                .pop_front()
                .expect("MockHttpService: ran out of configured responses"))
        })
    }
}

pub(super) fn response(status: StatusCode, body: impl Into<Bytes>) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .body(Full::new(body.into()))
        .unwrap()
}

pub(super) fn ok_response() -> Response<Full<Bytes>> {
    response(StatusCode::OK, Bytes::new())
}

pub(super) fn unauthorized_response() -> Response<Full<Bytes>> {
    response(StatusCode::UNAUTHORIZED, Bytes::new())
}

/// A token endpoint response.
pub(super) fn token_endpoint_response(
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

pub(super) fn token_endpoint() -> Url {
    TOKEN_ENDPOINT.parse().unwrap()
}

/// The tokens of a login, as they come from the secret store.
pub(super) fn stored_tokens() -> UserAccount {
    UserAccount::new(
        "old-access-token".parse().unwrap(),
        "old-refresh-token".parse().unwrap(),
    )
}

/// Sends a GET to [`API_URL`] through `layer` on top of `mock_svc`.
pub(super) async fn call_api(
    layer: &AuthenticationLayer,
    mock_svc: &MockHttpService,
) -> Result<StatusCode, AuthError<Infallible>> {
    let request = Request::get(API_URL).body(Full::new(Bytes::new())).unwrap();
    let response = layer
        .layer(mock_svc.clone())
        .ready()
        .await?
        .call(request)
        .await?;
    Ok(response.status())
}

/// The value of the `Authorization` header of `request`.
pub(super) fn authorization(request: &CapturedRequest) -> &str {
    request.headers[http::header::AUTHORIZATION]
        .to_str()
        .unwrap()
}
