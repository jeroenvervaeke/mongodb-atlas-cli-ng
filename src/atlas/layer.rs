use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body::Body;
use http_body_util::{BodyExt, Full};
use serde::Deserialize;
use tower::{Layer, Service};

use super::Operation;
use crate::config::AtlasCLIConfig;

/// Error body returned by the Atlas Admin API on non-2xx responses.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AtlasApiError {
    pub detail: Option<String>,
    pub error: Option<u16>,
    pub error_code: Option<String>,
    pub reason: Option<String>,
}

impl fmt::Display for AtlasApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(code) = &self.error_code {
            write!(f, "[{code}] ")?;
        }
        if let Some(detail) = &self.detail {
            write!(f, "{detail}")?;
        } else if let Some(reason) = &self.reason {
            write!(f, "{reason}")?;
        }
        Ok(())
    }
}

#[derive(thiserror::Error, Debug)]
pub enum OperationError {
    #[error("atlas API error (HTTP {status}): {error}")]
    Atlas {
        status: StatusCode,
        error: AtlasApiError,
    },

    #[error("non-success response (HTTP {status}) with unparseable body: {body}")]
    UnexpectedStatus { status: StatusCode, body: String },

    #[error("service error: {0}")]
    Service(Box<dyn std::error::Error + Send + Sync>),

    #[error("failed to collect response body: {0}")]
    Body(Box<dyn std::error::Error + Send + Sync>),

    #[error("response deserialization failed: {0}")]
    Deserialize(#[from] serde_json::Error),

    #[error("failed to build HTTP request: {0}")]
    BuildRequest(http::Error),
}

/// Tower [`Layer`] that converts [`Operation`] implementors into HTTP requests,
/// sends them through the inner service, and deserializes the response body
/// into `Operation::Response`.
#[derive(Clone)]
pub struct OperationLayer {
    config: AtlasCLIConfig,
}

impl OperationLayer {
    pub fn new(config: AtlasCLIConfig) -> Self {
        Self { config }
    }
}

impl<S: Clone> Layer<S> for OperationLayer {
    type Service = OperationService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        OperationService {
            inner,
            config: self.config.clone(),
        }
    }
}

/// Tower [`Service`] that accepts any [`Operation`] and returns `Operation::Response`.
///
/// For each incoming operation it:
/// 1. Joins the config's `base_url` with the operation's path
/// 2. Builds an HTTP request with the correct method, `Accept` and `Content-Type` headers, and body,
///    plus the operation's own headers
/// 3. Forwards the request to the inner service
/// 4. Converts the response body into `Operation::Response` via `Operation::parse_response`
#[derive(Clone)]
pub struct OperationService<S> {
    inner: S,
    config: AtlasCLIConfig,
}

impl<S, O, ResBody> Service<O> for OperationService<S>
where
    O: Operation + Send + 'static,
    S: Service<Request<Full<Bytes>>, Response = Response<ResBody>> + Clone + Send + 'static,
    S::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    S::Future: Send,
    ResBody: Body + Send + 'static,
    ResBody::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    ResBody::Data: Send,
{
    type Response = O::Response;
    type Error = OperationError;
    type Future = Pin<Box<dyn Future<Output = Result<O::Response, OperationError>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner
            .poll_ready(cx)
            .map_err(|e| OperationError::Service(e.into()))
    }

    fn call(&mut self, op: O) -> Self::Future {
        let uri = format!("{}{}", self.config.base_url(), op.url());
        let clone = self.inner.clone();
        let ready = std::mem::replace(&mut self.inner, clone);

        Box::pin(async move {
            let version = op.version();
            let accept = format!("{}+{}", version, op.response_type());
            let content_type = format!("{}+json", version);
            let body = op.request_body();

            let mut builder = Request::builder()
                .method(op.method())
                .uri(uri)
                .header(http::header::ACCEPT, &accept);

            if !body.is_empty() {
                builder = builder.header(http::header::CONTENT_TYPE, &content_type);
            }

            let mut request = builder
                .body(Full::new(body))
                .map_err(OperationError::BuildRequest)?;

            // `extend` replaces, so the headers of the client win.
            let mut headers = op.headers();
            headers.extend(std::mem::take(request.headers_mut()));
            *request.headers_mut() = headers;

            let mut inner = ready;
            let response = inner
                .call(request)
                .await
                .map_err(|e| OperationError::Service(e.into()))?;

            let status = response.status();
            let body = response
                .into_body()
                .collect()
                .await
                .map_err(|e| OperationError::Body(e.into()))?
                .to_bytes();

            if !status.is_success() {
                return Err(match serde_json::from_slice::<AtlasApiError>(&body) {
                    Ok(error) => OperationError::Atlas { status, error },
                    Err(_) => OperationError::UnexpectedStatus {
                        status,
                        body: String::from_utf8_lossy(&body).into_owned(),
                    },
                });
            }

            O::parse_response(body)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::sync::{Arc, Mutex};

    use http::header::{ACCEPT, CONTENT_TYPE};
    use http::{HeaderMap, HeaderName, HeaderValue, Method};
    use tower::{ServiceExt, service_fn};

    use super::*;
    use crate::atlas::Version;

    const EFFECTIVE_FIELDS: HeaderName = HeaderName::from_static("use-effective-instance-fields");
    const MEDIA_TYPE: &str = "application/vnd.atlas.2024-08-05+json";

    /// Does not override `headers`.
    struct WithoutHeaders;

    impl Operation for WithoutHeaders {
        type Response = ();

        fn method(&self) -> Method {
            Method::POST
        }
        fn url(&self) -> String {
            "/clusters".to_string()
        }
        fn version(&self) -> Version {
            Version::date(2024, 8, 5)
        }
        fn request_body(&self) -> Bytes {
            Bytes::from_static(b"{}")
        }
        fn parse_response(_: Bytes) -> Result<(), OperationError> {
            Ok(())
        }
    }

    struct WithHeaders(HeaderMap);

    impl Operation for WithHeaders {
        type Response = ();

        fn method(&self) -> Method {
            WithoutHeaders.method()
        }
        fn url(&self) -> String {
            WithoutHeaders.url()
        }
        fn version(&self) -> Version {
            WithoutHeaders.version()
        }
        fn request_body(&self) -> Bytes {
            WithoutHeaders.request_body()
        }
        fn headers(&self) -> HeaderMap {
            self.0.clone()
        }
        fn parse_response(_: Bytes) -> Result<(), OperationError> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn operation_without_headers_sends_only_the_client_headers() {
        assert_eq!(sent_headers(WithoutHeaders).await, client_headers());
    }

    #[tokio::test]
    async fn operation_headers_are_added_to_the_client_headers() {
        let extra = (EFFECTIVE_FIELDS, HeaderValue::from_static("true"));
        let mut expected = client_headers();
        expected.extend([extra.clone()]);

        let sent = sent_headers(WithHeaders(HeaderMap::from_iter([extra]))).await;

        assert_eq!(sent, expected);
    }

    #[tokio::test]
    async fn client_headers_win_over_operation_headers() {
        let mut headers = HeaderMap::new();
        headers.append(ACCEPT, HeaderValue::from_static("text/plain"));
        headers.append(ACCEPT, HeaderValue::from_static("text/html"));
        headers.append(CONTENT_TYPE, HeaderValue::from_static("text/plain"));

        assert_eq!(sent_headers(WithHeaders(headers)).await, client_headers());
    }

    fn client_headers() -> HeaderMap {
        HeaderMap::from_iter([
            (ACCEPT, HeaderValue::from_static(MEDIA_TYPE)),
            (CONTENT_TYPE, HeaderValue::from_static(MEDIA_TYPE)),
        ])
    }

    /// The headers of the request the inner service gets for `op`.
    async fn sent_headers(op: impl Operation<Response = ()> + Send + 'static) -> HeaderMap {
        let sent = Arc::new(Mutex::new(HeaderMap::new()));
        let captured = sent.clone();
        let inner = service_fn(move |request: Request<Full<Bytes>>| {
            *captured.lock().unwrap() = request.headers().clone();
            async { Ok::<_, Infallible>(Response::new(Full::new(Bytes::new()))) }
        });

        OperationLayer::new(AtlasCLIConfig::default())
            .layer(inner)
            .oneshot(op)
            .await
            .unwrap();

        sent.lock().unwrap().clone()
    }
}
