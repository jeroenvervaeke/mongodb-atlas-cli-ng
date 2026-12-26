use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body::Body;
use http_body_util::Full;
use tower::{BoxError, Layer, Service};

use super::Operation;
use crate::base_url::{BaseUrl, InvalidEndpointPath};

use super::error::{AtlasApiError, OperationError};

/// Tower [`Layer`] that converts [`Operation`] implementors into HTTP requests,
/// sends them through the inner service, and deserializes the response body
/// into `Operation::Response`.
#[derive(Clone)]
pub struct OperationLayer {
    base_url: BaseUrl,
}

impl OperationLayer {
    /// `base_url` is what the path of every operation is appended to.
    pub fn new(base_url: BaseUrl) -> Self {
        Self { base_url }
    }
}

impl<S: Clone> Layer<S> for OperationLayer {
    type Service = OperationService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        OperationService {
            inner,
            base_url: self.base_url.clone(),
        }
    }
}

/// Tower [`Service`] that accepts any [`Operation`] and returns `Operation::Response`.
///
/// For each incoming operation it:
/// 1. Joins the base URL with the operation's path and query
/// 2. Builds an HTTP request with the correct method, `Accept` and `Content-Type` headers, and body
/// 3. Forwards the request to the inner service
/// 4. Converts the response body into `Operation::Response` via `Operation::parse_response`
#[derive(Clone)]
pub struct OperationService<S> {
    inner: S,
    base_url: BaseUrl,
}

impl<S, O, ResBody> Service<O> for OperationService<S>
where
    O: Operation + Send + 'static,
    S: Service<Request<Full<Bytes>>, Response = Response<ResBody>> + Clone + Send + 'static,
    S::Error: Send,
    S::Future: Send,
    ResBody: Body + Send + 'static,
    ResBody::Error: Into<BoxError>,
    ResBody::Data: Send,
{
    type Response = O::Response;
    type Error = OperationError<S::Error>;
    type Future = Pin<Box<dyn Future<Output = Result<O::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx).map_err(OperationError::Service)
    }

    fn call(&mut self, op: O) -> Self::Future {
        let request = http_request(&self.base_url, &op);
        // `poll_ready` readied `self.inner`, not its clones. Move the readied
        // service into the future and leave the fresh clone for the next call.
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);

        Box::pin(async move {
            let response = inner
                .call(request?)
                .await
                .map_err(OperationError::Service)?;

            let status = response.status();
            let body = crate::body::read(response.into_body())
                .await
                .map_err(OperationError::Body)?;

            if !status.is_success() {
                return Err(status_error(status, &body));
            }

            O::parse_response(body).map_err(OperationError::Deserialize)
        })
    }
}

/// Why an operation could not be turned into an HTTP request.
#[derive(Debug, thiserror::Error)]
enum HttpRequestError {
    #[error(transparent)]
    SerializeBody(serde_json::Error),
    #[error(transparent)]
    InvalidPath(InvalidEndpointPath),
    #[error(transparent)]
    BuildRequest(http::Error),
}

impl<E> From<HttpRequestError> for OperationError<E> {
    fn from(error: HttpRequestError) -> Self {
        match error {
            HttpRequestError::SerializeBody(e) => OperationError::SerializeBody(e),
            HttpRequestError::InvalidPath(e) => OperationError::InvalidPath(e),
            HttpRequestError::BuildRequest(e) => OperationError::BuildRequest(e),
        }
    }
}

/// The HTTP request of an operation. `Content-Type` is only sent with a body.
fn http_request<O: Operation>(
    base_url: &BaseUrl,
    op: &O,
) -> Result<Request<Full<Bytes>>, HttpRequestError> {
    let version = op.version();
    let body = op.request_body().map_err(HttpRequestError::SerializeBody)?;

    let mut url = base_url
        .endpoint(&op.path())
        .map_err(HttpRequestError::InvalidPath)?;
    let query = op.query();
    // `query_pairs_mut` adds the `?` by itself, also when no pair follows.
    if !query.is_empty() {
        url.query_pairs_mut().extend_pairs(query);
    }

    let mut builder = Request::builder()
        .method(op.method())
        .uri(url.as_str())
        .header(
            http::header::ACCEPT,
            format!("{version}+{}", op.response_type()),
        );

    if !body.is_empty() {
        builder = builder.header(http::header::CONTENT_TYPE, format!("{version}+json"));
    }

    builder
        .body(Full::new(body))
        .map_err(HttpRequestError::BuildRequest)
}

/// The error of a response that is not a success. Atlas describes its errors
/// in a JSON body; a proxy in between may answer with anything.
fn status_error<E>(status: StatusCode, body: &[u8]) -> OperationError<E> {
    match serde_json::from_slice::<AtlasApiError>(body) {
        Ok(error) => OperationError::Atlas { status, error },
        Err(_) => OperationError::UnexpectedStatus {
            status,
            body: String::from_utf8_lossy(body).into_owned(),
        },
    }
}

#[cfg(test)]
mod tests;
