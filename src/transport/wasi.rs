//! HTTP through the `wasi:http` client of the host.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::header::CONTENT_LENGTH;
use http::{HeaderValue, Request, Response};
use http_body::Body;
use http_body_util::Full;
use tower::Service;
use wasip3::http::client;
use wasip3::http::types::{Duration, ErrorCode, RequestOptions, RequestOptionsError};
use wasip3::http_compat::{
    IncomingResponseBody, RequestOptionsExtension, http_from_wasi_response, http_into_wasi_request,
};

const NANOSECONDS_PER_SECOND: Duration = 1_000_000_000;
/// The dial timeout of the Go Atlas CLI (`timeout` in `transport/transport.go`
/// of mongodb/atlas-cli-core).
const DIAL_TIMEOUT: Duration = 5 * NANOSECONDS_PER_SECOND;
/// `TLSHandshakeTimeout` of Go's `http.DefaultTransport`. The Go Atlas CLI sets
/// none.
const TLS_HANDSHAKE_TIMEOUT: Duration = 10 * NANOSECONDS_PER_SECOND;
/// `wasi:http` has one limit for connecting, which in Wasmtime covers the dial
/// and the TLS handshake together.
const CONNECT_TIMEOUT: Duration = DIAL_TIMEOUT + TLS_HANDSHAKE_TIMEOUT;
/// How long the server may stay silent, before and during the response. The
/// Go Atlas CLI has no such limit: this one only keeps a silent server from
/// hanging the component forever.
const RESPONSE_TIMEOUT: Duration = 300 * NANOSECONDS_PER_SECOND;

/// The `wasi:http` client of the host. Public because it is the default
/// service of `AtlasClient`; the module is private, so it cannot be named.
#[derive(Clone)]
pub struct HttpClient;

pub(crate) fn http_client() -> HttpClient {
    HttpClient
}

/// Why a request could not be sent through `wasi:http`.
#[derive(Debug, thiserror::Error)]
pub enum SendError {
    #[error("the host does not accept request timeouts: {0}")]
    Timeouts(#[from] RequestOptionsError),

    #[error(transparent)]
    Http(#[from] ErrorCode),
}

impl Service<Request<Full<Bytes>>> for HttpClient {
    type Response = Response<IncomingResponseBody>;
    type Error = SendError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, mut request: Request<Full<Bytes>>) -> Self::Future {
        announce_body_length(&mut request);
        Box::pin(async move {
            // `http_into_wasi_request` takes the request options from this extension.
            request
                .extensions_mut()
                .insert(RequestOptionsExtension(timeouts()?));
            let request = http_into_wasi_request(request)?;
            let response = client::send(request).await?;
            Ok(http_from_wasi_response(response)?)
        })
    }
}

/// `wasi:http` takes the body as a stream of unknown length. Unless the
/// request says how long it is, the host sends it chunked, for every method
/// but GET and HEAD even when it is empty.
fn announce_body_length(request: &mut Request<Full<Bytes>>) {
    if let Some(length) = request.body().size_hint().exact() {
        request
            .headers_mut()
            .insert(CONTENT_LENGTH, HeaderValue::from(length));
    }
}

fn timeouts() -> Result<RequestOptions, RequestOptionsError> {
    let options = RequestOptions::new();
    options.set_connect_timeout(Some(CONNECT_TIMEOUT))?;
    options.set_first_byte_timeout(Some(RESPONSE_TIMEOUT))?;
    options.set_between_bytes_timeout(Some(RESPONSE_TIMEOUT))?;
    Ok(options)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[rstest::rstest]
    #[case("{}", "2")]
    #[case("", "0")]
    fn announce_body_length_sets_the_content_length(
        #[case] body: &'static str,
        #[case] length: &str,
    ) {
        let mut request = Request::new(Full::new(Bytes::from_static(body.as_bytes())));

        announce_body_length(&mut request);

        assert_eq!(request.headers().get(CONTENT_LENGTH).unwrap(), length);
    }
}
