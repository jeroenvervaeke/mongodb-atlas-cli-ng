//! HTTP over sockets, with TLS from rustls.
//!
//! The timeouts need the time driver of the tokio runtime (`enable_time` or
//! `enable_all`), like the connections need its I/O driver.

use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::Request;
use http_body_util::Full;
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use hyper_util::rt::TokioExecutor;
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use tower::timeout::Timeout;
use tower::util::MapErr;
use tower::{BoxError, Service};
use tower_http::timeout::ResponseBodyTimeout;

use super::{DIAL_TIMEOUT, RESPONSE_TIMEOUT, TransportError};

/// Why the default HTTP client could not be built: the crypto provider the
/// application installed cannot do TLS 1.2 or 1.3.
#[derive(Debug, thiserror::Error)]
#[error("the crypto provider of the process cannot be used for TLS: {0}")]
pub struct HttpClientError(#[source] BoxError);

type Stack = MapErr<
    Timeout<ResponseBodyTimeout<Client<HttpsConnector<HttpConnector>, Full<Bytes>>>>,
    fn(BoxError) -> TransportError,
>;

/// The HTTP client of a native build. Public because it is the default
/// service of `AtlasClient`; the module is private, so it cannot be named.
///
/// A struct and not an alias, so that the layers it is made of are not part
/// of the type of `AtlasClient`. Its error is [`TransportError`] for the same
/// reason: the error of the outermost layer is not public API.
#[derive(Clone)]
pub struct HttpClient(Stack);

impl Service<Request<Full<Bytes>>> for HttpClient {
    type Response = <Stack as Service<Request<Full<Bytes>>>>::Response;
    type Error = TransportError;
    type Future = <Stack as Service<Request<Full<Bytes>>>>::Future;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.0.poll_ready(cx)
    }

    fn call(&mut self, request: Request<Full<Bytes>>) -> Self::Future {
        self.0.call(request)
    }
}

pub(crate) fn http_client() -> Result<HttpClient, HttpClientError> {
    let client = Client::builder(TokioExecutor::new()).build(https_connector(crypto_provider())?);

    // `Timeout` limits the wait for the start of the response,
    // `ResponseBodyTimeout` the wait for each next part of its body.
    Ok(HttpClient(MapErr::new(
        Timeout::new(
            ResponseBodyTimeout::new(client, RESPONSE_TIMEOUT),
            RESPONSE_TIMEOUT,
        ),
        TransportError::from,
    )))
}

/// The connector of the client. The provider is whatever the application
/// installed, so one that cannot do TLS is an error and not a panic.
fn https_connector(
    provider: Arc<CryptoProvider>,
) -> Result<HttpsConnector<HttpConnector>, HttpClientError> {
    let mut http_connector = HttpConnector::new();
    http_connector.set_connect_timeout(Some(DIAL_TIMEOUT));
    // The HTTPS connector on top decides which schemes are allowed.
    http_connector.enforce_http(false);

    Ok(hyper_rustls::HttpsConnectorBuilder::new()
        .with_provider_and_webpki_roots(provider)
        .map_err(|e| HttpClientError(e.into()))?
        .https_or_http()
        .enable_http1()
        .wrap_connector(http_connector))
}

/// The provider the application installed, or aws-lc-rs when there is none.
fn crypto_provider() -> Arc<CryptoProvider> {
    CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(aws_lc_rs::default_provider()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_provider_that_can_do_tls_gives_a_connector() {
        let provider = Arc::new(aws_lc_rs::default_provider());

        assert!(https_connector(provider).is_ok());
    }

    #[test]
    fn a_provider_without_cipher_suites_is_an_error() {
        let mut provider = aws_lc_rs::default_provider();
        provider.cipher_suites.clear();

        assert!(https_connector(Arc::new(provider)).is_err());
    }
}
