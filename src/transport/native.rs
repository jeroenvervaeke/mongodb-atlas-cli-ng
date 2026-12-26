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
use tower::Service;
use tower::timeout::Timeout;
use tower_http::timeout::ResponseBodyTimeout;

use super::{DIAL_TIMEOUT, RESPONSE_TIMEOUT};

type Stack = Timeout<ResponseBodyTimeout<Client<HttpsConnector<HttpConnector>, Full<Bytes>>>>;

/// The HTTP client of a native build. Public because it is the default
/// service of `AtlasClient`; the module is private, so it cannot be named.
///
/// A struct and not an alias, so that the layers it is made of are not part
/// of the type of `AtlasClient`.
#[derive(Clone)]
pub struct HttpClient(Stack);

impl Service<Request<Full<Bytes>>> for HttpClient {
    type Response = <Stack as Service<Request<Full<Bytes>>>>::Response;
    type Error = <Stack as Service<Request<Full<Bytes>>>>::Error;
    type Future = <Stack as Service<Request<Full<Bytes>>>>::Future;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.0.poll_ready(cx)
    }

    fn call(&mut self, request: Request<Full<Bytes>>) -> Self::Future {
        self.0.call(request)
    }
}

pub(crate) fn http_client() -> HttpClient {
    let mut http_connector = HttpConnector::new();
    http_connector.set_connect_timeout(Some(DIAL_TIMEOUT));
    // The HTTPS connector on top decides which schemes are allowed.
    http_connector.enforce_http(false);

    let https_connector = hyper_rustls::HttpsConnectorBuilder::new()
        .with_provider_and_webpki_roots(crypto_provider())
        .expect("the crypto provider supports TLS 1.2 or 1.3")
        .https_or_http()
        .enable_http1()
        .wrap_connector(http_connector);
    let client = Client::builder(TokioExecutor::new()).build(https_connector);

    HttpClient(Timeout::new(
        ResponseBodyTimeout::new(client, RESPONSE_TIMEOUT),
        RESPONSE_TIMEOUT,
    ))
}

/// The provider the application installed, or aws-lc-rs when there is none.
fn crypto_provider() -> Arc<CryptoProvider> {
    CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(aws_lc_rs::default_provider()))
}
