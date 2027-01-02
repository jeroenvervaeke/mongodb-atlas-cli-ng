//! HTTP over sockets, with TLS from rustls.

use std::sync::Arc;

use bytes::Bytes;
use http_body_util::Full;
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use hyper_util::rt::TokioExecutor;
use rustls::crypto::{CryptoProvider, aws_lc_rs};

pub(crate) type HttpClient = Client<HttpsConnector<HttpConnector>, Full<Bytes>>;

/// The application's TLS crypto provider cannot be used.
#[derive(Debug, thiserror::Error)]
#[error("the TLS crypto provider cannot be used: {0}")]
pub struct HttpClientError(#[from] rustls::Error);

pub(crate) fn http_client() -> Result<HttpClient, HttpClientError> {
    http_client_with(crypto_provider())
}

fn http_client_with(provider: Arc<CryptoProvider>) -> Result<HttpClient, HttpClientError> {
    let https_connector = hyper_rustls::HttpsConnectorBuilder::new()
        .with_provider_and_webpki_roots(provider)?
        .https_or_http()
        .enable_http1()
        .build();
    Ok(Client::builder(TokioExecutor::new()).build(https_connector))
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
    fn a_crypto_provider_without_cipher_suites_is_an_error() {
        let provider = CryptoProvider {
            cipher_suites: Vec::new(),
            ..aws_lc_rs::default_provider()
        };

        assert!(http_client_with(Arc::new(provider)).is_err());
    }
}
