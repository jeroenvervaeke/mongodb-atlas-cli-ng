//! HTTP over sockets, with TLS from rustls.
//!
//! The timeouts need the time driver of the tokio runtime (`enable_time` or
//! `enable_all`), like the connections need its I/O driver.

use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::Request;
use http::header::PROXY_AUTHORIZATION;
use http_body_util::Full;
use hyper_rustls::{ConfigBuilderExt, HttpsConnector};
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use hyper_util::rt::TokioExecutor;
use rustls::ClientConfig;
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use tower::timeout::Timeout;
use tower::util::MapErr;
use tower::{BoxError, Service};
use tower_http::timeout::ResponseBodyTimeout;

use self::connector::ProxyConnector;
use self::proxy::Proxies;
use super::{DIAL_TIMEOUT, RESPONSE_TIMEOUT, TransportError};

mod connector;
mod proxy;

/// Why the default HTTP client could not be built: the crypto provider the
/// application installed cannot do TLS 1.2 or 1.3.
#[derive(Debug, thiserror::Error)]
#[error("the crypto provider of the process cannot be used for TLS: {0}")]
pub struct HttpClientError(#[source] BoxError);

type Stack = MapErr<
    Timeout<ResponseBodyTimeout<Client<HttpsConnector<ProxyConnector>, Full<Bytes>>>>,
    fn(BoxError) -> TransportError,
>;

/// The HTTP client of a native build. Public because it is the default
/// service of `AtlasClient`; the module is private, so it cannot be named.
///
/// A struct and not an alias, so that the layers it is made of are not part
/// of the type of `AtlasClient`. Its error is [`TransportError`] for the same
/// reason: the error of the outermost layer is not public API.
#[derive(Clone)]
pub struct HttpClient {
    stack: Stack,
    proxies: Arc<Proxies>,
}

impl Service<Request<Full<Bytes>>> for HttpClient {
    type Response = <Stack as Service<Request<Full<Bytes>>>>::Response;
    type Error = TransportError;
    type Future = <Stack as Service<Request<Full<Bytes>>>>::Future;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.stack.poll_ready(cx)
    }

    fn call(&mut self, mut request: Request<Full<Bytes>>) -> Self::Future {
        if let Some(authorization) = self.proxies.authorization(request.uri()) {
            request
                .headers_mut()
                .insert(PROXY_AUTHORIZATION, authorization);
        }
        self.stack.call(request)
    }
}

pub(crate) fn http_client() -> Result<HttpClient, HttpClientError> {
    http_client_with(Proxies::from_env())
}

fn http_client_with(proxies: Proxies) -> Result<HttpClient, HttpClientError> {
    let proxies = Arc::new(proxies);
    let connector = https_connector(tls_config(crypto_provider())?, Arc::clone(&proxies));
    let client = Client::builder(TokioExecutor::new()).build(connector);

    // `Timeout` limits the wait for the start of the response,
    // `ResponseBodyTimeout` the wait for each next part of its body.
    let stack = MapErr::new(
        Timeout::new(
            ResponseBodyTimeout::new(client, RESPONSE_TIMEOUT),
            RESPONSE_TIMEOUT,
        ),
        TransportError::from as fn(BoxError) -> TransportError,
    );
    Ok(HttpClient { stack, proxies })
}

fn https_connector(
    tls: Arc<ClientConfig>,
    proxies: Arc<Proxies>,
) -> HttpsConnector<ProxyConnector> {
    let mut direct = HttpConnector::new();
    direct.set_connect_timeout(Some(DIAL_TIMEOUT));
    // The HTTPS connector on top decides which schemes are allowed.
    direct.enforce_http(false);

    let to_proxy = HttpsConnector::from((direct.clone(), Arc::clone(&tls)));
    HttpsConnector::from((
        ProxyConnector {
            proxies,
            direct,
            to_proxy,
        },
        tls,
    ))
}

/// Trusts what the system trusts, like the Go Atlas CLI: Windows and macOS
/// check a certificate themselves, elsewhere it is checked against the
/// certificates of the system. A system without any, such as a minimal
/// container, gets those of Mozilla.
///
/// The provider is whatever the application installed, so one that cannot do
/// TLS is an error and not a panic.
fn tls_config(provider: Arc<CryptoProvider>) -> Result<Arc<ClientConfig>, HttpClientError> {
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| HttpClientError(e.into()))?;
    let builder = match builder.clone().try_with_platform_verifier() {
        Ok(builder) => builder,
        Err(_) => builder.with_webpki_roots(),
    };
    Ok(Arc::new(builder.with_no_client_auth()))
}

/// The provider the application installed, or aws-lc-rs when there is none.
fn crypto_provider() -> Arc<CryptoProvider> {
    CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(aws_lc_rs::default_provider()))
}

#[cfg(test)]
mod tests {
    use http_body_util::BodyExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;
    use tower::ServiceExt;

    use super::*;

    /// A request to a local server that answers its first connection with
    /// `answer` and then goes silent, with the connection open. It accepts no
    /// other connection. The receiver tells when the request has arrived.
    async fn request_to_a_server_that_goes_silent_after(
        answer: &'static str,
    ) -> (Request<Full<Bytes>>, oneshot::Receiver<()>) {
        let (arrived, has_arrived) = oneshot::channel();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut connection, _) = listener.accept().await.unwrap();
            let mut request = [0; 1024];
            let read = connection.read(&mut request).await.unwrap();
            assert!(read > 0, "the client sends its request first");
            arrived.send(()).unwrap();
            connection.write_all(answer.as_bytes()).await.unwrap();
            std::future::pending::<()>().await;
        });

        let request = Request::get(format!("http://{address}/"))
            .body(Full::default())
            .unwrap();
        (request, has_arrived)
    }

    /// Without it, a client that lost its timeout would hang the test run
    /// instead of failing the test.
    async fn within_twice_the_timeout<F: Future>(client: F) -> F::Output {
        tokio::time::timeout(RESPONSE_TIMEOUT * 2, client)
            .await
            .expect("the client gives up on its own")
    }

    // The clock is paused, so the timeout passes without waiting for it. Only
    // once the network part is done: a paused clock does not wait for sockets.
    #[tokio::test]
    async fn a_server_that_never_answers_is_a_transport_error() {
        let (request, has_arrived) = request_to_a_server_that_goes_silent_after("").await;

        let paused = tokio::spawn(async {
            has_arrived.await.unwrap();
            tokio::time::pause();
        });

        let start = tokio::time::Instant::now();
        let result = within_twice_the_timeout(http_client().unwrap().oneshot(request)).await;

        assert!(paused.is_finished(), "the request arrives first");
        assert!(matches!(result, Err(TransportError(_))));
        assert!(start.elapsed() >= RESPONSE_TIMEOUT, "it gives up too early");
    }

    #[tokio::test]
    async fn a_response_body_that_stalls_is_an_error() {
        let head_and_a_part = "HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\nab";
        let (request, _has_arrived) =
            request_to_a_server_that_goes_silent_after(head_and_a_part).await;
        let response = http_client().unwrap().oneshot(request).await.unwrap();
        tokio::time::pause();

        let start = tokio::time::Instant::now();
        let body = within_twice_the_timeout(response.into_body().collect()).await;

        assert!(body.is_err());
        assert!(start.elapsed() >= RESPONSE_TIMEOUT, "it gives up too early");
    }

    /// The Atlas API is only reachable over https.
    #[tokio::test]
    async fn an_https_request_starts_a_tls_handshake() {
        const TLS_HANDSHAKE_RECORD: u8 = 0x16;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let request = Request::get(format!("https://{address}/"))
            .body(Full::default())
            .unwrap();
        let first_byte = async {
            let (mut connection, _) = listener.accept().await.unwrap();
            connection.read_u8().await.unwrap()
        };

        tokio::select! {
            first_byte = first_byte => assert_eq!(first_byte, TLS_HANDSHAKE_RECORD),
            result = http_client().unwrap().oneshot(request) => {
                panic!("the client did not connect: {:?}", result.err())
            }
        }
    }

    #[cfg(target_os = "linux")]
    const TLS_FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/tls");

    /// Runs the test `name` of this module again, in a process that has only
    /// this environment variable. `false` in that process.
    fn reran_with(name: &str, variable: &str, value: &str) -> bool {
        const IS_CHILD: &str = "MONGODB_ATLAS_CLI_TEST_IS_CHILD";
        if std::env::var_os(IS_CHILD).is_some() {
            return false;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &format!("transport::native::tests::{name}")])
            .env_clear()
            // Windows cannot open a socket without it.
            .envs(std::env::var("SystemRoot").map(|root| ("SystemRoot", root)))
            .env(IS_CHILD, "")
            .env(variable, value)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("1 passed"), "{stdout}");
        true
    }

    #[tokio::test]
    async fn the_client_uses_the_proxy_of_the_environment() {
        let name = "the_client_uses_the_proxy_of_the_environment";
        if reran_with(name, "HTTPS_PROXY", "ftp://not-a-proxy") {
            return;
        }
        let request = Request::get("https://atlas.invalid/")
            .body(Full::default())
            .unwrap();

        let error = http_client().unwrap().oneshot(request).await.err().unwrap();

        assert!(format!("{error:?}").contains("InvalidProxy"), "{error:?}");
    }

    /// Answers one request over TLS, with a certificate of the test CA.
    #[cfg(target_os = "linux")]
    fn answer_over_tls(listener: std::net::TcpListener) {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        use std::io::{Read, Write};

        let certificate = CertificateDer::from_pem_file(format!("{TLS_FIXTURES}/localhost.pem"));
        let key = PrivateKeyDer::from_pem_file(format!("{TLS_FIXTURES}/localhost.key.pem"));
        let config = rustls::ServerConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.unwrap()], key.unwrap())
            .unwrap();
        let (socket, _) = listener.accept().unwrap();
        let session = rustls::ServerConnection::new(Arc::new(config)).unwrap();
        let mut connection = rustls::StreamOwned::new(session, socket);
        // A client that refuses the certificate closes the connection.
        if connection.read(&mut [0; 1024]).is_ok() {
            let answer = b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n";
            connection.write_all(answer).unwrap();
        }
    }

    /// Such as an Ops Manager with a certificate of the company. Windows and
    /// macOS do not read `SSL_CERT_FILE`.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_certificate_that_only_the_system_trusts_is_accepted() {
        let name = "a_certificate_that_only_the_system_trusts_is_accepted";
        if reran_with(name, "SSL_CERT_FILE", &format!("{TLS_FIXTURES}/ca.pem")) {
            return;
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || answer_over_tls(listener));
        let request = Request::get(format!("https://localhost:{port}/"))
            .body(Full::default())
            .unwrap();

        let response = http_client().unwrap().oneshot(request).await;

        assert_eq!(response.unwrap().status(), http::StatusCode::OK);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_system_without_certificates_still_gets_a_client() {
        let name = "a_system_without_certificates_still_gets_a_client";
        if reran_with(name, "SSL_CERT_FILE", "missing.pem") {
            return;
        }

        assert!(http_client().is_ok());
    }

    #[test]
    fn a_provider_without_cipher_suites_is_an_error() {
        let mut provider = aws_lc_rs::default_provider();
        provider.cipher_suites.clear();

        assert!(tls_config(Arc::new(provider)).is_err());
    }

    /// The address of a host that never accepts a connection, as long as the
    /// sockets live: Linux drops a connection to a listener whose backlog is
    /// full.
    #[cfg(target_os = "linux")]
    pub(super) fn host_that_does_not_accept()
    -> (std::net::SocketAddr, (TcpListener, std::net::TcpStream)) {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = socket.listen(0).unwrap();
        let address = listener.local_addr().unwrap();
        let backlog = std::net::TcpStream::connect(address).unwrap();
        (address, (listener, backlog))
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn a_host_that_does_not_accept_the_connection_is_an_error_after_the_dial_timeout() {
        let (address, _sockets) = host_that_does_not_accept();
        let request = Request::get(format!("http://{address}/"))
            .body(Full::default())
            .unwrap();
        let start = tokio::time::Instant::now();

        let result = http_client().unwrap().oneshot(request).await;

        assert!(result.is_err());
        assert!(start.elapsed() >= DIAL_TIMEOUT, "it gives up too early");
        assert!(start.elapsed() < DIAL_TIMEOUT * 2);
    }
}
