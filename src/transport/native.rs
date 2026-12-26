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

    #[test]
    fn a_provider_without_cipher_suites_is_an_error() {
        let mut provider = aws_lc_rs::default_provider();
        provider.cipher_suites.clear();

        assert!(https_connector(Arc::new(provider)).is_err());
    }

    /// Linux drops a connection to a listener whose backlog is full.
    #[cfg(target_os = "linux")]
    #[tokio::test(start_paused = true)]
    async fn a_host_that_does_not_accept_the_connection_is_an_error_after_the_dial_timeout() {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = socket.listen(0).unwrap();
        let address = listener.local_addr().unwrap();
        let _backlog = std::net::TcpStream::connect(address).unwrap();
        let request = Request::get(format!("http://{address}/"))
            .body(Full::default())
            .unwrap();
        let start = tokio::time::Instant::now();

        let result = http_client().unwrap().oneshot(request).await;

        assert!(result.is_err());
        assert!(start.elapsed() < DIAL_TIMEOUT * 2);
    }
}
