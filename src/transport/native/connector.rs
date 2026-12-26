//! Connects to the destination of a request, through its proxy if it has one.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use http::Uri;
use hyper_rustls::{HttpsConnector, MaybeHttpsStream};
use hyper_util::client::legacy::connect::proxy::{SocksV5, Tunnel};
use hyper_util::client::legacy::connect::{Connected, Connection, HttpConnector};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tower::{BoxError, Service, ServiceExt};

use super::proxy::{Proxies, Proxy, is_https};

/// Connects to the destination of a request, through a proxy if there is one
/// for it. Public, like [`ProxyStream`], because the response type of
/// `HttpClient` names it; the module is private.
#[derive(Clone)]
pub struct ProxyConnector {
    pub(super) proxies: Arc<Proxies>,
    pub(super) direct: HttpConnector,
    /// Connects to an `http` or `https` proxy.
    pub(super) to_proxy: HttpsConnector<HttpConnector>,
}

impl Service<Uri> for ProxyConnector {
    type Response = TokioIo<ProxyStream>;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, BoxError>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        // `oneshot` waits for the connector that is used.
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, destination: Uri) -> Self::Future {
        Box::pin(self.clone().connect(destination))
    }
}

impl ProxyConnector {
    async fn connect(self, destination: Uri) -> Result<TokioIo<ProxyStream>, BoxError> {
        let Some(proxy) = self.proxies.proxy_for(&destination)? else {
            let stream = self.direct.oneshot(destination).await?;
            return Ok(ProxyStream::new(stream.into(), false));
        };
        let proxy = match proxy {
            Proxy::Http(proxy) => proxy,
            Proxy::Socks5(proxy) => {
                let mut socks = SocksV5::new(proxy.uri().clone(), self.direct);
                if let Some((user, password)) = proxy.raw_auth() {
                    socks = socks.with_auth(user.to_string(), password.to_string());
                }
                let stream = socks.oneshot(destination).await?;
                return Ok(ProxyStream::new(stream.into(), false));
            }
        };
        let address = proxy.uri().clone();

        if is_https(&destination) {
            let mut tunnel = Tunnel::new(address, self.to_proxy);
            if let Some(authorization) = proxy.basic_auth() {
                tunnel = tunnel.with_auth(authorization.clone());
            }
            let stream = tunnel.oneshot(destination).await?;
            return Ok(ProxyStream::new(stream, false));
        }

        let stream = self.to_proxy.oneshot(address).await?;
        Ok(ProxyStream::new(stream, true))
    }
}

/// A connection to the destination of a request, or to the proxy that
/// forwards the request.
pub struct ProxyStream {
    stream: TokioIo<MaybeHttpsStream<TokioIo<TcpStream>>>,
    /// A proxy that forwards a request reads the destination from it, so
    /// hyper has to send the whole URL and not only the path.
    is_to_proxy: bool,
}

impl ProxyStream {
    fn new(stream: MaybeHttpsStream<TokioIo<TcpStream>>, is_to_proxy: bool) -> TokioIo<Self> {
        TokioIo::new(Self {
            stream: TokioIo::new(stream),
            is_to_proxy,
        })
    }
}

impl Connection for ProxyStream {
    fn connected(&self) -> Connected {
        self.stream.inner().connected().proxy(self.is_to_proxy)
    }
}

impl AsyncRead for ProxyStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for ProxyStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
