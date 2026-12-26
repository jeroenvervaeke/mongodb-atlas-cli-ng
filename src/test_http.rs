//! An inner Tower service that plays the server in unit tests.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body::{Body, Frame};
use http_body_util::Full;
use tower::Service;

/// A request the mock service received.
#[derive(Debug)]
pub(crate) struct CapturedRequest {
    pub(crate) method: http::Method,
    pub(crate) uri: http::Uri,
    pub(crate) headers: http::HeaderMap,
    pub(crate) body: Bytes,
}

/// What [`MockHttpService`] fails with when it plays a broken connection.
pub(crate) type TransportError = &'static str;

/// What the server answers to one request.
type Answer = Result<Response<Full<Bytes>>, TransportError>;

/// An inner service that gives the given answers, in order, and records the
/// requests it gets.
#[derive(Clone)]
pub(crate) struct MockHttpService {
    answers: Arc<Mutex<VecDeque<Answer>>>,
    captured_requests: Arc<Mutex<Vec<CapturedRequest>>>,
}

impl MockHttpService {
    /// A server that gives these responses, in order, and never breaks the
    /// connection.
    pub(crate) fn new(responses: Vec<Response<Full<Bytes>>>) -> Self {
        Self::with_results(responses.into_iter().map(Ok).collect())
    }

    /// A server whose connection breaks for every `Err`.
    pub(crate) fn with_results(answers: Vec<Answer>) -> Self {
        MockHttpService {
            answers: Arc::new(Mutex::new(VecDeque::from(answers))),
            captured_requests: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Drain and return all captured requests.
    pub(crate) fn take_captured_requests(&self) -> Vec<CapturedRequest> {
        self.captured_requests.lock().unwrap().drain(..).collect()
    }
}

impl Service<Request<Full<Bytes>>> for MockHttpService {
    type Response = Response<Full<Bytes>>;
    type Error = TransportError;
    type Future = Pin<Box<dyn Future<Output = Answer> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request<Full<Bytes>>) -> Self::Future {
        let answers = self.answers.clone();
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

            answers
                .lock()
                .unwrap()
                .pop_front()
                .expect("MockHttpService: ran out of configured answers")
        })
    }
}

/// A service that, like one with a rate or concurrency limit, may only be
/// called after `poll_ready` of that same value: a clone is not ready.
pub(crate) struct NeedsReady {
    ready: bool,
    inner: MockHttpService,
}

impl NeedsReady {
    pub(crate) fn new(inner: MockHttpService) -> Self {
        NeedsReady {
            ready: false,
            inner,
        }
    }
}

impl Clone for NeedsReady {
    fn clone(&self) -> Self {
        Self::new(self.inner.clone())
    }
}

impl Service<Request<Full<Bytes>>> for NeedsReady {
    type Response = Response<Full<Bytes>>;
    type Error = TransportError;
    type Future = <MockHttpService as Service<Request<Full<Bytes>>>>::Future;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.ready = true;
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request<Full<Bytes>>) -> Self::Future {
        assert!(std::mem::take(&mut self.ready), "called without poll_ready");
        self.inner.call(req)
    }
}

/// A service that cannot take a request, like a buffer whose worker is gone.
#[derive(Clone)]
pub(crate) struct NeverReady;

impl Service<Request<Full<Bytes>>> for NeverReady {
    type Response = Response<Full<Bytes>>;
    type Error = TransportError;
    type Future = std::future::Ready<Answer>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Err("not ready"))
    }

    fn call(&mut self, _req: Request<Full<Bytes>>) -> Self::Future {
        std::future::ready(Err("called without being ready"))
    }
}

pub(crate) fn response(status: StatusCode, body: impl Into<Bytes>) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .body(Full::new(body.into()))
        .unwrap()
}

pub(crate) fn ok_response() -> Response<Full<Bytes>> {
    response(StatusCode::OK, Bytes::new())
}

pub(crate) fn unauthorized_response() -> Response<Full<Bytes>> {
    response(StatusCode::UNAUTHORIZED, Bytes::new())
}

/// A response body whose connection breaks before the first byte.
pub(crate) struct BrokenBody;

impl Body for BrokenBody {
    type Data = Bytes;
    type Error = TransportError;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, TransportError>>> {
        Poll::Ready(Some(Err("connection reset")))
    }
}

/// A server that answers every request with a [`BrokenBody`].
pub(crate) fn broken_body_service()
-> impl Service<Request<Full<Bytes>>, Response = Response<BrokenBody>, Error = Infallible, Future: Send>
+ Clone {
    tower::service_fn(|_: Request<Full<Bytes>>| async { Ok(Response::new(BrokenBody)) })
}
