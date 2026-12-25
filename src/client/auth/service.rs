//! The Tower service that authenticates each request.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::{Request, Response};
use http_body::Body;
use tower::{Service, ServiceExt};

use super::{Auth, bearer, digest};
use crate::client::error::AuthError;

/// Tower [`Service`] that adds authentication headers to HTTP requests.
///
/// Wraps an inner HTTP client service and intercepts each request to add
/// the appropriate auth header before forwarding. Created by
/// [`AuthenticationLayer`](super::AuthenticationLayer).
///
/// All clones share one token cache, so a token refreshed for one request is
/// there for all others. Tower's `ServiceBuilder` and connection pools clone
/// services freely.
#[derive(Clone)]
pub struct Authentication<S> {
    pub(super) inner: S,
    pub(super) auth: Auth,
}

/// The request body has to be `Clone` because a request is sent again after
/// a Digest challenge or a rejected token, and `From<Bytes>` because the
/// middleware builds the body of a token request itself.
impl<S, ReqBody, ResBody> Service<Request<ReqBody>> for Authentication<S>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>> + Clone + Send + 'static,
    S::Future: Send,
    S::Error: Send,
    ReqBody: From<Bytes> + Clone + Send + 'static,
    ResBody: Body + Send + 'static,
    ResBody::Data: Send,
    // Debug: a body that cannot be read is reported with its error.
    ResBody::Error: Send + fmt::Debug,
{
    type Response = Response<ResBody>;
    type Error = AuthError<S::Error>;
    // Boxed: how much async work a call does depends on the auth type and on
    // the state of the token.
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx).map_err(AuthError::Inner)
    }

    fn call(&mut self, req: Request<ReqBody>) -> Self::Future {
        let auth = self.auth.clone();

        // `poll_ready` readied `self.inner`, not its clones. Move the readied
        // service into the future and leave the fresh clone for the next call.
        let clone = self.inner.clone();
        let inner = std::mem::replace(&mut self.inner, clone);

        Box::pin(async move {
            match auth {
                Auth::Bearer(state) => bearer::handle(&state, inner, req).await,
                Auth::Digest(keys) => digest::handle(&keys, inner, req).await,
            }
        })
    }
}

/// Sends one request through `inner`.
///
/// A flow sends several requests through the same service, and Tower wants
/// a service to be ready before every call.
pub(super) async fn send<S, ReqBody, ResBody>(
    inner: &mut S,
    req: Request<ReqBody>,
) -> Result<Response<ResBody>, AuthError<S::Error>>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>>,
{
    inner
        .ready()
        .await
        .map_err(AuthError::Inner)?
        .call(req)
        .await
        .map_err(AuthError::Inner)
}
