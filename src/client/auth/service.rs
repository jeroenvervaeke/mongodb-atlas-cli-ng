//! The Tower service that authenticates each request.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::{Request, Response};
use http_body::Body;
use tokio::sync::Mutex;
use tower::{BoxError, Service};

use super::bearer_state::BearerState;
use super::{bearer, digest};
use crate::client::error::AuthError;
use crate::secrets::ApiKeys;

/// How requests are authenticated. Shared by every service of a layer.
#[derive(Clone)]
pub(super) enum Auth {
    /// One of the OAuth2 auth types, with its token cache.
    Bearer(Arc<Mutex<BearerState>>),
    /// API keys. Nothing is cached: every request answers its own challenge.
    Digest(Arc<ApiKeys>),
}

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
    // Into<BoxError>: a body that cannot be read is reported with its error.
    ResBody::Error: Into<BoxError> + Send,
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

#[cfg(test)]
mod tests {
    use http::Request;
    use http_body_util::Full;
    use tower::{Layer, ServiceExt};

    use super::*;
    use crate::client::auth::AuthenticationLayer;
    use crate::test_http::NeverReady;

    #[tokio::test]
    async fn an_inner_service_that_is_not_ready_is_an_inner_error() {
        let keys = ApiKeys::new("public".parse().unwrap(), "private".parse().unwrap());
        let request = Request::new(Full::new(Bytes::new()));

        let result = AuthenticationLayer::api_keys(keys)
            .layer(NeverReady)
            .oneshot(request)
            .await;

        assert!(matches!(result, Err(AuthError::Inner("not ready"))));
    }
}
