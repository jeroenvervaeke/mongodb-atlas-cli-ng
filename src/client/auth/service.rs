//! The service that authenticates each request, with a bearer token or with
//! the digest challenge.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::header::AUTHORIZATION;
use http::{HeaderValue, Request, Response};
use http_body::Body;
use secrecy::{ExposeSecret, SecretString};
use tokio::sync::Mutex;
use tower::{Service, ServiceExt};
use tracing::{debug, info};

use super::token_source::TokenSource;
use crate::client::digest;
use crate::client::error::AuthError;
use crate::secrets::ApiKeys;

/// How requests are authenticated.
#[derive(Clone)]
pub(super) enum AuthMethod {
    /// `Authorization: Bearer` with an OAuth2 access token. The lock is held
    /// while the token is refreshed.
    Bearer(Arc<Mutex<TokenSource>>),

    /// HTTP Digest authentication using API keys.
    ///
    /// Uses the challenge-response protocol: sends a probe request,
    /// gets a 401 with a nonce, computes a digest hash, and retries.
    /// No tokens are cached — each request goes through the challenge.
    Digest(Arc<ApiKeys>),
}

/// Tower [`Service`] that adds authentication headers to HTTP requests.
///
/// Wraps an inner HTTP client service and intercepts each request to add
/// the appropriate auth header before forwarding.
///
/// # Clone Semantics
///
/// `Authentication<S>` is `Clone` when `S` is `Clone`. All clones share
/// the same token cache via `Arc<Mutex<...>>`, so a token refreshed by
/// one clone is immediately available to all others. This is important
/// because Tower's `ServiceBuilder` and connection pools may clone services.
#[derive(Clone)]
pub struct Authentication<S> {
    pub(super) inner: S,
    pub(super) method: AuthMethod,
}

impl<S, ReqBody, ResBody> Service<Request<ReqBody>> for Authentication<S>
where
    // Clone: needed for the swap pattern, for digest (two calls to inner),
    // and for token refresh (clone inner to call token endpoint).
    // Send + 'static: needed because the future is Send and may outlive the call site.
    S: Service<Request<ReqBody>, Response = Response<ResBody>> + Clone + Send + 'static,
    S::Future: Send,
    // Debug: needed to format inner service errors in token refresh error messages.
    S::Error: Send + fmt::Debug,
    // Clone: needed for digest auth (replay the request body on retry).
    // From<Bytes>: needed for constructing token refresh request bodies.
    ReqBody: From<Bytes> + Clone + Send + 'static,
    ResBody: Body + Send + 'static,
    ResBody::Data: Send,
    // Debug: needed to format body collection errors in token refresh.
    ResBody::Error: Send + fmt::Debug,
{
    type Response = Response<ResBody>;
    type Error = AuthError<S::Error>;
    // Boxed, because how much work a request is depends on the auth method: a
    // token refresh or a digest challenge can be part of it.
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx).map_err(AuthError::Inner)
    }

    fn call(&mut self, req: Request<ReqBody>) -> Self::Future {
        let method = self.method.clone();

        // `poll_ready` readied `self.inner`, so this request has to use that
        // service. A clone takes its place and is readied before the next call.
        let mut inner = self.inner.clone();
        std::mem::swap(&mut self.inner, &mut inner);

        Box::pin(async move {
            match method {
                AuthMethod::Bearer(tokens) => handle_bearer_auth(tokens, inner, req).await,
                AuthMethod::Digest(keys) => handle_digest_auth(&keys, inner, req).await,
            }
        })
    }
}

/// Handle Bearer token authentication (UserAccount, UserAccountLegacy or
/// ServiceAccount).
///
/// 1. Get the cached token (or refresh if expired/missing).
/// 2. Attach `Authorization: Bearer <token>` and send the request.
/// 3. If the server responds with 401, get a token that is not the
///    rejected one, and retry the request once.
///
/// The retry-on-401 logic handles the case where the access token has
/// expired server-side but we don't know its expiry (e.g., tokens
/// loaded from the keychain without expiry metadata).
async fn handle_bearer_auth<S, ReqBody, ResBody>(
    tokens: Arc<Mutex<TokenSource>>,
    mut inner: S,
    req: Request<ReqBody>,
) -> Result<Response<ResBody>, AuthError<S::Error>>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>> + Clone + Send + 'static,
    S::Future: Send,
    S::Error: Send + fmt::Debug,
    ReqBody: From<Bytes> + Clone + Send + 'static,
    ResBody: Body + Send + 'static,
    ResBody::Data: Send,
    ResBody::Error: Send + fmt::Debug,
{
    let access_token = usable_token(&tokens, inner.clone(), None).await?;

    debug!("attaching Bearer token");

    let mut retry_req = clone_request(&req);

    let mut req = req;
    req.headers_mut()
        .insert(AUTHORIZATION, make_bearer_header(&access_token)?);

    let response = inner.call(req).await.map_err(AuthError::Inner)?;
    debug!(status = %response.status(), "API response received");

    if response.status() != http::StatusCode::UNAUTHORIZED {
        return Ok(response);
    }

    // The server rejected our token. This typically happens when the
    // access token expired server-side but we didn't know its expiry
    // (tokens loaded from the keychain have no expiry metadata).
    // Refresh, unless another request already did, and retry once.
    info!("received 401, refreshing token and retrying");

    let new_token = usable_token(&tokens, inner.clone(), Some(&access_token)).await?;

    debug!("retrying with refreshed token");

    retry_req
        .headers_mut()
        .insert(AUTHORIZATION, make_bearer_header(&new_token)?);

    inner.ready().await.map_err(AuthError::Inner)?;

    let response = inner.call(retry_req).await.map_err(AuthError::Inner)?;
    debug!(status = %response.status(), "retry response received");
    Ok(response)
}

/// The access token to send: the cached one, or a new one when that one has
/// expired or is the token the server `rejected`.
///
/// The lock is held while the token is refreshed, so requests that need a
/// token in the meantime wait for this refresh. Without it each of them
/// starts its own refresh, and a refresh can replace the refresh token that
/// the others are still sending.
///
/// Takes an owned clone of the inner service (rather than a reference)
/// to avoid requiring `S: Sync`. The clone is only used if a token
/// refresh is actually needed.
async fn usable_token<S, ReqBody, ResBody>(
    tokens: &Mutex<TokenSource>,
    mut inner: S,
    rejected: Option<&SecretString>,
) -> Result<SecretString, AuthError<S::Error>>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>>,
    S::Future: Send,
    S::Error: fmt::Debug,
    ReqBody: From<Bytes>,
    ResBody: Body,
    ResBody::Error: fmt::Debug,
{
    let mut source = tokens.lock().await;

    match source.cached_token() {
        Some(token)
            if !token.is_expired()
                && rejected.map(ExposeSecret::expose_secret)
                    != Some(token.access_token.expose_secret()) =>
        {
            debug!(expires_at = ?token.expires_at, "using cached token");
            Ok(token.access_token.clone())
        }
        _ => source.refresh(&mut inner).await,
    }
}

fn make_bearer_header<E>(token: &SecretString) -> Result<HeaderValue, AuthError<E>> {
    let mut header =
        HeaderValue::from_str(&format!("Bearer {}", token.expose_secret())).map_err(|e| {
            AuthError::TokenAcquisitionFailed(format!(
                "token contains invalid header characters: {e}"
            ))
        })?;
    // Keeps the token out of the debug output of the request.
    header.set_sensitive(true);
    Ok(header)
}

/// Handle HTTP Digest authentication (ApiKeys).
///
/// 1. Copy the request (we'll need the copy for the retry).
/// 2. Send a "probe" request without authentication.
/// 3. If 401 + Digest challenge:
///    a. Parse the challenge (nonce, realm, algorithm, etc.).
///    b. Compute the digest response hash.
///    c. Add the `Authorization: Digest ...` header to the copy.
///    d. Re-ready the inner service and send the retry.
/// 4. If not 401, return the response as-is.
async fn handle_digest_auth<S, ReqBody, ResBody>(
    keys: &ApiKeys,
    mut inner: S,
    mut req: Request<ReqBody>,
) -> Result<Response<ResBody>, AuthError<S::Error>>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>> + Send + 'static,
    S::Future: Send,
    S::Error: Send,
    ReqBody: Clone + Send + 'static,
    ResBody: Body + Send + 'static,
{
    // The caller may have set its own `Authorization` header. Drop it: the
    // probe must go out without one.
    req.headers_mut().remove(AUTHORIZATION);

    let mut retry_req = clone_request(&req);

    // Send the original request without authentication. The server will
    // respond with 401 + WWW-Authenticate if auth is required.
    debug!(uri = %req.uri(), method = %req.method(), "sending digest probe request");
    let probe_response = inner.call(req).await.map_err(AuthError::Inner)?;
    debug!(status = %probe_response.status(), "probe response received");

    // The URI path is used in the digest hash computation.
    // path_and_query() includes the query string, which is important
    // for generating the correct digest response.
    let uri_path = retry_req
        .uri()
        .path_and_query()
        .map_or("/", |path_and_query| path_and_query.as_str());

    let Some(auth_header) = digest::authorization_header(
        &probe_response,
        &keys.public_api_key,
        keys.private_api_key.expose_secret(),
        retry_req.method().as_str(),
        uri_path,
    )?
    else {
        debug!("no digest challenge in response, passing through");
        // Not a 401 or not a Digest challenge. The endpoint might not
        // require auth, or it uses a different auth scheme.
        return Ok(probe_response);
    };
    retry_req.headers_mut().insert(AUTHORIZATION, auth_header);

    // The inner service was already used for the probe request. Tower
    // services may need poll_ready() again between calls, so we re-ready
    // the service before the retry.
    inner.ready().await.map_err(AuthError::Inner)?;

    inner.call(retry_req).await.map_err(AuthError::Inner)
}

/// A copy of a request, to send it a second time. `http::Request` does not
/// implement `Clone`, because its extensions can hold anything. They are not
/// copied.
fn clone_request<B: Clone>(request: &Request<B>) -> Request<B> {
    let mut clone = Request::new(request.body().clone());
    *clone.method_mut() = request.method().clone();
    *clone.uri_mut() = request.uri().clone();
    *clone.version_mut() = request.version();
    *clone.headers_mut() = request.headers().clone();
    clone
}
