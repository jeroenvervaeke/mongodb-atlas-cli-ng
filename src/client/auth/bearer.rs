//! The Bearer flow of the three OAuth2 auth types.

use bytes::Bytes;
use chrono::Utc;
use http::header::AUTHORIZATION;
use http::{Request, Response, StatusCode};
use http_body::Body;
use tokio::sync::Mutex;
use tower::{BoxError, Service, ServiceExt};
use tracing::{debug, info};

use super::bearer_state::{BearerState, PersistTokenError};
use crate::client::error::AuthError;
use crate::client::oauth;
use crate::secrets::AccessToken;

/// Sends `req` with an access token, which is refreshed first when it has
/// expired.
///
/// A 401 means the server no longer accepts the token. That happens to a
/// token whose expiry is not known, like one of a `UserAccountLegacy` login.
/// The token is then replaced and the request is sent once more.
pub(super) async fn handle<S, ReqBody, ResBody>(
    state: &Mutex<BearerState>,
    mut inner: S,
    req: Request<ReqBody>,
) -> Result<Response<ResBody>, AuthError<S::Error>>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>>,
    ReqBody: From<Bytes> + Clone,
    ResBody: Body,
    ResBody::Error: Into<BoxError>,
{
    let token = access_token(state, &mut inner, None).await?;
    let retry = req.clone();

    let response = send_with_token(&mut inner, req, &token).await?;
    debug!(status = %response.status(), "API response received");
    if response.status() != StatusCode::UNAUTHORIZED {
        return Ok(response);
    }

    info!("received 401, refreshing token and retrying");
    let token = access_token(state, &mut inner, Some(&token)).await?;

    let response = send_with_token(&mut inner, retry, &token).await?;
    debug!(status = %response.status(), "retry response received");
    Ok(response)
}

/// Sends `req` with `token` as its Bearer token.
async fn send_with_token<S, ReqBody, ResBody>(
    inner: &mut S,
    mut req: Request<ReqBody>,
    token: &AccessToken,
) -> Result<Response<ResBody>, AuthError<S::Error>>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>>,
{
    req.headers_mut()
        .insert(AUTHORIZATION, token.bearer().clone());

    inner.oneshot(req).await.map_err(AuthError::Inner)
}

/// An access token to send, from the cache or else from the token endpoint.
///
/// `rejected` is a token the server answered with a 401: it is not used
/// again.
async fn access_token<S, ReqBody, ResBody>(
    state: &Mutex<BearerState>,
    inner: &mut S,
    rejected: Option<&AccessToken>,
) -> Result<AccessToken, AuthError<S::Error>>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>>,
    ReqBody: From<Bytes>,
    ResBody: Body,
    ResBody::Error: Into<BoxError>,
{
    // Held across the token request on purpose. Requests that find an expired
    // token at the same time must not each refresh it: a refresh token may be
    // valid only once, and then every request but the first would fail. The
    // others wait here and find the new token in the cache.
    let mut state = state.lock().await;

    state.persist_pending();
    if let Some(rejected) = rejected {
        state.invalidate(rejected);
    }
    if let Some(token) = state.valid_cached_token(Utc::now()) {
        return Ok(token);
    }

    let endpoint = state.token_endpoint(inner, Utc::now()).await?;
    let request = state.token_request(endpoint);

    info!(endpoint = %request.endpoint, "refreshing OAuth token");
    let response = oauth::acquire_token(inner, request).await?;
    let now = Utc::now();

    state.cache(&response, now);
    state.persist(&response, now)?;

    Ok(response.access_token)
}

impl<E> From<PersistTokenError> for AuthError<E> {
    fn from(error: PersistTokenError) -> Self {
        match error {
            PersistTokenError::SecretStore(e) => AuthError::SecretStoreError(e),
            PersistTokenError::SessionStore(e) => AuthError::SessionStoreError(e),
        }
    }
}

#[cfg(test)]
mod tests;
