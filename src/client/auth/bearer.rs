//! The Bearer flow of the three OAuth2 auth types.

use std::fmt;

use bytes::Bytes;
use chrono::Utc;
use http::header::AUTHORIZATION;
use http::{HeaderValue, Request, Response, StatusCode};
use http_body::Body;
use tokio::sync::Mutex;
use tower::Service;
use tracing::{debug, info};

use super::bearer_state::BearerState;
use super::service::send;
use crate::client::error::AuthError;
use crate::client::oauth::{self, OAuthError};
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
    ResBody::Error: fmt::Debug,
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
    let mut bearer = HeaderValue::from_str(&format!("Bearer {}", token.expose()))
        .map_err(OAuthError::InvalidAccessToken)?;
    bearer.set_sensitive(true);
    req.headers_mut().insert(AUTHORIZATION, bearer);

    send(inner, req).await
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
    ResBody::Error: fmt::Debug,
{
    // Held across the token request on purpose. Requests that find an expired
    // token at the same time must not each refresh it: a refresh token is
    // only valid once, so every request but the first would fail. The others
    // wait here and find the new token in the cache.
    let mut state = state.lock().await;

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

#[cfg(test)]
mod tests {
    use chrono::TimeDelta;
    use http::Method;
    use rstest::rstest;

    use super::super::test_support::{
        API_URL, MockHttpService, TOKEN_ENDPOINT, authorization, call_api, ok_response, response,
        stored_tokens, token_endpoint, token_endpoint_response, unauthorized_response,
    };
    use super::super::{AuthenticationLayer, TokenPersistence};
    use super::*;
    use crate::secrets::{
        CachedAccessToken, MockSecretStore, ProfileName, Secret, SecretStoreError, ServiceAccount,
        UnixTimestamp, UserAccount,
    };

    fn legacy_layer(secret_store: MockSecretStore) -> AuthenticationLayer {
        AuthenticationLayer::user_account_legacy(
            stored_tokens(),
            token_endpoint(),
            "test-client-id".to_string(),
            Box::new(secret_store),
            ProfileName::default(),
        )
    }

    /// A store that accepts every `set`.
    fn any_store() -> MockSecretStore {
        let mut store = MockSecretStore::new();
        store.expect_set().returning(|_, _| Ok(()));
        store
    }

    fn service_account_layer(
        cached_token: Option<CachedAccessToken>,
        persistence: Option<TokenPersistence>,
    ) -> AuthenticationLayer {
        AuthenticationLayer::service_account(
            ServiceAccount {
                client_id: "my-client-id".parse().unwrap(),
                client_secret: "my-client-secret".parse().unwrap(),
                cached_token,
            },
            token_endpoint(),
            persistence,
        )
    }

    fn stored_token(expires_in: TimeDelta) -> CachedAccessToken {
        CachedAccessToken {
            token: "stored-token".parse().unwrap(),
            expires_at: Some(UnixTimestamp::try_from(Utc::now() + expires_in).unwrap()),
        }
    }

    #[tokio::test]
    async fn a_cached_token_is_sent_without_a_token_request() {
        let layer = service_account_layer(Some(stored_token(TimeDelta::hours(1))), None);
        let mock_svc = MockHttpService::new(vec![ok_response()]);

        assert_eq!(call_api(&layer, &mock_svc).await.unwrap(), StatusCode::OK);

        let captured = mock_svc.take_captured_requests();
        assert_eq!(captured.len(), 1, "expected only the API request");
        assert_eq!(authorization(&captured[0]), "Bearer stored-token");
    }

    #[rstest]
    #[case::no_token(None)]
    #[case::expired_token(Some(stored_token(TimeDelta::hours(-1))))]
    #[tokio::test]
    async fn without_a_usable_token_one_is_acquired_first(
        #[case] cached_token: Option<CachedAccessToken>,
    ) {
        let layer = service_account_layer(cached_token, None);
        let mock_svc = MockHttpService::new(vec![
            token_endpoint_response("service-token", None, Some(3600)),
            ok_response(),
        ]);

        assert_eq!(call_api(&layer, &mock_svc).await.unwrap(), StatusCode::OK);

        let captured = mock_svc.take_captured_requests();
        assert_eq!(captured.len(), 2, "expected token request + API request");
        assert_eq!(captured[0].method, Method::POST);
        assert_eq!(captured[0].uri, TOKEN_ENDPOINT);
        assert_eq!(authorization(&captured[1]), "Bearer service-token");
    }

    #[tokio::test]
    async fn a_rejected_token_is_refreshed_and_the_request_is_sent_once_more() {
        let layer = legacy_layer(any_store());
        let mock_svc = MockHttpService::new(vec![
            unauthorized_response(),
            token_endpoint_response("fresh", None, None),
            ok_response(),
        ]);

        assert_eq!(call_api(&layer, &mock_svc).await.unwrap(), StatusCode::OK);

        let captured = mock_svc.take_captured_requests();
        assert_eq!(captured.len(), 3, "expected API + token request + API");
        assert_eq!(authorization(&captured[0]), "Bearer old-access-token");
        assert_eq!(captured[1].uri, TOKEN_ENDPOINT);
        assert_eq!(captured[2].method, Method::GET);
        assert_eq!(captured[2].uri, API_URL);
        assert_eq!(authorization(&captured[2]), "Bearer fresh");
    }

    #[tokio::test]
    async fn a_second_401_is_returned_to_the_caller() {
        let layer = legacy_layer(any_store());
        let mock_svc = MockHttpService::new(vec![
            unauthorized_response(),
            token_endpoint_response("fresh", None, None),
            unauthorized_response(),
        ]);

        let status = call_api(&layer, &mock_svc).await.unwrap();

        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(mock_svc.take_captured_requests().len(), 3);
    }

    #[rstest]
    #[case::rotated(Some("new-refresh-token"), "new-refresh-token")]
    #[case::not_rotated(None, "old-refresh-token")]
    #[tokio::test]
    async fn refreshed_user_tokens_are_persisted(
        #[case] issued_refresh_token: Option<&str>,
        #[case] persisted_refresh_token: &'static str,
    ) {
        let mut store = MockSecretStore::new();
        store
            .expect_set()
            .withf(move |profile, secret| {
                profile == "default"
                    && *secret
                        == Secret::UserAccount(UserAccount::new(
                            "new-access-token".parse().unwrap(),
                            persisted_refresh_token.parse().unwrap(),
                        ))
            })
            .times(1)
            .returning(|_, _| Ok(()));
        let layer = legacy_layer(store);
        let mock_svc = MockHttpService::new(vec![
            unauthorized_response(),
            token_endpoint_response("new-access-token", issued_refresh_token, Some(3600)),
            ok_response(),
        ]);

        assert_eq!(call_api(&layer, &mock_svc).await.unwrap(), StatusCode::OK);
    }

    #[tokio::test]
    async fn an_acquired_service_account_token_is_persisted_with_its_expiry() {
        let mut store = MockSecretStore::new();
        store
            .expect_set()
            .withf(|profile, secret| {
                let Secret::ServiceAccount(account) = secret else {
                    return false;
                };
                profile == "default"
                    && account.client_id.as_str() == "my-client-id"
                    && account.cached_token.as_ref().is_some_and(|token| {
                        token.token.expose() == "service-token" && token.expires_at.is_some()
                    })
            })
            .times(1)
            .returning(|_, _| Ok(()));
        let persistence = TokenPersistence {
            secret_store: Box::new(store),
            profile_name: ProfileName::default(),
        };
        let layer = service_account_layer(None, Some(persistence));
        let mock_svc = MockHttpService::new(vec![
            token_endpoint_response("service-token", None, Some(3600)),
            ok_response(),
        ]);

        assert_eq!(call_api(&layer, &mock_svc).await.unwrap(), StatusCode::OK);
    }

    #[tokio::test]
    async fn requests_that_need_a_token_at_the_same_time_share_one_token_request() {
        let layer = service_account_layer(None, None);
        let mock_svc = MockHttpService::new(vec![
            token_endpoint_response("service-token", None, Some(3600)),
            ok_response(),
            ok_response(),
        ]);

        let (first, second) =
            tokio::join!(call_api(&layer, &mock_svc), call_api(&layer, &mock_svc));

        assert_eq!(first.unwrap(), StatusCode::OK);
        assert_eq!(second.unwrap(), StatusCode::OK);
        let token_requests = mock_svc
            .take_captured_requests()
            .iter()
            .filter(|request| request.uri == TOKEN_ENDPOINT)
            .count();
        assert_eq!(token_requests, 1);
    }

    #[tokio::test]
    async fn a_refused_token_request_is_an_error_and_nothing_is_persisted() {
        // The store expects no call.
        let layer = legacy_layer(MockSecretStore::new());
        let mock_svc = MockHttpService::new(vec![
            unauthorized_response(),
            response(StatusCode::BAD_REQUEST, r#"{"error":"invalid_grant"}"#),
        ]);

        let error = call_api(&layer, &mock_svc).await.unwrap_err();

        assert!(
            matches!(
                error,
                AuthError::TokenAcquisitionFailed(OAuthError::TokenEndpointError {
                    status: 400,
                    ..
                })
            ),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn a_token_that_cannot_be_persisted_is_an_error_but_is_used_from_then_on() {
        let mut store = MockSecretStore::new();
        store.expect_set().times(1).returning(|_, _| {
            Err(SecretStoreError::KeyStoreUnavailable {
                reason: "locked".to_string(),
            })
        });
        let layer = legacy_layer(store);
        let mock_svc = MockHttpService::new(vec![
            unauthorized_response(),
            token_endpoint_response("fresh", Some("rotated"), None),
            ok_response(),
        ]);

        let error = call_api(&layer, &mock_svc).await.unwrap_err();
        let status = call_api(&layer, &mock_svc).await.unwrap();

        assert!(matches!(error, AuthError::SecretStoreError(_)), "{error:?}");
        assert_eq!(status, StatusCode::OK);
        let captured = mock_svc.take_captured_requests();
        assert_eq!(authorization(&captured[2]), "Bearer fresh");
    }
}
