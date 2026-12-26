#[cfg(not(target_os = "wasi"))]
use std::time::Duration;

use chrono::TimeDelta;
use http::Method;
use http::header::ACCEPT;
use rstest::rstest;
#[cfg(not(target_os = "wasi"))]
use tower::Layer;
#[cfg(not(target_os = "wasi"))]
use tower::limit::ConcurrencyLimit;

use super::super::{AuthenticationLayer, TokenPersistence};
use super::*;
use crate::base_url::BaseUrl;
use crate::client::auth_server::DiscoveryError;
use crate::client::oauth::{OAuthError, TokenErrorCode};
use crate::client::test_support::{
    API_URL, ISSUER, authorization, call_api, call_request, expired, fresh_metadata, issuer,
    metadata_document, persistence, post_request, store_expecting_tokens, store_failing,
    stored_tokens, token_endpoint_response,
};
use crate::config::auth_server::CachedAuthServerMetadata;
use crate::config::session::MockUserAccountSessionStore;
use crate::config::{SaveUserAccountSessionError, UserAccountSession};
use crate::secrets::{
    MockSecretStore, Secret, SecretStoreError, ServiceAccount, ServiceAccountToken, UnixTimestamp,
};
use crate::test_http::{MockHttpService, ok_response, response, unauthorized_response};

/// The token endpoints the layers below derive from [`base_url`].
const LEGACY_TOKEN_ENDPOINT: &str = "https://example.com/api/private/unauth/account/device/token";
const SERVICE_ACCOUNT_TOKEN_ENDPOINT: &str = "https://example.com/api/oauth/token";

fn base_url() -> BaseUrl {
    BaseUrl::new("https://example.com").unwrap()
}

fn legacy_layer(secret_store: MockSecretStore) -> AuthenticationLayer {
    AuthenticationLayer::user_account_legacy(
        stored_tokens(),
        &base_url(),
        "test-client-id".parse().unwrap(),
        persistence(secret_store),
    )
}

/// An empty store that accepts every `set`.
fn any_store() -> MockSecretStore {
    let mut store = MockSecretStore::new();
    store.expect_get().returning(|_, _| Ok(None));
    store.expect_set().returning(|_, _| Ok(()));
    store
}

fn service_account_layer(
    cached_token: Option<ServiceAccountToken>,
    persistence: Option<TokenPersistence>,
) -> AuthenticationLayer {
    AuthenticationLayer::service_account(
        ServiceAccount::new(
            "my-client-id".parse().unwrap(),
            "my-client-secret".parse().unwrap(),
        ),
        cached_token,
        &base_url(),
        persistence,
    )
}

/// A token of the service account of [`service_account_layer`].
fn stored_token(expires_in: TimeDelta) -> ServiceAccountToken {
    ServiceAccountToken {
        issued_to: "my-client-id".parse().unwrap(),
        token: "stored-token".parse().unwrap(),
        expires_at: Some(UnixTimestamp::from(Utc::now() + expires_in)),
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
#[case::token_of_another_client(Some(ServiceAccountToken {
    issued_to: "another-client-id".parse().unwrap(),
    ..stored_token(TimeDelta::hours(1))
}))]
#[tokio::test]
async fn without_a_usable_token_one_is_acquired_first(
    #[case] cached_token: Option<ServiceAccountToken>,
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
    assert_eq!(captured[0].uri, SERVICE_ACCOUNT_TOKEN_ENDPOINT);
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
    assert_eq!(captured[1].uri, LEGACY_TOKEN_ENDPOINT);
    assert_eq!(captured[2].method, Method::GET);
    assert_eq!(captured[2].uri, API_URL);
    assert_eq!(authorization(&captured[2]), "Bearer fresh");
}

#[tokio::test]
async fn an_error_status_other_than_401_is_returned_without_a_refresh() {
    let layer = legacy_layer(MockSecretStore::new());
    let mock_svc = MockHttpService::new(vec![response(StatusCode::FORBIDDEN, "")]);

    let status = call_api(&layer, &mock_svc).await.unwrap();

    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(mock_svc.take_captured_requests().len(), 1);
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
    let store = store_expecting_tokens("new-access-token", persisted_refresh_token);
    let layer = legacy_layer(store);
    let mock_svc = MockHttpService::new(vec![
        unauthorized_response(),
        token_endpoint_response("new-access-token", issued_refresh_token, Some(3600)),
        ok_response(),
    ]);

    assert_eq!(call_api(&layer, &mock_svc).await.unwrap(), StatusCode::OK);
}

#[tokio::test]
async fn an_acquired_service_account_token_is_persisted_with_its_client_and_expiry() {
    let mut store = MockSecretStore::new();
    // Only the token is written: `times(1)` rules out a second write that
    // would put the credentials back.
    store
        .expect_set()
        .withf(|profile, secret| {
            let Secret::ServiceAccountToken(token) = secret else {
                return false;
            };
            profile.as_str() == "default"
                && token.issued_to.as_str() == "my-client-id"
                && token.token.expose() == "service-token"
                && token.expires_at.is_some()
        })
        .times(1)
        .returning(|_, _| Ok(()));
    let layer = service_account_layer(None, Some(persistence(store)));
    let mock_svc = MockHttpService::new(vec![
        token_endpoint_response("service-token", None, Some(3600)),
        ok_response(),
    ]);

    assert_eq!(call_api(&layer, &mock_svc).await.unwrap(), StatusCode::OK);
}

#[tokio::test]
async fn a_service_account_token_that_cannot_be_stored_is_still_used() {
    let mut store = MockSecretStore::new();
    store
        .expect_set()
        .times(1)
        .returning(|_, _| Err(SecretStoreError::unavailable("read-only")));
    let layer = service_account_layer(None, Some(persistence(store)));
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

    let (first, second) = tokio::join!(call_api(&layer, &mock_svc), call_api(&layer, &mock_svc));

    assert_eq!(first.unwrap(), StatusCode::OK);
    assert_eq!(second.unwrap(), StatusCode::OK);
    let token_requests = mock_svc
        .take_captured_requests()
        .iter()
        .filter(|request| request.uri == SERVICE_ACCOUNT_TOKEN_ENDPOINT)
        .count();
    assert_eq!(token_requests, 1);
}

#[tokio::test]
async fn requests_rejected_at_the_same_time_share_one_refresh() {
    let layer = legacy_layer(any_store());
    let mock_svc = MockHttpService::new(vec![
        unauthorized_response(),
        unauthorized_response(),
        token_endpoint_response("fresh", Some("rotated"), None),
        ok_response(),
        ok_response(),
    ]);

    let (first, second) = tokio::join!(call_api(&layer, &mock_svc), call_api(&layer, &mock_svc));

    assert_eq!(first.unwrap(), StatusCode::OK);
    assert_eq!(second.unwrap(), StatusCode::OK);
    let token_requests = mock_svc
        .take_captured_requests()
        .iter()
        .filter(|request| request.uri == LEGACY_TOKEN_ENDPOINT)
        .count();
    assert_eq!(token_requests, 1);
}

/// A request that waits for the token of another one must not keep the only
/// free place at the server: the token request needs it. The clock is paused,
/// so a deadlock fails at once.
#[cfg(not(target_os = "wasi"))]
#[tokio::test(start_paused = true)]
async fn a_refresh_is_not_blocked_by_requests_that_wait_for_it() {
    let mock_svc = MockHttpService::new(vec![
        unauthorized_response(),
        unauthorized_response(),
        token_endpoint_response("fresh", Some("rotated"), None),
        ok_response(),
        ok_response(),
    ]);
    let service = legacy_layer(any_store()).layer(ConcurrencyLimit::new(mock_svc, 1));

    let requests = async {
        tokio::join!(
            service.clone().oneshot(post_request()),
            service.clone().oneshot(post_request())
        )
    };
    let (first, second) = tokio::time::timeout(Duration::from_secs(60), requests)
        .await
        .expect("no request waits forever");

    assert_eq!(first.unwrap().status(), StatusCode::OK);
    assert_eq!(second.unwrap().status(), StatusCode::OK);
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
                code: Some(TokenErrorCode::InvalidGrant),
                ..
            })
        ),
        "{error:?}"
    );
}

fn rotating_refresh() -> MockHttpService {
    MockHttpService::new(vec![
        unauthorized_response(),
        token_endpoint_response("fresh", Some("rotated"), None),
        ok_response(),
        ok_response(),
    ])
}

#[tokio::test]
async fn a_token_that_cannot_be_persisted_is_an_error_but_is_used_from_then_on() {
    let layer = legacy_layer(store_failing(usize::MAX, 2));
    let mock_svc = rotating_refresh();

    let error = call_api(&layer, &mock_svc).await.unwrap_err();
    let status = call_api(&layer, &mock_svc).await.unwrap();

    assert!(matches!(error, AuthError::SecretStoreError(_)), "{error:?}");
    assert_eq!(status, StatusCode::OK);
    let captured = mock_svc.take_captured_requests();
    assert_eq!(authorization(&captured[2]), "Bearer fresh");
}

/// The rotated refresh token must reach the store: without it the next
/// process starts with one the server no longer accepts.
#[tokio::test]
async fn a_token_that_could_not_be_persisted_is_written_by_the_next_request() {
    // One failed write, the retry of the second request, and no third one.
    let layer = legacy_layer(store_failing(1, 2));
    let mock_svc = rotating_refresh();

    let first = call_api(&layer, &mock_svc).await;
    let second = call_api(&layer, &mock_svc).await;
    let third = call_api(&layer, &mock_svc).await;

    assert!(first.is_err(), "{first:?}");
    assert_eq!(second.unwrap(), StatusCode::OK);
    assert_eq!(third.unwrap(), StatusCode::OK);
}

/// A connection that breaks during the token request is the error of the
/// transport, not a refused token.
#[tokio::test]
async fn a_token_request_that_gets_no_answer_is_an_inner_error_and_nothing_is_persisted() {
    // The store expects no call.
    let layer = legacy_layer(MockSecretStore::new());
    let mock_svc =
        MockHttpService::with_results(vec![Ok(unauthorized_response()), Err("connection reset")]);

    let error = call_api(&layer, &mock_svc).await.unwrap_err();

    assert!(
        matches!(error, AuthError::Inner("connection reset")),
        "{error:?}"
    );
}

#[tokio::test]
async fn an_api_request_that_gets_no_answer_is_an_inner_error() {
    let layer = legacy_layer(MockSecretStore::new());
    let mock_svc = MockHttpService::with_results(vec![Err("connection reset")]);

    let error = call_api(&layer, &mock_svc).await.unwrap_err();

    assert!(
        matches!(error, AuthError::Inner("connection reset")),
        "{error:?}"
    );
}

/// A session store that expects one `save` of a session accepted by `check`.
fn session_store_expecting(
    check: impl Fn(&UserAccountSession) -> bool + Send + 'static,
) -> MockUserAccountSessionStore {
    let mut store = MockUserAccountSessionStore::new();
    store
        .expect_save()
        .withf(move |profile, session| profile.as_str() == "default" && check(session))
        .times(1)
        .returning(|_, _| Ok(()));
    store
}

fn user_account_layer(
    session: UserAccountSession,
    secret_store: MockSecretStore,
    session_store: MockUserAccountSessionStore,
) -> AuthenticationLayer {
    AuthenticationLayer::user_account(
        stored_tokens(),
        session,
        issuer(),
        "test-client-id".parse().unwrap(),
        persistence(secret_store),
        Box::new(session_store),
    )
}

#[tokio::test]
async fn a_user_account_token_is_used_until_the_expiry_of_its_session() {
    let session = UserAccountSession {
        token_expiry: Some(Utc::now() + TimeDelta::hours(1)),
        ..Default::default()
    };
    let layer = user_account_layer(
        session,
        MockSecretStore::new(),
        MockUserAccountSessionStore::new(),
    );
    let mock_svc = MockHttpService::new(vec![ok_response()]);

    assert_eq!(call_api(&layer, &mock_svc).await.unwrap(), StatusCode::OK);

    let captured = mock_svc.take_captured_requests();
    assert_eq!(captured.len(), 1, "expected only the API request");
    assert_eq!(authorization(&captured[0]), "Bearer old-access-token");
}

#[tokio::test]
async fn a_user_account_is_refreshed_at_the_cached_token_endpoint() {
    let layer = user_account_layer(
        expired(UserAccountSession {
            auth_server_metadata: Some(fresh_metadata()),
            ..Default::default()
        }),
        store_expecting_tokens("new-access-token", "new-refresh-token"),
        session_store_expecting(|_| true),
    );
    let mock_svc = MockHttpService::new(vec![
        token_endpoint_response("new-access-token", Some("new-refresh-token"), Some(3600)),
        ok_response(),
    ]);

    assert_eq!(call_api(&layer, &mock_svc).await.unwrap(), StatusCode::OK);

    let captured = mock_svc.take_captured_requests();
    assert_eq!(captured.len(), 2, "expected token refresh + API request");
    assert_eq!(captured[0].method, Method::POST);
    assert_eq!(captured[0].uri, "https://authorize.example.com/token");
    assert_eq!(authorization(&captured[1]), "Bearer new-access-token");
}

#[tokio::test]
async fn a_user_account_refresh_saves_the_session_of_the_new_token() {
    let metadata = fresh_metadata();
    let before = Utc::now();
    let expected_metadata = metadata.clone();
    let session_store = session_store_expecting(move |session| {
        session.auth_server_issuer == Some(issuer())
            && session.auth_server_metadata.as_ref() == Some(&expected_metadata)
            && session
                .token_expiry
                .is_some_and(|expiry| expiry >= before + TimeDelta::hours(1))
    });
    let layer = user_account_layer(
        expired(UserAccountSession {
            auth_server_metadata: Some(metadata),
            ..Default::default()
        }),
        store_expecting_tokens("new-access-token", "old-refresh-token"),
        session_store,
    );
    let mock_svc = MockHttpService::new(vec![
        token_endpoint_response("new-access-token", None, Some(3600)),
        ok_response(),
    ]);

    assert_eq!(call_api(&layer, &mock_svc).await.unwrap(), StatusCode::OK);
}

fn metadata_of_another_issuer() -> CachedAuthServerMetadata {
    let document = metadata_document("https://other.example.com");
    CachedAuthServerMetadata {
        metadata: serde_json::from_value(document).unwrap(),
        ..fresh_metadata()
    }
}

fn stale_metadata() -> CachedAuthServerMetadata {
    CachedAuthServerMetadata {
        cache_expiry: Utc::now() - TimeDelta::seconds(1),
        ..fresh_metadata()
    }
}

#[rstest]
#[case::no_metadata(None)]
#[case::stale_metadata(Some(stale_metadata()))]
#[case::metadata_of_another_issuer(Some(metadata_of_another_issuer()))]
#[tokio::test]
async fn a_user_account_without_fresh_metadata_discovers_its_auth_server_first(
    #[case] cached: Option<CachedAuthServerMetadata>,
) {
    let session_store = session_store_expecting(|session| {
        session
            .auth_server_metadata
            .as_ref()
            .is_some_and(|metadata| metadata.cache_expiry > Utc::now())
    });
    let layer = user_account_layer(
        expired(UserAccountSession {
            auth_server_metadata: cached,
            ..Default::default()
        }),
        store_expecting_tokens("new-access-token", "old-refresh-token"),
        session_store,
    );
    let mock_svc = MockHttpService::new(vec![
        response(StatusCode::OK, metadata_document(ISSUER).to_string()),
        token_endpoint_response("new-access-token", None, Some(3600)),
        ok_response(),
    ]);

    assert_eq!(call_api(&layer, &mock_svc).await.unwrap(), StatusCode::OK);

    let captured = mock_svc.take_captured_requests();
    assert_eq!(captured.len(), 3, "expected discovery + refresh + API");
    assert_eq!(captured[0].method, Method::GET);
    assert_eq!(
        captured[0].uri,
        "https://authorize.example.com/.well-known/oauth-authorization-server"
    );
    assert_eq!(captured[1].uri, "https://authorize.example.com/token");
}

#[tokio::test]
async fn a_failed_discovery_is_an_error_and_nothing_is_persisted() {
    // Neither store expects a call.
    let layer = user_account_layer(
        expired(UserAccountSession {
            auth_server_metadata: None,
            ..Default::default()
        }),
        MockSecretStore::new(),
        MockUserAccountSessionStore::new(),
    );
    let mock_svc = MockHttpService::new(vec![response(StatusCode::NOT_FOUND, "")]);

    let error = call_api(&layer, &mock_svc).await.unwrap_err();

    assert!(
        matches!(
            error,
            AuthError::AuthServerDiscovery(DiscoveryError::Status(StatusCode::NOT_FOUND))
        ),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_discovery_that_gets_no_answer_is_an_inner_error_and_nothing_is_persisted() {
    // Neither store expects a call.
    let layer = user_account_layer(
        expired(UserAccountSession {
            auth_server_metadata: None,
            ..Default::default()
        }),
        MockSecretStore::new(),
        MockUserAccountSessionStore::new(),
    );
    let mock_svc = MockHttpService::with_results(vec![Err("connection reset")]);

    let error = call_api(&layer, &mock_svc).await.unwrap_err();

    assert!(
        matches!(error, AuthError::Inner("connection reset")),
        "{error:?}"
    );
}

#[tokio::test]
async fn the_session_is_not_saved_when_the_tokens_of_a_user_account_cannot_be() {
    // The session store expects no call.
    let layer = user_account_layer(
        expired(UserAccountSession {
            auth_server_metadata: Some(fresh_metadata()),
            ..Default::default()
        }),
        store_failing(1, 1),
        MockUserAccountSessionStore::new(),
    );
    let mock_svc = MockHttpService::new(vec![token_endpoint_response(
        "new-access-token",
        None,
        Some(3600),
    )]);

    let error = call_api(&layer, &mock_svc).await.unwrap_err();

    assert!(matches!(error, AuthError::SecretStoreError(_)), "{error:?}");
}

#[tokio::test]
async fn a_session_that_cannot_be_saved_is_an_error_but_the_token_is_used_from_then_on() {
    let mut session_store = MockUserAccountSessionStore::new();
    // The request that refreshed, and the retry of the next request.
    session_store.expect_save().times(2).returning(|_, _| {
        Err(SaveUserAccountSessionError::Unavailable {
            reason: "read-only".to_string(),
        })
    });
    let layer = user_account_layer(
        expired(UserAccountSession {
            auth_server_metadata: Some(fresh_metadata()),
            ..Default::default()
        }),
        any_store(),
        session_store,
    );
    let mock_svc = MockHttpService::new(vec![
        token_endpoint_response("new-access-token", None, Some(3600)),
        ok_response(),
    ]);

    let first = call_api(&layer, &mock_svc).await;
    let second = call_api(&layer, &mock_svc).await;

    assert!(
        matches!(first, Err(AuthError::SessionStoreError(_))),
        "{first:?}"
    );
    assert_eq!(second.unwrap(), StatusCode::OK);
    let captured = mock_svc.take_captured_requests();
    assert_eq!(captured.len(), 2, "expected token refresh + API request");
    assert_eq!(authorization(&captured[1]), "Bearer new-access-token");
}

#[tokio::test]
async fn a_rejected_token_sends_the_request_once_more_with_its_headers_and_body() {
    let layer = legacy_layer(any_store());
    let mock_svc = MockHttpService::new(vec![
        unauthorized_response(),
        token_endpoint_response("fresh", None, None),
        ok_response(),
    ]);

    let status = call_request(&layer, &mock_svc, post_request())
        .await
        .unwrap();

    assert_eq!(status, StatusCode::OK);
    let captured = mock_svc.take_captured_requests();
    assert_eq!(captured[2].method, Method::POST);
    assert_eq!(captured[2].headers[ACCEPT], captured[0].headers[ACCEPT]);
    assert_eq!(captured[2].body, captured[0].body);
    assert!(!captured[2].body.is_empty());
}
