use chrono::TimeDelta;
use http::{Method, StatusCode};

use super::*;
use crate::client::auth::AuthenticationLayer;
use crate::client::auth_server::DiscoveryError;
use crate::client::test_support::{
    ISSUER, MockHttpService, authorization, call_api, issuer, metadata_document, ok_response,
    response, store_expecting_tokens, stored_tokens, token_endpoint, token_endpoint_response,
};
use crate::config::session::MockUserAccountSessionStore;
use crate::secrets::MockSecretStore;

fn user_tokens() -> UserTokens {
    UserTokens {
        refresh_token: stored_tokens().refresh_token,
        client_id: "test-client-id".parse().unwrap(),
        secret_store: Box::new(MockSecretStore::new()),
        profile_name: ProfileName::default(),
    }
}

fn service_account_state(
    client_id: &str,
    client_secret: &str,
    cached_token: Option<&str>,
) -> BearerState {
    BearerState::new(
        cached_token.map(|token| CachedToken::new(token.parse().unwrap())),
        BearerKind::ServiceAccount {
            client_id: client_id.parse().unwrap(),
            client_secret: client_secret.parse().unwrap(),
            token_endpoint: token_endpoint(),
            persistence: None,
        },
    )
}

#[test]
fn a_user_account_token_request_is_a_public_client_refresh() {
    let state = BearerState::new(
        None,
        BearerKind::UserAccount {
            tokens: user_tokens(),
            issuer: issuer(),
            metadata: None,
            session_store: Box::new(MockUserAccountSessionStore::new()),
        },
    );

    let request = state.token_request(token_endpoint());

    assert_eq!(request.endpoint, token_endpoint());
    assert_eq!(
        request.form,
        "grant_type=refresh_token&refresh_token=old-refresh-token&client_id=test-client-id"
    );
    assert_eq!(request.authorization, None);
}

#[test]
fn a_user_account_legacy_token_request_also_asks_for_the_device_flow_scopes() {
    let state = BearerState::new(
        None,
        BearerKind::UserAccountLegacy {
            tokens: user_tokens(),
            token_endpoint: token_endpoint(),
        },
    );

    let request = state.token_request(token_endpoint());

    assert_eq!(
        request.form,
        "grant_type=refresh_token&refresh_token=old-refresh-token&client_id=test-client-id\
         &scope=openid+profile+offline_access"
    );
    assert_eq!(request.authorization, None);
}

#[test]
fn a_service_account_token_request_has_the_client_credentials_in_a_basic_header() {
    let state = service_account_state("my-client-id", "my-client-secret", None);

    let request = state.token_request(token_endpoint());

    assert_eq!(request.form, "grant_type=client_credentials");
    // base64 of `my-client-id:my-client-secret`.
    assert_eq!(
        request.authorization.unwrap(),
        "Basic bXktY2xpZW50LWlkOm15LWNsaWVudC1zZWNyZXQ="
    );
}

#[test]
fn the_basic_credentials_are_form_urlencoded_before_they_are_joined() {
    let state = service_account_state("a:b", "c%d+e f", None);

    let request = state.token_request(token_endpoint());

    // base64 of `a%3Ab:c%25d%2Be+f`.
    assert_eq!(
        request.authorization.unwrap(),
        "Basic YSUzQWI6YyUyNWQlMkJlK2Y="
    );
}

#[rstest::rstest]
#[case::the_cached_token("cached", None)]
#[case::an_older_token("older", Some("cached"))]
fn only_the_rejected_token_is_invalidated(
    #[case] rejected: &str,
    #[case] still_cached: Option<&str>,
) {
    let mut state = service_account_state("id", "secret", Some("cached"));

    state.invalidate(&rejected.parse().unwrap());

    assert_eq!(
        state.valid_cached_token(Utc::now()),
        still_cached.map(|token| token.parse().unwrap())
    );
}

fn fresh_metadata() -> CachedAuthServerMetadata {
    CachedAuthServerMetadata {
        metadata: serde_json::from_value(metadata_document(ISSUER)).unwrap(),
        cache_expiry: Utc::now() + TimeDelta::days(1),
    }
}

/// The session of a login whose access token expired an hour ago.
fn expired_session(metadata: Option<CachedAuthServerMetadata>) -> UserAccountSession {
    UserAccountSession {
        token_expiry: Some(Utc::now() - TimeDelta::hours(1)),
        auth_server_issuer: None,
        auth_server_metadata: metadata,
    }
}

/// A session store that expects one `save` of a session accepted by `check`.
fn session_store_expecting(
    check: impl Fn(&UserAccountSession) -> bool + Send + 'static,
) -> MockUserAccountSessionStore {
    let mut store = MockUserAccountSessionStore::new();
    store
        .expect_save()
        .withf(move |session| check(session))
        .times(1)
        .returning(|_| Ok(()));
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
        Box::new(secret_store),
        Box::new(session_store),
        ProfileName::default(),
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
        expired_session(Some(fresh_metadata())),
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
        expired_session(Some(metadata)),
        store_expecting_tokens("new-access-token", "old-refresh-token"),
        session_store,
    );
    let mock_svc = MockHttpService::new(vec![
        token_endpoint_response("new-access-token", None, Some(3600)),
        ok_response(),
    ]);

    assert_eq!(call_api(&layer, &mock_svc).await.unwrap(), StatusCode::OK);
}

#[tokio::test]
async fn a_user_account_without_fresh_metadata_discovers_its_auth_server_first() {
    let stale_metadata = CachedAuthServerMetadata {
        cache_expiry: Utc::now() - TimeDelta::seconds(1),
        ..fresh_metadata()
    };

    for cached in [None, Some(stale_metadata)] {
        let session_store = session_store_expecting(|session| {
            session
                .auth_server_metadata
                .as_ref()
                .is_some_and(|metadata| metadata.cache_expiry > Utc::now())
        });
        let layer = user_account_layer(
            expired_session(cached),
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
}

#[tokio::test]
async fn a_failed_discovery_is_an_error_and_nothing_is_persisted() {
    // Neither store expects a call.
    let layer = user_account_layer(
        expired_session(None),
        MockSecretStore::new(),
        MockUserAccountSessionStore::new(),
    );
    let mock_svc = MockHttpService::new(vec![response(StatusCode::NOT_FOUND, "")]);

    let error = call_api(&layer, &mock_svc).await.unwrap_err();

    assert!(
        matches!(
            error,
            AuthError::AuthServerDiscovery(DiscoveryError::Status(404))
        ),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_session_that_cannot_be_saved_is_an_error_but_the_token_is_used_from_then_on() {
    let mut session_store = MockUserAccountSessionStore::new();
    session_store.expect_save().times(1).returning(|_| {
        Err(SaveUserAccountSessionError::Unavailable {
            reason: "read-only".to_string(),
        })
    });
    let layer = user_account_layer(
        expired_session(Some(fresh_metadata())),
        store_expecting_tokens("new-access-token", "old-refresh-token"),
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
