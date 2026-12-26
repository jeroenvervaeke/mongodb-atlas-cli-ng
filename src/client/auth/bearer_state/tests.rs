use super::*;
use crate::client::test_support::{issuer, persistence, stored_tokens, token_endpoint};
use crate::config::session::MockUserAccountSessionStore;
use crate::secrets::MockSecretStore;

/// The tokens of a login, kept in `secret_store`.
fn user_tokens(secret_store: MockSecretStore) -> UserTokens {
    UserTokens::new(
        stored_tokens().refresh_token,
        "test-client-id".parse().unwrap(),
        persistence(secret_store),
    )
}

/// A store that holds the tokens of a login with `refresh_token`.
fn store_holding(refresh_token: &'static str) -> MockSecretStore {
    let mut store = MockSecretStore::new();
    store.expect_get().returning(move |_, _| {
        let account = UserAccount::new("any".parse().unwrap(), refresh_token.parse().unwrap());
        Ok(Some(account.into()))
    });
    store
}

fn user_account_state(
    secret_store: MockSecretStore,
    session_store: MockUserAccountSessionStore,
) -> BearerState {
    BearerState::new(
        None,
        BearerKind::UserAccount {
            tokens: user_tokens(secret_store),
            issuer: issuer(),
            metadata: None,
            session_store: Box::new(session_store),
        },
    )
}

fn legacy_state(secret_store: MockSecretStore) -> BearerState {
    BearerState::new(
        None,
        BearerKind::UserAccountLegacy {
            tokens: user_tokens(secret_store),
            token_endpoint: token_endpoint(),
        },
    )
}

/// The answer to a refresh that rotates the refresh token to `refresh_token`.
fn rotated_to(refresh_token: &str) -> OAuthTokenResponse {
    OAuthTokenResponse {
        access_token: "new-access-token".parse().unwrap(),
        refresh_token: Some(refresh_token.parse().unwrap()),
        expires_in: None,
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
    let state = user_account_state(MockSecretStore::new(), MockUserAccountSessionStore::new());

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
    let state = legacy_state(MockSecretStore::new());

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

/// A retry at another time must not move the expiry: the next process would
/// take an expired access token for a valid one.
#[test]
fn tokens_that_could_not_be_stored_are_written_later_with_the_expiry_they_were_received_with() {
    let received_at: DateTime<Utc> = "2026-11-18T10:00:00Z".parse().unwrap();
    let expiry: DateTime<Utc> = "2026-11-18T11:00:00Z".parse().unwrap();
    let mut secret_store = MockSecretStore::new();
    secret_store.expect_get().returning(|_, _| Ok(None));
    secret_store.expect_set().returning(|_, _| Ok(()));
    let mut session_store = MockUserAccountSessionStore::new();
    session_store.expect_save().times(1).returning(|_, _| {
        Err(SaveUserAccountSessionError::Unavailable {
            reason: "locked".to_string(),
        })
    });
    session_store
        .expect_save()
        .withf(move |_, session| session.token_expiry == Some(expiry))
        .times(1)
        .returning(|_, _| Ok(()));
    let mut state = user_account_state(secret_store, session_store);
    let response = OAuthTokenResponse {
        access_token: "new-access-token".parse().unwrap(),
        refresh_token: None,
        expires_in: Some(std::time::Duration::from_secs(3600)),
    };

    let first_write = state.persist(&response, received_at);
    state.persist_pending();

    assert!(first_write.is_err());
}

/// Neither store expects a write.
#[test]
fn the_tokens_and_session_of_another_login_are_not_replaced() {
    let mut state = user_account_state(
        store_holding("other-login"),
        MockUserAccountSessionStore::new(),
    );
    let response = rotated_to("rotated");
    state.cache(&response, Utc::now());

    state.persist(&response, Utc::now()).unwrap();

    assert!(state.valid_cached_token(Utc::now()).is_some());
}

/// A write can store the refresh token and then fail on the access token.
#[test]
fn a_refresh_token_of_an_earlier_failed_write_is_not_another_login() {
    let mut secret_store = store_holding("first");
    let mut writes = 0;
    secret_store.expect_set().times(2).returning(move |_, _| {
        writes += 1;
        if writes == 1 {
            Err(SecretStoreError::unavailable("locked"))
        } else {
            Ok(())
        }
    });
    let mut state = legacy_state(secret_store);
    let (first, second) = (rotated_to("first"), rotated_to("second"));
    state.cache(&first, Utc::now());
    let first_write = state.persist(&first, Utc::now());

    state.cache(&second, Utc::now());
    let second_write = state.persist(&second, Utc::now());

    assert!(first_write.is_err());
    assert!(second_write.is_ok());
}

/// Another process can write back the config file it read before the refresh.
#[test]
fn a_replaced_refresh_token_that_comes_back_is_not_another_login() {
    let mut secret_store = store_holding("old-refresh-token");
    secret_store.expect_set().times(2).returning(|_, _| Ok(()));
    let mut state = legacy_state(secret_store);

    for refresh_token in ["first", "second"] {
        let response = rotated_to(refresh_token);
        state.cache(&response, Utc::now());
        state.persist(&response, Utc::now()).unwrap();
    }
}

#[test]
fn tokens_that_cannot_be_read_are_replaced() {
    let mut secret_store = MockSecretStore::new();
    secret_store.expect_get().returning(|_, _| {
        Err(SecretStoreError::InvalidKeyStoreFormat {
            reason: "not text".to_string(),
        })
    });
    secret_store.expect_set().times(1).returning(|_, _| Ok(()));
    let mut state = legacy_state(secret_store);

    state.persist(&rotated_to("rotated"), Utc::now()).unwrap();
}

/// The store may hold another login that a write would replace.
#[test]
fn nothing_is_written_when_the_stored_login_cannot_be_checked() {
    let mut secret_store = MockSecretStore::new();
    secret_store
        .expect_get()
        .returning(|_, _| Err(SecretStoreError::unavailable("locked")));
    let mut state = legacy_state(secret_store);

    let written = state.persist(&rotated_to("rotated"), Utc::now());

    assert!(matches!(written, Err(PersistTokenError::SecretStore(_))));
}

#[test]
fn tokens_are_kept_until_a_write_succeeds() {
    let mut secret_store = MockSecretStore::new();
    secret_store.expect_get().returning(|_, _| Ok(None));
    let mut writes = 0;
    secret_store.expect_set().times(3).returning(move |_, _| {
        writes += 1;
        if writes < 3 {
            Err(SecretStoreError::unavailable("locked"))
        } else {
            Ok(())
        }
    });
    let mut state = legacy_state(secret_store);

    let first_write = state.persist(&rotated_to("rotated"), Utc::now());
    state.persist_pending();
    state.persist_pending();

    assert!(first_write.is_err());
}
