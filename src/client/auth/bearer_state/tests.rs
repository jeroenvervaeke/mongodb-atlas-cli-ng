use super::*;
use crate::client::test_support::{issuer, stored_tokens, token_endpoint};
use crate::config::session::MockUserAccountSessionStore;
use crate::secrets::MockSecretStore;

fn user_tokens() -> UserTokens {
    UserTokens {
        refresh_token: stored_tokens().refresh_token,
        client_id: "test-client-id".parse().unwrap(),
        persistence: TokenPersistence {
            secret_store: Box::new(MockSecretStore::new()),
            profile_name: ProfileName::default(),
        },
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
    let mut state = BearerState::new(
        None,
        BearerKind::UserAccount {
            tokens: UserTokens {
                persistence: TokenPersistence {
                    secret_store: Box::new(secret_store),
                    profile_name: ProfileName::default(),
                },
                ..user_tokens()
            },
            issuer: issuer(),
            metadata: None,
            session_store: Box::new(session_store),
        },
    );
    let response = OAuthTokenResponse {
        access_token: "new-access-token".parse().unwrap(),
        refresh_token: None,
        expires_in: Some(std::time::Duration::from_secs(3600)),
    };

    let first_write = state.persist(&response, received_at);
    state.persist_pending();

    assert!(first_write.is_err());
}
