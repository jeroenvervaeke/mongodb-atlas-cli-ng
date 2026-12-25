//! What the Bearer flow knows about each OAuth2 auth type: its credentials,
//! its cached token, how it asks for a new token and where it keeps it.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use http::{HeaderValue, Request, Response};
use http_body::Body;
use tower::Service;
use tracing::info;
use url::Url;
use url::form_urlencoded::Serializer;

use crate::client::auth_server;
use crate::client::cached_token::CachedToken;
use crate::client::error::AuthError;
use crate::client::oauth::{OAuthTokenResponse, TokenRequest};
use crate::config::auth_server::CachedAuthServerMetadata;
use crate::config::{SaveUserAccountSessionError, UserAccountSession, UserAccountSessionStore};
use crate::https_url::HttpsUrl;
use crate::secrets::{
    AccessToken, ClientId, ClientSecret, ProfileName, RefreshToken, SecretStore, SecretStoreError,
    ServiceAccount, UserAccount,
};

/// Where a service account keeps the token it acquired, so the next process
/// can use it instead of asking for a new one.
pub struct TokenPersistence {
    /// The store the token is written to.
    pub secret_store: Box<dyn SecretStore>,
    /// The profile the token belongs to.
    pub profile_name: ProfileName,
}

/// The state of one of the three OAuth2 auth types.
pub(super) enum BearerState {
    /// Tokens of the dedicated Authorization Server. They are refreshed at
    /// the token endpoint in the metadata of that server, which is discovered
    /// when it is missing or stale.
    UserAccount {
        tokens: UserTokens,
        /// The Authorization Server that issued the tokens.
        issuer: HttpsUrl,
        /// The cached discovery document of `issuer`.
        metadata: Option<Box<CachedAuthServerMetadata>>,
        /// Keeps what the profile records about refreshed tokens.
        session_store: Box<dyn UserAccountSessionStore>,
    },

    /// Tokens of the device flow, refreshed at its token endpoint.
    UserAccountLegacy {
        tokens: UserTokens,
        token_endpoint: Url,
    },

    /// A token acquired with the client credentials grant.
    ServiceAccount {
        cached_token: Option<CachedToken>,
        client_id: ClientId,
        client_secret: ClientSecret,
        token_endpoint: Url,
        persistence: Option<TokenPersistence>,
    },
}

/// The tokens of a user account login and what is needed to refresh them.
pub(super) struct UserTokens {
    pub(super) cached_token: Option<CachedToken>,
    pub(super) refresh_token: RefreshToken,
    /// The OAuth2 client the tokens were issued to. Not a secret.
    pub(super) client_id: String,
    /// Keeps refreshed tokens for the next CLI invocation.
    pub(super) secret_store: Box<dyn SecretStore>,
    pub(super) profile_name: ProfileName,
}

/// A refreshed token could not be kept for the next CLI invocation.
#[derive(Debug, thiserror::Error)]
pub(super) enum PersistTokenError {
    #[error(transparent)]
    SecretStore(#[from] SecretStoreError),
    #[error(transparent)]
    SessionStore(#[from] SaveUserAccountSessionError),
}

impl<E> From<PersistTokenError> for AuthError<E> {
    fn from(error: PersistTokenError) -> Self {
        match error {
            PersistTokenError::SecretStore(e) => AuthError::SecretStoreError(e),
            PersistTokenError::SessionStore(e) => AuthError::SessionStoreError(e),
        }
    }
}

impl UserTokens {
    /// Takes over the tokens of `response`. The server may rotate the refresh
    /// token: the old one is then no longer valid.
    fn cache(&mut self, response: &OAuthTokenResponse, now: DateTime<Utc>) {
        self.cached_token = Some(CachedToken::from_response(response, now));
        if let Some(refresh_token) = &response.refresh_token {
            self.refresh_token = refresh_token.clone();
        }
    }

    fn persist(&mut self, access_token: &AccessToken) -> Result<(), SecretStoreError> {
        self.secret_store.set(
            &self.profile_name,
            UserAccount::new(access_token.clone(), self.refresh_token.clone()).into(),
        )
    }

    fn refresh_form(&self) -> Serializer<'static, String> {
        let mut form = Serializer::new(String::new());
        form.append_pair("grant_type", "refresh_token")
            .append_pair("refresh_token", self.refresh_token.expose())
            .append_pair("client_id", &self.client_id);
        form
    }
}

impl BearerState {
    fn cached_token_mut(&mut self) -> &mut Option<CachedToken> {
        match self {
            BearerState::UserAccount { tokens, .. }
            | BearerState::UserAccountLegacy { tokens, .. } => &mut tokens.cached_token,
            BearerState::ServiceAccount { cached_token, .. } => cached_token,
        }
    }

    fn cached_token(&self) -> Option<&CachedToken> {
        match self {
            BearerState::UserAccount { tokens, .. }
            | BearerState::UserAccountLegacy { tokens, .. } => tokens.cached_token.as_ref(),
            BearerState::ServiceAccount { cached_token, .. } => cached_token.as_ref(),
        }
    }

    /// The cached access token, if it can be used for a request sent at `now`.
    pub(super) fn valid_cached_token(&self, now: DateTime<Utc>) -> Option<AccessToken> {
        self.cached_token()
            .filter(|token| !token.is_expired(now))
            .map(|token| token.access_token.clone())
    }

    /// Forgets the cached token if it is `rejected`, the token the server
    /// answered with a 401. Another request may have replaced it since: that
    /// newer token is kept.
    pub(super) fn invalidate(&mut self, rejected: &AccessToken) {
        if self
            .cached_token()
            .is_some_and(|token| token.access_token == *rejected)
        {
            *self.cached_token_mut() = None;
        }
    }

    /// The endpoint that issues a new token.
    ///
    /// A user account gets it from the metadata of its Authorization Server,
    /// which is discovered through `inner` first when it is missing or stale.
    pub(super) async fn token_endpoint<S, ReqBody, ResBody>(
        &mut self,
        inner: &mut S,
        now: DateTime<Utc>,
    ) -> Result<Url, AuthError<S::Error>>
    where
        S: Service<Request<ReqBody>, Response = Response<ResBody>>,
        ReqBody: From<Bytes>,
        ResBody: Body,
        ResBody::Error: fmt::Debug,
    {
        match self {
            BearerState::UserAccount {
                issuer, metadata, ..
            } => {
                let fresh = metadata
                    .take()
                    .filter(|metadata| metadata.is_fresh_for(issuer, now));
                let fresh = match fresh {
                    Some(fresh) => fresh,
                    None => {
                        info!(issuer = %issuer, "discovering authorization server");
                        Box::new(auth_server::discover(inner, issuer).await?)
                    }
                };
                let token_endpoint = fresh.metadata.token_endpoint.as_url().clone();
                *metadata = Some(fresh);
                Ok(token_endpoint)
            }
            BearerState::UserAccountLegacy { token_endpoint, .. }
            | BearerState::ServiceAccount { token_endpoint, .. } => Ok(token_endpoint.clone()),
        }
    }

    /// The request that asks `endpoint` for a new token.
    pub(super) fn token_request(&self, endpoint: Url) -> TokenRequest {
        let (form, authorization) = match self {
            BearerState::UserAccount { tokens, .. } => (tokens.refresh_form().finish(), None),
            BearerState::UserAccountLegacy { tokens, .. } => (
                tokens
                    .refresh_form()
                    .append_pair("scope", "openid profile offline_access")
                    .finish(),
                None,
            ),
            // The Atlas token endpoint wants the client credentials in a
            // Basic header, not in the form.
            BearerState::ServiceAccount {
                client_id,
                client_secret,
                ..
            } => (
                Serializer::new(String::new())
                    .append_pair("grant_type", "client_credentials")
                    .finish(),
                Some(basic_authorization(client_id, client_secret)),
            ),
        };

        TokenRequest {
            endpoint,
            form,
            authorization,
        }
    }

    /// Takes over the token of a `response` that was received at `now`.
    ///
    /// This is separate from [`persist`](Self::persist) and comes first: the
    /// server has already replaced the tokens, so they are the ones to use
    /// even when they cannot be written to a store.
    pub(super) fn cache(&mut self, response: &OAuthTokenResponse, now: DateTime<Utc>) {
        match self {
            BearerState::UserAccount { tokens, .. }
            | BearerState::UserAccountLegacy { tokens, .. } => tokens.cache(response, now),
            BearerState::ServiceAccount { cached_token, .. } => {
                *cached_token = Some(CachedToken::from_response(response, now));
            }
        }
    }

    /// Writes the cached tokens of a `response` that was received at `now`
    /// to the stores, for the next CLI invocation.
    pub(super) fn persist(
        &mut self,
        response: &OAuthTokenResponse,
        now: DateTime<Utc>,
    ) -> Result<(), PersistTokenError> {
        match self {
            BearerState::UserAccount {
                tokens,
                issuer,
                metadata,
                session_store,
            } => {
                tokens.persist(&response.access_token)?;
                // The expiry is how the next CLI invocation, and the Go Atlas
                // CLI, know whether the access token is still usable.
                session_store.save(&UserAccountSession {
                    token_expiry: response.expiry(now),
                    auth_server_issuer: Some(issuer.clone()),
                    auth_server_metadata: metadata.as_deref().cloned(),
                })?;
            }
            BearerState::UserAccountLegacy { tokens, .. } => {
                tokens.persist(&response.access_token)?;
            }
            BearerState::ServiceAccount {
                cached_token,
                client_id,
                client_secret,
                persistence: Some(persistence),
                ..
            } => {
                persistence.secret_store.set(
                    &persistence.profile_name,
                    ServiceAccount {
                        client_id: client_id.clone(),
                        client_secret: client_secret.clone(),
                        cached_token: cached_token.as_ref().and_then(CachedToken::to_stored),
                    }
                    .into(),
                )?;
            }
            BearerState::ServiceAccount {
                persistence: None, ..
            } => {}
        }
        Ok(())
    }
}

fn basic_authorization(client_id: &ClientId, client_secret: &ClientSecret) -> HeaderValue {
    let credentials = STANDARD.encode(format!("{client_id}:{}", client_secret.expose()));
    let mut header = HeaderValue::from_str(&format!("Basic {credentials}"))
        .expect("base64 only has characters that are valid in a header");
    header.set_sensitive(true);
    header
}

#[cfg(test)]
mod tests {
    use chrono::TimeDelta;
    use http::{Method, StatusCode};

    use super::super::AuthenticationLayer;
    use super::super::test_support::{
        MockHttpService, authorization, call_api, ok_response, response, stored_tokens,
        token_endpoint, token_endpoint_response,
    };
    use super::*;
    use crate::client::auth_server::DiscoveryError;
    use crate::config::session::MockUserAccountSessionStore;
    use crate::secrets::{MockSecretStore, Secret};

    const ISSUER: &str = "https://authorize.example.com";

    fn issuer() -> HttpsUrl {
        HttpsUrl::new(ISSUER).unwrap()
    }

    fn user_tokens() -> UserTokens {
        let account = stored_tokens();
        UserTokens {
            cached_token: Some(CachedToken::new(account.access_token)),
            refresh_token: account.refresh_token,
            client_id: "test-client-id".to_string(),
            secret_store: Box::new(MockSecretStore::new()),
            profile_name: ProfileName::default(),
        }
    }

    #[test]
    fn a_user_account_token_request_is_a_public_client_refresh() {
        let state = BearerState::UserAccount {
            tokens: user_tokens(),
            issuer: issuer(),
            metadata: None,
            session_store: Box::new(MockUserAccountSessionStore::new()),
        };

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
        let state = BearerState::UserAccountLegacy {
            tokens: user_tokens(),
            token_endpoint: token_endpoint(),
        };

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
        let state = BearerState::ServiceAccount {
            cached_token: None,
            client_id: "my-client-id".parse().unwrap(),
            client_secret: "my-client-secret".parse().unwrap(),
            token_endpoint: token_endpoint(),
            persistence: None,
        };

        let request = state.token_request(token_endpoint());

        assert_eq!(request.form, "grant_type=client_credentials");
        // base64 of `my-client-id:my-client-secret`.
        assert_eq!(
            request.authorization.unwrap(),
            "Basic bXktY2xpZW50LWlkOm15LWNsaWVudC1zZWNyZXQ="
        );
    }

    fn metadata_document() -> serde_json::Value {
        serde_json::json!({
            "issuer": ISSUER,
            "authorization_endpoint": format!("{ISSUER}/authorize"),
            "token_endpoint": format!("{ISSUER}/token"),
        })
    }

    fn fresh_metadata() -> CachedAuthServerMetadata {
        CachedAuthServerMetadata {
            metadata: serde_json::from_value(metadata_document()).unwrap(),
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

    /// A secret store that expects one `set` with these tokens.
    fn store_expecting_tokens(
        access_token: &'static str,
        refresh_token: &'static str,
    ) -> MockSecretStore {
        let mut store = MockSecretStore::new();
        store
            .expect_set()
            .withf(move |profile, secret| {
                profile == "default"
                    && *secret
                        == Secret::UserAccount(UserAccount::new(
                            access_token.parse().unwrap(),
                            refresh_token.parse().unwrap(),
                        ))
            })
            .times(1)
            .returning(|_, _| Ok(()));
        store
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
            "test-client-id".to_string(),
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
                response(StatusCode::OK, metadata_document().to_string()),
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
}
