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
use url::form_urlencoded::{self, Serializer};

use crate::client::auth_server::{self, DiscoverError};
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

/// The token cache of one of the three OAuth2 auth types, and what that
/// auth type needs to get a new token.
pub(super) struct BearerState {
    cached_token: Option<CachedToken>,
    kind: BearerKind,
}

/// What differs between the three OAuth2 auth types.
pub(super) enum BearerKind {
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
        client_id: ClientId,
        client_secret: ClientSecret,
        token_endpoint: Url,
        persistence: Option<TokenPersistence>,
    },
}

/// What is needed to refresh the tokens of a user account login.
pub(super) struct UserTokens {
    pub(super) refresh_token: RefreshToken,
    /// The OAuth2 client the tokens were issued to.
    pub(super) client_id: ClientId,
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
    /// Takes over the refresh token of `response`, if the server rotated it:
    /// the old one is then no longer valid.
    fn rotate(&mut self, response: &OAuthTokenResponse) {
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
            .append_pair("client_id", self.client_id.as_str());
        form
    }
}

impl BearerState {
    pub(super) fn new(cached_token: Option<CachedToken>, kind: BearerKind) -> Self {
        Self { cached_token, kind }
    }

    /// The cached access token, if it can be used for a request sent at `now`.
    pub(super) fn valid_cached_token(&self, now: DateTime<Utc>) -> Option<AccessToken> {
        self.cached_token
            .as_ref()
            .filter(|token| !token.is_expired(now))
            .map(|token| token.access_token.clone())
    }

    /// Forgets the cached token if it is `rejected`, the token the server
    /// answered with a 401. Another request may have replaced it since: that
    /// newer token is kept.
    pub(super) fn invalidate(&mut self, rejected: &AccessToken) {
        self.cached_token
            .take_if(|token| token.access_token == *rejected);
    }

    /// The endpoint that issues a new token.
    ///
    /// A user account gets it from the metadata of its Authorization Server,
    /// which is discovered through `inner` first when it is missing or stale.
    pub(super) async fn token_endpoint<S, ReqBody, ResBody>(
        &mut self,
        inner: &mut S,
        now: DateTime<Utc>,
    ) -> Result<Url, DiscoverError<S::Error>>
    where
        S: Service<Request<ReqBody>, Response = Response<ResBody>>,
        ReqBody: From<Bytes>,
        ResBody: Body,
        ResBody::Error: fmt::Debug,
    {
        match &mut self.kind {
            BearerKind::UserAccount {
                issuer, metadata, ..
            } => {
                let fresh = metadata
                    .take()
                    .filter(|metadata| metadata.is_fresh_for(issuer, now));
                let fresh = match fresh {
                    Some(fresh) => fresh,
                    None => {
                        info!(issuer = %issuer, "discovering authorization server");
                        Box::new(auth_server::discover(inner, issuer, now).await?)
                    }
                };
                let token_endpoint = fresh.metadata.token_endpoint.as_url().clone();
                *metadata = Some(fresh);
                Ok(token_endpoint)
            }
            BearerKind::UserAccountLegacy { token_endpoint, .. }
            | BearerKind::ServiceAccount { token_endpoint, .. } => Ok(token_endpoint.clone()),
        }
    }

    /// The request that asks `endpoint` for a new token.
    pub(super) fn token_request(&self, endpoint: Url) -> TokenRequest {
        let (form, authorization) = match &self.kind {
            BearerKind::UserAccount { tokens, .. } => (tokens.refresh_form().finish(), None),
            BearerKind::UserAccountLegacy { tokens, .. } => (
                tokens
                    .refresh_form()
                    .append_pair("scope", "openid profile offline_access")
                    .finish(),
                None,
            ),
            // The Atlas token endpoint wants the client credentials in a
            // Basic header, not in the form.
            BearerKind::ServiceAccount {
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
        self.cached_token = Some(CachedToken::from_response(response, now));
        match &mut self.kind {
            BearerKind::UserAccount { tokens, .. }
            | BearerKind::UserAccountLegacy { tokens, .. } => tokens.rotate(response),
            BearerKind::ServiceAccount { .. } => {}
        }
    }

    /// Writes the cached tokens of a `response` that was received at `now`
    /// to the stores, for the next CLI invocation.
    pub(super) fn persist(
        &mut self,
        response: &OAuthTokenResponse,
        now: DateTime<Utc>,
    ) -> Result<(), PersistTokenError> {
        match &mut self.kind {
            BearerKind::UserAccount {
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
            BearerKind::UserAccountLegacy { tokens, .. } => {
                tokens.persist(&response.access_token)?;
            }
            BearerKind::ServiceAccount {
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
                        cached_token: self.cached_token.as_ref().and_then(CachedToken::to_stored),
                    }
                    .into(),
                )?;
            }
            BearerKind::ServiceAccount {
                persistence: None, ..
            } => {}
        }
        Ok(())
    }
}

/// The client credentials as RFC 6749 §2.3.1 wants them in a Basic header:
/// each form-urlencoded first, so a `:` in the id cannot shift the split.
/// The Go Atlas CLI (`x/oauth2`) does the same.
fn basic_authorization(client_id: &ClientId, client_secret: &ClientSecret) -> HeaderValue {
    let encode = |part: &str| form_urlencoded::byte_serialize(part.as_bytes()).collect::<String>();
    let credentials = STANDARD.encode(format!(
        "{}:{}",
        encode(client_id.as_str()),
        encode(client_secret.expose())
    ));
    let mut header = HeaderValue::from_str(&format!("Basic {credentials}"))
        .expect("base64 only has characters that are valid in a header");
    header.set_sensitive(true);
    header
}

#[cfg(test)]
mod tests;
