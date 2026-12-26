//! What the Bearer flow knows about each OAuth2 auth type: its credentials,
//! its cached token, how it asks for a new token and where it keeps it.

use bytes::Bytes;
use chrono::{DateTime, Utc};
use http::{Request, Response};
use http_body::Body;
use tower::{BoxError, Service};
use tracing::{info, warn};
use url::Url;

use crate::client::auth_server::{self, DiscoverError};
use crate::client::cached_token::CachedToken;
use crate::client::oauth::{OAuthTokenResponse, TokenRequest};
use crate::config::auth_server::CachedAuthServerMetadata;
use crate::config::{SaveUserAccountSessionError, UserAccountSession, UserAccountSessionStore};
use crate::https_url::Issuer;
use crate::profile_name::ProfileName;
use crate::secrets::{
    AccessToken, ClientId, ClientSecret, RefreshToken, Secret, SecretKind, SecretStore,
    SecretStoreError, UserAccount,
};

/// The scope the device flow asks for when it refreshes a token.
const DEVICE_FLOW_SCOPE: &str = "openid profile offline_access";

/// Where a refreshed or acquired token is kept, so the next process can use
/// it instead of asking for a new one.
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
    /// The token response of a user account that is in use but could not be
    /// written to the stores yet, and when it was received.
    unpersisted: Option<(OAuthTokenResponse, DateTime<Utc>)>,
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
        issuer: Issuer,
        /// The cached discovery document. Only used when it is of `issuer`
        /// and not stale.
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
    refresh_token: RefreshToken,
    /// The refresh tokens this login had before. The store may still hold
    /// one, or get one back from a process that read it earlier.
    replaced: Vec<RefreshToken>,
    /// The OAuth2 client the tokens were issued to.
    client_id: ClientId,
    /// Keeps refreshed tokens for the next CLI invocation.
    persistence: TokenPersistence,
}

/// A refreshed token could not be kept for the next CLI invocation.
#[derive(Debug, thiserror::Error)]
pub(super) enum PersistTokenError {
    #[error(transparent)]
    SecretStore(#[from] SecretStoreError),
    #[error(transparent)]
    SessionStore(#[from] SaveUserAccountSessionError),
}

impl UserTokens {
    pub(super) fn new(
        refresh_token: RefreshToken,
        client_id: ClientId,
        persistence: TokenPersistence,
    ) -> Self {
        Self {
            refresh_token,
            replaced: Vec::new(),
            client_id,
            persistence,
        }
    }

    /// Takes over the refresh token of `response`, if the server rotated it:
    /// the old one is then no longer valid.
    fn rotate(&mut self, response: &OAuthTokenResponse) {
        if let Some(refresh_token) = &response.refresh_token {
            let replaced = std::mem::replace(&mut self.refresh_token, refresh_token.clone());
            self.replaced.push(replaced);
        }
    }

    /// Whether the store holds tokens this login never had: those of another
    /// login, or of another process that refreshed this one.
    ///
    /// A store without tokens holds no others. The caller may have logged in
    /// itself and rely on this write to store the tokens.
    fn are_other_tokens_stored(&self) -> Result<bool, SecretStoreError> {
        let stored = self
            .persistence
            .secret_store
            .get(&self.persistence.profile_name, SecretKind::UserAccount);
        match stored {
            Ok(Some(Secret::UserAccount(stored))) => Ok(stored.refresh_token != self.refresh_token
                && !self.replaced.contains(&stored.refresh_token)),
            // Tokens that cannot be read are of no use to anyone: they must
            // not stop every write.
            Ok(_) | Err(SecretStoreError::InvalidKeyStoreFormat { .. }) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Writes the tokens to the store, unless it holds others. Returns
    /// whether they were written.
    fn persist(&mut self, access_token: &AccessToken) -> Result<bool, SecretStoreError> {
        if self.are_other_tokens_stored()? {
            info!("the profile holds other tokens, the refreshed ones are not stored");
            return Ok(false);
        }
        self.persistence.secret_store.set(
            &self.persistence.profile_name,
            UserAccount::new(access_token.clone(), self.refresh_token.clone()).into(),
        )?;
        Ok(true)
    }
}

impl BearerState {
    pub(super) fn new(cached_token: Option<CachedToken>, kind: BearerKind) -> Self {
        Self {
            cached_token,
            unpersisted: None,
            kind,
        }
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
        ResBody::Error: Into<BoxError>,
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
        match &self.kind {
            BearerKind::UserAccount { tokens, .. } => {
                TokenRequest::refresh(endpoint, &tokens.refresh_token, &tokens.client_id, None)
            }
            BearerKind::UserAccountLegacy { tokens, .. } => TokenRequest::refresh(
                endpoint,
                &tokens.refresh_token,
                &tokens.client_id,
                Some(DEVICE_FLOW_SCOPE),
            ),
            BearerKind::ServiceAccount {
                client_id,
                client_secret,
                ..
            } => TokenRequest::client_credentials(endpoint, client_id, client_secret),
        }
    }

    /// Takes over the token of a `response` that was received at `now`.
    ///
    /// This is separate from [`persist`](Self::persist) and comes first: the
    /// server may no longer accept the old tokens, so the new ones are the
    /// ones to use even when they cannot be written to a store.
    pub(super) fn cache(&mut self, response: &OAuthTokenResponse, now: DateTime<Utc>) {
        self.cached_token = Some(CachedToken::from_response(response, now));
        match &mut self.kind {
            BearerKind::UserAccount { tokens, .. }
            | BearerKind::UserAccountLegacy { tokens, .. } => tokens.rotate(response),
            BearerKind::ServiceAccount { .. } => {}
        }
    }

    /// Writes the cached tokens of a `response` that was received at `now`
    /// to the stores, for the next CLI invocation. A store that cannot be
    /// written is an error for a user account, whose refresh token may have
    /// been rotated; for a service account it is only logged. Nothing is
    /// written over tokens a user login never had.
    ///
    /// The tokens of a user account that could not be written are kept for
    /// [`persist_pending`](Self::persist_pending).
    pub(super) fn persist(
        &mut self,
        response: &OAuthTokenResponse,
        now: DateTime<Utc>,
    ) -> Result<(), PersistTokenError> {
        let written = self.write(response, now);
        self.unpersisted = written.is_err().then(|| (response.clone(), now));
        written
    }

    /// Tries once more to write the tokens that an earlier request could not
    /// write: until they are stored, the next process may start with a
    /// refresh token the server no longer accepts.
    ///
    /// The request that got those tokens already failed with the error of the
    /// store. A store that still fails is only logged here, so that it does
    /// not stop requests the cached token can serve.
    pub(super) fn persist_pending(&mut self) {
        let Some((response, received_at)) = self.unpersisted.take() else {
            return;
        };
        if let Err(error) = self.persist(&response, received_at) {
            warn!(
                error = %error,
                "the refreshed tokens are still not stored, the next request tries again"
            );
        }
    }

    fn write(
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
                if !tokens.persist(&response.access_token)? {
                    return Ok(());
                }
                // The expiry is how the next CLI invocation, and the Go Atlas
                // CLI, know whether the access token is still usable.
                let session = UserAccountSession {
                    token_expiry: response.expiry(now),
                    auth_server_issuer: Some(issuer.clone()),
                    auth_server_metadata: metadata.as_deref().cloned(),
                };
                session_store.save(&tokens.persistence.profile_name, &session)?;
            }
            BearerKind::UserAccountLegacy { tokens, .. } => {
                tokens.persist(&response.access_token)?;
            }
            BearerKind::ServiceAccount {
                client_id,
                persistence: Some(persistence),
                ..
            } => {
                // Only the token: the credentials in the store may have been
                // replaced since they were read, and must not be put back.
                let Some(token) = CachedToken::from_response(response, now).to_stored(client_id)
                else {
                    return Ok(());
                };
                let stored = persistence
                    .secret_store
                    .set(&persistence.profile_name, token.into());
                // Not an error: the stored token is only a cache. Unlike a
                // rotated refresh token, nothing is lost without it.
                if let Err(error) = stored {
                    warn!(
                        error = %error,
                        "could not store the service account token, the next process asks for a new one"
                    );
                }
            }
            BearerKind::ServiceAccount {
                persistence: None, ..
            } => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
