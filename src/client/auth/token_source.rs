//! Where the access tokens of the bearer flow come from.

use std::fmt;

use bytes::Bytes;
use http::{Request, Response};
use http_body::Body;
use jiff::Timestamp;
use secrecy::{ExposeSecret, SecretString};
use tower::{Service, ServiceExt};
use tracing::{debug, info, warn};

use crate::client::auth_server;
use crate::client::error::AuthError;
use crate::client::oauth::{self, CachedToken, OAuthTokenResponse};
use crate::config::auth_server::CachedAuthServerMetadata;
use crate::config::{UserAccountSession, UserAccountSessionStore};
use crate::https_url::HttpsUrl;
use crate::secrets::{ProfileName, Secret, SecretStore, SecretStoreError, UserAccount};

/// The credentials that access tokens are acquired with, and the last token.
///
/// Each variant carries the data needed for its specific auth flow.
/// The cached tokens are mutable (updated on refresh), while the
/// credentials themselves are fixed for the lifetime of the middleware.
pub(super) enum TokenSource {
    /// OAuth2 Bearer authentication with refresh token support, for tokens
    /// issued by the dedicated Authorization Server.
    ///
    /// When the cached access token expires, the middleware uses the inner
    /// Tower service to POST `grant_type=refresh_token` to the token endpoint
    /// of the Authorization Server. The endpoint comes from the server's
    /// metadata, which is discovered first when it is missing or stale. The
    /// new tokens are persisted to the [`SecretStore`], their expiry and the
    /// metadata to the [`UserAccountSessionStore`].
    UserAccount {
        cached_token: Option<CachedToken>,
        refresh_token: SecretString,
        /// The Authorization Server that issued the tokens.
        issuer: HttpsUrl,
        /// The cached discovery document of `issuer`.
        metadata: Option<Box<CachedAuthServerMetadata>>,
        /// The Atlas CLI's OAuth2 client_id (public, not a secret).
        client_id: String,
        /// Used to persist refreshed tokens so they survive across CLI invocations.
        secret_store: Box<dyn SecretStore>,
        /// Used to persist what the profile records about refreshed tokens.
        session_store: Box<dyn UserAccountSessionStore>,
        /// The CLI profile name, used as the key for the secret store.
        profile_name: ProfileName,
    },

    /// OAuth2 Bearer authentication with refresh token support, for tokens
    /// issued by the device flow.
    ///
    /// When the cached access token expires, the middleware uses the inner
    /// Tower service to POST to the device-flow token endpoint with
    /// `grant_type=refresh_token`, along with the Atlas CLI `client_id`
    /// and the required OAuth scopes. The new tokens are persisted to the
    /// [`SecretStore`].
    UserAccountLegacy {
        cached_token: Option<CachedToken>,
        refresh_token: SecretString,
        token_endpoint: String,
        /// The Atlas CLI's OAuth2 client_id (public, not a secret).
        client_id: String,
        /// Used to persist refreshed tokens so they survive across CLI invocations.
        secret_store: Box<dyn SecretStore>,
        /// The CLI profile name, used as the key for the secret store.
        profile_name: ProfileName,
    },

    /// OAuth2 Bearer authentication using the client credentials grant.
    ///
    /// Acquires tokens by POSTing client_id/client_secret to the token
    /// endpoint with Basic auth credentials. Tokens are cached in memory
    /// and, when a `secret_store` is provided, persisted across process
    /// invocations so the token endpoint is not hit on every CLI run.
    ServiceAccount {
        cached_token: Option<CachedToken>,
        client_id: String,
        client_secret: SecretString,
        token_endpoint: String,
        /// When present, acquired tokens are persisted in this store, under
        /// this profile, so they survive across process invocations
        /// (analogous to `UserAccount`).
        store: Option<(Box<dyn SecretStore>, ProfileName)>,
    },
}

impl TokenSource {
    /// Returns a reference to the cached token, if one exists.
    pub(super) fn cached_token(&self) -> Option<&CachedToken> {
        match self {
            TokenSource::UserAccount { cached_token, .. }
            | TokenSource::UserAccountLegacy { cached_token, .. }
            | TokenSource::ServiceAccount { cached_token, .. } => cached_token.as_ref(),
        }
    }

    /// Acquire a new access token, cache it and persist it.
    ///
    /// The request goes through `inner`, the service that also sends the API
    /// requests.
    pub(super) async fn refresh<S, ReqBody, ResBody>(
        &mut self,
        inner: &mut S,
    ) -> Result<SecretString, AuthError<S::Error>>
    where
        S: Service<Request<ReqBody>, Response = Response<ResBody>>,
        S::Future: Send,
        S::Error: fmt::Debug,
        ReqBody: From<Bytes>,
        ResBody: Body,
        ResBody::Error: fmt::Debug,
    {
        let endpoint = self.token_endpoint(inner).await?;
        let (form_body, authorization) = self.token_request();

        info!(endpoint = %endpoint, form_body_len = form_body.len(), "refreshing OAuth token");
        inner.ready().await.map_err(AuthError::Inner)?;
        let response = oauth::acquire_token(inner, &endpoint, form_body, authorization)
            .await
            .map_err(|e| {
                warn!(error = %e, "token acquisition failed");
                AuthError::TokenAcquisitionFailed(e.to_string())
            })?;
        info!("token refresh successful");

        let token = CachedToken::from_response(&response);
        debug!(
            expires_at = ?token.expires_at,
            has_new_refresh_token = response.refresh_token.is_some(),
            "caching new token"
        );
        self.update_token(token, &response)?;

        Ok(response.access_token)
    }

    /// The endpoint that issues the tokens.
    ///
    /// A user account gets it from the metadata of its Authorization Server,
    /// which is discovered first when it is missing or stale.
    async fn token_endpoint<S, ReqBody, ResBody>(
        &mut self,
        inner: &mut S,
    ) -> Result<String, AuthError<S::Error>>
    where
        S: Service<Request<ReqBody>, Response = Response<ResBody>>,
        S::Error: fmt::Debug,
        ReqBody: From<Bytes>,
        ResBody: Body,
        ResBody::Error: fmt::Debug,
    {
        match self {
            TokenSource::UserAccount {
                issuer, metadata, ..
            } => match metadata {
                Some(fresh) if fresh.is_fresh_for(issuer, Timestamp::now()) => {
                    Ok(fresh.metadata.token_endpoint.to_string())
                }
                _ => {
                    info!(issuer = %issuer, "discovering authorization server");
                    inner.ready().await.map_err(AuthError::Inner)?;
                    let discovered = auth_server::discover(inner, issuer)
                        .await
                        .map_err(|e| AuthError::TokenAcquisitionFailed(e.to_string()))?;

                    let endpoint = discovered.metadata.token_endpoint.to_string();
                    *metadata = Some(Box::new(discovered));
                    Ok(endpoint)
                }
            },
            TokenSource::UserAccountLegacy { token_endpoint, .. }
            | TokenSource::ServiceAccount { token_endpoint, .. } => Ok(token_endpoint.clone()),
        }
    }

    /// The form-encoded body and the optional `Authorization` header of a
    /// token request.
    ///
    /// The form body is ready to be sent as the body of a POST request with
    /// `Content-Type: application/x-www-form-urlencoded`.
    ///
    /// For the client credentials grant (ServiceAccount), the Atlas token endpoint requires
    /// credentials in an `Authorization: Basic` header rather than the request body.
    pub(super) fn token_request(&self) -> (String, Option<String>) {
        match self {
            TokenSource::UserAccount {
                refresh_token,
                client_id,
                ..
            } => {
                let form_body = url::form_urlencoded::Serializer::new(String::new())
                    .append_pair("grant_type", "refresh_token")
                    .append_pair("refresh_token", refresh_token.expose_secret())
                    .append_pair("client_id", client_id)
                    .finish();
                (form_body, None)
            }
            TokenSource::UserAccountLegacy {
                refresh_token,
                client_id,
                ..
            } => {
                let form_body = url::form_urlencoded::Serializer::new(String::new())
                    .append_pair("client_id", client_id)
                    .append_pair("refresh_token", refresh_token.expose_secret())
                    .append_pair("scope", "openid profile offline_access")
                    .append_pair("grant_type", "refresh_token")
                    .finish();
                (form_body, None)
            }
            TokenSource::ServiceAccount {
                client_id,
                client_secret,
                ..
            } => {
                let form_body = url::form_urlencoded::Serializer::new(String::new())
                    .append_pair("grant_type", "client_credentials")
                    .finish();
                let credentials = base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    format!("{client_id}:{}", client_secret.expose_secret()),
                );
                (form_body, Some(format!("Basic {credentials}")))
            }
        }
    }

    /// Update the cached token after a successful refresh/acquisition.
    ///
    /// For UserAccount and UserAccountLegacy, also handles refresh token
    /// rotation and persists both tokens to the secret store.
    fn update_token<E>(
        &mut self,
        new_token: CachedToken,
        response: &OAuthTokenResponse,
    ) -> Result<(), AuthError<E>> {
        match self {
            TokenSource::UserAccount {
                cached_token,
                refresh_token,
                issuer,
                metadata,
                secret_store,
                session_store,
                profile_name,
                ..
            } => {
                *cached_token = Some(new_token);
                store_user_account_tokens(
                    refresh_token,
                    secret_store.as_mut(),
                    profile_name,
                    response,
                )?;

                // The expiry is how the next CLI invocation, and the Go Atlas
                // CLI, know whether the access token is still usable.
                session_store.save(&UserAccountSession {
                    token_expiry: response.expiry(Timestamp::now()),
                    auth_server_issuer: Some(issuer.clone()),
                    auth_server_metadata: metadata.as_deref().cloned(),
                })?;

                Ok(())
            }
            TokenSource::UserAccountLegacy {
                cached_token,
                refresh_token,
                secret_store,
                profile_name,
                ..
            } => {
                *cached_token = Some(new_token);
                store_user_account_tokens(
                    refresh_token,
                    secret_store.as_mut(),
                    profile_name,
                    response,
                )?;

                Ok(())
            }
            TokenSource::ServiceAccount {
                cached_token,
                client_id,
                client_secret,
                store,
                ..
            } => {
                let token_expires_at = new_token.expires_at;
                *cached_token = Some(new_token);

                // Persist the acquired token so subsequent process invocations
                // can reuse it without hitting the token endpoint again.
                if let Some((secret_store, profile_name)) = store {
                    secret_store.set(
                        profile_name,
                        Secret::ServiceAccount(crate::secrets::ServiceAccount {
                            client_id: client_id.clone(),
                            client_secret: client_secret.expose_secret().to_owned(),
                            access_token: Some(response.access_token.expose_secret().to_owned()),
                            token_expires_at,
                        }),
                    )?;
                }

                Ok(())
            }
        }
    }
}

/// Keeps the tokens of a refreshed user account, in memory and in the secret
/// store.
fn store_user_account_tokens(
    refresh_token: &mut SecretString,
    secret_store: &mut dyn SecretStore,
    profile_name: &ProfileName,
    response: &OAuthTokenResponse,
) -> Result<(), SecretStoreError> {
    // Handle token rotation: if the server issued a new refresh
    // token, replace ours. This is a security best practice that
    // limits the window during which a leaked token is usable.
    if let Some(rotated) = &response.refresh_token {
        refresh_token.clone_from(rotated);
    }

    // Persist so the refreshed tokens survive across CLI invocations.
    // Without this, the user would need to re-authenticate every
    // time they restart the CLI.
    secret_store.set(
        profile_name,
        Secret::UserAccount(UserAccount::new(
            response.access_token.expose_secret().to_owned(),
            refresh_token.expose_secret().to_owned(),
        )),
    )
}
