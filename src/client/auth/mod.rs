//! Tower middleware for adding authentication to HTTP requests.
//!
//! This module implements a [`Layer`] and [`Service`](tower::Service) pair
//! that intercepts outgoing HTTP requests and adds the appropriate
//! authentication headers. Four authentication methods are supported:
//!
//! - **UserAccount** (OAuth2 Bearer + refresh token): Uses an access token
//!   as a Bearer token, automatically refreshing it at the dedicated
//!   Authorization Server when expired.
//! - **UserAccountLegacy** (OAuth2 Bearer + refresh token): Tokens of the
//!   device flow that predates config version 3. Their expiry is not known,
//!   so the access token is used until the server rejects it, and is then
//!   refreshed at the device-flow token endpoint.
//! - **ServiceAccount** (OAuth2 Client Credentials): Acquires an access token
//!   using client_id/client_secret, caching it until expiry.
//! - **ApiKeys** (HTTP Digest): Performs the digest challenge-response protocol
//!   using a public/private key pair.
//!
//! # Tower Architecture
//!
//! - A **Layer** is a factory: it takes an inner service and wraps it in a
//!   new service.
//! - A **Service** is the actual middleware: it intercepts requests, adds the
//!   auth headers and forwards them to the inner service.
//!
//! ```text
//! ┌──────────────────────────┐
//! │   AuthenticationLayer    │  ← Implements Layer<S>: creates Authentication<S>
//! │ ┌──────────────────────┐ │
//! │ │  Authentication<S>   │ │  ← Implements Service: adds auth headers
//! │ │ ┌──────────────────┐ │ │
//! │ │ │  Inner Service S │ │ │  ← The actual HTTP client
//! │ │ └──────────────────┘ │ │
//! │ └──────────────────────┘ │
//! └──────────────────────────┘
//! ```
//!
//! # Token Acquisition
//!
//! When an OAuth2 token needs refreshing, the middleware POSTs to the token
//! endpoint through the inner service. Token acquisition therefore shares the
//! transport (TLS, proxies, connection pool) of regular API requests, and no
//! external token acquirer is needed.
//!
//! # Shared State
//!
//! All services created by one layer, and all their clones, share one token
//! cache. A token refreshed for one request is there for all others, and
//! requests that need a new token at the same time wait for one refresh
//! instead of each starting their own.

use std::sync::Arc;

use tokio::sync::Mutex;
use tower::Layer;

use crate::base_url::BaseUrl;
use crate::config::{UserAccountSession, UserAccountSessionStore};
use crate::https_url::HttpsUrl;
use crate::secrets::{ApiKeys, ClientId, ServiceAccount, UserAccount};

use super::cached_token::CachedToken;

mod bearer;
mod bearer_state;
mod digest;
mod from_config;
mod service;

use bearer_state::{BearerKind, BearerState, UserTokens};
use service::Auth;

pub use bearer_state::TokenPersistence;
pub use from_config::FromConfigError;
pub use service::Authentication;

/// The device-flow endpoint that refreshes `UserAccountLegacy` tokens.
const USER_ACCOUNT_LEGACY_TOKEN_PATH: &str = "/api/private/unauth/account/device/token";
/// The endpoint that issues `ServiceAccount` tokens.
const SERVICE_ACCOUNT_TOKEN_PATH: &str = "/api/oauth/token";

/// A Tower [`Layer`] that adds authentication to HTTP requests.
///
/// Create one using the constructor for your auth type, then apply it
/// to an HTTP client via [`ServiceBuilder`](tower::ServiceBuilder):
///
/// ```rust,ignore
/// use tower::ServiceBuilder;
/// use mongodb_atlas_cli::secrets::ApiKeys;
///
/// let auth_layer = AuthenticationLayer::api_keys(ApiKeys::new(
///     "my-public-key".parse()?,
///     "my-private-key".parse()?,
/// ));
///
/// let client = ServiceBuilder::new()
///     .layer(auth_layer)
///     .service(http_client);
/// ```
///
/// All services created by this layer share the same token cache.
#[derive(Clone)]
pub struct AuthenticationLayer {
    auth: Auth,
}

impl AuthenticationLayer {
    fn bearer(cached_token: Option<CachedToken>, kind: BearerKind) -> Self {
        let state = BearerState::new(cached_token, kind);
        AuthenticationLayer {
            auth: Auth::Bearer(Arc::new(Mutex::new(state))),
        }
    }

    /// Create a layer for **UserAccount** authentication.
    ///
    /// Uses OAuth2 Bearer tokens with refresh token support. When the
    /// access token expires, the middleware automatically refreshes it at
    /// the token endpoint of the Authorization Server, via the inner Tower
    /// service.
    ///
    /// # Arguments
    ///
    /// * `account` - The tokens from the secret store.
    /// * `session` - What the profile records about the tokens. Without a
    ///   token expiry the access token is used until the server rejects it.
    /// * `issuer` - The Authorization Server that issued the tokens. Its
    ///   metadata is discovered when `session` has no fresh copy of it.
    /// * `client_id` - The OAuth2 client the tokens were issued to (see
    ///   [`AtlasCLIConfig::auth_code_client_id`](crate::config::AtlasCLIConfig::auth_code_client_id)).
    /// * `persistence` - Where refreshed tokens are kept for the next CLI
    ///   invocation.
    /// * `session_store` - Persists the session of refreshed tokens.
    pub fn user_account(
        account: UserAccount,
        session: UserAccountSession,
        issuer: HttpsUrl,
        client_id: ClientId,
        persistence: TokenPersistence,
        session_store: Box<dyn UserAccountSessionStore>,
    ) -> Self {
        let cached_token = CachedToken {
            access_token: account.access_token,
            expires_at: session.token_expiry,
        };

        Self::bearer(
            Some(cached_token),
            BearerKind::UserAccount {
                tokens: UserTokens {
                    refresh_token: account.refresh_token,
                    client_id,
                    persistence,
                },
                issuer,
                metadata: session.auth_server_metadata.map(Box::new),
                session_store,
            },
        )
    }

    /// Create a layer for **UserAccountLegacy** authentication.
    ///
    /// Uses OAuth2 Bearer tokens with refresh token support. The expiry of a
    /// device-flow access token is not known, so it is used until the server
    /// rejects it. The middleware then refreshes it by POSTing the refresh
    /// token to the device-flow token endpoint via the inner Tower service.
    ///
    /// # Arguments
    ///
    /// * `account` - The tokens from the secret store.
    /// * `base_url` - The base URL the device-flow token endpoint is under
    ///   (see [`AtlasCLIConfig::base_url`](crate::config::AtlasCLIConfig::base_url)).
    /// * `client_id` - The OAuth2 client the tokens were issued to (see
    ///   [`AtlasCLIConfig::cli_client_id`](crate::config::AtlasCLIConfig::cli_client_id)).
    /// * `persistence` - Where refreshed tokens are kept for the next CLI
    ///   invocation.
    pub fn user_account_legacy(
        account: UserAccount,
        base_url: &BaseUrl,
        client_id: ClientId,
        persistence: TokenPersistence,
    ) -> Self {
        Self::bearer(
            Some(CachedToken::new(account.access_token)),
            BearerKind::UserAccountLegacy {
                tokens: UserTokens {
                    refresh_token: account.refresh_token,
                    client_id,
                    persistence,
                },
                token_endpoint: base_url.endpoint(USER_ACCOUNT_LEGACY_TOKEN_PATH),
            },
        )
    }

    /// Create a layer for **ServiceAccount** authentication.
    ///
    /// Uses the OAuth2 client credentials grant. The middleware acquires
    /// a Bearer token using Basic auth credentials, then caches it until
    /// expiry.
    ///
    /// # Arguments
    ///
    /// * `account` - The client credentials, with the token an earlier
    ///   process acquired, if any. That token is used until it expires.
    /// * `base_url` - The base URL the token endpoint is under (see
    ///   [`AtlasCLIConfig::base_url`](crate::config::AtlasCLIConfig::base_url)).
    /// * `persistence` - Where an acquired token is kept for the next
    ///   process. Without it the token only lives as long as this layer.
    pub fn service_account(
        account: ServiceAccount,
        base_url: &BaseUrl,
        persistence: Option<TokenPersistence>,
    ) -> Self {
        Self::bearer(
            account.cached_token.map(CachedToken::from),
            BearerKind::ServiceAccount {
                client_id: account.client_id,
                client_secret: account.client_secret,
                token_endpoint: base_url.endpoint(SERVICE_ACCOUNT_TOKEN_PATH),
                persistence,
            },
        )
    }

    /// Create a layer for **ApiKeys** (HTTP Digest) authentication.
    ///
    /// Uses the HTTP Digest challenge-response protocol. No OAuth tokens
    /// are involved — each request may trigger a 401 → digest → retry cycle.
    pub fn api_keys(keys: ApiKeys) -> Self {
        AuthenticationLayer {
            auth: Auth::Digest(Arc::new(keys)),
        }
    }
}

impl<S> Layer<S> for AuthenticationLayer {
    type Service = Authentication<S>;

    fn layer(&self, service: S) -> Self::Service {
        Authentication {
            inner: service,
            auth: self.auth.clone(),
        }
    }
}
