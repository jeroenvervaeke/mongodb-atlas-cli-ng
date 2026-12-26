//! The Tower middleware that authenticates requests.
//!
//! It wraps the service that sends the requests: the HTTP client itself is
//! not in this module. The main components are:
//!
//! - [`AuthenticationLayer`] / [`Authentication`]: Tower middleware that adds
//!   auth headers to outgoing requests. Supports four auth methods:
//!   - **UserAccount**: OAuth2 Bearer + refresh token, issued by the
//!     dedicated Authorization Server
//!   - **UserAccountLegacy**: OAuth2 Bearer + refresh token, issued by the
//!     device flow
//!   - **ServiceAccount**: OAuth2 client credentials grant
//!   - **ApiKeys**: HTTP Digest authentication
//!
//! - [`AuthError`]: Error type for authentication failures, with
//!   [`OAuthError`], [`DiscoveryError`] and [`DigestError`] for what went
//!   wrong in each flow.
//!
//! - [`OAuthTokenResponse`] and [`CachedToken`]: The response of an OAuth2
//!   token endpoint and the token the middleware keeps from it.
//!
//! Token acquisition is handled internally by the middleware — it uses the
//! inner Tower service to POST to the token endpoint, so no separate HTTP
//! client or closure is needed.
//!
//! # Example
//!
//! ```rust,ignore
//! use tower::ServiceBuilder;
//! use mongodb_atlas_cli::{client::AuthenticationLayer, secrets::ApiKeys};
//!
//! // Digest auth (ApiKeys) — simplest setup, no token endpoint needed.
//! let auth_layer = AuthenticationLayer::api_keys(ApiKeys::new(
//!     "my-public-key".parse()?,
//!     "my-private-key".parse()?,
//! ));
//!
//! let client = ServiceBuilder::new()
//!     .layer(auth_layer)
//!     .service(http_client);
//! ```

pub mod auth;
mod auth_server;
mod body;
mod cached_token;
mod digest;
pub mod error;
pub mod oauth;
#[cfg(test)]
pub(crate) mod test_support;

pub use auth::{Authentication, AuthenticationLayer, FromConfigError, TokenPersistence};
pub use auth_server::DiscoveryError;
pub use cached_token::CachedToken;
pub use digest::DigestError;
pub use error::AuthError;
pub use oauth::{OAuthError, OAuthTokenResponse};
