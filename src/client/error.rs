//! Error types for the authentication middleware.
//!
//! The main error type [`AuthError`] is generic over `E`, which represents the
//! inner service's error type. This follows the standard Tower pattern where
//! middleware wraps the inner service's error type, allowing callers to handle
//! errors from either the middleware or the underlying HTTP client.

use super::auth_server::{DiscoverError, DiscoveryError};
use super::digest::DigestError;
use super::oauth::{AcquireTokenError, OAuthError};
use crate::config::SaveUserAccountSessionError;
use crate::secrets::SecretStoreError;

/// Errors that can occur during the authentication process.
///
/// This enum is generic over `E` — the error type of the inner
/// Tower [`Service`](tower::Service). This design preserves type information
/// from the wrapped HTTP client while also surfacing middleware-specific errors.
///
/// # Why generic?
///
/// Tower services can have any error type (there are no trait bounds on
/// `Service::Error`). By parameterizing `AuthError` over the inner error type,
/// callers can pattern-match on both middleware errors and transport errors
/// without losing type information or boxing.
///
/// # Example
///
/// ```rust,ignore
/// match error {
///     AuthError::Inner(e) => {
///         // Handle HTTP client errors (timeouts, connection refused, etc.)
///     }
///     AuthError::TokenAcquisitionFailed(OAuthError::TokenEndpointError { status: 400, .. }) => {
///         // The refresh token was rejected: log in again.
///     }
///     _ => { /* ... */ }
/// }
/// ```
#[derive(Debug, thiserror::Error)]
pub enum AuthError<E> {
    /// An error originating from the inner HTTP service.
    ///
    /// This variant wraps errors like connection failures, timeouts,
    /// or any other transport-level errors from the underlying client, for
    /// the API request as well as for a token or discovery request.
    #[error("inner service error: {0}")]
    Inner(E),

    /// Failed to acquire or refresh an OAuth2 access token.
    #[error("token acquisition failed: {0}")]
    TokenAcquisitionFailed(#[from] OAuthError),

    /// Failed to discover the Authorization Server that refreshes the
    /// tokens of a user account.
    #[error("authorization server discovery failed: {0}")]
    AuthServerDiscovery(#[from] DiscoveryError),

    /// Failed to perform HTTP Digest authentication.
    #[error("digest authentication failed: {0}")]
    DigestAuthFailed(#[from] DigestError),

    /// Failed to persist a refreshed token to the secret store.
    #[error("secret store error: {0}")]
    SecretStoreError(#[from] SecretStoreError),

    /// Failed to persist the session of a refreshed token to the config.
    #[error("session store error: {0}")]
    SessionStoreError(#[from] SaveUserAccountSessionError),
}

impl<E> From<AcquireTokenError<E>> for AuthError<E> {
    fn from(error: AcquireTokenError<E>) -> Self {
        match error {
            AcquireTokenError::Inner(e) => AuthError::Inner(e),
            AcquireTokenError::OAuth(e) => AuthError::TokenAcquisitionFailed(e),
        }
    }
}

impl<E> From<DiscoverError<E>> for AuthError<E> {
    fn from(error: DiscoverError<E>) -> Self {
        match error {
            DiscoverError::Inner(e) => AuthError::Inner(e),
            DiscoverError::Discovery(e) => AuthError::AuthServerDiscovery(e),
        }
    }
}

/// Errors that can occur when constructing an [`AuthenticationLayer`](super::AuthenticationLayer)
/// from an [`AtlasCLIConfig`](crate::config::AtlasCLIConfig).
///
/// These are *setup-time* errors (not per-request errors like [`AuthError`]).
/// They indicate that the config or secret store doesn't contain enough
/// information to construct the authentication layer.
#[derive(Debug, thiserror::Error)]
pub enum FromConfigError {
    /// The config doesn't specify an `auth_type`.
    #[error("auth_type is not set in the config")]
    MissingAuthType,

    /// No secret was found in the secret store for the configured profile
    /// and auth type.
    #[error("no credentials found in the secret store for this profile and auth type")]
    SecretNotFound,

    /// The secret stored in the secret store doesn't match the configured
    /// `auth_type` (e.g., config says `UserAccount` but the secret store
    /// contains `ApiKeys`).
    #[error("secret type in store doesn't match the configured auth_type")]
    AuthTypeMismatch,

    /// An error from the secret store.
    #[error("secret store error: {0}")]
    SecretStoreError(#[from] SecretStoreError),
}
