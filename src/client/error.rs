//! Error types for the authentication middleware.
//!
//! The main error type [`AuthError`] is generic over `E`, which represents the
//! inner service's error type. This follows the standard Tower pattern where
//! middleware wraps the inner service's error type, allowing callers to handle
//! errors from either the middleware or the underlying HTTP client.

use super::digest::DigestError;
use crate::config::SaveUserAccountSessionError;
use crate::secrets::{InvalidProfileName, SecretStoreError};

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
///     AuthError::TokenAcquisitionFailed(msg) => {
///         // Handle OAuth2 token refresh failures
///     }
///     _ => { /* ... */ }
/// }
/// ```
#[derive(Debug, thiserror::Error)]
pub enum AuthError<E> {
    /// An error originating from the inner HTTP service.
    ///
    /// This variant wraps errors like connection failures, timeouts,
    /// or any other transport-level errors from the underlying client.
    #[error("inner service error: {0}")]
    Inner(E),

    /// Failed to acquire or refresh an OAuth2 access token.
    ///
    /// This can happen when:
    /// - The token endpoint is unreachable
    /// - The refresh token is invalid or expired
    /// - The client credentials are incorrect
    /// - The token response is malformed
    #[error("token acquisition failed: {0}")]
    TokenAcquisitionFailed(String),

    /// Failed to perform HTTP Digest authentication.
    ///
    /// This can happen when:
    /// - The server's `WWW-Authenticate` header is malformed
    /// - The digest algorithm is unsupported
    /// - The authorization header couldn't be constructed
    #[error("digest authentication failed: {0}")]
    DigestAuthFailed(#[from] DigestError),

    /// Failed to persist a refreshed token to the secret store.
    #[error("secret store error: {0}")]
    SecretStoreError(#[from] SecretStoreError),

    /// Failed to persist the session of a refreshed token to the config.
    #[error("session store error: {0}")]
    SessionStoreError(#[from] SaveUserAccountSessionError),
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

    /// The profile name cannot be used as a secret store key.
    #[error(transparent)]
    InvalidProfileName(#[from] InvalidProfileName),
}
