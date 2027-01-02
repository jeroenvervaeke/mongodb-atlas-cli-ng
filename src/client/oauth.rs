//! OAuth2 token types and token acquisition via the inner Tower service.
//!
//! This module provides the types used for OAuth2 token management
//! in the authentication middleware:
//!
//! - [`CachedToken`]: An in-memory cached access token with expiry tracking.
//! - [`OAuthTokenResponse`]: The parsed response from an OAuth2 token endpoint.
//! - [`OAuthError`]: Errors during token acquisition.
//! - [`acquire_token`]: Sends a token request through a Tower service.
//!
//! # Token Acquisition Architecture
//!
//! Instead of requiring callers to provide a token acquisition closure,
//! the middleware acquires tokens by making HTTP POST requests through
//! the **inner Tower service** that it already wraps. This means:
//!
//! 1. Token refresh uses the same transport as regular API requests
//!    (same TLS config, proxy settings, connection pool).
//! 2. The token request bypasses the authentication layer — you don't
//!    need authentication to *obtain* authentication.
//! 3. Users don't need to construct or wire up a separate HTTP client.

use std::fmt;
use std::time::Duration;

use bytes::{Buf, Bytes};
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{HeaderValue, Request, Response};
use http_body::Body;
use http_body_util::BodyExt;
use jiff::{SignedDuration, Timestamp};
use secrecy::SecretString;
use serde::Deserialize;
use tower::Service;
use tracing::{debug, warn};

/// The response from an OAuth2 token endpoint.
///
/// This struct represents the relevant fields from a JSON token response:
/// ```json
/// {
///   "access_token": "eyJhbGciOiJ...",
///   "refresh_token": "dGhpcyBpcyBh...",
///   "expires_in": 3600
/// }
/// ```
#[derive(Debug, Clone, Deserialize)]
pub struct OAuthTokenResponse {
    /// The access token issued by the authorization server.
    pub access_token: SecretString,

    /// An optional new refresh token. When present, the old refresh token
    /// should be replaced — this is called "token rotation" and is a
    /// security best practice to limit the impact of leaked tokens.
    pub refresh_token: Option<SecretString>,

    /// The lifetime of the access token in seconds.
    /// If `None`, the token has no known expiry.
    pub expires_in: Option<u64>,
}

impl OAuthTokenResponse {
    /// When the access token of a response received at `now` expires.
    /// `None` if the response has no usable `expires_in`.
    pub fn expiry(&self, now: Timestamp) -> Option<Timestamp> {
        now.checked_add(Duration::from_secs(self.expires_in?)).ok()
    }
}

/// Errors that can occur during OAuth2 token acquisition.
#[derive(Debug, thiserror::Error)]
pub enum OAuthError {
    #[error("HTTP request to token endpoint failed: {0}")]
    HttpError(String),

    #[error("Token endpoint returned invalid response: {0}")]
    InvalidResponse(String),

    #[error("Token endpoint returned error (HTTP {status}): {body}")]
    TokenEndpointError { status: u16, body: String },
}

/// Acquire an OAuth2 token by POSTing form-encoded credentials to a token endpoint.
///
/// Uses the provided Tower service (typically the inner HTTP client) to make
/// the request. This ensures token acquisition shares the same transport
/// configuration (TLS, proxies, connection pool) as regular API requests.
///
/// # Arguments
///
/// * `inner` - A Tower service that can make HTTP requests. The caller is
///   responsible for readying this service before calling `acquire_token`.
/// * `endpoint` - The OAuth2 token endpoint URL.
/// * `form_body` - The URL-encoded form body (e.g., `grant_type=refresh_token&...`).
/// * `authorization` - An optional pre-built `Authorization` header value (e.g.,
///   `Basic base64(client_id:client_secret)` for the client credentials grant).
///
/// # Type Parameters
///
/// * `ReqBody` - The request body type. Must be constructible from [`Bytes`]
///   so we can create the form-encoded POST body.
/// * `ResBody` - The response body type. Must implement [`Body`] so we can
///   read and parse the JSON token response.
pub(crate) async fn acquire_token<S, ReqBody, ResBody>(
    inner: &mut S,
    endpoint: &str,
    form_body: String,
    authorization: Option<String>,
) -> Result<OAuthTokenResponse, OAuthError>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>>,
    S::Future: Send,
    S::Error: fmt::Debug,
    ReqBody: From<Bytes>,
    ResBody: Body,
    ResBody::Data: Buf,
    ResBody::Error: fmt::Debug,
{
    debug!(endpoint = %endpoint, "POSTing to token endpoint");

    let body = ReqBody::from(Bytes::from(form_body));
    let mut request = Request::post(endpoint)
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body)
        .map_err(|e| OAuthError::HttpError(format!("failed to build token request: {e}")))?;
    if let Some(authorization) = authorization {
        let mut header = HeaderValue::try_from(authorization)
            .map_err(|e| OAuthError::HttpError(format!("failed to build token request: {e}")))?;
        // Keeps the client credentials out of the debug output of the request.
        header.set_sensitive(true);
        request.headers_mut().insert(AUTHORIZATION, header);
    }

    let response = inner
        .call(request)
        .await
        .map_err(|e| OAuthError::HttpError(format!("{e:?}")))?;

    let status = response.status();
    debug!(status = %status, "token endpoint responded");

    let collected = BodyExt::collect(response.into_body())
        .await
        .map_err(|e| OAuthError::HttpError(format!("failed to read token response body: {e:?}")))?;
    let bytes = collected.to_bytes();

    if !status.is_success() {
        let body = String::from_utf8_lossy(&bytes).to_string();
        warn!(status = status.as_u16(), body = %body, "token endpoint returned error");
        return Err(OAuthError::TokenEndpointError {
            status: status.as_u16(),
            body,
        });
    }

    let token_response: OAuthTokenResponse =
        serde_json::from_slice(&bytes).map_err(|e| OAuthError::InvalidResponse(e.to_string()))?;
    debug!(
        has_refresh_token = token_response.refresh_token.is_some(),
        expires_in = ?token_response.expires_in,
        "token acquired successfully"
    );
    Ok(token_response)
}

/// An in-memory cached OAuth2 access token with optional expiry tracking.
///
/// Tokens are cached to avoid making token endpoint requests on every API call.
/// The middleware checks [`is_expired()`](CachedToken::is_expired) before each
/// request and only refreshes when the token has expired (or is about to).
#[derive(Debug, Clone)]
pub struct CachedToken {
    /// The access token, for use in an `Authorization: Bearer` header.
    pub access_token: SecretString,

    /// When the token expires. `None` means the token has no known expiry
    /// and is treated as valid until the server rejects it.
    pub expires_at: Option<Timestamp>,
}

/// How long before its expiry a token counts as expired, to account for clock
/// skew and network latency: a token must not expire in flight.
const TOKEN_EXPIRY_BUFFER: SignedDuration = SignedDuration::from_secs(30);

impl CachedToken {
    pub fn new(access_token: SecretString, expires_at: Option<Timestamp>) -> Self {
        CachedToken {
            access_token,
            expires_at,
        }
    }

    /// Create a cached token from an OAuth2 token response that was just received.
    pub fn from_response(response: &OAuthTokenResponse) -> Self {
        Self::new(
            response.access_token.clone(),
            response.expiry(Timestamp::now()),
        )
    }

    /// Check if the token has expired (or is about to expire).
    ///
    /// Returns `false` if the token has no known expiry — we can't know
    /// it's expired without expiry information, so we assume it's valid
    /// and let the server tell us otherwise.
    pub fn is_expired(&self) -> bool {
        self.expires_at.is_some_and(|expires_at| {
            expires_at.duration_since(Timestamp::now()) <= TOKEN_EXPIRY_BUFFER
        })
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;
    use secrecy::ExposeSecret;

    use super::*;

    #[rstest]
    #[case::no_known_expiry(None, false)]
    #[case::expires_later(Some(3600), false)]
    #[case::expires_within_the_buffer(Some(10), true)]
    #[case::has_expired(Some(-3600), true)]
    fn a_token_is_expired_a_buffer_before_its_expiry(
        #[case] expires_in: Option<i64>,
        #[case] expected: bool,
    ) {
        let expires_at =
            expires_in.map(|seconds| Timestamp::now() + SignedDuration::from_secs(seconds));

        assert_eq!(
            CachedToken::new("t".into(), expires_at).is_expired(),
            expected
        );
    }

    #[test]
    fn debug_output_of_a_token_response_hides_the_tokens() {
        let response = OAuthTokenResponse {
            access_token: "the-access-token".into(),
            refresh_token: Some("the-refresh-token".into()),
            expires_in: Some(3600),
        };

        let debug = format!("{response:?}");

        assert!(!debug.contains("the-access-token"), "{debug}");
        assert!(!debug.contains("the-refresh-token"), "{debug}");
    }

    #[test]
    fn debug_output_of_a_cached_token_hides_the_token() {
        let token = CachedToken::new("the-access-token".into(), None);

        let debug = format!("{token:?}");

        assert!(!debug.contains("the-access-token"), "{debug}");
    }

    #[test]
    fn token_response_expiry_adds_expires_in() {
        let now: Timestamp = "2026-11-18T10:00:00Z".parse().unwrap();
        let response = |expires_in| OAuthTokenResponse {
            access_token: "access".into(),
            refresh_token: None,
            expires_in,
        };

        assert_eq!(
            response(Some(3600)).expiry(now),
            Some("2026-11-18T11:00:00Z".parse().unwrap())
        );
        assert_eq!(response(None).expiry(now), None);
        assert_eq!(response(Some(u64::MAX)).expiry(now), None);
    }

    #[test]
    fn from_response_expires_when_the_response_says() {
        let response = |expires_in| OAuthTokenResponse {
            access_token: "access".into(),
            refresh_token: None,
            expires_in,
        };
        let before = Timestamp::now();

        let expiring = CachedToken::from_response(&response(Some(3600)));
        let lasting = CachedToken::from_response(&response(None));

        let expected = before + SignedDuration::from_hours(1);
        assert!(expiring.expires_at.is_some_and(|expires_at| {
            expires_at >= expected && expires_at <= expected + SignedDuration::from_secs(5)
        }));
        assert_eq!(lasting.expires_at, None);
    }

    #[test]
    fn token_response_reads_the_fields_of_the_token_endpoint() {
        let response: OAuthTokenResponse = serde_json::from_str(
            r#"{"access_token": "my-token", "refresh_token": "my-refresh", "expires_in": 3600, "token_type": "Bearer"}"#,
        )
        .unwrap();

        assert_eq!(response.access_token.expose_secret(), "my-token");
        assert_eq!(
            response
                .refresh_token
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("my-refresh")
        );
        assert_eq!(response.expires_in, Some(3600));
    }

    #[test]
    fn token_response_needs_only_an_access_token() {
        let response: OAuthTokenResponse =
            serde_json::from_str(r#"{"access_token": "minimal"}"#).unwrap();

        assert_eq!(response.access_token.expose_secret(), "minimal");
        assert!(response.refresh_token.is_none());
        assert_eq!(response.expires_in, None);
    }

    #[test]
    fn token_response_without_an_access_token_is_invalid() {
        let result = serde_json::from_str::<OAuthTokenResponse>(r#"{"refresh_token": "oops"}"#);

        assert!(result.is_err());
    }
}
