//! HTTP Digest authentication helpers.
//!
//! This module provides functions for the HTTP Digest authentication
//! challenge-response flow, using the [`digest_auth`] crate for the
//! cryptographic heavy lifting.
//!
//! # How HTTP Digest Auth Works
//!
//! Unlike Basic auth (which sends credentials in plaintext), Digest auth
//! uses a challenge-response protocol that never sends the password over
//! the wire:
//!
//! ```text
//! Client                              Server
//!   |                                    |
//!   |--- GET /resource (no auth) ------->|
//!   |                                    |
//!   |<-- 401 + WWW-Authenticate: --------|
//!   |    Digest realm="...",             |
//!   |    nonce="...", qop="auth"         |
//!   |                                    |
//!   |--- GET /resource + Authorization: -|
//!   |    Digest username="...",          |
//!   |    response="<hash>", ...          |
//!   |                                    |
//!   |<-- 200 OK -------------------------|
//! ```
//!
//! The response hash is computed as:
//! ```text
//! HA1 = H(username:realm:password)
//! HA2 = H(method:uri)
//! response = H(HA1:nonce:nc:cnonce:qop:HA2)
//! ```
//!
//! Where `H` is typically MD5 (RFC 2617) or SHA-256 (RFC 7616). The
//! [`digest_auth`] crate supports both and negotiates based on the
//! server's `algorithm` parameter.

use std::borrow::Cow;

use digest_auth::{AuthContext, HttpMethod, WwwAuthenticateHeader};
use http::header::{InvalidHeaderValue, ToStrError, WWW_AUTHENTICATE};
use http::{HeaderValue, Response, StatusCode};

/// Why a Digest challenge could not be answered.
#[derive(Debug, thiserror::Error)]
pub enum DigestError {
    #[error("non-ASCII WWW-Authenticate header: {0}")]
    ChallengeNotAscii(#[from] ToStrError),

    #[error("failed to parse digest challenge: {0}")]
    InvalidChallenge(#[source] digest_auth::Error),

    #[error("failed to compute digest response: {0}")]
    Answer(#[source] digest_auth::Error),

    #[error("digest header contains invalid characters: {0}")]
    InvalidHeader(#[from] InvalidHeaderValue),
}

/// The `Authorization: Digest ...` header that answers the challenge in `response`.
///
/// Returns `Ok(None)` if the response is not a Digest challenge:
/// - The response status is not 401
/// - There's no `WWW-Authenticate` header
/// - The `WWW-Authenticate` header uses a different scheme (e.g., Basic)
///
/// # Arguments
///
/// * `username` - The public API key.
/// * `password` - The private API key.
/// * `method` - The HTTP method of the request to authorize (e.g., "GET").
/// * `uri` - The path and query of that request (e.g., "/api/atlas/v2/groups").
pub fn authorization_header<B>(
    response: &Response<B>,
    username: &str,
    password: &str,
    method: &str,
    uri: &str,
) -> Result<Option<HeaderValue>, DigestError> {
    let Some(mut challenge) = challenge(response)? else {
        return Ok(None);
    };

    let context = AuthContext {
        username: Cow::Borrowed(username),
        password: Cow::Borrowed(password),
        uri: Cow::Borrowed(uri),
        // The body is only needed for qop=auth-int (integrity protection).
        // MongoDB Atlas uses qop=auth, which only protects the URI.
        body: None,
        method: HttpMethod(Cow::Borrowed(method)),
        // digest_auth generates a random client nonce.
        cnonce: None,
    };
    let answer = challenge.respond(&context).map_err(DigestError::Answer)?;

    let mut header = HeaderValue::from_str(&answer.to_string())?;
    // Keeps the answer out of the debug output of the request.
    header.set_sensitive(true);
    Ok(Some(header))
}

/// The Digest challenge of a `401 Unauthorized` response, if it has one.
fn challenge<B>(response: &Response<B>) -> Result<Option<WwwAuthenticateHeader>, DigestError> {
    if response.status() != StatusCode::UNAUTHORIZED {
        return Ok(None);
    }
    let Some(www_authenticate) = response.headers().get(WWW_AUTHENTICATE) else {
        return Ok(None);
    };
    let www_authenticate = www_authenticate.to_str()?;
    if !www_authenticate.starts_with("Digest ") {
        return Ok(None);
    }

    digest_auth::parse(www_authenticate)
        .map(Some)
        .map_err(DigestError::InvalidChallenge)
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use http_body_util::Full;
    use rstest::rstest;

    use super::*;

    fn response(status: StatusCode, www_authenticate: Option<&str>) -> Response<Full<Bytes>> {
        let mut response = Response::builder().status(status);
        if let Some(value) = www_authenticate {
            response = response.header(WWW_AUTHENTICATE, value);
        }
        response.body(Full::new(Bytes::new())).unwrap()
    }

    fn header_for(response: &Response<Full<Bytes>>) -> Option<HeaderValue> {
        authorization_header(
            response,
            "my-username",
            "my-password",
            "GET",
            "/api/v2/test",
        )
        .unwrap()
    }

    #[test]
    fn answers_a_digest_challenge() {
        let challenge = response(
            StatusCode::UNAUTHORIZED,
            Some(
                r#"Digest realm="test@example.org", qop="auth", algorithm=MD5, nonce="test-nonce", opaque="test-opaque""#,
            ),
        );

        let header = header_for(&challenge).unwrap();

        let header = header.to_str().unwrap();
        assert!(header.starts_with("Digest "));
        assert!(header.contains("username=\"my-username\""));
        assert!(header.contains("realm=\"test@example.org\""));
        assert!(header.contains("nonce=\"test-nonce\""));
        assert!(header.contains("uri=\"/api/v2/test\""));
        assert!(header.contains("response=\""));
    }

    #[rstest]
    #[case::not_a_401(response(StatusCode::OK, None))]
    #[case::another_scheme(response(StatusCode::UNAUTHORIZED, Some("Basic realm=\"test\"")))]
    #[case::no_challenge(response(StatusCode::UNAUTHORIZED, None))]
    fn has_no_header_for_a_response_without_a_digest_challenge(
        #[case] response: Response<Full<Bytes>>,
    ) {
        assert_eq!(header_for(&response), None);
    }
}
