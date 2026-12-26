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
use std::str::Utf8Error;

use http::header::{InvalidHeaderValue, WWW_AUTHENTICATE};
use http::{HeaderValue, Method, Response, StatusCode};

use tower::BoxError;

use crate::secrets::ApiKeys;

const DIGEST_SCHEME: &[u8] = b"digest";

/// What can go wrong when answering a Digest challenge.
#[derive(Debug, thiserror::Error)]
pub enum DigestError {
    /// The Digest challenge of the server is not text.
    #[error("the Digest challenge is not UTF-8: {0}")]
    InvalidChallengeText(#[source] Utf8Error),

    /// The Digest challenge of the server could not be parsed.
    #[error("the Digest challenge is invalid: {0}")]
    InvalidChallenge(#[source] BoxError),

    /// The response to the challenge could not be computed.
    #[error("failed to compute the Digest response: {0}")]
    ComputeResponse(#[source] BoxError),

    /// The computed response cannot be sent in an `Authorization` header.
    #[error("the Digest response contains characters that are invalid in a header: {0}")]
    InvalidHeader(#[source] InvalidHeaderValue),
}

/// The `Authorization: Digest ...` header that answers the Digest challenge
/// of `response`, for a request with `method` to `uri` (path and query).
///
/// `Ok(None)` when `response` is not a 401 or offers no Digest challenge.
pub(crate) fn authorization<B>(
    response: &Response<B>,
    keys: &ApiKeys,
    method: &Method,
    uri: &str,
) -> Result<Option<HeaderValue>, DigestError> {
    let Some(mut challenge) = extract_digest_challenge(response)? else {
        return Ok(None);
    };
    compute_authorization_header(&mut challenge, keys, method, uri).map(Some)
}

/// The Digest challenge of a `401 Unauthorized` response.
///
/// `Ok(None)` when the response is not a 401 or offers no Digest challenge.
/// A server can offer several schemes, each in its own `WWW-Authenticate`
/// header. Several in one header are not split: only the scheme the header
/// starts with counts. Scheme names are case-insensitive (RFC 9110 §11.1).
///
/// Of several Digest challenges the first one that can be parsed counts: the
/// server offers them in order of preference (RFC 7616 §3.7), and one with an
/// unknown algorithm does not parse. When there is none, the error is that of
/// the first one.
fn extract_digest_challenge<B>(
    response: &Response<B>,
) -> Result<Option<WwwAuthenticateHeader>, DigestError> {
    if response.status() != StatusCode::UNAUTHORIZED {
        return Ok(None);
    }

    let mut first_error = None;
    for value in response.headers().get_all(WWW_AUTHENTICATE) {
        let Some(parameters) = digest_parameters(value.as_bytes()) else {
            continue;
        };
        match parse_challenge(parameters) {
            Ok(challenge) => return Ok(Some(challenge)),
            Err(e) => {
                first_error.get_or_insert(e);
            }
        }
    }
    first_error.map_or(Ok(None), Err)
}

fn parse_challenge(parameters: &[u8]) -> Result<WwwAuthenticateHeader, DigestError> {
    let parameters = str::from_utf8(parameters).map_err(DigestError::InvalidChallengeText)?;
    digest_auth::parse(parameters).map_err(|e| DigestError::InvalidChallenge(e.into()))
}

/// What follows the scheme of a Digest challenge. `None` for another scheme.
fn digest_parameters(challenge: &[u8]) -> Option<&[u8]> {
    let scheme_end = challenge.iter().position(|byte| *byte == b' ')?;
    let (scheme, parameters) = challenge.split_at(scheme_end);
    scheme
        .eq_ignore_ascii_case(DIGEST_SCHEME)
        .then_some(parameters)
}

/// The `Authorization: Digest ...` header that answers `challenge` for a
/// request with `method` to `uri` (path and query).
///
/// The public API key is the Digest username, the private one the password.
/// `challenge` is mutable because it counts how often its nonce was used.
fn compute_authorization_header(
    challenge: &mut WwwAuthenticateHeader,
    keys: &ApiKeys,
    method: &Method,
    uri: &str,
) -> Result<HeaderValue, DigestError> {
    let context = AuthContext {
        username: Cow::Borrowed(keys.public_api_key.as_str()),
        password: Cow::Borrowed(keys.private_api_key.expose()),
        uri: Cow::Borrowed(uri),
        // The body is only needed for qop=auth-int (integrity protection).
        // MongoDB Atlas uses qop=auth, which protects the method and the URI.
        body: None,
        method: HttpMethod(Cow::Borrowed(method.as_str())),
        // `None` makes digest_auth generate a random client nonce.
        cnonce: None,
    };

    let answer = challenge
        .respond(&context)
        .map_err(|e| DigestError::ComputeResponse(e.into()))?;

    let mut header =
        HeaderValue::from_str(&answer.to_string()).map_err(DigestError::InvalidHeader)?;
    header.set_sensitive(true);
    Ok(header)
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use http_body_util::Full;
    use rstest::rstest;

    use super::*;

    const DIGEST_CHALLENGE: &str = r#"Digest realm="test@example.org", qop="auth", algorithm=MD5, nonce="abc123", opaque="xyz""#;

    fn unauthorized(challenges: &[&str]) -> Response<Full<Bytes>> {
        let mut response = Response::builder().status(StatusCode::UNAUTHORIZED);
        for challenge in challenges {
            response = response.header(WWW_AUTHENTICATE, *challenge);
        }
        response.body(Full::new(Bytes::new())).unwrap()
    }

    #[rstest]
    #[case::only_digest(&[DIGEST_CHALLENGE])]
    #[case::after_another_scheme(&[r#"Basic realm="test""#, DIGEST_CHALLENGE])]
    #[case::after_an_unknown_algorithm(&[
        r#"Digest realm="r", qop="auth", algorithm=SHA-999, nonce="n""#,
        DIGEST_CHALLENGE,
    ])]
    #[case::before_an_invalid_one(&[DIGEST_CHALLENGE, "Digest this-is-not-valid"])]
    #[case::lowercase_scheme(&[r#"digest realm="test@example.org", qop="auth", nonce="abc123""#])]
    fn finds_the_digest_challenge_of_a_401(#[case] challenges: &[&str]) {
        let challenge = extract_digest_challenge(&unauthorized(challenges))
            .unwrap()
            .unwrap();

        assert_eq!(challenge.realm, "test@example.org");
        assert_eq!(challenge.nonce, "abc123");
    }

    #[rstest]
    #[case::no_challenge(&[])]
    #[case::another_scheme(&[r#"Basic realm="test""#])]
    #[case::scheme_that_starts_with_digest(&[r#"DigestX realm="test""#])]
    fn a_401_without_digest_challenge_has_none(#[case] challenges: &[&str]) {
        let challenge = extract_digest_challenge(&unauthorized(challenges)).unwrap();

        assert!(challenge.is_none());
    }

    #[test]
    fn a_response_that_is_not_a_401_has_no_challenge() {
        let response = Response::builder()
            .status(StatusCode::OK)
            .header(WWW_AUTHENTICATE, DIGEST_CHALLENGE)
            .body(Full::new(Bytes::new()))
            .unwrap();

        assert!(extract_digest_challenge(&response).unwrap().is_none());
    }

    #[test]
    fn a_digest_challenge_that_cannot_be_parsed_is_an_error() {
        let result = extract_digest_challenge(&unauthorized(&["Digest this-is-not-valid"]));

        assert!(matches!(result, Err(DigestError::InvalidChallenge(_))));
    }

    #[test]
    fn of_two_invalid_digest_challenges_the_first_error_is_returned() {
        let result = extract_digest_challenge(&unauthorized(&[
            r#"Digest realm="r", algorithm=SHA-999, nonce="n""#,
            "Digest this-is-not-valid",
        ]));

        let error = result.unwrap_err().to_string();
        assert!(error.contains("SHA-999"), "{error}");
    }

    /// A header value may hold bytes that are not UTF-8.
    #[test]
    fn a_digest_challenge_that_is_not_text_is_an_error() {
        let response = Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header(
                WWW_AUTHENTICATE,
                http::HeaderValue::from_bytes(b"Digest realm=\"\xff\"").unwrap(),
            )
            .body(Full::new(Bytes::new()))
            .unwrap();

        let result = extract_digest_challenge(&response);

        assert!(matches!(result, Err(DigestError::InvalidChallengeText(_))));
    }

    const PUBLIC_KEY: &str = "my-public-key";
    const PRIVATE_KEY: &str = "my-private-key";

    fn keys() -> ApiKeys {
        ApiKeys::new(PUBLIC_KEY.parse().unwrap(), PRIVATE_KEY.parse().unwrap())
    }

    #[test]
    fn the_authorization_header_answers_the_challenge_with_the_api_keys() {
        let mut challenge = digest_auth::parse(DIGEST_CHALLENGE).unwrap();
        let keys = keys();

        let header =
            compute_authorization_header(&mut challenge, &keys, &Method::POST, "/api/v2/test")
                .unwrap();

        let header = header.to_str().unwrap();
        assert!(!header.contains(PRIVATE_KEY));
        let answer = digest_auth::AuthorizationHeader::parse(header).unwrap();
        assert_eq!(answer.username, PUBLIC_KEY);
        assert_eq!(answer.realm, "test@example.org");
        assert_eq!(answer.nonce, "abc123");
        assert_eq!(answer.uri, "/api/v2/test");
        assert_eq!(answer.response, expected_response(&answer));
    }

    /// The response hash of the private key and a POST, computed apart from
    /// the code under test, with the client nonce `answer` was made with.
    fn expected_response(answer: &digest_auth::AuthorizationHeader) -> String {
        let mut context = AuthContext::new_with_method(
            PUBLIC_KEY,
            PRIVATE_KEY,
            "/api/v2/test",
            None::<&[u8]>,
            HttpMethod::POST,
        );
        context.cnonce = answer.cnonce.clone().map(Cow::Owned);

        digest_auth::parse(DIGEST_CHALLENGE)
            .unwrap()
            .respond(&context)
            .unwrap()
            .response
    }

    #[test]
    fn an_answer_that_does_not_fit_in_a_header_is_an_error() {
        let mut challenge =
            digest_auth::parse("Digest realm=\"\u{e9}\", qop=\"auth\", nonce=\"n\"").unwrap();

        let result = compute_authorization_header(&mut challenge, &keys(), &Method::GET, "/x");

        assert!(matches!(result, Err(DigestError::InvalidHeader(_))));
    }

    #[test]
    fn the_authorization_header_is_sensitive() {
        let mut challenge = digest_auth::parse(DIGEST_CHALLENGE).unwrap();
        let keys = keys();

        let header =
            compute_authorization_header(&mut challenge, &keys, &Method::GET, "/api/v2/test")
                .unwrap();

        assert!(header.is_sensitive());
    }
}
