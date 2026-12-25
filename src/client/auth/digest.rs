//! The Digest flow of API keys.

use http::header::AUTHORIZATION;
use http::{Request, Response};
use tower::{Service, ServiceExt};
use tracing::debug;

use crate::client::digest;
use crate::client::error::AuthError;
use crate::secrets::ApiKeys;

/// Sends `req` without credentials and, when the server answers with a
/// Digest challenge, once more with the response to that challenge.
///
/// Any other answer is returned as it is: the endpoint needs no
/// authentication, or asks for a scheme API keys cannot answer.
pub(super) async fn handle<S, ReqBody, ResBody>(
    keys: &ApiKeys,
    mut inner: S,
    req: Request<ReqBody>,
) -> Result<Response<ResBody>, AuthError<S::Error>>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>>,
    ReqBody: Clone,
{
    let mut retry = req.clone();

    debug!(uri = %req.uri(), method = %req.method(), "sending digest probe request");
    let probe = (&mut inner).oneshot(req).await.map_err(AuthError::Inner)?;
    debug!(status = %probe.status(), "probe response received");

    let Some(mut challenge) = digest::extract_digest_challenge(&probe)? else {
        debug!("no digest challenge in response, passing through");
        return Ok(probe);
    };

    // The query is part of what the Digest response signs.
    let uri = retry
        .uri()
        .path_and_query()
        .map_or("/", |path_and_query| path_and_query.as_str());
    let authorization =
        digest::compute_authorization_header(&mut challenge, keys, retry.method(), uri)?;
    retry.headers_mut().insert(AUTHORIZATION, authorization);

    inner.oneshot(retry).await.map_err(AuthError::Inner)
}

#[cfg(test)]
mod tests {
    use http::StatusCode;
    use http::header::WWW_AUTHENTICATE;

    use super::super::AuthenticationLayer;
    use super::*;
    use crate::client::digest::DigestError;
    use crate::client::test_support::{authorization, call_api, call_url};
    use crate::test_http::{MockHttpService, ok_response, unauthorized_response};

    fn api_keys_layer() -> AuthenticationLayer {
        AuthenticationLayer::api_keys(ApiKeys::new(
            "my-public-key".parse().unwrap(),
            "my-private-key".parse().unwrap(),
        ))
    }

    fn challenge_response(challenge: &'static str) -> Response<http_body_util::Full<bytes::Bytes>> {
        let mut response = unauthorized_response();
        response
            .headers_mut()
            .insert(WWW_AUTHENTICATE, challenge.parse().unwrap());
        response
    }

    #[tokio::test]
    async fn a_digest_challenge_is_answered_with_the_api_keys() {
        let mock_svc = MockHttpService::new(vec![
            challenge_response(
                r#"Digest realm="test@example.org", qop="auth", algorithm=MD5, nonce="test-nonce-123", opaque="test-opaque""#,
            ),
            ok_response(),
        ]);

        let status = call_api(&api_keys_layer(), &mock_svc).await.unwrap();

        assert_eq!(status, StatusCode::OK);
        let captured = mock_svc.take_captured_requests();
        assert_eq!(captured.len(), 2, "expected probe + retry");
        assert!(!captured[0].headers.contains_key(AUTHORIZATION));
        assert_eq!(captured[1].uri, captured[0].uri);
        let answer = authorization(&captured[1]);
        assert!(answer.starts_with("Digest "), "{answer}");
        assert!(answer.contains(r#"username="my-public-key""#), "{answer}");
        assert!(answer.contains(r#"uri="/test""#), "{answer}");
    }

    #[tokio::test]
    async fn the_digest_answer_signs_the_path_and_the_query() {
        let mock_svc = MockHttpService::new(vec![
            challenge_response(r#"Digest realm="r", qop="auth", algorithm=MD5, nonce="n""#),
            ok_response(),
        ]);
        let url = "http://api.example.com/test?pageNum=2";

        let status = call_url(&api_keys_layer(), &mock_svc, url).await.unwrap();

        assert_eq!(status, StatusCode::OK);
        let captured = mock_svc.take_captured_requests();
        let answer = authorization(&captured[1]);
        assert!(answer.contains(r#"uri="/test?pageNum=2""#), "{answer}");
    }

    #[tokio::test]
    async fn a_response_that_is_not_a_401_is_passed_through() {
        let mock_svc = MockHttpService::new(vec![ok_response()]);

        let status = call_api(&api_keys_layer(), &mock_svc).await.unwrap();

        assert_eq!(status, StatusCode::OK);
        assert_eq!(mock_svc.take_captured_requests().len(), 1);
    }

    #[tokio::test]
    async fn a_401_without_digest_challenge_is_passed_through() {
        let mock_svc = MockHttpService::new(vec![challenge_response(r#"Basic realm="test""#)]);

        let status = call_api(&api_keys_layer(), &mock_svc).await.unwrap();

        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(mock_svc.take_captured_requests().len(), 1);
    }

    #[tokio::test]
    async fn a_digest_challenge_that_cannot_be_parsed_is_an_error() {
        let mock_svc = MockHttpService::new(vec![challenge_response("Digest this-is-not-valid")]);

        let error = call_api(&api_keys_layer(), &mock_svc).await.unwrap_err();

        assert!(
            matches!(
                error,
                AuthError::DigestAuthFailed(DigestError::InvalidChallenge(_))
            ),
            "{error:?}"
        );
    }
}
