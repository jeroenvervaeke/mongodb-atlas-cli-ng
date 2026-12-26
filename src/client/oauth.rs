//! OAuth2 token requests, sent through the Tower service the middleware wraps.
//!
//! The middleware gets its tokens through the **inner** service, so a token
//! request uses the same transport as an API request (TLS, proxy, connection
//! pool) and does not go through the authentication layer itself.

use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use chrono::{DateTime, TimeDelta, Utc};
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{HeaderValue, Request, Response, StatusCode};
use http_body::Body;
use serde::{Deserialize, Deserializer};
use tower::{BoxError, Service, ServiceExt};
use tracing::{debug, warn};
use url::Url;
use url::form_urlencoded::{self, Serializer};

use crate::body;
use crate::config::absent_if_empty;
use crate::secrets::{AccessToken, ClientId, ClientSecret, RefreshToken};

/// The response of an OAuth2 token endpoint.
///
/// ```json
/// {
///   "access_token": "eyJhbGciOiJ...",
///   "refresh_token": "dGhpcyBpcyBh...",
///   "expires_in": 3600
/// }
/// ```
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct OAuthTokenResponse {
    /// The access token issued by the authorization server.
    pub(crate) access_token: AccessToken,

    /// A new refresh token that replaces the one that was sent, when the
    /// server rotates refresh tokens. An empty one counts as "not rotated", as
    /// in the Authorization Code flow of the Go Atlas CLI.
    #[serde(default, deserialize_with = "absent_if_empty")]
    pub(crate) refresh_token: Option<RefreshToken>,

    /// The lifetime of the access token. The token endpoint gives it in
    /// seconds. If `None`, the token has no known expiry.
    #[serde(default, deserialize_with = "seconds")]
    pub(crate) expires_in: Option<Duration>,
}

fn seconds<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Duration>, D::Error> {
    Ok(Option::<u64>::deserialize(deserializer)?.map(Duration::from_secs))
}

impl OAuthTokenResponse {
    /// When the access token of a response received at `now` expires.
    /// `None` if the response has no usable `expires_in`.
    pub(crate) fn expiry(&self, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
        now.checked_add_signed(TimeDelta::from_std(self.expires_in?).ok()?)
    }
}

/// What can go wrong with a token, other than a request that gets no
/// answer.
#[derive(Debug, thiserror::Error)]
pub enum OAuthError {
    /// The request to the token endpoint could not be built.
    #[error("failed to build the token request: {0}")]
    InvalidRequest(#[source] http::Error),

    /// The body of the token response could not be read.
    #[error("failed to read the token response: {0}")]
    ReadResponse(#[source] BoxError),

    /// The token endpoint answered success with something that is not a
    /// token response.
    #[error("token endpoint returned an invalid response: {0}")]
    InvalidResponse(#[source] serde_json::Error),

    /// The token endpoint did not answer with a success status, for example
    /// because the refresh token is no longer valid.
    #[error("token endpoint returned an error (HTTP {status}): {body}")]
    TokenEndpointError {
        status: StatusCode,
        /// Why, when the body is an error document with a known code. `None`
        /// for anything else, such as the answer of a proxy.
        code: Option<TokenErrorCode>,
        body: String,
    },
}

/// Why a token endpoint refused a request: the `error` of its error document
/// (RFC 6749 §5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenErrorCode {
    /// The request is malformed.
    InvalidRequest,
    /// The client is not known or could not be authenticated.
    InvalidClient,
    /// The grant, such as a refresh token, is invalid, expired or revoked:
    /// the user has to log in again.
    InvalidGrant,
    /// The client may not use this grant type.
    UnauthorizedClient,
    /// The server does not support this grant type.
    UnsupportedGrantType,
    /// The requested scope is invalid or exceeds what was granted.
    InvalidScope,
}

/// The error document of a token endpoint.
#[derive(Deserialize)]
struct TokenErrorBody {
    error: TokenErrorCode,
}

/// A request for a token. No `Debug`: the form and the header hold
/// credentials.
pub(crate) struct TokenRequest {
    pub(crate) endpoint: Url,
    /// The body, as `application/x-www-form-urlencoded`.
    pub(crate) form: String,
    /// The `Authorization` header, for a grant that authenticates the client.
    pub(crate) authorization: Option<HeaderValue>,
}

impl TokenRequest {
    /// The `refresh_token` grant of a public client.
    pub(crate) fn refresh(
        endpoint: Url,
        refresh_token: &RefreshToken,
        client_id: &ClientId,
        scope: Option<&str>,
    ) -> Self {
        let mut form = Serializer::new(String::new());
        form.append_pair("grant_type", "refresh_token")
            .append_pair("refresh_token", refresh_token.expose())
            .append_pair("client_id", client_id.as_str());
        if let Some(scope) = scope {
            form.append_pair("scope", scope);
        }

        Self {
            endpoint,
            form: form.finish(),
            authorization: None,
        }
    }

    /// The `client_credentials` grant. The Atlas token endpoint wants the
    /// client credentials in a Basic header, not in the form.
    pub(crate) fn client_credentials(
        endpoint: Url,
        client_id: &ClientId,
        client_secret: &ClientSecret,
    ) -> Self {
        Self {
            endpoint,
            form: Serializer::new(String::new())
                .append_pair("grant_type", "client_credentials")
                .finish(),
            authorization: Some(basic_authorization(client_id, client_secret)),
        }
    }
}

/// The client credentials as RFC 6749 §2.3.1 wants them in a Basic header:
/// each form-urlencoded first, so a `:` in the id cannot shift the split.
/// The Go Atlas CLI (`x/oauth2`) does the same.
fn basic_authorization(client_id: &ClientId, client_secret: &ClientSecret) -> HeaderValue {
    let encode = |part: &str| form_urlencoded::byte_serialize(part.as_bytes()).collect::<String>();
    let credentials = STANDARD.encode(format!(
        "{}:{}",
        encode(client_id.as_str()),
        encode(client_secret.expose())
    ));
    let mut header = HeaderValue::from_str(&format!("Basic {credentials}"))
        .expect("base64 only has characters that are valid in a header");
    header.set_sensitive(true);
    header
}

/// Why [`acquire_token`] failed. `E` is the error of the inner service.
#[derive(Debug, thiserror::Error)]
pub(crate) enum AcquireTokenError<E> {
    /// The token request did not get an answer.
    #[error("inner service error: {0}")]
    Inner(E),
    #[error(transparent)]
    OAuth(#[from] OAuthError),
}

/// Sends `request` through `inner` and parses the answer.
pub(crate) async fn acquire_token<S, ReqBody, ResBody>(
    inner: &mut S,
    request: TokenRequest,
) -> Result<OAuthTokenResponse, AcquireTokenError<S::Error>>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>>,
    ReqBody: From<Bytes>,
    ResBody: Body,
    ResBody::Error: Into<BoxError>,
{
    let mut builder = Request::post(request.endpoint.as_str())
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(authorization) = request.authorization {
        builder = builder.header(AUTHORIZATION, authorization);
    }
    let http_request = builder
        .body(ReqBody::from(Bytes::from(request.form)))
        .map_err(OAuthError::InvalidRequest)?;

    let response = inner
        .oneshot(http_request)
        .await
        .map_err(AcquireTokenError::Inner)?;

    let status = response.status();
    debug!(status = %status, "token endpoint responded");

    let body = body::read(response.into_body())
        .await
        .map_err(OAuthError::ReadResponse)?;

    if !status.is_success() {
        let code = match serde_json::from_slice::<TokenErrorBody>(&body) {
            Ok(document) => Some(document.error),
            // Not an error document with a known code, for example the
            // answer of a proxy.
            Err(_) => None,
        };
        let body = String::from_utf8_lossy(&body).to_string();
        warn!(status = status.as_u16(), body = %body, "token endpoint returned error");
        return Err(OAuthError::TokenEndpointError { status, code, body }.into());
    }

    let token_response: OAuthTokenResponse =
        serde_json::from_slice(&body).map_err(OAuthError::InvalidResponse)?;
    debug!(
        has_refresh_token = token_response.refresh_token.is_some(),
        expires_in = ?token_response.expires_in,
        "token acquired successfully"
    );
    Ok(token_response)
}

#[cfg(test)]
mod tests {

    use http::Method;
    use http_body_util::Full;
    use rstest::rstest;

    use super::*;
    use crate::client::test_support::{TOKEN_ENDPOINT, token_endpoint};
    use crate::test_http::{MockHttpService, TransportError, broken_body_service, response};

    async fn acquire_with(
        request: TokenRequest,
        answer: Response<Full<Bytes>>,
    ) -> (
        Result<OAuthTokenResponse, AcquireTokenError<TransportError>>,
        MockHttpService,
    ) {
        let mut service = MockHttpService::new(vec![answer]);
        let result = acquire_token(&mut service, request).await;
        (result, service)
    }

    fn client_credentials_request() -> TokenRequest {
        TokenRequest {
            endpoint: token_endpoint(),
            form: "grant_type=client_credentials".to_string(),
            authorization: Some(HeaderValue::from_static("Basic x")),
        }
    }

    fn basic_header_of(client_id: &str, client_secret: &str) -> HeaderValue {
        let request = TokenRequest::client_credentials(
            token_endpoint(),
            &client_id.parse().unwrap(),
            &client_secret.parse().unwrap(),
        );
        request.authorization.unwrap()
    }

    #[test]
    fn the_basic_credentials_are_form_urlencoded_before_they_are_joined() {
        // base64 of `a%3Ab:c%25d%2Be+f`.
        assert_eq!(
            basic_header_of("a:b", "c%d+e f"),
            "Basic YSUzQWI6YyUyNWQlMkJlK2Y="
        );
    }

    #[test]
    fn the_basic_header_is_sensitive() {
        assert!(basic_header_of("id", "secret").is_sensitive());
    }

    #[tokio::test]
    async fn the_token_request_is_a_form_post_with_the_authorization_header() {
        let answer = response(StatusCode::OK, r#"{"access_token":"a"}"#);

        let (result, service) = acquire_with(client_credentials_request(), answer).await;

        assert_eq!(result.unwrap().access_token.expose(), "a");
        let requests = service.take_captured_requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].method, Method::POST);
        assert_eq!(requests[0].uri, TOKEN_ENDPOINT);
        assert_eq!(
            requests[0].headers[CONTENT_TYPE],
            "application/x-www-form-urlencoded"
        );
        assert_eq!(requests[0].headers[AUTHORIZATION], "Basic x");
        assert_eq!(requests[0].body, "grant_type=client_credentials");
    }

    #[tokio::test]
    async fn a_success_that_is_not_a_token_response_is_an_invalid_response() {
        let answer = response(StatusCode::OK, "not json");

        let (result, _) = acquire_with(client_credentials_request(), answer).await;

        assert!(matches!(
            result,
            Err(AcquireTokenError::OAuth(OAuthError::InvalidResponse(_)))
        ));
    }

    #[tokio::test]
    async fn a_token_response_that_cannot_be_read_is_a_read_error() {
        let result = acquire_token(&mut broken_body_service(), client_credentials_request()).await;

        assert!(matches!(
            result,
            Err(AcquireTokenError::OAuth(OAuthError::ReadResponse(_)))
        ));
    }

    #[rstest]
    #[case::error_document(
        StatusCode::BAD_REQUEST,
        r#"{"error":"invalid_grant"}"#,
        Some(TokenErrorCode::InvalidGrant)
    )]
    #[case::unknown_code(StatusCode::BAD_REQUEST, r#"{"error":"slow_down"}"#, None)]
    #[case::not_a_document(StatusCode::BAD_REQUEST, "invalid_grant", None)]
    #[case::redirect(StatusCode::FOUND, "moved", None)]
    #[tokio::test]
    async fn a_status_that_is_no_success_is_a_token_endpoint_error_with_its_code_and_body(
        #[case] status: StatusCode,
        #[case] body: &'static str,
        #[case] expected_code: Option<TokenErrorCode>,
    ) {
        let answer = response(status, body);

        let (result, _) = acquire_with(client_credentials_request(), answer).await;

        let Err(AcquireTokenError::OAuth(OAuthError::TokenEndpointError {
            status: actual_status,
            code,
            body: actual_body,
        })) = result
        else {
            panic!("expected a token endpoint error");
        };
        assert_eq!(
            (actual_status, code, actual_body.as_str()),
            (status, expected_code, body)
        );
    }

    fn parse(json: &str) -> Result<OAuthTokenResponse, serde_json::Error> {
        serde_json::from_str(json)
    }

    #[test]
    fn token_response_expiry_adds_expires_in() {
        let now: DateTime<Utc> = "2026-11-18T10:00:00Z".parse().unwrap();
        let response = |expires_in| OAuthTokenResponse {
            access_token: "access".parse().unwrap(),
            refresh_token: None,
            expires_in,
        };

        assert_eq!(
            response(Some(Duration::from_secs(3600))).expiry(now),
            Some("2026-11-18T11:00:00Z".parse().unwrap())
        );
        assert_eq!(response(None).expiry(now), None);
        assert_eq!(response(Some(Duration::MAX)).expiry(now), None);
        // Fits in a `TimeDelta`, but the date is out of range.
        assert_eq!(
            response(Some(Duration::from_secs(10_000_000_000_000))).expiry(now),
            None
        );
    }

    #[test]
    fn token_response_is_read_from_the_token_endpoint_format() {
        let response = parse(
            r#"{"access_token":"my-token","refresh_token":"my-refresh","expires_in":3600,"token_type":"Bearer"}"#,
        )
        .unwrap();

        assert_eq!(response.access_token.expose(), "my-token");
        assert_eq!(
            response
                .refresh_token
                .map(|token| token.expose().to_string()),
            Some("my-refresh".to_string())
        );
        assert_eq!(response.expires_in, Some(Duration::from_secs(3600)));
    }

    #[test]
    fn token_response_needs_only_an_access_token() {
        let response = parse(r#"{"access_token":"minimal"}"#).unwrap();

        assert!(response.refresh_token.is_none());
        assert!(response.expires_in.is_none());
    }

    #[rstest]
    #[case::empty(r#"{"access_token":"a","refresh_token":""}"#)]
    #[case::null(r#"{"access_token":"a","refresh_token":null}"#)]
    fn a_refresh_token_without_a_value_is_absent(#[case] json: &str) {
        assert!(parse(json).unwrap().refresh_token.is_none());
    }

    #[rstest]
    #[case::no_access_token(r#"{"refresh_token":"oops"}"#)]
    #[case::empty_access_token(r#"{"access_token":""}"#)]
    #[case::expires_in_as_text(r#"{"access_token":"a","expires_in":"3600"}"#)]
    #[case::refresh_token_as_number(r#"{"access_token":"a","refresh_token":1}"#)]
    fn token_response_rejects_a_missing_or_wrongly_typed_field(#[case] json: &str) {
        assert!(parse(json).is_err());
    }
}
