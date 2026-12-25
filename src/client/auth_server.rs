//! Discovery of the OAuth Authorization Server that issues `user_account`
//! tokens (RFC 8414).

use std::fmt;

use bytes::Bytes;
use chrono::{DateTime, TimeDelta, Utc};
use http::{
    HeaderMap, Request, Response, StatusCode,
    header::{ACCEPT, CACHE_CONTROL, EXPIRES},
};
use http_body::Body;
use http_body_util::BodyExt;
use tower::{Service, ServiceExt};
use tracing::debug;
use url::Url;

use crate::{
    config::auth_server::{AuthServerMetadata, CachedAuthServerMetadata},
    https_url::HttpsUrl,
};

const WELL_KNOWN_PATH: &str = "/.well-known/oauth-authorization-server";

/// How long metadata is cached when the response says nothing about caching.
/// Same as the Go Atlas SDK.
const DEFAULT_CACHE_TTL: TimeDelta = TimeDelta::days(7);

/// What can go wrong when discovering an Authorization Server, apart from
/// the transport.
#[derive(Debug, thiserror::Error)]
pub enum DiscoveryError {
    /// The discovery request could not be built.
    #[error("failed to build the authorization server discovery request: {0}")]
    InvalidRequest(#[source] http::Error),

    /// The body of the discovery response could not be read.
    #[error("failed to read the authorization server discovery response: {0}")]
    ReadResponse(String),

    /// The discovery endpoint answered with an error status.
    #[error("authorization server discovery endpoint returned HTTP {0}")]
    Status(StatusCode),

    /// The discovery document is not valid metadata.
    #[error("authorization server discovery response is invalid: {0}")]
    InvalidMetadata(#[source] serde_json::Error),

    /// The discovery document is about another Authorization Server.
    #[error("authorization server discovery issuer {actual} does not match issuer {expected}")]
    // Boxed: two parsed URLs would make every error of the middleware large.
    IssuerMismatch {
        expected: Box<HttpsUrl>,
        actual: Box<HttpsUrl>,
    },
}

/// Why [`discover`] failed. `E` is the error of the inner service.
#[derive(Debug, thiserror::Error)]
pub(crate) enum DiscoverError<E> {
    /// The discovery request did not get an answer.
    #[error("inner service error: {0}")]
    Inner(E),
    #[error(transparent)]
    Discovery(#[from] DiscoveryError),
}

/// Fetch the metadata of `issuer` through the provided Tower service. `now`
/// is when the request is sent: the metadata is cached from then on.
pub(crate) async fn discover<S, ReqBody, ResBody>(
    inner: &mut S,
    issuer: &HttpsUrl,
    now: DateTime<Utc>,
) -> Result<CachedAuthServerMetadata, DiscoverError<S::Error>>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>>,
    ReqBody: From<Bytes>,
    ResBody: Body,
    ResBody::Error: fmt::Debug,
{
    let url = discovery_url(issuer);
    debug!(url = %url, "discovering authorization server");

    let request = Request::get(url.as_str())
        .header(ACCEPT, "application/json")
        .body(ReqBody::from(Bytes::new()))
        .map_err(DiscoveryError::InvalidRequest)?;

    let response = inner.oneshot(request).await.map_err(DiscoverError::Inner)?;

    if !response.status().is_success() {
        return Err(DiscoveryError::Status(response.status()).into());
    }

    let (parts, body) = response.into_parts();
    let body = BodyExt::collect(body)
        .await
        // The error of a body is only known to be `Debug`.
        .map_err(|e| DiscoveryError::ReadResponse(format!("{e:?}")))?
        .to_bytes();

    let metadata: AuthServerMetadata =
        serde_json::from_slice(&body).map_err(DiscoveryError::InvalidMetadata)?;
    if metadata.issuer != *issuer {
        return Err(DiscoveryError::IssuerMismatch {
            expected: Box::new(issuer.clone()),
            actual: Box::new(metadata.issuer),
        }
        .into());
    }

    Ok(CachedAuthServerMetadata {
        metadata,
        cache_expiry: cache_expiry(&parts.headers, now),
    })
}

/// The well-known path goes in front of the issuer's own path, which loses
/// its trailing `/` first (RFC 8414 §3.1).
fn discovery_url(issuer: &HttpsUrl) -> Url {
    let mut url = issuer.as_url().clone();
    let path = format!("{WELL_KNOWN_PATH}{}", url.path().trim_end_matches('/'));
    url.set_path(&path);
    url.set_query(None);
    url.set_fragment(None);
    url
}

/// When a discovery response received at `now` has to be fetched again.
///
/// Same rules as the Go Atlas SDK: `no-cache`/`no-store` expire at once, then
/// `max-age`, then `Expires`, then the default lifetime.
fn cache_expiry(headers: &HeaderMap, now: DateTime<Utc>) -> DateTime<Utc> {
    let mut max_age = None;
    let directives = headers
        .get_all(CACHE_CONTROL)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','));

    for directive in directives {
        let (name, value) = match directive.split_once('=') {
            Some((name, value)) => (name.trim(), Some(value.trim().trim_matches('"'))),
            None => (directive.trim(), None),
        };

        if name.eq_ignore_ascii_case("no-cache") || name.eq_ignore_ascii_case("no-store") {
            return now;
        }
        if name.eq_ignore_ascii_case("max-age")
            && let Some(seconds) = value.and_then(|value| value.parse::<u32>().ok())
        {
            max_age = Some(TimeDelta::seconds(i64::from(seconds)));
        }
    }

    let expires = || {
        let expires = headers.get(EXPIRES)?.to_str().ok()?;
        let expires = DateTime::parse_from_rfc2822(expires).ok()?;
        Some(expires.with_timezone(&Utc))
    };

    max_age
        .map(|max_age| now + max_age)
        .or_else(expires)
        .unwrap_or(now + DEFAULT_CACHE_TTL)
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;
    use rstest::rstest;

    use super::*;
    use crate::client::test_support::metadata_document;
    use crate::test_http::{MockHttpService, TransportError, broken_body_service, response};

    const ISSUER: &str = "https://authorize.mongodb.com";

    fn now() -> DateTime<Utc> {
        "2026-11-18T10:00:00Z".parse().unwrap()
    }

    /// Discovers [`ISSUER`] at a server that answers with `status` and `body`
    /// and `Cache-Control: max-age=60`. Also returns the URI it was asked for.
    async fn discover_with(
        status: StatusCode,
        body: String,
    ) -> (
        Result<CachedAuthServerMetadata, DiscoverError<TransportError>>,
        http::Uri,
    ) {
        let mut answer = response(status, body);
        answer
            .headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("max-age=60"));
        let mut service = MockHttpService::new(vec![answer]);

        let result = discover(&mut service, &HttpsUrl::new(ISSUER).unwrap(), now()).await;

        let requested = service.take_captured_requests().remove(0).uri;
        (result, requested)
    }

    fn headers(pairs: &[(http::HeaderName, &'static str)]) -> HeaderMap {
        pairs
            .iter()
            .map(|(name, value)| (name.clone(), HeaderValue::from_static(value)))
            .collect()
    }

    #[rstest]
    #[case(
        ISSUER,
        "https://authorize.mongodb.com/.well-known/oauth-authorization-server"
    )]
    #[case(
        "https://authorize.mongodb.com/",
        "https://authorize.mongodb.com/.well-known/oauth-authorization-server"
    )]
    #[case(
        "https://example.com/tenant/a?x=1#y",
        "https://example.com/.well-known/oauth-authorization-server/tenant/a"
    )]
    #[case(
        "https://example.com/tenant/",
        "https://example.com/.well-known/oauth-authorization-server/tenant"
    )]
    fn discovery_url_puts_the_well_known_path_before_the_issuer_path(
        #[case] issuer: &str,
        #[case] expected: &str,
    ) {
        let url = discovery_url(&HttpsUrl::new(issuer).unwrap());

        assert_eq!(url.as_str(), expected);
    }

    const EXPIRES_AT_NOON: (http::HeaderName, &str) = (EXPIRES, "Wed, 18 Nov 2026 12:00:00 GMT");

    #[rstest]
    #[case::no_headers(&[], "2026-11-25T10:00:00Z")]
    #[case::max_age(&[(CACHE_CONTROL, "public, max-age=3600")], "2026-11-18T11:00:00Z")]
    #[case::max_age_wins_over_expires(
        &[(CACHE_CONTROL, "Max-Age=\"60\""), EXPIRES_AT_NOON],
        "2026-11-18T10:01:00Z"
    )]
    #[case::no_store(&[(CACHE_CONTROL, "max-age=3600, no-store")], "2026-11-18T10:00:00Z")]
    #[case::no_cache(&[(CACHE_CONTROL, "no-cache, max-age=3600")], "2026-11-18T10:00:00Z")]
    #[case::unreadable_max_age(
        &[(CACHE_CONTROL, "max-age=soon"), EXPIRES_AT_NOON],
        "2026-11-18T12:00:00Z"
    )]
    #[case::unreadable_expires(&[(EXPIRES, "tomorrow")], "2026-11-25T10:00:00Z")]
    fn cache_expiry_follows_the_cache_headers(
        #[case] pairs: &[(http::HeaderName, &'static str)],
        #[case] expected: &str,
    ) {
        let now: DateTime<Utc> = "2026-11-18T10:00:00Z".parse().unwrap();
        let expected: DateTime<Utc> = expected.parse().unwrap();

        assert_eq!(cache_expiry(&headers(pairs), now), expected);
    }

    #[tokio::test]
    async fn discover_returns_the_metadata_with_its_cache_expiry() {
        let (result, requested) =
            discover_with(StatusCode::OK, metadata_document(ISSUER).to_string()).await;
        let cached = result.unwrap();

        assert_eq!(
            requested,
            "https://authorize.mongodb.com/.well-known/oauth-authorization-server"
        );
        assert_eq!(
            cached.metadata.token_endpoint.as_str(),
            "https://authorize.mongodb.com/token"
        );
        assert_eq!(cached.cache_expiry, now() + TimeDelta::seconds(60));
    }

    #[tokio::test]
    async fn discover_rejects_metadata_of_another_issuer() {
        let (result, _) = discover_with(
            StatusCode::OK,
            metadata_document("https://evil.example").to_string(),
        )
        .await;

        assert!(matches!(
            result,
            Err(DiscoverError::Discovery(
                DiscoveryError::IssuerMismatch { .. }
            ))
        ));
    }

    #[tokio::test]
    async fn discover_rejects_an_error_status() {
        let (result, _) =
            discover_with(StatusCode::NOT_FOUND, metadata_document(ISSUER).to_string()).await;

        assert!(matches!(
            result,
            Err(DiscoverError::Discovery(DiscoveryError::Status(
                StatusCode::NOT_FOUND
            )))
        ));
    }

    #[tokio::test]
    async fn a_discovery_response_that_cannot_be_read_is_a_read_error() {
        let result = discover(
            &mut broken_body_service(),
            &HttpsUrl::new(ISSUER).unwrap(),
            now(),
        )
        .await;

        assert!(matches!(
            result,
            Err(DiscoverError::Discovery(DiscoveryError::ReadResponse(_)))
        ));
    }

    #[tokio::test]
    async fn discover_rejects_an_invalid_document() {
        let (result, _) = discover_with(StatusCode::OK, r#"{"issuer": 1}"#.to_string()).await;

        assert!(matches!(
            result,
            Err(DiscoverError::Discovery(DiscoveryError::InvalidMetadata(_)))
        ));
    }
}
