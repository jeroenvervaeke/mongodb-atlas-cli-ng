use std::{fmt, str::FromStr};

use serde::Deserialize;
use url::Url;

/// The URL every API request and token endpoint starts with.
///
/// An absolute `http://` or `https://` URL with a host, and without a
/// username, password, query or fragment. Credentials are refused because
/// the URL is logged and printed as it is. `http` is allowed for Ops Manager and local test servers. It
/// never ends in `/`. It is kept in the normalised form of the `url` crate:
/// surrounding whitespace is gone and a space in the path is percent-encoded.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize)]
#[serde(try_from = "String")]
pub struct BaseUrl {
    /// `Url` keeps `/` as the path of a URL that has none, so the text form
    /// is trimmed again where it is read.
    parsed: Url,
}

/// A value that is not a [`BaseUrl`].
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error(
    "invalid base URL {0:?}: must be an absolute http or https URL without a username, password, query or fragment"
)]
pub struct InvalidBaseUrl(String);

/// A path that [`BaseUrl::endpoint`] refused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("invalid path {0:?}: must not have a `.` or `..` segment, a `\\`, a tab or a line break")]
pub struct InvalidEndpointPath(String);

/// How a rejected URL is shown in an error message. One with an `@` may hold
/// a password, which must stay out of messages and logs, so it is not shown.
pub(crate) fn shown(rejected: String) -> String {
    if rejected.contains('@') {
        return "<not shown: it may hold a password>".to_string();
    }
    rejected
}

/// Whether the URL has no username and no password.
pub(crate) fn has_no_credentials(url: &Url) -> bool {
    url.username().is_empty() && url.password().is_none()
}

impl BaseUrl {
    pub fn new(url: impl Into<String>) -> Result<Self, InvalidBaseUrl> {
        let raw = url.into();
        match Url::parse(&raw) {
            Ok(mut parsed)
                if matches!(parsed.scheme(), "http" | "https")
                    && parsed.has_host()
                    && parsed.query().is_none()
                    && parsed.fragment().is_none()
                    && has_no_credentials(&parsed) =>
            {
                let path = parsed.path().trim_end_matches('/').to_string();
                parsed.set_path(&path);
                Ok(Self { parsed })
            }
            _ => Err(InvalidBaseUrl(shown(raw))),
        }
    }

    /// The URL, without a trailing `/`.
    pub fn as_str(&self) -> &str {
        self.parsed.as_str().trim_end_matches('/')
    }

    /// The endpoint at `path` under this base URL.
    ///
    /// `path` is only ever a path under the base URL: it cannot change the
    /// host, a missing leading `/` is added, and a `?` or `#` in it is
    /// percent-encoded instead of starting a query or fragment. A path with a
    /// `.` or `..` segment or a `\` is refused: the `url` crate resolves
    /// those, which would move the endpoint out from under the base URL. A
    /// tab or a line break is refused too: the `url` crate drops those, which
    /// would address another resource than the one that is written.
    pub fn endpoint(&self, path: &str) -> Result<Url, InvalidEndpointPath> {
        let mut endpoint = self.parsed.clone();
        let base_path = endpoint.path().trim_end_matches('/');
        let joined = format!("{base_path}/{}", path.trim_start_matches('/'));
        endpoint.set_path(&joined);

        // The `url` crate reads a `\` as a `/` and drops a tab or a line
        // break. Resolving a dot segment drops segments, or at the end of
        // the path leaves an empty one behind.
        let segments = endpoint.path_segments().map_or(0, Iterator::count);
        let is_unchanged = !path.contains(['\\', '\t', '\n', '\r'])
            && segments == joined.split('/').skip(1).count()
            && endpoint.path().ends_with('/') == joined.ends_with('/');
        if is_unchanged {
            Ok(endpoint)
        } else {
            Err(InvalidEndpointPath(path.to_string()))
        }
    }
}

impl TryFrom<String> for BaseUrl {
    type Error = InvalidBaseUrl;

    fn try_from(url: String) -> Result<Self, Self::Error> {
        Self::new(url)
    }
}

impl FromStr for BaseUrl {
    type Err = InvalidBaseUrl;

    fn from_str(url: &str) -> Result<Self, Self::Err> {
        Self::new(url)
    }
}

impl fmt::Display for BaseUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case("https://cloud.mongodb.com", "https://cloud.mongodb.com")]
    #[case("https://cloud.mongodb.com/", "https://cloud.mongodb.com")]
    #[case("http://localhost:8080//", "http://localhost:8080")]
    #[case("https://example.com/opsmanager/", "https://example.com/opsmanager")]
    #[case("https://cloud.mongodb.com \n", "https://cloud.mongodb.com")]
    #[case(" https://example.com", "https://example.com")]
    #[case("https://example.com/a b/", "https://example.com/a%20b")]
    #[case("https:\\\\example.com\\ops", "https://example.com/ops")]
    fn accepts_http_and_https_urls_without_their_trailing_slash(
        #[case] url: &str,
        #[case] expected: &str,
    ) {
        assert_eq!(BaseUrl::new(url).unwrap().as_str(), expected);
    }

    #[rstest]
    #[case(
        "https://cloud.mongodb.com",
        "https://cloud.mongodb.com/api/oauth/token"
    )]
    #[case(
        "https://example.com/opsmanager/",
        "https://example.com/opsmanager/api/oauth/token"
    )]
    fn endpoint_is_the_path_under_the_base_url(#[case] base_url: &str, #[case] expected: &str) {
        let endpoint = BaseUrl::new(base_url).unwrap().endpoint("/api/oauth/token");

        assert_eq!(endpoint.unwrap().as_str(), expected);
    }

    #[rstest]
    #[case("api/x", "https://example.com/ops/api/x")]
    #[case(".evil.example/x", "https://example.com/ops/.evil.example/x")]
    #[case("@evil.example/x", "https://example.com/ops/@evil.example/x")]
    #[case("//evil.example/x", "https://example.com/ops/evil.example/x")]
    #[case("/x?y=1#z", "https://example.com/ops/x%3Fy=1%23z")]
    #[case("/x/", "https://example.com/ops/x/")]
    fn endpoint_keeps_the_path_a_path_under_the_base_url(
        #[case] path: &str,
        #[case] expected: &str,
    ) {
        let endpoint = BaseUrl::new("https://example.com/ops")
            .unwrap()
            .endpoint(path);

        assert_eq!(endpoint.unwrap().as_str(), expected);
    }

    #[rstest]
    #[case("/a/../../x")]
    #[case("/a/%2e%2e/%2e%2e/x")]
    #[case("/a\\..\\..\\x")]
    #[case("/a/..")]
    #[case("/a/./b")]
    #[case("/a/.")]
    #[case("/a\\b")]
    #[case("/a\tb")]
    #[case("/a\nb")]
    #[case("/a\rb")]
    #[case("/..")]
    #[case("/.")]
    fn endpoint_refuses_a_path_that_would_not_stay_as_it_is_written(
        #[case] path: &str,
        #[values("https://example.com", "https://example.com/ops")] base_url: &str,
    ) {
        let endpoint = BaseUrl::new(base_url).unwrap().endpoint(path);

        assert_eq!(endpoint, Err(InvalidEndpointPath(path.to_string())));
    }

    #[test]
    fn deserializing_goes_through_new() {
        let base_url: BaseUrl = serde_json::from_str(r#""https://example.com/""#).unwrap();

        assert_eq!(base_url.as_str(), "https://example.com");
        assert!(serde_json::from_str::<BaseUrl>(r#""ftp://x""#).is_err());
    }

    #[rstest]
    #[case("")]
    #[case("cloud.mongodb.com")]
    #[case("/relative")]
    #[case("ftp://cloud.mongodb.com")]
    #[case("https://")]
    #[case("https://cloud.mongodb.com?x=1")]
    #[case("https://cloud.mongodb.com/#frag")]
    #[case("https://user:pw@example.com")]
    #[case("https://user@example.com")]
    fn rejects_everything_else(#[case] url: &str) {
        assert!(BaseUrl::new(url).is_err());
    }

    #[test]
    fn the_error_names_the_rejected_value() {
        let error = BaseUrl::new("ftp://example.com").unwrap_err();

        assert!(error.to_string().contains("ftp://example.com"));
    }

    #[test]
    fn the_error_does_not_show_a_password() {
        let error = BaseUrl::new("https://user:hunter2@example.com").unwrap_err();

        assert!(!error.to_string().contains("hunter2"));
    }
}
