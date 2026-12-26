use std::{fmt, str::FromStr};

use serde::Deserialize;
use url::Url;

use crate::url_rules::{has_no_credentials, shown};

/// The URL every API request starts with, and every token endpoint but that of
/// `UserAccount`, which its Authorization Server names.
///
/// An absolute `http://` or `https://` URL with a host, and without a
/// username, password, query or fragment. Credentials are refused because
/// the URL is logged and printed as it is. `http` is allowed for Ops Manager
/// and local test servers. It never ends in `/`. It is kept in the
/// normalised form of the `url` crate: surrounding whitespace is gone and a
/// space in the path is percent-encoded.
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

impl BaseUrl {
    pub fn new(url: impl Into<String>) -> Result<Self, InvalidBaseUrl> {
        let raw = url.into();
        match Url::parse(&raw) {
            Ok(mut parsed)
                if matches!(parsed.scheme(), "http" | "https")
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
    /// `.` or `..` segment, a `\`, a tab or a line break is refused: the `url`
    /// crate resolves the segments, reads a `\` as a `/` and drops the rest,
    /// which would address another path than the one that is written.
    pub fn endpoint(&self, path: &str) -> Result<Url, InvalidEndpointPath> {
        // A URL reads `%2e` as a dot.
        let has_dot_segment = path.split('/').any(|segment| {
            let segment = segment.to_ascii_lowercase().replace("%2e", ".");
            matches!(segment.as_str(), "." | "..")
        });
        if has_dot_segment || path.contains(['\\', '\t', '\n', '\r']) {
            return Err(InvalidEndpointPath(path.to_string()));
        }

        let mut endpoint = self.parsed.clone();
        let base_path = endpoint.path().trim_end_matches('/');
        let joined = format!("{base_path}/{}", path.trim_start_matches('/'));
        endpoint.set_path(&joined);
        Ok(endpoint)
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
    #[case("/x/a%2Fb%20c", "https://example.com/ops/x/a%2Fb%20c")]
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
    #[case("/a/%2E%2E/x")]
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
    #[case("https://:pw@example.com")]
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

    #[test]
    fn is_displayed_without_its_trailing_slash() {
        let base_url = BaseUrl::new("https://example.com/ops/").unwrap();

        assert_eq!(base_url.to_string(), "https://example.com/ops");
    }

    #[test]
    fn a_trailing_slash_does_not_make_another_base_url() {
        assert_eq!(
            BaseUrl::new("https://example.com/ops/").unwrap(),
            BaseUrl::new("https://example.com/ops").unwrap()
        );
    }
}
