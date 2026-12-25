use std::{fmt, str::FromStr};

use serde::Deserialize;
use url::Url;

/// The URL every API request and token endpoint starts with.
///
/// An absolute `http://` or `https://` URL with a host, and without a query
/// or fragment. `http` is allowed for Ops Manager and local test servers. It
/// never ends in `/`, so a path that starts with `/` can be appended. It is
/// kept in the normalised form of the `url` crate: surrounding whitespace is
/// gone and a space in the path is percent-encoded.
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
    "invalid base URL {0:?}: must be an absolute http or https URL without a query or fragment"
)]
pub struct InvalidBaseUrl(String);

/// A path that [`BaseUrl::join`] rejected.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("invalid path {0:?}: must start with `/`")]
pub struct InvalidPath(String);

impl BaseUrl {
    pub fn new(url: impl Into<String>) -> Result<Self, InvalidBaseUrl> {
        let raw = url.into();
        match Url::parse(&raw) {
            Ok(mut parsed)
                if matches!(parsed.scheme(), "http" | "https")
                    && parsed.has_host()
                    && parsed.query().is_none()
                    && parsed.fragment().is_none() =>
            {
                let path = parsed.path().trim_end_matches('/').to_string();
                parsed.set_path(&path);
                Ok(Self { parsed })
            }
            _ => Err(InvalidBaseUrl(raw)),
        }
    }

    /// The URL, without a trailing `/`.
    pub fn as_str(&self) -> &str {
        self.parsed.as_str().trim_end_matches('/')
    }

    /// The URL of `path` under this base URL.
    ///
    /// `path` has to start with `/`: without it the path would continue the
    /// host name, and the request would go to another server.
    pub fn join(&self, path: &str) -> Result<String, InvalidPath> {
        if !path.starts_with('/') {
            return Err(InvalidPath(path.to_string()));
        }

        Ok(format!("{}{path}", self.as_str()))
    }

    /// The endpoint at `path` under this base URL, as a parsed URL. `path`
    /// starts with `/` and has no query or fragment.
    pub(crate) fn endpoint(&self, path: &str) -> Url {
        let mut endpoint = self.parsed.clone();
        let base_path = endpoint.path().trim_end_matches('/');
        endpoint.set_path(&format!("{base_path}{path}"));
        endpoint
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

    #[test]
    fn join_appends_the_path() {
        let base_url = BaseUrl::new("https://example.com/opsmanager/").unwrap();

        assert_eq!(
            base_url.join("/api/atlas/v2?pretty=true").as_deref(),
            Ok("https://example.com/opsmanager/api/atlas/v2?pretty=true")
        );
    }

    #[rstest]
    #[case("api/x")]
    #[case(".evil.example/x")]
    #[case("@evil.example/x")]
    #[case("")]
    fn join_rejects_a_path_without_a_leading_slash(#[case] path: &str) {
        let base_url = BaseUrl::new("https://example.com").unwrap();

        assert_eq!(base_url.join(path), Err(InvalidPath(path.to_string())));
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

        assert_eq!(endpoint.as_str(), expected);
    }

    #[rstest]
    #[case("")]
    #[case("cloud.mongodb.com")]
    #[case("/relative")]
    #[case("ftp://cloud.mongodb.com")]
    #[case("https://")]
    #[case("https://cloud.mongodb.com?x=1")]
    #[case("https://cloud.mongodb.com/#frag")]
    fn rejects_everything_else(#[case] url: &str) {
        assert_eq!(BaseUrl::new(url), Err(InvalidBaseUrl(url.to_string())));
    }
}
