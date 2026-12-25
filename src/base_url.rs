use std::fmt;

use serde::Deserialize;
use url::Url;

/// The URL every API request and token endpoint starts with.
///
/// An absolute `http://` or `https://` URL with a host, and without a query
/// or fragment. `http` is allowed for Ops Manager and local test servers. It
/// never ends in `/`, so a path that starts with `/` can be appended.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize)]
#[serde(try_from = "String")]
pub struct BaseUrl {
    /// The URL as text, without a trailing `/`.
    trimmed: String,
    /// The same URL, parsed. Its path has no trailing `/` either.
    parsed: Url,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error(
    "invalid base URL {0:?}: must be an absolute http or https URL without a query or fragment"
)]
pub struct InvalidBaseUrl(String);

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
                Ok(Self {
                    trimmed: raw.trim_end_matches('/').to_string(),
                    parsed,
                })
            }
            _ => Err(InvalidBaseUrl(raw)),
        }
    }

    pub fn as_str(&self) -> &str {
        &self.trimmed
    }

    /// The URL of `path` under this base URL. `path` starts with `/`.
    pub fn join(&self, path: &str) -> String {
        format!("{}{path}", self.trimmed)
    }

    /// The endpoint at `path` under this base URL, as a parsed URL. `path`
    /// starts with `/` and has no query or fragment.
    pub fn endpoint(&self, path: &str) -> Url {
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

impl fmt::Display for BaseUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.trimmed)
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
            base_url.join("/api/atlas/v2?pretty=true"),
            "https://example.com/opsmanager/api/atlas/v2?pretty=true"
        );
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
