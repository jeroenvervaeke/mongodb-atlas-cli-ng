use std::{fmt, str::FromStr};

use serde::{Deserialize, Serialize};
use url::Url;

use crate::base_url::{has_no_credentials, shown};

/// An absolute `https://` URL, without a username or password: it is logged
/// and printed as it is.
///
/// Keeps the spelling it was created from: OAuth issuers are compared as
/// strings, and parsing alone would normalise them (for example by adding a
/// trailing slash).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct HttpsUrl {
    raw: String,
    parsed: Url,
}

/// A value that is not an [`HttpsUrl`].
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error(
    "invalid URL {0:?}: must be an absolute https URL without a username, password, spaces or control characters"
)]
pub struct InvalidHttpsUrl(String);

impl HttpsUrl {
    pub fn new(url: impl Into<String>) -> Result<Self, InvalidHttpsUrl> {
        let raw = url.into();
        // `Url::parse` drops or rewrites these, and the spelling that was
        // passed in has to be the URL that was parsed.
        if raw.bytes().any(|b| b == b' ' || b.is_ascii_control()) {
            return Err(InvalidHttpsUrl(shown(raw)));
        }
        match Url::parse(&raw) {
            Ok(parsed)
                if parsed.scheme() == "https"
                    && parsed.has_host()
                    && has_no_credentials(&parsed) =>
            {
                Ok(Self { raw, parsed })
            }
            _ => Err(InvalidHttpsUrl(shown(raw))),
        }
    }

    /// The URL as it was passed in.
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// The parsed URL, in the normalised form of the `url` crate.
    pub fn as_url(&self) -> &Url {
        &self.parsed
    }
}

impl TryFrom<String> for HttpsUrl {
    type Error = InvalidHttpsUrl;

    fn try_from(url: String) -> Result<Self, Self::Error> {
        Self::new(url)
    }
}

impl FromStr for HttpsUrl {
    type Err = InvalidHttpsUrl;

    fn from_str(url: &str) -> Result<Self, Self::Err> {
        Self::new(url)
    }
}

impl From<HttpsUrl> for String {
    fn from(url: HttpsUrl) -> Self {
        url.raw
    }
}

impl fmt::Display for HttpsUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case("https://authorize.mongodb.com")]
    #[case("https://example.com/tenant/")]
    fn accepts_absolute_https_urls_and_keeps_their_spelling(#[case] url: &str) {
        assert_eq!(HttpsUrl::new(url).unwrap().as_str(), url);
    }

    #[rstest]
    #[case("")]
    #[case("authorize.mongodb.com")]
    #[case("http://authorize.mongodb.com")]
    #[case("https://")]
    #[case("/relative")]
    #[case("https://authorize.mongodb.com\n")]
    #[case(" https://authorize.mongodb.com")]
    #[case("https://exa\tmple.com")]
    #[case("https://example.com/a b")]
    #[case("https://user:pw@example.com")]
    #[case("https://user@example.com")]
    fn rejects_everything_else(#[case] url: &str) {
        assert!(HttpsUrl::new(url).is_err());
    }

    #[test]
    fn the_error_does_not_show_a_password() {
        let error = HttpsUrl::new("https://user:hunter2@example.com").unwrap_err();

        assert!(!error.to_string().contains("hunter2"));
    }
}
