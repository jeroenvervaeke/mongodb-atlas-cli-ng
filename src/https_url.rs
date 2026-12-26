use std::{fmt, str::FromStr};

use serde::{Deserialize, Serialize};
use url::Url;

use crate::url_rules::{has_no_credentials, shown};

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
    "invalid URL {0:?}: must start with `https://` and have no username, password, backslash, spaces or control characters"
)]
pub struct InvalidHttpsUrl(String);

/// What an [`HttpsUrl`] starts with, in upper or lower case.
const SCHEME: &str = "https://";

impl HttpsUrl {
    pub fn new(url: impl Into<String>) -> Result<Self, InvalidHttpsUrl> {
        let raw = url.into();
        // The spelling that was passed in has to be the URL that was parsed,
        // and `Url::parse` rewrites these: it drops or percent-encodes spaces
        // and control characters, reads a backslash as a slash, adds the
        // slashes that are missing after the scheme and drops extra ones.
        let is_rewritten = raw
            .bytes()
            .any(|b| b == b' ' || b == b'\\' || b.is_ascii_control())
            || !raw
                .get(..SCHEME.len())
                .is_some_and(|scheme| scheme.eq_ignore_ascii_case(SCHEME))
            || raw
                .get(SCHEME.len()..)
                .is_some_and(|rest| rest.starts_with('/'));
        if is_rewritten {
            return Err(InvalidHttpsUrl(shown(raw)));
        }
        match Url::parse(&raw) {
            Ok(parsed) if has_no_credentials(&parsed) => Ok(Self { raw, parsed }),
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

/// The identifier of an OAuth2 Authorization Server: an [`HttpsUrl`] without
/// a query or fragment (RFC 8414 §2).
///
/// Like an `HttpsUrl` it keeps its spelling: issuers are compared as strings.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Issuer(HttpsUrl);

/// A value that is not an [`Issuer`].
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum InvalidIssuer {
    #[error(transparent)]
    NotAnHttpsUrl(#[from] InvalidHttpsUrl),
    #[error("invalid issuer {0:?}: must not have a query or fragment")]
    HasQueryOrFragment(String),
}

impl Issuer {
    pub fn new(issuer: impl Into<String>) -> Result<Self, InvalidIssuer> {
        let url = HttpsUrl::new(issuer)?;
        if url.as_url().query().is_some() || url.as_url().fragment().is_some() {
            return Err(InvalidIssuer::HasQueryOrFragment(url.raw));
        }
        Ok(Self(url))
    }

    /// The issuer as it was passed in.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// The parsed URL, in the normalised form of the `url` crate.
    pub fn as_url(&self) -> &Url {
        self.0.as_url()
    }
}

impl TryFrom<String> for Issuer {
    type Error = InvalidIssuer;

    fn try_from(issuer: String) -> Result<Self, Self::Error> {
        Self::new(issuer)
    }
}

impl FromStr for Issuer {
    type Err = InvalidIssuer;

    fn from_str(issuer: &str) -> Result<Self, Self::Err> {
        Self::new(issuer)
    }
}

impl From<Issuer> for String {
    fn from(issuer: Issuer) -> Self {
        issuer.0.into()
    }
}

impl fmt::Display for Issuer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case("https://authorize.mongodb.com")]
    #[case("https://example.com/tenant/")]
    fn an_issuer_is_an_https_url_that_keeps_its_spelling(#[case] issuer: &str) {
        assert_eq!(Issuer::new(issuer).unwrap().as_str(), issuer);
    }

    #[rstest]
    #[case("http://authorize.mongodb.com")]
    #[case("https://example.com/tenant?x=1")]
    #[case("https://example.com/tenant#y")]
    #[case("https://example.com/tenant?")]
    fn an_issuer_has_no_query_or_fragment_and_is_https(#[case] issuer: &str) {
        assert!(Issuer::new(issuer).is_err());
    }

    #[rstest]
    #[case("https://authorize.mongodb.com")]
    #[case("https://example.com/tenant/")]
    #[case("HTTPS://Example.com")]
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
    #[case("https://:pw@example.com")]
    #[case("https:\\\\example.com")]
    #[case("https://example.com\\a")]
    #[case("https:example.com")]
    #[case("https:///example.com")]
    fn rejects_everything_else(#[case] url: &str) {
        assert!(HttpsUrl::new(url).is_err());
    }

    #[test]
    fn an_issuer_with_another_spelling_is_another_issuer() {
        assert_ne!(
            Issuer::new("https://example.com").unwrap(),
            Issuer::new("https://example.com/").unwrap()
        );
    }

    #[test]
    fn the_error_does_not_show_a_password() {
        let error = HttpsUrl::new("https://user:hunter2@example.com").unwrap_err();

        assert!(!error.to_string().contains("hunter2"));
    }

    #[test]
    fn an_issuer_is_displayed_as_it_was_passed_in() {
        let issuer = Issuer::new("https://Example.com").unwrap();

        assert_eq!(issuer.to_string(), "https://Example.com");
    }
}
