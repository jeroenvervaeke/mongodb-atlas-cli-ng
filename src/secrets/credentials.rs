//! The values a [`Secret`](super::Secret) is made of, each as its own type.
//!
//! The types keep an access token from being passed where a refresh token is
//! expected, and the secret ones keep their value out of logs and `Debug`
//! output.

use std::{fmt, str::FromStr};

use http::HeaderValue;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Deserializer, de};

/// A credential was empty. The name says which one.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("{0} must not be empty")]
pub struct EmptyCredential(&'static str);

fn non_empty(value: String, name: &'static str) -> Result<String, EmptyCredential> {
    if value.is_empty() {
        return Err(EmptyCredential(name));
    }
    Ok(value)
}

/// Defines a credential that is never empty. A `secret` one never shows its
/// value, a `public` one can be printed and logged.
macro_rules! credential {
    (secret $(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Debug, Clone)]
        pub struct $name(SecretString);

        impl $name {
            pub fn new(value: impl Into<String>) -> Result<Self, EmptyCredential> {
                non_empty(value.into(), stringify!($name)).map(|value| Self(value.into()))
            }

            /// The value itself. Only for sending or storing it, never for
            /// logging.
            pub fn expose(&self) -> &str {
                self.0.expose_secret()
            }
        }

        credential!(@eq $name);
        credential!(@from_str $name, EmptyCredential);
    };
    (public $(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash)]
        pub struct $name(String);

        impl $name {
            pub fn new(value: impl Into<String>) -> Result<Self, EmptyCredential> {
                non_empty(value.into(), stringify!($name)).map(Self)
            }

        }

        credential!(@text $name);
        credential!(@from_str $name, EmptyCredential);
    };
    (@eq $name:ident) => {
        impl PartialEq for $name {
            fn eq(&self, other: &Self) -> bool {
                self.expose() == other.expose()
            }
        }

        impl Eq for $name {}
    };
    (@text $name:ident) => {
        impl $name {
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
    (@from_str $name:ident, $error:ty) => {
        impl FromStr for $name {
            type Err = $error;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                Self::new(value)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                Self::new(String::deserialize(deserializer)?).map_err(de::Error::custom)
            }
        }
    };
}

credential!(secret
    /// An OAuth2 refresh token of a user account login.
    RefreshToken);
credential!(secret
    /// The private half of an API key pair: the digest password.
    PrivateApiKey);
credential!(secret
    /// The secret of a service account.
    ClientSecret);
credential!(public
    /// An OAuth2 client id, as it is sent to a token endpoint: of a service
    /// account, or of the Atlas CLI itself for a user account login.
    ClientId);
credential!(public
    /// The client the Atlas CLI is for the device flow: the one the tokens
    /// of a `user_account_legacy` login were issued to. Its own type, so
    /// that it cannot be passed where the Authorization Code client goes.
    DeviceFlowClientId);
credential!(public
    /// The client the Atlas CLI is at the dedicated Authorization Server:
    /// the one the tokens of a `user_account` login were issued to.
    AuthCodeClientId);

impl From<DeviceFlowClientId> for ClientId {
    fn from(client_id: DeviceFlowClientId) -> Self {
        Self(client_id.0)
    }
}

/// For the `client_id` property of a profile, which is the device-flow client
/// unless the profile is a service account.
impl From<ClientId> for DeviceFlowClientId {
    fn from(client_id: ClientId) -> Self {
        Self(client_id.0)
    }
}

impl From<AuthCodeClientId> for ClientId {
    fn from(client_id: AuthCodeClientId) -> Self {
        Self(client_id.0)
    }
}

/// An OAuth2 access token, sent as a Bearer token.
///
/// It is not empty and fits in an `Authorization` header, so a token that
/// could never be sent is refused where it is read: from the secret store or
/// from the token endpoint.
#[derive(Debug, Clone)]
pub struct AccessToken {
    token: SecretString,
    /// `Bearer <token>`, marked sensitive so that it stays out of logs.
    bearer: HeaderValue,
}

/// Why a value cannot be an [`AccessToken`].
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum InvalidAccessToken {
    #[error(transparent)]
    Empty(#[from] EmptyCredential),

    #[error("AccessToken must only contain characters that are valid in a header")]
    NotAHeaderValue,
}

impl AccessToken {
    pub fn new(value: impl Into<String>) -> Result<Self, InvalidAccessToken> {
        let value = non_empty(value.into(), "AccessToken")?;
        let mut bearer = HeaderValue::from_str(&format!("Bearer {value}"))
            .map_err(|_| InvalidAccessToken::NotAHeaderValue)?;
        bearer.set_sensitive(true);

        Ok(Self {
            token: value.into(),
            bearer,
        })
    }

    /// The value itself. Only for sending or storing it, never for logging.
    pub fn expose(&self) -> &str {
        self.token.expose_secret()
    }

    /// The value of the `Authorization` header that sends this token.
    pub fn bearer(&self) -> &HeaderValue {
        &self.bearer
    }
}

credential!(@eq AccessToken);
credential!(@from_str AccessToken, InvalidAccessToken);

/// The public half of an API key pair: the digest username.
///
/// It is not empty and fits in an `Authorization` header, where the Digest
/// answer carries it as it is: a key that could never be sent is refused
/// where it is read.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PublicApiKey(String);

/// Why a value cannot be a [`PublicApiKey`].
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum InvalidPublicApiKey {
    #[error(transparent)]
    Empty(#[from] EmptyCredential),

    #[error("PublicApiKey must only contain characters that are valid in a header")]
    NotAHeaderValue,
}

impl PublicApiKey {
    pub fn new(value: impl Into<String>) -> Result<Self, InvalidPublicApiKey> {
        let value = non_empty(value.into(), "PublicApiKey")?;
        if HeaderValue::from_str(&value).is_err() {
            return Err(InvalidPublicApiKey::NotAHeaderValue);
        }
        Ok(Self(value))
    }
}

credential!(@text PublicApiKey);
credential!(@from_str PublicApiKey, InvalidPublicApiKey);

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    /// `Ok` with the value read back, or the error message.
    type Parsed = Result<String, String>;

    fn parsed<T>(value: &str, expose: fn(&T) -> &str) -> Parsed
    where
        T: FromStr,
        T::Err: fmt::Display,
    {
        value
            .parse::<T>()
            .map(|parsed| expose(&parsed).to_string())
            .map_err(|e| e.to_string())
    }

    /// Every credential whose only rule is that it is not empty.
    fn parse_all(value: &str) -> [Parsed; 6] {
        [
            parsed(value, RefreshToken::expose),
            parsed(value, PrivateApiKey::expose),
            parsed(value, ClientSecret::expose),
            parsed(value, ClientId::as_str),
            parsed(value, DeviceFlowClientId::as_str),
            parsed(value, AuthCodeClientId::as_str),
        ]
    }

    #[rstest]
    #[case("a")]
    #[case(" ")]
    #[case("with space and é")]
    fn every_credential_accepts_a_non_empty_value(#[case] value: &str) {
        for parsed in parse_all(value) {
            assert_eq!(parsed, Ok(value.to_string()));
        }
    }

    #[test]
    fn every_credential_rejects_an_empty_value() {
        let names = [
            "RefreshToken",
            "PrivateApiKey",
            "ClientSecret",
            "ClientId",
            "DeviceFlowClientId",
            "AuthCodeClientId",
        ];
        for (parsed, name) in parse_all("").into_iter().zip(names) {
            assert_eq!(parsed, Err(format!("{name} must not be empty")));
        }
    }

    #[rstest]
    #[case("T0K3N")]
    #[case("eyJhbGciOi.J9-_~+/=")]
    #[case("with space")]
    fn an_access_token_accepts_what_fits_in_a_header(#[case] value: &str) {
        let token = AccessToken::new(value).unwrap();

        assert_eq!(token.expose(), value);
        assert_eq!(
            token.bearer().as_bytes(),
            format!("Bearer {value}").as_bytes()
        );
    }

    #[rstest]
    #[case("", "AccessToken must not be empty")]
    #[case(
        "token\n",
        "AccessToken must only contain characters that are valid in a header"
    )]
    #[case(
        "tokén",
        "AccessToken must only contain characters that are valid in a header"
    )]
    fn an_access_token_rejects_what_cannot_be_sent(#[case] value: &str, #[case] expected: &str) {
        assert_eq!(
            parsed(value, AccessToken::expose),
            Err(expected.to_string())
        );
    }

    #[test]
    fn a_public_api_key_accepts_what_fits_in_a_header() {
        assert_eq!(
            parsed("abcdefgh", PublicApiKey::as_str),
            Ok("abcdefgh".to_string())
        );
    }

    #[rstest]
    #[case("", "PublicApiKey must not be empty")]
    #[case(
        "a\nb",
        "PublicApiKey must only contain characters that are valid in a header"
    )]
    #[case(
        "ké",
        "PublicApiKey must only contain characters that are valid in a header"
    )]
    fn a_public_api_key_rejects_what_cannot_be_sent(#[case] value: &str, #[case] expected: &str) {
        assert_eq!(
            parsed(value, PublicApiKey::as_str),
            Err(expected.to_string())
        );
    }

    #[test]
    fn the_bearer_header_of_an_access_token_is_sensitive() {
        assert!(AccessToken::new("T0K3N").unwrap().bearer().is_sensitive());
    }

    #[test]
    fn deserializing_goes_through_the_same_rule() {
        let token: AccessToken = serde_json::from_str(r#""T0K3N""#).unwrap();
        let empty = serde_json::from_str::<AccessToken>(r#""""#).unwrap_err();

        assert_eq!(token.expose(), "T0K3N");
        assert!(empty.to_string().contains("AccessToken must not be empty"));
    }

    #[test]
    fn a_secret_credential_does_not_show_its_value_in_debug_output() {
        let debug = format!(
            "{:?}",
            (
                AccessToken::new("T0K3N").unwrap(),
                RefreshToken::new("R3FR3SH").unwrap(),
                PrivateApiKey::new("PR1V4T3").unwrap(),
                ClientSecret::new("S3CR3T").unwrap(),
            )
        );

        for hidden in ["T0K3N", "R3FR3SH", "PR1V4T3", "S3CR3T"] {
            assert!(!debug.contains(hidden), "{debug}");
        }
    }
}
