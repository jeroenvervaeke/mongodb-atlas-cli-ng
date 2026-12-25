//! The values a [`Secret`](super::Secret) is made of, each as its own type.
//!
//! The types keep an access token from being passed where a refresh token is
//! expected, and the secret ones keep their value out of logs and `Debug`
//! output.

use std::{fmt, str::FromStr};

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

        impl PartialEq for $name {
            fn eq(&self, other: &Self) -> bool {
                self.expose() == other.expose()
            }
        }

        impl Eq for $name {}

        credential!(@from_str $name);
    };
    (public $(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash)]
        pub struct $name(String);

        impl $name {
            pub fn new(value: impl Into<String>) -> Result<Self, EmptyCredential> {
                non_empty(value.into(), stringify!($name)).map(Self)
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        credential!(@from_str $name);
    };
    (@from_str $name:ident) => {
        impl FromStr for $name {
            type Err = EmptyCredential;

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
    /// An OAuth2 access token, sent as a Bearer token.
    AccessToken);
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
    /// The public half of an API key pair: the digest username.
    PublicApiKey);
credential!(public
    /// An OAuth2 client id: of a service account, or of the Atlas CLI itself
    /// for a user account login.
    ClientId);

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    /// `Ok` with the value read back, or the error message.
    type Parsed = Result<String, String>;

    fn parsed<T: FromStr<Err = EmptyCredential>>(value: &str, expose: fn(&T) -> &str) -> Parsed {
        value
            .parse::<T>()
            .map(|parsed| expose(&parsed).to_string())
            .map_err(|e| e.to_string())
    }

    fn parse_all(value: &str) -> [Parsed; 6] {
        [
            parsed(value, AccessToken::expose),
            parsed(value, RefreshToken::expose),
            parsed(value, PrivateApiKey::expose),
            parsed(value, ClientSecret::expose),
            parsed(value, PublicApiKey::as_str),
            parsed(value, ClientId::as_str),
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
            "AccessToken",
            "RefreshToken",
            "PrivateApiKey",
            "ClientSecret",
            "PublicApiKey",
            "ClientId",
        ];
        for (parsed, name) in parse_all("").into_iter().zip(names) {
            assert_eq!(parsed, Err(format!("{name} must not be empty")));
        }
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
