//! The `auth_type` property of a profile.

use std::str::FromStr;

use serde::de::{self, IntoDeserializer};
use serde::{Deserialize, Deserializer};

use super::property::{UnknownVariant, from_str_by_name, non_empty_string};
use crate::secrets::SecretKind;

/// How a profile authenticates: its `auth_type` property.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuthType {
    /// The Authorization Code flow against the dedicated Authorization Server.
    UserAccount,
    /// The device flow, which was `user_account` before config version 3.
    UserAccountLegacy,
    /// A public and a private API key, sent with HTTP Digest.
    ApiKeys,
    /// The OAuth2 client credentials grant.
    ServiceAccount,
}

from_str_by_name!(AuthType);

/// The `auth_type` that stands for no login. The Go Atlas CLI accepts it, but
/// a logout does not write it.
const NO_AUTH: &str = "no_auth";

/// An `auth_type` that is absent when it is cleared or says the profile is
/// not logged in. Any other value has to parse.
pub(super) fn absent_if_no_auth<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<AuthType>, D::Error> {
    non_empty_string(deserializer)?
        .filter(|value| value != NO_AUTH)
        .map(|value| value.parse().map_err(de::Error::custom))
        .transpose()
}

impl From<AuthType> for SecretKind {
    fn from(auth_type: AuthType) -> Self {
        match auth_type {
            AuthType::ApiKeys => SecretKind::ApiKeys,
            AuthType::ServiceAccount => SecretKind::ServiceAccount,
            AuthType::UserAccount | AuthType::UserAccountLegacy => SecretKind::UserAccount,
        }
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case(AuthType::ApiKeys, SecretKind::ApiKeys)]
    #[case(AuthType::ServiceAccount, SecretKind::ServiceAccount)]
    #[case(AuthType::UserAccount, SecretKind::UserAccount)]
    #[case(AuthType::UserAccountLegacy, SecretKind::UserAccount)]
    fn each_auth_type_reads_its_own_kind_of_secret(
        #[case] auth_type: AuthType,
        #[case] expected: SecretKind,
    ) {
        assert_eq!(SecretKind::from(auth_type), expected);
    }
}
