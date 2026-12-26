//! The `auth_type` property of a profile.

use std::str::FromStr;

use serde::Deserialize;
use serde::de::IntoDeserializer;

use super::property::{UnknownVariant, from_str_by_name};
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
