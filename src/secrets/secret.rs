use std::{fmt, str::FromStr};

use super::{
    AccessToken, ClientId, ClientSecret, PrivateApiKey, PublicApiKey, RefreshToken, SecretKey,
    SecretStoreError, UnixTimestamp,
};

/// The credentials of one profile, as a secret store keeps them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Secret {
    ApiKeys(ApiKeys),
    ServiceAccount(ServiceAccount),
    /// The access token a service account acquired, kept apart from its
    /// credentials so that storing a token never rewrites those.
    ServiceAccountToken(ServiceAccountToken),
    UserAccount(UserAccount),
}

/// The kinds of [`Secret`] a store keeps for a profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretKind {
    ApiKeys,
    ServiceAccount,
    ServiceAccountToken,
    /// The tokens of both user account auth types.
    UserAccount,
}

/// The API key pair of an `api_keys` profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiKeys {
    pub public_api_key: PublicApiKey,
    pub private_api_key: PrivateApiKey,
}

impl ApiKeys {
    pub fn new(public_api_key: PublicApiKey, private_api_key: PrivateApiKey) -> Self {
        Self {
            public_api_key,
            private_api_key,
        }
    }
}

impl From<ApiKeys> for Secret {
    fn from(api_keys: ApiKeys) -> Self {
        Secret::ApiKeys(api_keys)
    }
}

/// The client credentials of a `service_account` profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceAccount {
    pub client_id: ClientId,
    pub client_secret: ClientSecret,
}

impl ServiceAccount {
    pub fn new(client_id: ClientId, client_secret: ClientSecret) -> Self {
        Self {
            client_id,
            client_secret,
        }
    }
}

impl From<ServiceAccount> for Secret {
    fn from(service_account: ServiceAccount) -> Self {
        Secret::ServiceAccount(service_account)
    }
}

/// An access token a service account acquired earlier. The auth middleware
/// uses it until it expires, instead of asking the token endpoint for one
/// first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceAccountToken {
    /// The client the token was issued to.
    ///
    /// The token is stored next to the credentials, and something that does
    /// not know about it can replace those: the Go Atlas CLI, or an edit by
    /// hand. A token of another client must not be used: the requests would
    /// run as the previous service account.
    pub issued_to: ClientId,
    pub token: AccessToken,
    /// When the token expires. `None` if no expiry is known.
    pub expires_at: Option<UnixTimestamp>,
}

impl From<ServiceAccountToken> for Secret {
    fn from(token: ServiceAccountToken) -> Self {
        Secret::ServiceAccountToken(token)
    }
}

/// The tokens of a `user_account` or `user_account_legacy` login. Both auth
/// types store them under the same keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserAccount {
    pub access_token: AccessToken,
    pub refresh_token: RefreshToken,
}

impl UserAccount {
    pub fn new(access_token: AccessToken, refresh_token: RefreshToken) -> Self {
        Self {
            access_token,
            refresh_token,
        }
    }
}

impl From<UserAccount> for Secret {
    fn from(user_account: UserAccount) -> Self {
        Secret::UserAccount(user_account)
    }
}

/// How a secret is split over `SecretKey`s. Every store reads and writes
/// secrets through `entries` and `from_entries`, so they all agree on it.
impl Secret {
    pub fn kind(&self) -> SecretKind {
        match self {
            Secret::ApiKeys(_) => SecretKind::ApiKeys,
            Secret::ServiceAccount(_) => SecretKind::ServiceAccount,
            Secret::ServiceAccountToken(_) => SecretKind::ServiceAccountToken,
            Secret::UserAccount(_) => SecretKind::UserAccount,
        }
    }

    /// The value to store under each key of this kind of secret. `None`
    /// means the key must not hold a value.
    pub(crate) fn entries(&self) -> Vec<(SecretKey, Option<String>)> {
        fn set(value: &str) -> Option<String> {
            Some(value.to_string())
        }

        match self {
            Secret::ApiKeys(keys) => vec![
                (SecretKey::PublicApiKey, set(keys.public_api_key.as_str())),
                (SecretKey::PrivateApiKey, set(keys.private_api_key.expose())),
            ],
            // New credentials clear the token of the old ones.
            Secret::ServiceAccount(account) => vec![
                (SecretKey::ClientId, set(account.client_id.as_str())),
                (SecretKey::ClientSecret, set(account.client_secret.expose())),
                (SecretKey::ServiceAccountAccessToken, None),
                (SecretKey::ServiceAccountTokenExpiresAt, None),
                (SecretKey::ServiceAccountTokenClientId, None),
            ],
            Secret::ServiceAccountToken(token) => vec![
                (
                    SecretKey::ServiceAccountAccessToken,
                    set(token.token.expose()),
                ),
                (
                    SecretKey::ServiceAccountTokenExpiresAt,
                    token.expires_at.map(|expires_at| expires_at.to_string()),
                ),
                (
                    SecretKey::ServiceAccountTokenClientId,
                    set(token.issued_to.as_str()),
                ),
            ],
            // The refresh token first: a store that writes value by value and
            // stops halfway then holds the new refresh token, which gets a new
            // access token, and not a new access token next to a refresh
            // token that was already used.
            Secret::UserAccount(account) => vec![
                (SecretKey::RefreshToken, set(account.refresh_token.expose())),
                (SecretKey::AccessToken, set(account.access_token.expose())),
            ],
        }
    }

    /// Builds the secret of `kind` from the values `get` returns for its
    /// keys. `None` when a value the secret cannot do without is not stored.
    pub(crate) fn from_entries(
        kind: SecretKind,
        mut get: impl FnMut(SecretKey) -> Result<Option<String>, SecretStoreError>,
    ) -> Result<Option<Secret>, SecretStoreError> {
        let secret = match kind {
            SecretKind::ApiKeys => {
                let Some(public_api_key) = stored(&mut get, SecretKey::PublicApiKey)? else {
                    return Ok(None);
                };
                let Some(private_api_key) = stored(&mut get, SecretKey::PrivateApiKey)? else {
                    return Ok(None);
                };
                ApiKeys::new(public_api_key, private_api_key).into()
            }
            SecretKind::ServiceAccount => {
                let Some(client_id) = stored(&mut get, SecretKey::ClientId)? else {
                    return Ok(None);
                };
                let Some(client_secret) = stored(&mut get, SecretKey::ClientSecret)? else {
                    return Ok(None);
                };
                ServiceAccount::new(client_id, client_secret).into()
            }
            SecretKind::ServiceAccountToken => {
                let Some(issued_to) = stored(&mut get, SecretKey::ServiceAccountTokenClientId)?
                else {
                    return Ok(None);
                };
                let Some(token) = stored(&mut get, SecretKey::ServiceAccountAccessToken)? else {
                    return Ok(None);
                };
                Secret::ServiceAccountToken(ServiceAccountToken {
                    issued_to,
                    token,
                    expires_at: stored(&mut get, SecretKey::ServiceAccountTokenExpiresAt)?,
                })
            }
            SecretKind::UserAccount => {
                let Some(access_token) = stored(&mut get, SecretKey::AccessToken)? else {
                    return Ok(None);
                };
                let Some(refresh_token) = stored(&mut get, SecretKey::RefreshToken)? else {
                    return Ok(None);
                };
                UserAccount::new(access_token, refresh_token).into()
            }
        };
        Ok(Some(secret))
    }
}

/// The value stored under `key`, parsed. An empty value is how the Go Atlas
/// CLI clears a secret, so it counts as not stored.
fn stored<T>(
    get: &mut impl FnMut(SecretKey) -> Result<Option<String>, SecretStoreError>,
    key: SecretKey,
) -> Result<Option<T>, SecretStoreError>
where
    T: FromStr,
    T::Err: fmt::Display,
{
    match get(key)? {
        Some(value) if !value.is_empty() => {
            let value = value
                .parse()
                .map_err(|e| SecretStoreError::InvalidKeyStoreFormat {
                    reason: format!("invalid {}: {e}", key.as_str()),
                })?;
            Ok(Some(value))
        }
        _ => Ok(None),
    }
}

/// The service account the tests of `Secret` and of the keyring store use.
#[cfg(test)]
pub(crate) fn test_service_account() -> Secret {
    ServiceAccount::new("CLIENT".parse().unwrap(), "S3CR3T".parse().unwrap()).into()
}

/// A token of [`test_service_account`].
#[cfg(test)]
pub(crate) fn test_service_account_token(expires_at: Option<u64>) -> Secret {
    Secret::ServiceAccountToken(ServiceAccountToken {
        issued_to: "CLIENT".parse().unwrap(),
        token: "T0K3N".parse().unwrap(),
        expires_at: expires_at.map(|secs| UnixTimestamp::new(secs).unwrap()),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use rstest::rstest;

    use super::*;

    fn api_keys() -> Secret {
        ApiKeys::new("PUBL1C".parse().unwrap(), "PR1V4T3".parse().unwrap()).into()
    }

    fn user_account() -> Secret {
        UserAccount::new("T0K3N".parse().unwrap(), "R3FR3SH".parse().unwrap()).into()
    }

    fn read(kind: SecretKind, stored: &[(&str, &str)]) -> Result<Option<Secret>, SecretStoreError> {
        let stored: HashMap<_, _> = stored.iter().copied().collect();
        Secret::from_entries(kind, |key| {
            Ok(stored.get(key.as_str()).map(|value| value.to_string()))
        })
    }

    #[rstest]
    #[case(api_keys(), SecretKind::ApiKeys)]
    #[case(user_account(), SecretKind::UserAccount)]
    #[case(test_service_account(), SecretKind::ServiceAccount)]
    #[case(test_service_account_token(None), SecretKind::ServiceAccountToken)]
    fn each_secret_is_of_its_own_kind(#[case] secret: Secret, #[case] expected: SecretKind) {
        assert_eq!(secret.kind(), expected);
    }

    #[rstest]
    #[case(api_keys())]
    #[case(user_account())]
    #[case(test_service_account())]
    #[case(test_service_account_token(None))]
    #[case(test_service_account_token(Some(1_700_000_000)))]
    fn a_secret_is_read_back_from_its_entries(#[case] secret: Secret) {
        let entries = secret.entries();

        let read = Secret::from_entries(secret.kind(), |key| {
            Ok(entries
                .iter()
                .find(|(stored_key, _)| *stored_key == key)
                .and_then(|(_, value)| value.clone()))
        });

        assert_eq!(read.unwrap(), Some(secret));
    }

    #[rstest]
    #[case::nothing(SecretKind::ApiKeys, &[])]
    #[case::half_a_pair(SecretKind::ApiKeys, &[("public_api_key", "a")])]
    #[case::cleared(SecretKind::ApiKeys, &[("public_api_key", "a"), ("private_api_key", "")])]
    #[case::other_kind(SecretKind::UserAccount, &[("client_id", "a"), ("client_secret", "b")])]
    #[case::only_a_token(SecretKind::ServiceAccount, &[("service_account_access_token", "a")])]
    #[case::a_token_of_an_unknown_client(
        SecretKind::ServiceAccountToken,
        &[("service_account_access_token", "a")]
    )]
    #[case::an_expiry_without_a_token(
        SecretKind::ServiceAccountToken,
        &[("service_account_token_client_id", "CLIENT"), ("service_account_token_expires_at", "1700000000")]
    )]
    fn there_is_no_secret_without_all_its_required_values(
        #[case] kind: SecretKind,
        #[case] stored: &[(&str, &str)],
    ) {
        assert_eq!(read(kind, stored).unwrap(), None);
    }

    /// The token of the credentials that were replaced must not outlive them.
    #[test]
    fn the_entries_of_service_account_credentials_clear_a_stored_token() {
        let cleared: Vec<_> = test_service_account()
            .entries()
            .into_iter()
            .filter(|(_, value)| value.is_none())
            .map(|(key, _)| key.as_str())
            .collect();

        assert_eq!(
            cleared,
            [
                "service_account_access_token",
                "service_account_token_expires_at",
                "service_account_token_client_id",
            ]
        );
    }

    /// Storing a token must not rewrite the credentials next to it.
    #[test]
    fn the_entries_of_a_service_account_token_leave_the_credentials_alone() {
        let keys: Vec<_> = test_service_account_token(None)
            .entries()
            .into_iter()
            .map(|(key, _)| key.as_str())
            .collect();

        assert_eq!(
            keys,
            [
                "service_account_access_token",
                "service_account_token_expires_at",
                "service_account_token_client_id",
            ]
        );
    }

    #[rstest]
    #[case::not_a_number("soon")]
    #[case::out_of_range("18446744073709551615")]
    fn an_unreadable_expiry_is_invalid_data(#[case] expires_at: &str) {
        let stored = [
            ("service_account_access_token", "T0K3N"),
            ("service_account_token_expires_at", expires_at),
            ("service_account_token_client_id", "CLIENT"),
        ];

        let error = read(SecretKind::ServiceAccountToken, &stored).unwrap_err();

        assert!(
            matches!(&error, SecretStoreError::InvalidKeyStoreFormat { reason }
                if reason.contains("service_account_token_expires_at")),
            "{error}"
        );
    }

    /// Such a token could never be sent, so it is not handed out.
    #[test]
    fn an_access_token_that_does_not_fit_in_a_header_is_invalid_data() {
        let stored = [("access_token", "tok\u{e9}n"), ("refresh_token", "R3FR3SH")];

        let error = read(SecretKind::UserAccount, &stored).unwrap_err();

        assert!(
            matches!(&error, SecretStoreError::InvalidKeyStoreFormat { reason }
                if reason.contains("access_token")),
            "{error}"
        );
    }

    #[test]
    fn a_failing_read_is_passed_on() {
        let read = Secret::from_entries(SecretKind::ApiKeys, |_| {
            Err(SecretStoreError::unavailable("locked"))
        });

        assert!(matches!(
            read,
            Err(SecretStoreError::KeyStoreUnavailable { .. })
        ));
    }

    #[test]
    fn debug_output_redacts_secrets() {
        let secrets = [
            test_service_account(),
            test_service_account_token(Some(1)),
            api_keys(),
            user_account(),
        ];

        let out = format!("{secrets:?}");

        for shown in ["CLIENT", "PUBL1C"] {
            assert!(out.contains(shown), "{out}");
        }
        for hidden in ["S3CR3T", "T0K3N", "PR1V4T3", "R3FR3SH"] {
            assert!(!out.contains(hidden), "{out}");
        }
    }
}
