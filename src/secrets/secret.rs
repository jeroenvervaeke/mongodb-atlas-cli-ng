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
    UserAccount(UserAccount),
}

/// Which [`Secret`] a profile authenticates with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretKind {
    ApiKeys,
    ServiceAccount,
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

/// The client credentials of a `service_account` profile, with the access token they last acquired.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceAccount {
    pub client_id: ClientId,
    pub client_secret: ClientSecret,
    /// The token an earlier process acquired. The auth middleware uses it
    /// until it expires, instead of asking the token endpoint for one first.
    pub cached_token: Option<CachedAccessToken>,
}

impl ServiceAccount {
    pub fn new(client_id: ClientId, client_secret: ClientSecret) -> Self {
        Self {
            client_id,
            client_secret,
            cached_token: None,
        }
    }
}

impl From<ServiceAccount> for Secret {
    fn from(service_account: ServiceAccount) -> Self {
        Secret::ServiceAccount(service_account)
    }
}

/// An access token a service account acquired earlier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedAccessToken {
    pub token: AccessToken,
    /// When the token expires. `None` if no expiry is known.
    pub expires_at: Option<UnixTimestamp>,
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
            Secret::ServiceAccount(account) => {
                let token = account.cached_token.as_ref();
                vec![
                    (SecretKey::ClientId, set(account.client_id.as_str())),
                    (SecretKey::ClientSecret, set(account.client_secret.expose())),
                    (
                        SecretKey::ServiceAccountAccessToken,
                        token.map(|token| token.token.expose().to_string()),
                    ),
                    (
                        SecretKey::ServiceAccountTokenExpiresAt,
                        token
                            .and_then(|token| token.expires_at)
                            .map(|expires_at| expires_at.to_string()),
                    ),
                    (
                        SecretKey::ServiceAccountTokenClientId,
                        token.map(|_| account.client_id.to_string()),
                    ),
                ]
            }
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
                let cached_token = cached_token_of(&client_id, &mut get)?;
                Secret::ServiceAccount(ServiceAccount {
                    client_id,
                    client_secret,
                    cached_token,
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

/// The stored access token of the service account `client_id`.
///
/// The token is stored next to the credentials, and something that does not
/// know about it can replace those: the Go Atlas CLI, or an edit by hand. So
/// a token only counts when it was stored for this client id. Without that
/// check the requests would run as the previous service account.
fn cached_token_of(
    client_id: &ClientId,
    get: &mut impl FnMut(SecretKey) -> Result<Option<String>, SecretStoreError>,
) -> Result<Option<CachedAccessToken>, SecretStoreError> {
    let issued_to: Option<ClientId> = stored(get, SecretKey::ServiceAccountTokenClientId)?;
    if issued_to.as_ref() != Some(client_id) {
        return Ok(None);
    }
    let Some(token) = stored(get, SecretKey::ServiceAccountAccessToken)? else {
        return Ok(None);
    };

    Ok(Some(CachedAccessToken {
        token,
        expires_at: stored(get, SecretKey::ServiceAccountTokenExpiresAt)?,
    }))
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

/// The service account every secrets test uses.
#[cfg(test)]
pub(crate) fn test_service_account(cached_token: Option<CachedAccessToken>) -> Secret {
    Secret::ServiceAccount(ServiceAccount {
        cached_token,
        ..ServiceAccount::new("CLIENT".parse().unwrap(), "S3CR3T".parse().unwrap())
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

    fn cached_token(expires_at: Option<u64>) -> Option<CachedAccessToken> {
        Some(CachedAccessToken {
            token: "T0K3N".parse().unwrap(),
            expires_at: expires_at.map(|secs| UnixTimestamp::new(secs).unwrap()),
        })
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
    #[case(test_service_account(None), SecretKind::ServiceAccount)]
    fn each_secret_is_of_its_own_kind(#[case] secret: Secret, #[case] expected: SecretKind) {
        assert_eq!(secret.kind(), expected);
    }

    #[rstest]
    #[case(api_keys())]
    #[case(user_account())]
    #[case(test_service_account(None))]
    #[case(test_service_account(cached_token(None)))]
    #[case(test_service_account(cached_token(Some(1_700_000_000))))]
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
    fn there_is_no_secret_without_all_its_required_values(
        #[case] kind: SecretKind,
        #[case] stored: &[(&str, &str)],
    ) {
        assert_eq!(read(kind, stored).unwrap(), None);
    }

    #[test]
    fn an_expiry_without_a_token_is_not_a_cached_token() {
        let stored = [
            ("client_id", "CLIENT"),
            ("client_secret", "S3CR3T"),
            ("service_account_token_expires_at", "1700000000"),
        ];

        let read = read(SecretKind::ServiceAccount, &stored);

        assert_eq!(read.unwrap(), Some(test_service_account(None)));
    }

    #[rstest]
    #[case::of_another_client(Some("OTHER"))]
    #[case::of_an_unknown_client(None)]
    fn a_token_that_was_not_stored_for_this_client_id_is_not_a_cached_token(
        #[case] issued_to: Option<&str>,
    ) {
        let mut stored = vec![
            ("client_id", "CLIENT"),
            ("client_secret", "S3CR3T"),
            ("service_account_access_token", "token-of-another-client"),
        ];
        stored.extend(issued_to.map(|client_id| ("service_account_token_client_id", client_id)));

        let read = read(SecretKind::ServiceAccount, &stored);

        assert_eq!(read.unwrap(), Some(test_service_account(None)));
    }

    #[rstest]
    #[case::not_a_number("soon")]
    #[case::out_of_range("18446744073709551615")]
    fn an_unreadable_expiry_is_invalid_data(#[case] expires_at: &str) {
        let stored = [
            ("client_id", "CLIENT"),
            ("client_secret", "S3CR3T"),
            ("service_account_access_token", "T0K3N"),
            ("service_account_token_expires_at", expires_at),
            ("service_account_token_client_id", "CLIENT"),
        ];

        let error = read(SecretKind::ServiceAccount, &stored).unwrap_err();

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
            Err(SecretStoreError::KeyStoreUnavailable {
                reason: "locked".into(),
            })
        });

        assert!(matches!(
            read,
            Err(SecretStoreError::KeyStoreUnavailable { .. })
        ));
    }

    #[test]
    fn debug_output_redacts_secrets() {
        let secrets = [
            test_service_account(cached_token(Some(1))),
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
