use std::{fmt, str::FromStr};

use jiff::Timestamp;
use secrecy::{ExposeSecret, SecretString};
use toml::{Table, Value};

use crate::{
    path::{GetCLICfgFilePathError, config_file},
    secrets::legacy::LegacySecretStore,
};

// Only the keyring stores encode their values, and WASI has no keyring.
#[cfg(not(target_os = "wasi"))]
pub mod encoding;
pub mod fallback;
#[cfg(not(target_os = "wasi"))]
pub mod keyring;
pub mod legacy;

#[derive(thiserror::Error, Debug)]
pub enum SecretStoreError {
    #[error("Failed to get config file path: {0}")]
    FailedToGetConfigFilePath(#[from] GetCLICfgFilePathError),
    #[error("Key store unavailable: {reason}")]
    KeyStoreUnavailable { reason: String },
    #[error("Invalid key store format: {reason}")]
    InvalidKeyStoreFormat { reason: String },
    #[error("Failed to serialize key store: {reason}")]
    Serialization { reason: String },
    #[error("Secret too large for the key store: {actual} bytes, max {max}")]
    SecretTooLarge { actual: usize, max: usize },
}

/// Trait for reading and writing authentication secrets.
///
/// The `Send + Sync` supertraits are required because the authentication
/// middleware shares the secret store between async tasks.
///
/// The `#[cfg_attr(test, mockall::automock)]` attribute generates a
/// `MockSecretStore` type during test compilation for use in unit tests.
#[cfg_attr(test, mockall::automock)]
pub trait SecretStore: Send + Sync {
    fn get(
        &self,
        profile_name: &ProfileName,
        kind: SecretKind,
    ) -> Result<Option<Secret>, SecretStoreError>;
    fn set(&mut self, profile_name: &ProfileName, secret: Secret) -> Result<(), SecretStoreError>;
    fn delete(&mut self, profile_name: &ProfileName) -> Result<(), SecretStoreError>;
}

/// The keyring of the OS when it is reachable, else the config file. WASI has
/// no keyring, so there it is always the config file.
///
/// Credentials the keyring does not have are still read from the config
/// file: that is where config version 1 keeps them, and where they stay
/// when the Go Atlas CLI could not move them to a keyring.
pub fn get_secret_store() -> Result<Box<dyn SecretStore>, SecretStoreError> {
    let config_file = LegacySecretStore::new(config_file()?);
    #[cfg(not(target_os = "wasi"))]
    if let Some(keyring) = keyring::KeyringSecretStore::new() {
        return Ok(Box::new(fallback::FallbackSecretStore::new(
            keyring,
            config_file,
        )));
    }
    Ok(Box::new(config_file))
}

/// A CLI profile name, validated once so every store can rely on it.
///
/// The derived keychain service name (`atlascli_<profile>`) is fed to
/// `security -i` on macOS, which splits its input into commands on line
/// breaks, so those are rejected here instead of deep inside a backend.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ProfileName(String);

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("invalid profile name {0:?}: must not be empty or contain line breaks")]
pub struct InvalidProfileName(String);

impl ProfileName {
    pub fn new(name: impl Into<String>) -> Result<Self, InvalidProfileName> {
        let name = name.into();
        if name.is_empty() || name.contains(['\n', '\r']) {
            return Err(InvalidProfileName(name));
        }
        Ok(Self(name))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for ProfileName {
    type Err = InvalidProfileName;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl fmt::Display for ProfileName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl PartialEq<str> for ProfileName {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

/// The per-profile entries a [`Secret`] is split into when stored.
///
/// The names double as keyring account names and legacy TOML keys, shared
/// with the Go Atlas CLI, so they must not change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SecretKey {
    AccessToken,
    RefreshToken,
    PublicApiKey,
    PrivateApiKey,
    ClientId,
    ClientSecret,
    ServiceAccountAccessToken,
    ServiceAccountTokenExpiresAt,
}

impl SecretKey {
    // ponytail: hand-maintained list; `as_str` is the exhaustive match that
    // fails to compile when a variant is added, add it here too.
    pub(crate) const ALL: [SecretKey; 8] = [
        SecretKey::AccessToken,
        SecretKey::RefreshToken,
        SecretKey::PublicApiKey,
        SecretKey::PrivateApiKey,
        SecretKey::ClientId,
        SecretKey::ClientSecret,
        SecretKey::ServiceAccountAccessToken,
        SecretKey::ServiceAccountTokenExpiresAt,
    ];

    /// Whether a profile of the config file holds a value for this key.
    ///
    /// The Go Atlas CLI clears a secret by writing an empty string, or an
    /// empty table when it moved the secret to the keyring.
    pub(crate) fn is_set_in(self, profile: &Table) -> bool {
        match profile.get(self.as_str()) {
            None => false,
            Some(Value::String(value)) => !value.is_empty(),
            Some(Value::Table(value)) => !value.is_empty(),
            Some(_) => true,
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            SecretKey::AccessToken => "access_token",
            SecretKey::RefreshToken => "refresh_token",
            SecretKey::PublicApiKey => "public_api_key",
            SecretKey::PrivateApiKey => "private_api_key",
            SecretKey::ClientId => "client_id",
            SecretKey::ClientSecret => "client_secret",
            SecretKey::ServiceAccountAccessToken => "service_account_access_token",
            SecretKey::ServiceAccountTokenExpiresAt => "service_account_token_expires_at",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Secret {
    ApiKeys(ApiKeys),
    ServiceAccount(ServiceAccount),
    UserAccount(UserAccount),
}

impl Secret {
    pub fn kind(&self) -> SecretKind {
        match self {
            Secret::ApiKeys(_) => SecretKind::ApiKeys,
            Secret::ServiceAccount(_) => SecretKind::ServiceAccount,
            Secret::UserAccount(_) => SecretKind::UserAccount,
        }
    }

    /// The entries this secret is stored as. An entry without a value is
    /// cleared, so a cached token never outlives the credentials it was
    /// issued to.
    pub(crate) fn into_entries(self) -> Vec<(SecretKey, Option<String>)> {
        match self {
            Secret::ApiKeys(api_keys) => vec![
                (SecretKey::PublicApiKey, Some(api_keys.public_api_key)),
                (
                    SecretKey::PrivateApiKey,
                    Some(exposed(&api_keys.private_api_key)),
                ),
            ],
            Secret::UserAccount(user_account) => vec![
                (
                    SecretKey::AccessToken,
                    Some(exposed(&user_account.access_token)),
                ),
                (
                    SecretKey::RefreshToken,
                    Some(exposed(&user_account.refresh_token)),
                ),
            ],
            Secret::ServiceAccount(service_account) => vec![
                (SecretKey::ClientId, Some(service_account.client_id)),
                (
                    SecretKey::ClientSecret,
                    Some(exposed(&service_account.client_secret)),
                ),
                (
                    SecretKey::ServiceAccountAccessToken,
                    service_account.access_token.as_ref().map(exposed),
                ),
                // Stored as seconds since the Unix epoch.
                (
                    SecretKey::ServiceAccountTokenExpiresAt,
                    service_account
                        .token_expires_at
                        .map(|expires_at| expires_at.as_second().to_string()),
                ),
            ],
        }
    }

    /// The secret of `kind` that a store holds, read one entry at a time with
    /// `get`. `None` if the store lacks one of its credentials.
    pub(crate) fn from_entries<E>(
        kind: SecretKind,
        mut get: impl FnMut(SecretKey) -> Result<Option<String>, E>,
    ) -> Result<Option<Self>, E> {
        let [first, second] = kind.credentials();
        let Some(first) = get(first)? else {
            return Ok(None);
        };
        let Some(second) = get(second)? else {
            return Ok(None);
        };

        Ok(Some(match kind {
            SecretKind::ApiKeys => Secret::ApiKeys(ApiKeys::new(first, second.into())),
            SecretKind::UserAccount => {
                Secret::UserAccount(UserAccount::new(first.into(), second.into()))
            }
            SecretKind::ServiceAccount => Secret::ServiceAccount(ServiceAccount {
                client_id: first,
                client_secret: second.into(),
                access_token: get(SecretKey::ServiceAccountAccessToken)?.map(Into::into),
                // A token with an unreadable expiry is used until the server rejects it.
                token_expires_at: get(SecretKey::ServiceAccountTokenExpiresAt)?
                    .and_then(|seconds| seconds.parse().ok())
                    .and_then(|seconds| Timestamp::from_second(seconds).ok()),
            }),
        }))
    }
}

/// The value of a secret, to hand it to a store.
fn exposed(secret: &SecretString) -> String {
    secret.expose_secret().to_owned()
}

fn same(secret: &SecretString, other: &SecretString) -> bool {
    secret.expose_secret() == other.expose_secret()
}

/// Which [`Secret`] a profile authenticates with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretKind {
    ApiKeys,
    ServiceAccount,
    /// The tokens of both user account auth types.
    UserAccount,
}

impl SecretKind {
    /// The two entries every secret of this kind has.
    pub(crate) const fn credentials(self) -> [SecretKey; 2] {
        match self {
            SecretKind::ApiKeys => [SecretKey::PublicApiKey, SecretKey::PrivateApiKey],
            SecretKind::ServiceAccount => [SecretKey::ClientId, SecretKey::ClientSecret],
            SecretKind::UserAccount => [SecretKey::AccessToken, SecretKey::RefreshToken],
        }
    }
}

#[derive(Debug, Clone)]
pub struct ApiKeys {
    pub public_api_key: String,
    pub private_api_key: SecretString,
}

impl ApiKeys {
    pub fn new(public_api_key: String, private_api_key: SecretString) -> Self {
        Self {
            public_api_key,
            private_api_key,
        }
    }
}

/// Not in constant time.
impl PartialEq for ApiKeys {
    fn eq(&self, other: &Self) -> bool {
        self.public_api_key == other.public_api_key
            && same(&self.private_api_key, &other.private_api_key)
    }
}

impl Eq for ApiKeys {}

impl From<ApiKeys> for Secret {
    fn from(api_keys: ApiKeys) -> Self {
        Secret::ApiKeys(api_keys)
    }
}

#[derive(Debug, Clone)]
pub struct ServiceAccount {
    pub client_id: String,
    pub client_secret: SecretString,
    /// Cached access token. When present, the auth middleware uses it directly
    /// instead of making a token endpoint request on the first call.
    pub access_token: Option<SecretString>,
    /// When the cached access token expires. `None` if no expiry is known.
    pub token_expires_at: Option<Timestamp>,
}

impl ServiceAccount {
    pub fn new(client_id: String, client_secret: SecretString) -> Self {
        Self {
            client_id,
            client_secret,
            access_token: None,
            token_expires_at: None,
        }
    }
}

/// Not in constant time.
impl PartialEq for ServiceAccount {
    fn eq(&self, other: &Self) -> bool {
        self.client_id == other.client_id
            && same(&self.client_secret, &other.client_secret)
            && self.access_token.as_ref().map(ExposeSecret::expose_secret)
                == other.access_token.as_ref().map(ExposeSecret::expose_secret)
            && self.token_expires_at == other.token_expires_at
    }
}

impl Eq for ServiceAccount {}

impl From<ServiceAccount> for Secret {
    fn from(service_account: ServiceAccount) -> Self {
        Secret::ServiceAccount(service_account)
    }
}

/// The tokens of a `user_account` or `user_account_legacy` login. Both auth
/// types store them under the same keys.
#[derive(Debug, Clone)]
pub struct UserAccount {
    pub access_token: SecretString,
    pub refresh_token: SecretString,
}

impl UserAccount {
    pub fn new(access_token: SecretString, refresh_token: SecretString) -> Self {
        Self {
            access_token,
            refresh_token,
        }
    }
}

/// Not in constant time.
impl PartialEq for UserAccount {
    fn eq(&self, other: &Self) -> bool {
        same(&self.access_token, &other.access_token)
            && same(&self.refresh_token, &other.refresh_token)
    }
}

impl Eq for UserAccount {}

impl From<UserAccount> for Secret {
    fn from(user_account: UserAccount) -> Self {
        Secret::UserAccount(user_account)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_name_rejects_empty_and_line_breaks() {
        assert!(ProfileName::new("default").is_ok());
        assert!(ProfileName::new("my profile").is_ok());
        assert!(ProfileName::new("").is_err());
        assert!(ProfileName::new("a\nb").is_err());
        assert!(ProfileName::new("a\rb").is_err());
    }

    #[rstest::rstest]
    #[case(ApiKeys::new("a".into(), "b".into()).into(), SecretKind::ApiKeys)]
    #[case(UserAccount::new("a".into(), "b".into()).into(), SecretKind::UserAccount)]
    #[case(ServiceAccount::new("a".into(), "b".into()).into(), SecretKind::ServiceAccount)]
    fn each_secret_is_of_its_own_kind(#[case] secret: Secret, #[case] expected: SecretKind) {
        assert_eq!(secret.kind(), expected);
    }

    #[rstest::rstest]
    #[case::api_keys(ApiKeys::new("a".into(), "b".into()).into())]
    #[case::user_account(UserAccount::new("a".into(), "b".into()).into())]
    #[case::service_account(ServiceAccount::new("a".into(), "b".into()).into())]
    #[case::service_account_with_a_token(Secret::ServiceAccount(ServiceAccount {
        client_id: "a".into(),
        client_secret: "b".into(),
        access_token: Some("c".into()),
        token_expires_at: Some(Timestamp::from_second(1_700_000_000).unwrap()),
    }))]
    fn a_secret_is_read_back_from_its_entries(#[case] secret: Secret) {
        let entries = secret.clone().into_entries();

        let read = Secret::from_entries(secret.kind(), |key| {
            let entry = entries.iter().find(|(entry, _)| *entry == key);
            Ok::<_, std::convert::Infallible>(entry.and_then(|(_, value)| value.clone()))
        });

        assert_eq!(read, Ok(Some(secret)));
    }

    #[rstest::rstest]
    fn a_secret_without_one_of_its_credentials_is_absent(
        #[values(
            SecretKind::ApiKeys,
            SecretKind::UserAccount,
            SecretKind::ServiceAccount
        )]
        kind: SecretKind,
        #[values(0, 1)] missing: usize,
    ) {
        let read = Secret::from_entries(kind, |key| {
            let value = (key != kind.credentials()[missing]).then(|| "value".to_string());
            Ok::<_, std::convert::Infallible>(value)
        });

        assert_eq!(read, Ok(None));
    }

    #[rstest::rstest]
    #[case::absent("", false)]
    #[case::empty_string("access_token = ''", false)]
    #[case::empty_table("[access_token]", false)]
    #[case::string("access_token = 'a'", true)]
    #[case::not_a_string("access_token = 1", true)]
    #[case::table("[access_token]\nx = 1", true)]
    fn a_secret_key_is_set_unless_absent_or_cleared(#[case] profile: &str, #[case] expected: bool) {
        let profile: Table = toml::from_str(profile).unwrap();

        assert_eq!(SecretKey::AccessToken.is_set_in(&profile), expected);
    }

    #[test]
    fn a_token_expiry_is_stored_as_seconds_since_the_unix_epoch() {
        let secret = Secret::ServiceAccount(ServiceAccount {
            token_expires_at: Some("2023-11-14T22:13:20Z".parse().unwrap()),
            ..ServiceAccount::new("a".into(), "b".into())
        });

        let entries = secret.into_entries();

        assert!(entries.contains(&(
            SecretKey::ServiceAccountTokenExpiresAt,
            Some("1700000000".to_string())
        )));
    }

    #[test]
    fn debug_output_redacts_secrets() {
        let secrets = [
            Secret::ServiceAccount(ServiceAccount {
                client_id: "CLIENT".into(),
                client_secret: "S3CR3T".into(),
                access_token: Some("T0K3N".into()),
                token_expires_at: Some(Timestamp::from_second(1).unwrap()),
            }),
            Secret::ApiKeys(ApiKeys::new("PUBL1C".into(), "PR1V4T3".into())),
            Secret::UserAccount(UserAccount::new("T0K3N".into(), "R3FR3SH".into())),
        ];
        let out = format!("{secrets:?}");
        for shown in ["CLIENT", "PUBL1C", "1970-01-01T00:00:01Z"] {
            assert!(out.contains(shown), "{out}");
        }
        for hidden in ["S3CR3T", "T0K3N", "PR1V4T3", "R3FR3SH"] {
            assert!(!out.contains(hidden), "{out}");
        }
    }
}
