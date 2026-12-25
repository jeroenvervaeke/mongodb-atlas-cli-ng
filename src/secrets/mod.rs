use std::{fmt, str::FromStr};

use crate::{
    path::{GetCLICfgFilePathError, config_file},
    secrets::legacy::LegacySecretStore,
};

mod credentials;
// Only the keyring stores encode their values, and WASI has no keyring.
#[cfg(not(target_os = "wasi"))]
pub mod encoding;
pub mod fallback;
mod key;
#[cfg(not(target_os = "wasi"))]
pub mod keyring;
pub mod legacy;
mod secret;
mod unix_timestamp;

pub use credentials::{
    AccessToken, ClientId, ClientSecret, EmptyCredential, PrivateApiKey, PublicApiKey, RefreshToken,
};
pub(crate) use key::SecretKey;
pub use secret::{ApiKeys, CachedAccessToken, Secret, SecretKind, ServiceAccount, UserAccount};
pub use unix_timestamp::{InvalidUnixTimestamp, UnixTimestamp};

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
/// middleware shares the secret store between the tasks of its requests.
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

/// The profile the Atlas CLI uses when none is named.
impl Default for ProfileName {
    fn default() -> Self {
        Self("default".to_string())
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
}
