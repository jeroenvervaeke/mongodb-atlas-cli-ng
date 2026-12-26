//! What a keyring has to offer to hold secrets. The module is private, so
//! its items cannot be named outside the crate.

use crate::profile_name::ProfileName;
use crate::secrets::{SecretKey, SecretStoreError};

/// Keychain service name shared with the Go Atlas CLI: `atlascli_<profile>`.
pub struct KeychainService(String);

impl KeychainService {
    pub(crate) fn for_profile(profile_name: &ProfileName) -> Self {
        Self(format!("atlascli_{profile_name}"))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// The account name of one item of a service: the name of a [`SecretKey`],
/// or the probe item.
///
/// It is its own type so that it cannot be swapped with the secret value
/// next to it. It only comes from fixed names, so it is never a secret and
/// never has a line break.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeychainAccount(&'static str);

impl KeychainAccount {
    /// The item the Go Atlas CLI looks up to see whether the keyring answers,
    /// when the config file has no profiles.
    pub(crate) const PROBE: Self = Self("test");

    pub(crate) fn as_str(self) -> &'static str {
        self.0
    }

    #[cfg(test)]
    pub(crate) const fn for_test(name: &'static str) -> Self {
        Self(name)
    }
}

impl From<SecretKey> for KeychainAccount {
    fn from(key: SecretKey) -> Self {
        Self(key.as_str())
    }
}

/// The keyring a [`KeyringSecretStore`](super::KeyringSecretStore) keeps its values in: one value per
/// service and account. Any encoding the keyring needs is its own business.
#[cfg_attr(test, mockall::automock)]
pub trait KeyringBackend: Send + Sync {
    /// Whether the keyring answers at all. The item need not exist.
    fn is_available(&self, service: &KeychainService, account: KeychainAccount) -> bool;

    fn get(
        &self,
        service: &KeychainService,
        account: KeychainAccount,
    ) -> Result<Option<String>, SecretStoreError>;

    fn set(
        &self,
        service: &KeychainService,
        account: KeychainAccount,
        value: &str,
    ) -> Result<(), SecretStoreError>;

    /// Deleting an item that does not exist is not an error.
    fn delete(
        &self,
        service: &KeychainService,
        account: KeychainAccount,
    ) -> Result<(), SecretStoreError>;
}

/// Strict decoding: a lossy conversion would hand a silently mangled secret
/// to the caller.
pub(super) fn utf8(bytes: Vec<u8>) -> Result<String, SecretStoreError> {
    String::from_utf8(bytes).map_err(|e| SecretStoreError::InvalidKeyStoreFormat {
        reason: format!("secret is not valid UTF-8: {e}"),
    })
}
