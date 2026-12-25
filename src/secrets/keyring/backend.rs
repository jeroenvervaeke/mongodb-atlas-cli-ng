//! What a keyring has to offer to hold secrets. The module is private, so
//! its items cannot be named outside the crate.

use crate::secrets::{ProfileName, SecretStoreError, encoding::EncodedSecret};

/// Keychain service name shared with the Go Atlas CLI: `atlascli_<profile>`.
pub struct KeychainService(String);

impl KeychainService {
    pub(crate) fn for_profile(profile_name: &ProfileName) -> Self {
        Self::new(profile_name.as_str())
    }

    pub(super) fn new(profile_name: &str) -> Self {
        Self(format!("atlascli_{profile_name}"))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// The keyring a [`KeyringSecretStore`] keeps its values in: one encoded
/// value per service and account.
#[cfg_attr(test, mockall::automock)]
pub trait KeyringBackend: Send + Sync {
    /// Whether the keyring answers at all. The item need not exist.
    fn is_available(&self, service: &KeychainService, account: &str) -> bool;

    fn get(
        &self,
        service: &KeychainService,
        account: &str,
    ) -> Result<Option<EncodedSecret>, SecretStoreError>;

    fn set(
        &self,
        service: &KeychainService,
        account: &str,
        value: &EncodedSecret,
    ) -> Result<(), SecretStoreError>;

    /// Deleting an item that does not exist is not an error.
    fn delete(&self, service: &KeychainService, account: &str) -> Result<(), SecretStoreError>;
}
