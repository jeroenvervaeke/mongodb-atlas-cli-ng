use std::path::PathBuf;

use crate::{
    path::{GetCLICfgFilePathError, config_file},
    secrets::legacy::LegacySecretStore,
};

mod credentials;
mod error;
pub mod fallback;
mod key;
#[cfg(not(target_os = "wasi"))]
pub mod keyring;
pub mod legacy;
mod secret;
mod store;
mod unix_timestamp;

pub use credentials::{
    AccessToken, AuthCodeClientId, ClientId, ClientSecret, DeviceFlowClientId, EmptyCredential,
    InvalidAccessToken, InvalidPublicApiKey, PrivateApiKey, PublicApiKey, RefreshToken,
};
pub use error::SecretStoreError;
pub(crate) use key::SecretKey;
pub use secret::{ApiKeys, CachedAccessToken, Secret, SecretKind, ServiceAccount, UserAccount};
#[cfg(test)]
pub use store::MockSecretStore;
pub use store::SecretStore;
pub use unix_timestamp::{InvalidUnixTimestamp, UnixTimestamp};

/// The keyring of the OS when it is reachable, else the config file. WASI has
/// no keyring, so there it is always the config file.
///
/// Credentials the keyring does not have are still read from the config
/// file: that is where config version 1 keeps them, and where they stay
/// when the Go Atlas CLI could not move them to a keyring.
pub fn get_secret_store() -> Result<Box<dyn SecretStore>, GetCLICfgFilePathError> {
    Ok(secret_store_at(config_file()?))
}

/// The store of [`get_secret_store`], for a config file at another place.
pub fn secret_store_at(config_file: PathBuf) -> Box<dyn SecretStore> {
    let config_file = LegacySecretStore::new(config_file);
    #[cfg(not(target_os = "wasi"))]
    if let Some(keyring) = keyring::KeyringSecretStore::new() {
        return Box::new(fallback::FallbackSecretStore::new(keyring, config_file));
    }
    Box::new(config_file)
}

// The keyring here is the mock of the `keyring` crate, which macOS does not
// use; the test files need a temp directory, which WASI does not have.
#[cfg(all(test, not(any(target_os = "macos", target_os = "wasi"))))]
mod tests {
    use super::*;
    use crate::profile_name::ProfileName;
    use crate::test_files::file_with;

    #[test]
    fn credentials_the_keyring_does_not_have_are_read_from_the_config_file() {
        ::keyring::set_default_credential_builder(::keyring::mock::default_credential_builder());
        let file = file_with("[default]\npublic_api_key = 'public'\nprivate_api_key = 'private'\n");

        let secret = secret_store_at(file.path().to_path_buf())
            .get(&ProfileName::default(), SecretKind::ApiKeys)
            .unwrap();

        assert_eq!(
            secret,
            Some(Secret::ApiKeys(ApiKeys::new(
                "public".parse().unwrap(),
                "private".parse().unwrap()
            )))
        );
    }
}
