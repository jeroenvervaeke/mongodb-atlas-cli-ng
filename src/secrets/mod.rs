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
pub use secret::{ApiKeys, Secret, SecretKind, ServiceAccount, ServiceAccountToken, UserAccount};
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
    #[cfg(not(target_os = "wasi"))]
    return secret_store_with(keyring::OsKeyring, config_file);
    #[cfg(target_os = "wasi")]
    Box::new(LegacySecretStore::new(config_file))
}

/// The keyring behind `backend` when it is reachable, with the config file
/// for what it does not have. Else only the config file.
#[cfg(not(target_os = "wasi"))]
fn secret_store_with(
    backend: impl keyring::KeyringBackend + 'static,
    config_file: PathBuf,
) -> Box<dyn SecretStore> {
    let config_file = LegacySecretStore::new(config_file);
    match keyring::KeyringSecretStore::with_backend(backend) {
        Some(keyring) => Box::new(fallback::FallbackSecretStore::new(keyring, config_file)),
        None => Box::new(config_file),
    }
}

// WASI has no keyring, and no temp directory for the test files.
#[cfg(all(test, not(target_os = "wasi")))]
mod tests {
    use rstest::rstest;

    use super::keyring::MockKeyringBackend;
    use super::*;
    use crate::profile_name::ProfileName;
    use crate::test_files::file_with;

    /// A keyring that holds nothing.
    fn empty_keyring(reachable: bool) -> MockKeyringBackend {
        let mut backend = MockKeyringBackend::new();
        backend.expect_is_available().return_const(reachable);
        backend.expect_get().returning(|_, _| Ok(None));
        backend
    }

    /// A reachable keyring that holds these API keys and nothing else.
    fn keyring_with_api_keys(public: &'static str, private: &'static str) -> MockKeyringBackend {
        let mut backend = MockKeyringBackend::new();
        backend.expect_is_available().return_const(true);
        backend
            .expect_get()
            .returning(move |_, account| match account.as_str() {
                "public_api_key" => Ok(Some(public.to_string())),
                "private_api_key" => Ok(Some(private.to_string())),
                _ => Ok(None),
            });
        backend
    }

    #[test]
    fn credentials_in_a_reachable_keyring_win_over_the_config_file() {
        let file = file_with(
            "[default]\npublic_api_key = 'file-public'\nprivate_api_key = 'file-private'\n",
        );
        let keyring = keyring_with_api_keys("keyring-public", "keyring-private");

        let secret = secret_store_with(keyring, file.path().to_path_buf())
            .get(&ProfileName::default(), SecretKind::ApiKeys)
            .unwrap();

        assert_eq!(
            secret,
            Some(Secret::ApiKeys(ApiKeys::new(
                "keyring-public".parse().unwrap(),
                "keyring-private".parse().unwrap()
            )))
        );
    }

    #[rstest]
    #[case::keyring_not_reachable(false)]
    #[case::keyring_without_the_credentials(true)]
    fn credentials_the_keyring_does_not_give_are_read_from_the_config_file(
        #[case] reachable: bool,
    ) {
        let file = file_with("[default]\npublic_api_key = 'public'\nprivate_api_key = 'private'\n");

        let secret = secret_store_with(empty_keyring(reachable), file.path().to_path_buf())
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
