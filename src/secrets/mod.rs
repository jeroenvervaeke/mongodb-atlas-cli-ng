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
    InvalidAccessToken, PrivateApiKey, PublicApiKey, RefreshToken,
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
