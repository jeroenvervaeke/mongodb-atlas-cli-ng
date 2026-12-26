//! In a file of its own: a crypto provider is installed for the whole process.
#![cfg(not(target_os = "wasi"))]

use mongodb_atlas_cli::atlas::client::{AtlasClient, AtlasClientError};
use mongodb_atlas_cli::config::{
    ConfigFileSessionStore, EnvironmentVariables, load_config_from_file,
};
use mongodb_atlas_cli::secrets::legacy::LegacySecretStore;

mod helper;
use helper::{copy_of_fixture, profile_name};

/// The installed provider cannot do TLS, so a client that uses it cannot be
/// built.
#[test]
fn the_client_uses_the_crypto_provider_the_application_installed() {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.cipher_suites.clear();
    provider.install_default().unwrap();
    let file = copy_of_fixture("05-all-credential-types.toml");
    let path = file.path();
    let profile = profile_name("profile_with_api_keys");
    let config = load_config_from_file(path, EnvironmentVariables::Ignore, &profile).unwrap();

    let result = AtlasClient::new(
        config,
        &profile,
        Box::new(LegacySecretStore::new(path)),
        Box::new(ConfigFileSessionStore::new(path)),
    );

    let error = result.err();
    assert!(
        matches!(error, Some(AtlasClientError::HttpClient(_))),
        "{error:?}"
    );
}
