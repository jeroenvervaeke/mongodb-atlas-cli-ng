//! In a file of its own: a crypto provider is installed for the whole process.
#![cfg(not(target_os = "wasi"))]

use mongodb_atlas_cli::atlas::client::{AtlasClient, AtlasClientError};
use mongodb_atlas_cli::config::{
    ConfigFileSessionStore, EnvironmentVariables, load_config_from_file,
};
use mongodb_atlas_cli::profile_name::ProfileName;
use mongodb_atlas_cli::secrets::legacy::LegacySecretStore;

/// The installed provider cannot do TLS, so a client that uses it cannot be
/// built.
#[test]
fn the_client_uses_the_crypto_provider_the_application_installed() {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.cipher_suites.clear();
    provider.install_default().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let content =
        "[default]\nauth_type = 'api_keys'\npublic_api_key = 'a'\nprivate_api_key = 'b'\n";
    std::fs::write(&path, content).unwrap();
    let profile = ProfileName::default();
    let config = load_config_from_file(&path, EnvironmentVariables::Ignore, &profile).unwrap();

    let result = AtlasClient::new(
        config,
        &profile,
        Box::new(LegacySecretStore::new(&path)),
        Box::new(ConfigFileSessionStore::new(&path)),
    );

    let error = result.err();
    assert!(
        matches!(error, Some(AtlasClientError::HttpClient(_))),
        "{error:?}"
    );
}
