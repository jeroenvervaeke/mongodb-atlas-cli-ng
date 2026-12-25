use rstest::rstest;
use std::path::Path;
use tempfile::NamedTempFile;

use mongodb_atlas_cli::{
    config,
    secrets::{
        ApiKeys, Secret, SecretKind, SecretStore, UserAccount, fallback::FallbackSecretStore,
        legacy::LegacySecretStore,
    },
};

mod helper;
use helper::{copy_of_fixture, file_with, profile_name};

fn api_keys(public_api_key: &str, private_api_key: &str) -> Secret {
    ApiKeys::new(
        public_api_key.parse().unwrap(),
        private_api_key.parse().unwrap(),
    )
    .into()
}

fn user_account(access_token: &str, refresh_token: &str) -> Secret {
    UserAccount::new(
        access_token.parse().unwrap(),
        refresh_token.parse().unwrap(),
    )
    .into()
}

fn content(file: &NamedTempFile) -> String {
    std::fs::read_to_string(file.path()).unwrap()
}

fn profile_with_only_an_org_id() -> toml::Table {
    toml::toml! {
        [default]
        org_id = "org"
    }
}

#[test]
fn version_1_credentials_are_found_with_the_auth_type_of_the_loaded_config() {
    let file = copy_of_fixture("07-version-1.toml");
    let path = file.path().to_path_buf();
    let expected = user_account("user_account-1234567890", "user_account-0987654321");

    let auth_type = config::load_config_from_file(
        &path,
        config::EnvironmentVariables::Ignore,
        &profile_name("profile_with_user_account"),
    )
    .expect("should be able to load config file")
    .auth_type
    .expect("version 1 tokens stand for an auth type");
    let actual = LegacySecretStore::new(path)
        .get(&profile_name("profile_with_user_account"), auth_type.into())
        .expect("should be able to load config file");

    assert_eq!(Some(expected), actual);
}

// The fallback store with the config file store on both sides: the file
// store is the only one that needs no keyring.

fn fallback_store(
    primary: &Path,
    fallback: &Path,
) -> FallbackSecretStore<LegacySecretStore, LegacySecretStore> {
    FallbackSecretStore::new(
        LegacySecretStore::new(primary.to_path_buf()),
        LegacySecretStore::new(fallback.to_path_buf()),
    )
}

#[rstest]
#[case::api_keys(
    "public_api_key = 'old'\nprivate_api_key = 'old'",
    api_keys("old", "old"),
    api_keys("new", "new")
)]
#[case::user_account(
    "access_token = 'old'\nrefresh_token = 'old'",
    user_account("old", "old"),
    user_account("new", "new")
)]
fn fallback_store_reads_replaces_and_deletes_a_secret_in_the_fallback(
    #[case] credentials: &str,
    #[case] old: Secret,
    #[case] new: Secret,
) {
    let kind = old.kind();
    let primary = file_with("");
    let fallback = file_with(&format!("[default]\norg_id = 'org'\n{credentials}\n"));
    let mut store = fallback_store(primary.path(), fallback.path());

    assert_eq!(
        Some(old),
        store.get(&profile_name("default"), kind).unwrap()
    );

    store.set(&profile_name("default"), new.clone()).unwrap();
    assert_eq!(
        Some(new.clone()),
        store.get(&profile_name("default"), kind).unwrap()
    );
    assert_eq!(
        Some(new),
        LegacySecretStore::new(fallback.path().to_path_buf())
            .get(&profile_name("default"), kind)
            .unwrap()
    );

    store.delete(&profile_name("default")).unwrap();
    assert_eq!(None, store.get(&profile_name("default"), kind).unwrap());
    assert_eq!(
        profile_with_only_an_org_id(),
        content(&fallback).parse::<toml::Table>().unwrap()
    );
}

/// A fallback the Go Atlas CLI cleared holds no copy to keep in step.
#[rstest]
#[case::no_credentials("[default]\norg_id = 'org'\n")]
#[case::logged_out("[default]\npublic_api_key = ''\nprivate_api_key = ''\n")]
#[case::moved_to_the_keyring("[default]\n[default.public_api_key]\n[default.private_api_key]\n")]
fn fallback_store_does_not_write_a_secret_the_fallback_does_not_hold(
    #[case] fallback_content: &str,
) {
    let new = api_keys("new", "new");
    let primary = file_with("");
    let fallback = file_with(fallback_content);
    let mut store = fallback_store(primary.path(), fallback.path());

    store.set(&profile_name("default"), new.clone()).unwrap();

    assert_eq!(fallback_content, content(&fallback));
    assert_eq!(
        Some(new),
        store
            .get(&profile_name("default"), SecretKind::ApiKeys)
            .unwrap()
    );
}
