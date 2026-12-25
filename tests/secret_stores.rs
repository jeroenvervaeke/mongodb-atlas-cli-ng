use rstest::rstest;
use std::path::Path;
use tempfile::NamedTempFile;

use mongodb_atlas_cli::{
    config,
    secrets::{
        ApiKeys, CachedAccessToken, ProfileName, Secret, SecretKind, SecretStore, SecretStoreError,
        ServiceAccount, UnixTimestamp, UserAccount, fallback::FallbackSecretStore,
        legacy::LegacySecretStore,
    },
};

mod helper;
use helper::{copy_of_fixture, file_with, fixture_path};

const FIXTURE: &str = "05-all-credential-types.toml";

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

fn service_account(client_id: &str, client_secret: &str) -> ServiceAccount {
    ServiceAccount::new(client_id.parse().unwrap(), client_secret.parse().unwrap())
}

/// The secrets of the profiles of [`FIXTURE`].
fn fixture_user_account() -> Secret {
    user_account("user_account-1234567890", "user_account-0987654321")
}

fn fixture_api_keys() -> Secret {
    api_keys("api_keys-1234567890", "api_keys-0987654321")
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

fn profile(name: &str) -> ProfileName {
    ProfileName::new(name).unwrap()
}

#[test]
fn legacy_store_get_user_account_profile() {
    let expected = fixture_user_account();

    let legacy_store = LegacySecretStore::new(fixture_path(FIXTURE));

    let actual = legacy_store
        .get(
            &profile("profile_with_user_account"),
            SecretKind::UserAccount,
        )
        .expect("should be able to load config file")
        .expect("tokens should be present");

    assert_eq!(expected, actual);
}

#[test]
fn legacy_store_get_user_account_legacy_profile() {
    let expected = user_account(
        "user_account_legacy-1234567890",
        "user_account_legacy-0987654321",
    );

    let legacy_store = LegacySecretStore::new(fixture_path(FIXTURE));

    let actual = legacy_store
        .get(
            &profile("profile_with_user_account_legacy"),
            SecretKind::UserAccount,
        )
        .expect("should be able to load config file")
        .expect("tokens should be present");

    assert_eq!(expected, actual);
}

#[test]
fn version_1_credentials_are_found_with_the_auth_type_of_the_loaded_config() {
    let path = fixture_path("07-version-1.toml");
    let expected = fixture_user_account();

    let auth_type =
        config::load_config_from_file(&path, false, Some(&profile("profile_with_user_account")))
            .expect("should be able to load config file")
            .auth_type
            .expect("version 1 tokens stand for an auth type");
    let actual = LegacySecretStore::new(path)
        .get(&profile("profile_with_user_account"), auth_type.into())
        .expect("should be able to load config file");

    assert_eq!(Some(expected), actual);
}

#[test]
fn legacy_store_has_no_secret_without_a_config_file() {
    let dir = tempfile::tempdir().unwrap();
    let legacy_store = LegacySecretStore::new(dir.path().join("config.toml"));

    let actual = legacy_store
        .get(&profile("default"), SecretKind::ApiKeys)
        .expect("a missing file is not an error");

    assert_eq!(None, actual);
}

#[test]
fn legacy_store_delete_removes_the_secrets_and_keeps_the_profile() {
    let file = file_with(
        "[default]\norg_id = 'org'\npublic_api_key = 'public'\nprivate_api_key = 'private'\n",
    );
    let mut legacy_store = LegacySecretStore::new(file.path().to_path_buf());

    legacy_store.delete(&profile("default")).unwrap();

    assert_eq!(
        profile_with_only_an_org_id(),
        content(&file).parse::<toml::Table>().unwrap()
    );
}

#[test]
fn legacy_store_delete_without_a_config_file_does_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");

    LegacySecretStore::new(path.clone())
        .delete(&profile("default"))
        .expect("a missing file is not an error");

    assert!(!path.exists());
}

#[test]
fn legacy_store_delete_of_a_profile_that_is_not_in_the_file_leaves_the_file_as_it_is() {
    let original = "[other]\npublic_api_key = 'public'\n";
    let file = file_with(original);

    LegacySecretStore::new(file.path().to_path_buf())
        .delete(&profile("default"))
        .unwrap();

    assert_eq!(original, content(&file));
}

/// The Go Atlas CLI leaves an empty string after a logout and an empty table
/// after it moved the secret to the keyring.
#[rstest]
#[case::empty_strings("[default]\naccess_token = ''\nrefresh_token = ''\n")]
#[case::empty_tables("[default]\n[default.access_token]\n[default.refresh_token]\n")]
fn legacy_store_has_no_secret_when_the_go_cli_cleared_it(#[case] content: &str) {
    let file = file_with(content);

    let actual = LegacySecretStore::new(file.path().to_path_buf())
        .get(&profile("default"), SecretKind::UserAccount)
        .expect("a cleared secret is not an error");

    assert_eq!(None, actual);
}

#[test]
fn legacy_store_delete_does_not_rewrite_a_profile_without_secrets() {
    let original = "# mine\n[default]\norg_id = 'org'\n";
    let file = file_with(original);

    LegacySecretStore::new(file.path().to_path_buf())
        .delete(&profile("default"))
        .unwrap();

    assert_eq!(original, content(&file));
}

#[rstest]
#[case::integer("[default]\naccess_token = 1\nrefresh_token = 'r'\n")]
#[case::table("[default]\nrefresh_token = 'r'\n[default.access_token]\nx = 1\n")]
fn legacy_store_rejects_a_secret_that_is_not_a_string(#[case] content: &str) {
    let file = file_with(content);

    let result = LegacySecretStore::new(file.path().to_path_buf())
        .get(&profile("default"), SecretKind::UserAccount);

    assert!(matches!(
        result,
        Err(SecretStoreError::InvalidKeyStoreFormat { .. })
    ));
}

#[test]
fn legacy_store_get_api_keys_profile() {
    let expected = fixture_api_keys();

    let legacy_store = LegacySecretStore::new(fixture_path(FIXTURE));

    let actual = legacy_store
        .get(&profile("profile_with_api_keys"), SecretKind::ApiKeys)
        .expect("should be able to load config file")
        .expect("api keys should be present");

    assert_eq!(expected, actual);
}

#[test]
fn legacy_store_get_service_account_profile() {
    let expected = Secret::ServiceAccount(service_account(
        "service_account-1234567890",
        "service_account-0987654321",
    ));

    let legacy_store = LegacySecretStore::new(fixture_path(FIXTURE));

    let actual = legacy_store
        .get(
            &profile("profile_with_service_account"),
            SecretKind::ServiceAccount,
        )
        .expect("should be able to load config file")
        .expect("service account should be present");

    assert_eq!(expected, actual);
}

#[test]
fn legacy_store_get_profile_not_found() {
    let legacy_store = LegacySecretStore::new(fixture_path(FIXTURE));

    assert!(
        legacy_store
            .get(&profile("profile_not_found"), SecretKind::UserAccount)
            .expect("should be able to load config file")
            .is_none()
    );
}

/// A secret of any kind replaces what the profile held, creates a profile
/// that is not in the file yet, and leaves the other profiles alone.
#[rstest]
#[case::user_account("profile_with_user_account", user_account("new-access", "new-refresh"))]
#[case::api_keys("profile_with_api_keys", api_keys("new-public", "new-private"))]
#[case::service_account(
    "profile_with_service_account",
    Secret::ServiceAccount(service_account("new-id", "new-secret"))
)]
#[case::new_profile("new_profile", user_account("new-access", "new-refresh"))]
fn legacy_store_set_replaces_the_secret_of_a_profile(#[case] name: &str, #[case] secret: Secret) {
    let file = copy_of_fixture(FIXTURE);
    let mut legacy_store = LegacySecretStore::new(file.path().to_path_buf());

    legacy_store.set(&profile(name), secret.clone()).unwrap();

    let stored = legacy_store.get(&profile(name), secret.kind()).unwrap();
    assert_eq!(Some(secret), stored);
    let untouched = legacy_store
        .get(
            &profile("profile_with_user_account_legacy"),
            SecretKind::UserAccount,
        )
        .unwrap();
    assert_eq!(
        Some(user_account(
            "user_account_legacy-1234567890",
            "user_account_legacy-0987654321"
        )),
        untouched
    );
}

#[test]
fn legacy_store_set_creates_the_config_file_when_there_is_none() {
    let dir = tempfile::tempdir().unwrap();
    let mut legacy_store = LegacySecretStore::new(dir.path().join("config.toml"));

    legacy_store
        .set(&profile("default"), fixture_api_keys())
        .unwrap();

    let stored = legacy_store.get(&profile("default"), SecretKind::ApiKeys);
    assert_eq!(Some(fixture_api_keys()), stored.unwrap());
}

#[test]
fn legacy_store_set_rejects_a_profile_that_is_not_a_table() {
    let original = "default = 'cloud'\n";
    let file = file_with(original);

    let result = LegacySecretStore::new(file.path().to_path_buf())
        .set(&profile("default"), fixture_api_keys());

    assert!(matches!(
        result,
        Err(SecretStoreError::InvalidKeyStoreFormat { .. })
    ));
    assert_eq!(original, content(&file));
}

/// The token a service account acquired is stored with its expiry, and both
/// are removed again by a secret without one.
#[test]
fn legacy_store_keeps_the_cached_token_of_a_service_account_in_step() {
    let name = profile("profile_with_service_account");
    let file = copy_of_fixture(FIXTURE);
    let mut legacy_store = LegacySecretStore::new(file.path().to_path_buf());
    let without_token = service_account("id", "secret");
    let with_token = ServiceAccount {
        cached_token: Some(CachedAccessToken {
            token: "token".parse().unwrap(),
            expires_at: Some(UnixTimestamp::new(1_700_000_000).unwrap()),
        }),
        ..without_token.clone()
    };

    legacy_store.set(&name, with_token.clone().into()).unwrap();
    let stored = legacy_store.get(&name, SecretKind::ServiceAccount);
    assert_eq!(Some(Secret::ServiceAccount(with_token)), stored.unwrap());

    legacy_store
        .set(&name, without_token.clone().into())
        .unwrap();
    let stored = legacy_store.get(&name, SecretKind::ServiceAccount);
    assert_eq!(Some(Secret::ServiceAccount(without_token)), stored.unwrap());
    let written = content(&file);
    assert!(
        !written.contains("service_account_access_token"),
        "{written}"
    );
    assert!(
        !written.contains("service_account_token_expires_at"),
        "{written}"
    );
}

#[test]
fn legacy_store_rejects_a_token_expiry_that_is_not_a_timestamp() {
    let file = file_with(
        "[default]\nclient_id = 'id'\nclient_secret = 'secret'\n\
         service_account_access_token = 'token'\n\
         service_account_token_expires_at = '18446744073709551615'\n",
    );

    let result = LegacySecretStore::new(file.path().to_path_buf())
        .get(&profile("default"), SecretKind::ServiceAccount);

    assert!(matches!(
        result,
        Err(SecretStoreError::InvalidKeyStoreFormat { .. })
    ));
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

    assert_eq!(Some(old), store.get(&profile("default"), kind).unwrap());

    store.set(&profile("default"), new.clone()).unwrap();
    assert_eq!(
        Some(new.clone()),
        store.get(&profile("default"), kind).unwrap()
    );
    assert_eq!(
        Some(new),
        LegacySecretStore::new(fallback.path().to_path_buf())
            .get(&profile("default"), kind)
            .unwrap()
    );

    store.delete(&profile("default")).unwrap();
    assert_eq!(None, store.get(&profile("default"), kind).unwrap());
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

    store.set(&profile("default"), new.clone()).unwrap();

    assert_eq!(fallback_content, content(&fallback));
    assert_eq!(
        Some(new),
        store.get(&profile("default"), SecretKind::ApiKeys).unwrap()
    );
}
