use rstest::rstest;
use std::{fs::File, io::copy, path::Path};
use tempfile::NamedTempFile;

use mongodb_atlas_cli::{
    config,
    secrets::{
        ApiKeys, ProfileName, Secret, SecretKind, SecretStore, SecretStoreError, ServiceAccount,
        UserAccount, fallback::FallbackSecretStore, legacy::LegacySecretStore,
    },
};

mod helper;
use helper::fixture_path;

fn file_with(content: &str) -> NamedTempFile {
    let file = NamedTempFile::new().unwrap();
    std::fs::write(file.path(), content).unwrap();
    file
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
    let expected = Secret::UserAccount(UserAccount::new(
        "user_account-1234567890".to_string(),
        "user_account-0987654321".to_string(),
    ));

    let legacy_store = LegacySecretStore::new(fixture_path("05-all-credential-types.toml"));

    let actual = legacy_store
        .get(
            &profile("profile_with_user_account"),
            SecretKind::UserAccount,
        )
        .expect("should be able to load config file")
        .expect("tokens should be present");

    // Assert that the actual config is equal to the expected config
    assert_eq!(expected, actual);
}

#[test]
fn legacy_store_get_user_account_legacy_profile() {
    let expected = Secret::UserAccount(UserAccount::new(
        "user_account_legacy-1234567890".to_string(),
        "user_account_legacy-0987654321".to_string(),
    ));

    let legacy_store = LegacySecretStore::new(fixture_path("05-all-credential-types.toml"));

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
    let expected = Secret::UserAccount(UserAccount::new(
        "user_account-1234567890".to_string(),
        "user_account-0987654321".to_string(),
    ));

    let auth_type = config::load_config_from_file(&path, false, Some("profile_with_user_account"))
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
fn legacy_store_does_not_set_a_secret_in_a_profile_that_is_not_a_table() {
    let file = file_with("default = 'not a table'\n");
    let mut store = LegacySecretStore::new(file.path().to_path_buf());

    let result = store.set(
        &profile("default"),
        Secret::ApiKeys(ApiKeys::new("public".into(), "private".into())),
    );

    assert!(matches!(
        result,
        Err(SecretStoreError::InvalidKeyStoreFormat { .. })
    ));
    assert_eq!(content(&file), "default = 'not a table'\n");
}

#[test]
fn legacy_store_get_api_keys_profile() {
    let expected = Secret::ApiKeys(ApiKeys::new(
        "api_keys-1234567890".to_string(),
        "api_keys-0987654321".to_string(),
    ));

    let legacy_store = LegacySecretStore::new(fixture_path("05-all-credential-types.toml"));

    let actual = legacy_store
        .get(&profile("profile_with_api_keys"), SecretKind::ApiKeys)
        .expect("should be able to load config file")
        .expect("api keys should be present");

    // Assert that the actual config is equal to the expected config
    assert_eq!(expected, actual);
}

#[test]
fn legacy_store_get_service_account_profile() {
    let expected = Secret::ServiceAccount(ServiceAccount::new(
        "service_account-1234567890".to_string(),
        "service_account-0987654321".to_string(),
    ));

    let legacy_store = LegacySecretStore::new(fixture_path("05-all-credential-types.toml"));

    let actual = legacy_store
        .get(
            &profile("profile_with_service_account"),
            SecretKind::ServiceAccount,
        )
        .expect("should be able to load config file")
        .expect("service account should be present");

    // Assert that the actual config is equal to the expected config
    assert_eq!(expected, actual);
}

#[test]
fn legacy_store_get_profile_not_found() {
    let legacy_store = LegacySecretStore::new(fixture_path("05-all-credential-types.toml"));

    assert!(
        legacy_store
            .get(&profile("profile_not_found"), SecretKind::UserAccount)
            .expect("should be able to load config file")
            .is_none()
    );
}

#[test]
fn legacy_store_update_user_account_profile() {
    // Copy the fixture file to a temp file
    let fixture_path = fixture_path("05-all-credential-types.toml");
    let mut fixture_file = File::open(fixture_path).expect("should be able to open fixture file");
    let mut new_temp_config_file =
        NamedTempFile::new().expect("should be able to create temp file");
    copy(&mut fixture_file, &mut new_temp_config_file)
        .expect("should be able to copy fixture file to temp file");

    // Get the path of the temp file
    let new_temp_config_file_path = new_temp_config_file.path().to_path_buf();

    // Create a new legacy store with the temp file
    let mut legacy_store = LegacySecretStore::new(new_temp_config_file_path);

    // Update the user account profile
    let updated_user_account = "user_account-updated-1234567890";
    let updated_refresh_token = "user_account-updated-0987654321";

    legacy_store
        .set(
            &profile("profile_with_user_account"),
            Secret::UserAccount(UserAccount::new(
                updated_user_account.to_string(),
                updated_refresh_token.to_string(),
            )),
        )
        .expect("should be able to update user account profile");

    // Get the updated user account profile
    legacy_store
        .set(
            &profile("profile_with_user_account"),
            Secret::UserAccount(UserAccount::new(
                updated_user_account.to_string(),
                updated_refresh_token.to_string(),
            )),
        )
        .expect("should be able to update user account profile");

    let expected = Secret::UserAccount(UserAccount::new(
        updated_user_account.to_string(),
        updated_refresh_token.to_string(),
    ));

    let actual = legacy_store
        .get(
            &profile("profile_with_user_account"),
            SecretKind::UserAccount,
        )
        .expect("should be able to load config file")
        .expect("user account should be present");

    // Assert that the actual config is equal to the expected config
    assert_eq!(expected, actual);
}

#[test]
fn legacy_store_update_api_keys_profile() {
    // Copy the fixture file to a temp file
    let fixture_path = fixture_path("05-all-credential-types.toml");
    let mut fixture_file = File::open(fixture_path).expect("should be able to open fixture file");
    let mut new_temp_config_file =
        NamedTempFile::new().expect("should be able to create temp file");
    copy(&mut fixture_file, &mut new_temp_config_file)
        .expect("should be able to copy fixture file to temp file");

    // Get the path of the temp file
    let new_temp_config_file_path = new_temp_config_file.path().to_path_buf();

    // Create a new legacy store with the temp file
    let mut legacy_store = LegacySecretStore::new(new_temp_config_file_path);

    // Update the user account profile
    let updated_public_api_key = "api_keys-updated-1234567890";
    let updated_private_api_key = "api_keys-updated-0987654321";

    legacy_store
        .set(
            &profile("profile_with_api_keys"),
            Secret::ApiKeys(ApiKeys::new(
                updated_public_api_key.to_string(),
                updated_private_api_key.to_string(),
            )),
        )
        .expect("should be able to update api keys profile");

    // Get the updated user account profile
    legacy_store
        .set(
            &profile("profile_with_api_keys"),
            Secret::ApiKeys(ApiKeys::new(
                updated_public_api_key.to_string(),
                updated_private_api_key.to_string(),
            )),
        )
        .expect("should be able to update api keys profile");

    let expected = Secret::ApiKeys(ApiKeys::new(
        updated_public_api_key.to_string(),
        updated_private_api_key.to_string(),
    ));

    let actual = legacy_store
        .get(&profile("profile_with_api_keys"), SecretKind::ApiKeys)
        .expect("should be able to load config file")
        .expect("api keys should be present");

    // Assert that the actual config is equal to the expected config
    assert_eq!(expected, actual);
}

#[test]
fn legacy_store_update_service_account_profile() {
    // Copy the fixture file to a temp file
    let fixture_path = fixture_path("05-all-credential-types.toml");
    let mut fixture_file = File::open(fixture_path).expect("should be able to open fixture file");
    let mut new_temp_config_file =
        NamedTempFile::new().expect("should be able to create temp file");
    copy(&mut fixture_file, &mut new_temp_config_file)
        .expect("should be able to copy fixture file to temp file");

    // Get the path of the temp file
    let new_temp_config_file_path = new_temp_config_file.path().to_path_buf();

    // Create a new legacy store with the temp file
    let mut legacy_store = LegacySecretStore::new(new_temp_config_file_path);

    // Update the user account profile
    let updated_client_id = "service_account-updated-1234567890";
    let updated_client_secret = "service_account-updated-0987654321";

    legacy_store
        .set(
            &profile("profile_with_service_account"),
            Secret::ServiceAccount(ServiceAccount::new(
                updated_client_id.to_string(),
                updated_client_secret.to_string(),
            )),
        )
        .expect("should be able to update service account profile");

    // Get the updated user account profile
    legacy_store
        .set(
            &profile("profile_with_service_account"),
            Secret::ServiceAccount(ServiceAccount::new(
                updated_client_id.to_string(),
                updated_client_secret.to_string(),
            )),
        )
        .expect("should be able to update service account profile");

    let expected = Secret::ServiceAccount(ServiceAccount::new(
        updated_client_id.to_string(),
        updated_client_secret.to_string(),
    ));

    let actual = legacy_store
        .get(
            &profile("profile_with_service_account"),
            SecretKind::ServiceAccount,
        )
        .expect("should be able to load config file")
        .expect("service account should be present");

    // Assert that the actual config is equal to the expected config
    assert_eq!(expected, actual);
}

#[test]
fn legacy_store_set_new_profile() {
    // Copy the fixture file to a temp file
    let fixture_path = fixture_path("05-all-credential-types.toml");
    let mut fixture_file = File::open(fixture_path).expect("should be able to open fixture file");
    let mut new_temp_config_file =
        NamedTempFile::new().expect("should be able to create temp file");
    copy(&mut fixture_file, &mut new_temp_config_file)
        .expect("should be able to copy fixture file to temp file");

    // Get the path of the temp file
    let new_temp_config_file_path = new_temp_config_file.path().to_path_buf();

    // Create a new legacy store with the temp file
    let mut legacy_store = LegacySecretStore::new(new_temp_config_file_path);

    // Update the user account profile
    let inserted_user_account = "user_account-inserted-1234567890";
    let inserted_access_token = "user_account-inserted-0987654321";

    legacy_store
        .set(
            &profile("profile_inserted_user_account"),
            Secret::UserAccount(UserAccount::new(
                inserted_user_account.to_string(),
                inserted_access_token.to_string(),
            )),
        )
        .expect("should be able to set new user account profile");

    // Get the updated user account profile
    legacy_store
        .set(
            &profile("profile_inserted_user_account"),
            Secret::UserAccount(UserAccount::new(
                inserted_user_account.to_string(),
                inserted_access_token.to_string(),
            )),
        )
        .expect("should be able to set new user account profile");

    let expected = Secret::UserAccount(UserAccount::new(
        inserted_user_account.to_string(),
        inserted_access_token.to_string(),
    ));

    let actual = legacy_store
        .get(
            &profile("profile_inserted_user_account"),
            SecretKind::UserAccount,
        )
        .expect("should be able to load config file")
        .expect("new user account should be present");

    // Assert that the actual config is equal to the expected config
    assert_eq!(expected, actual);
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
    Secret::ApiKeys(ApiKeys::new("old".into(), "old".into())),
    Secret::ApiKeys(ApiKeys::new("new".into(), "new".into()))
)]
#[case::user_account(
    "access_token = 'old'\nrefresh_token = 'old'",
    Secret::UserAccount(UserAccount::new("old".into(), "old".into())),
    Secret::UserAccount(UserAccount::new("new".into(), "new".into()))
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
    let new = Secret::ApiKeys(ApiKeys::new("new".into(), "new".into()));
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
