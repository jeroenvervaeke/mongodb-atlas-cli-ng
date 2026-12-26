use rstest::rstest;

use super::*;
use crate::secrets::{ApiKeys, ServiceAccount, ServiceAccountToken, UnixTimestamp, UserAccount};
use crate::test_files::{content, file_with, io_error, profile_name, serialize_error};

/// A config file with a profile for every auth type.
const FIXTURE: &str = "\
version = 3

[profile_with_user_account]
auth_type = 'user_account'
access_token = 'user_account-1234567890'
refresh_token = 'user_account-0987654321'

[profile_with_user_account_legacy]
auth_type = 'user_account_legacy'
access_token = 'user_account_legacy-1234567890'
refresh_token = 'user_account_legacy-0987654321'

[profile_with_api_keys]
auth_type = 'api_keys'
public_api_key = 'api_keys-1234567890'
private_api_key = 'api_keys-0987654321'

[profile_with_service_account]
auth_type = 'service_account'
client_id = 'service_account-1234567890'
client_secret = 'service_account-0987654321'
";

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

fn fixture_user_account() -> Secret {
    user_account("user_account-1234567890", "user_account-0987654321")
}

fn fixture_api_keys() -> Secret {
    api_keys("api_keys-1234567890", "api_keys-0987654321")
}

fn profile_with_only_an_org_id() -> Table {
    toml::toml! {
        [default]
        org_id = "org"
    }
}

#[test]
fn has_no_secret_without_a_config_file() {
    let dir = tempfile::tempdir().unwrap();
    let legacy_store = LegacySecretStore::new(dir.path().join("config.toml"));

    let actual = legacy_store
        .get(&profile_name("default"), SecretKind::ApiKeys)
        .expect("a missing file is not an error");

    assert_eq!(None, actual);
}

#[test]
fn delete_removes_the_secrets_and_keeps_the_profile() {
    let file = file_with(
        "[default]\norg_id = 'org'\npublic_api_key = 'public'\nprivate_api_key = 'private'\n",
    );
    let mut legacy_store = LegacySecretStore::new(file.path());

    legacy_store.delete(&profile_name("default")).unwrap();

    assert_eq!(
        profile_with_only_an_org_id(),
        content(&file).parse::<toml::Table>().unwrap()
    );
}

/// Without a `client_secret`, or with one that is cleared, `client_id` is
/// the client id override of a device-flow login, not a credential.
#[rstest]
#[case::no_client_secret("")]
#[case::cleared_client_secret("client_secret = ''\n")]
#[case::client_secret_moved_to_the_keyring("[default.client_secret]\n")]
fn delete_keeps_a_client_id_that_is_not_a_service_account_credential(#[case] client_secret: &str) {
    let file = file_with(&format!(
        "[default]\nclient_id = 'custom'\naccess_token = 'access'\nrefresh_token = 'refresh'\n{client_secret}"
    ));

    LegacySecretStore::new(file.path())
        .delete(&profile_name("default"))
        .unwrap();

    assert_eq!(
        toml::toml! { [default] client_id = "custom" },
        content(&file).parse::<toml::Table>().unwrap()
    );
}

#[rstest]
#[case::text("'secret'")]
#[case::not_text("1")]
fn delete_removes_the_client_id_of_a_service_account(#[case] client_secret: &str) {
    let file = file_with(&format!(
        "[default]\norg_id = 'org'\nclient_id = 'id'\nclient_secret = {client_secret}\n"
    ));

    LegacySecretStore::new(file.path())
        .delete(&profile_name("default"))
        .unwrap();

    assert_eq!(
        profile_with_only_an_org_id(),
        content(&file).parse::<toml::Table>().unwrap()
    );
}

#[test]
fn delete_without_a_config_file_does_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");

    LegacySecretStore::new(path.clone())
        .delete(&profile_name("default"))
        .expect("a missing file is not an error");

    assert!(!path.exists());
}

/// As in a directory that cannot be written: a directory in the place of the
/// lock file fails the lock for every user, also for root.
#[test]
fn delete_without_secrets_in_the_file_needs_no_lock() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(&path, "[default]\norg_id = 'org'\n").unwrap();
    std::fs::create_dir(dir.path().join("config.toml.lock")).unwrap();

    LegacySecretStore::new(path)
        .delete(&profile_name("default"))
        .expect("there is nothing to delete");
}

#[test]
fn a_config_file_that_cannot_be_read_is_unavailable() {
    let dir = tempfile::tempdir().unwrap();

    let result =
        LegacySecretStore::new(dir.path()).get(&profile_name("default"), SecretKind::ApiKeys);

    assert!(matches!(
        result,
        Err(SecretStoreError::KeyStoreUnavailable { .. })
    ));
}

#[test]
fn has_no_secret_when_the_profile_is_not_a_table() {
    let file = file_with("default = 'cloud'\n");

    let secret =
        LegacySecretStore::new(file.path()).get(&profile_name("default"), SecretKind::ApiKeys);

    assert_eq!(secret.unwrap(), None);
}

#[test]
fn delete_of_a_profile_that_is_not_a_table_leaves_the_file_as_it_is() {
    let original = "default = 'cloud'\n";
    let file = file_with(original);

    LegacySecretStore::new(file.path())
        .delete(&profile_name("default"))
        .unwrap();

    assert_eq!(original, content(&file));
}

#[test]
fn delete_of_a_profile_that_is_not_in_the_file_leaves_the_file_as_it_is() {
    let original = "[other]\npublic_api_key = 'public'\n";
    let file = file_with(original);

    LegacySecretStore::new(file.path())
        .delete(&profile_name("default"))
        .unwrap();

    assert_eq!(original, content(&file));
}

/// The Go Atlas CLI leaves an empty string after a logout and an empty table
/// after it moved the secret to the keyring.
#[rstest]
#[case::empty_strings("[default]\naccess_token = ''\nrefresh_token = ''\n")]
#[case::empty_tables("[default]\n[default.access_token]\n[default.refresh_token]\n")]
fn has_no_secret_when_the_go_cli_cleared_it(#[case] content: &str) {
    let file = file_with(content);

    let actual = LegacySecretStore::new(file.path())
        .get(&profile_name("default"), SecretKind::UserAccount)
        .expect("a cleared secret is not an error");

    assert_eq!(None, actual);
}

#[test]
fn delete_does_not_rewrite_a_profile_without_secrets() {
    let original = "# mine\n[default]\norg_id = 'org'\n";
    let file = file_with(original);

    LegacySecretStore::new(file.path())
        .delete(&profile_name("default"))
        .unwrap();

    assert_eq!(original, content(&file));
}

#[rstest]
#[case::integer("[default]\naccess_token = 1\nrefresh_token = 'r'\n")]
#[case::table("[default]\nrefresh_token = 'r'\n[default.access_token]\nx = 1\n")]
fn rejects_a_secret_that_is_not_a_string(#[case] content: &str) {
    let file = file_with(content);

    let result =
        LegacySecretStore::new(file.path()).get(&profile_name("default"), SecretKind::UserAccount);

    assert!(matches!(
        result,
        Err(SecretStoreError::InvalidKeyStoreFormat { .. })
    ));
}

#[rstest]
#[case::user_account("profile_with_user_account", fixture_user_account())]
#[case::api_keys("profile_with_api_keys", fixture_api_keys())]
#[case::service_account(
    "profile_with_service_account",
    service_account("service_account-1234567890", "service_account-0987654321").into()
)]
fn reads_the_secret_of_a_profile(#[case] profile: &str, #[case] expected: Secret) {
    let fixture = file_with(FIXTURE);
    let legacy_store = LegacySecretStore::new(fixture.path());

    let actual = legacy_store
        .get(&profile_name(profile), expected.kind())
        .expect("should be able to load config file");

    assert_eq!(Some(expected), actual);
}

#[test]
fn get_profile_not_found() {
    let fixture = file_with(FIXTURE);
    let legacy_store = LegacySecretStore::new(fixture.path());

    assert!(
        legacy_store
            .get(&profile_name("profile_not_found"), SecretKind::UserAccount)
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
fn set_replaces_the_secret_of_a_profile(#[case] name: &str, #[case] secret: Secret) {
    let file = file_with(FIXTURE);
    let mut legacy_store = LegacySecretStore::new(file.path());

    legacy_store
        .set(&profile_name(name), secret.clone())
        .unwrap();

    let stored = legacy_store
        .get(&profile_name(name), secret.kind())
        .unwrap();
    assert_eq!(Some(secret), stored);
    let untouched = legacy_store
        .get(
            &profile_name("profile_with_user_account_legacy"),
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
fn set_creates_the_config_file_when_there_is_none() {
    let dir = tempfile::tempdir().unwrap();
    let mut legacy_store = LegacySecretStore::new(dir.path().join("config.toml"));

    legacy_store
        .set(&profile_name("default"), fixture_api_keys())
        .unwrap();

    let stored = legacy_store.get(&profile_name("default"), SecretKind::ApiKeys);
    assert_eq!(Some(fixture_api_keys()), stored.unwrap());
}

/// A machine can have credentials in the keyring and no `atlascli`
/// directory yet.
#[test]
fn delete_without_a_config_directory_does_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let directory = dir.path().join("atlascli");

    LegacySecretStore::new(directory.join("config.toml"))
        .delete(&profile_name("default"))
        .expect("a missing directory is not an error");

    assert!(!directory.exists());
}

#[test]
fn set_creates_the_config_directory_when_there_is_none() {
    let dir = tempfile::tempdir().unwrap();
    let mut legacy_store = LegacySecretStore::new(dir.path().join("atlascli").join("config.toml"));

    legacy_store
        .set(&profile_name("default"), fixture_api_keys())
        .unwrap();

    let stored = legacy_store.get(&profile_name("default"), SecretKind::ApiKeys);
    assert_eq!(Some(fixture_api_keys()), stored.unwrap());
}

#[test]
fn set_rejects_a_profile_that_is_not_a_table() {
    let original = "default = 'cloud'\n";
    let file = file_with(original);

    let result =
        LegacySecretStore::new(file.path()).set(&profile_name("default"), fixture_api_keys());

    assert!(matches!(
        result,
        Err(SecretStoreError::InvalidKeyStoreFormat { .. })
    ));
    assert_eq!(original, content(&file));
}

#[test]
fn set_stores_the_token_of_a_service_account_with_its_expiry() {
    let name = profile_name("profile_with_service_account");
    let file = file_with(FIXTURE);
    let mut legacy_store = LegacySecretStore::new(file.path());
    let token = service_account_token();

    legacy_store.set(&name, token.clone().into()).unwrap();

    let stored = legacy_store.get(&name, SecretKind::ServiceAccountToken);
    assert_eq!(Some(Secret::ServiceAccountToken(token)), stored.unwrap());
}

/// The credentials in the file may be newer than the ones the token was
/// acquired with, so a token is stored without writing them.
#[test]
fn set_of_a_service_account_token_leaves_the_credentials_as_they_are() {
    let name = profile_name("profile_with_service_account");
    let file = file_with(FIXTURE);
    let mut legacy_store = LegacySecretStore::new(file.path());
    let credentials = legacy_store.get(&name, SecretKind::ServiceAccount).unwrap();

    legacy_store
        .set(&name, service_account_token().into())
        .unwrap();

    let stored = legacy_store.get(&name, SecretKind::ServiceAccount);
    assert_eq!(credentials, stored.unwrap());
}

fn service_account_token() -> ServiceAccountToken {
    ServiceAccountToken {
        issued_to: "id".parse().unwrap(),
        token: "token".parse().unwrap(),
        expires_at: Some(UnixTimestamp::new(1_700_000_000).unwrap()),
    }
}

/// A token that stays behind would be used for new credentials of the
/// same client.
#[test]
fn set_of_service_account_credentials_removes_the_stored_token() {
    let name = profile_name("p");
    let file = file_with(
        "[p]\nclient_id = 'id'\nclient_secret = 'secret'\n\
         service_account_access_token = 'token'\n\
         service_account_token_expires_at = '1700000000'\n\
         service_account_token_client_id = 'id'\n",
    );
    let mut legacy_store = LegacySecretStore::new(file.path());
    let without_token = service_account("id", "secret");

    legacy_store
        .set(&name, without_token.clone().into())
        .unwrap();

    let stored = legacy_store.get(&name, SecretKind::ServiceAccount);
    assert_eq!(Some(Secret::ServiceAccount(without_token)), stored.unwrap());
    let written: Table = content(&file).parse().unwrap();
    let keys: Vec<_> = written["p"].as_table().unwrap().keys().collect();
    assert_eq!(keys, ["client_id", "client_secret"]);
}

#[test]
fn set_keeps_the_other_properties_of_the_profile() {
    let file =
        file_with("[default]\norg_id = 'org'\npublic_api_key = 'old'\nprivate_api_key = 'old'\n");

    LegacySecretStore::new(file.path())
        .set(&profile_name("default"), api_keys("new", "new"))
        .unwrap();

    let expected = toml::toml! {
        [default]
        org_id = "org"
        public_api_key = "new"
        private_api_key = "new"
    };
    assert_eq!(content(&file).parse::<Table>().unwrap(), expected);
}

#[test]
fn get_rejects_a_config_file_that_is_not_toml() {
    let file = file_with("version = ");

    let read =
        LegacySecretStore::new(file.path()).get(&profile_name("default"), SecretKind::ApiKeys);

    assert!(matches!(
        read,
        Err(SecretStoreError::InvalidKeyStoreFormat { .. })
    ));
}

#[test]
fn set_rejects_a_config_file_that_is_not_toml_and_leaves_it_as_it_is() {
    let original = "version = ";
    let file = file_with(original);

    let written =
        LegacySecretStore::new(file.path()).set(&profile_name("default"), fixture_api_keys());

    assert!(matches!(
        written,
        Err(SecretStoreError::InvalidKeyStoreFormat { .. })
    ));
    assert_eq!(original, content(&file));
}

#[rstest]
#[case::lock(UpdateTomlFileError::Lock(PathBuf::new(), io_error()))]
#[case::write(WriteTomlFileError::Write(PathBuf::new(), io_error()).into())]
fn a_file_that_cannot_be_locked_or_written_is_unavailable(
    #[case] error: UpdateTomlFileError<SecretStoreError>,
) {
    assert!(matches!(
        SecretStoreError::from(error),
        SecretStoreError::KeyStoreUnavailable { .. }
    ));
}

#[test]
fn a_config_that_cannot_be_serialized_is_a_serialization_error() {
    let error = UpdateTomlFileError::Write(serialize_error());

    assert!(matches!(
        SecretStoreError::from(error),
        SecretStoreError::Serialization { .. }
    ));
}

#[test]
fn the_error_of_a_config_file_that_is_not_toml_shows_nothing_of_the_file() {
    let file = file_with(crate::test_files::NOT_TOML_WITH_A_SECRET);
    let store = LegacySecretStore::new(file.path());

    let error = store
        .get(&profile_name("default"), SecretKind::ApiKeys)
        .unwrap_err();

    assert!(!crate::test_files::shows_the_secret(&error));
}

#[test]
fn delete_rejects_a_config_file_that_is_not_toml() {
    let file = file_with("version = ");

    let deleted = LegacySecretStore::new(file.path()).delete(&profile_name("default"));

    assert!(matches!(
        deleted,
        Err(SecretStoreError::InvalidKeyStoreFormat { .. })
    ));
}
