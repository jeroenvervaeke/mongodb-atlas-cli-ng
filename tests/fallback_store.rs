//! The fallback store with the config file store on both sides: the file
//! store is the only one that needs no keyring.

use std::path::Path;

use mongodb_atlas_cli::secrets::{
    ApiKeys, ProfileName, Secret, SecretKind, SecretStore, UserAccount,
    fallback::FallbackSecretStore, legacy::LegacySecretStore,
};
use pretty_assertions::assert_eq;
use rstest::rstest;
use tempfile::NamedTempFile;

fn file_with(content: &str) -> NamedTempFile {
    let file = NamedTempFile::new().unwrap();
    std::fs::write(file.path(), content).unwrap();
    file
}

fn store(
    primary: &Path,
    fallback: &Path,
) -> FallbackSecretStore<LegacySecretStore, LegacySecretStore> {
    FallbackSecretStore::new(
        LegacySecretStore::new(primary.to_path_buf()),
        LegacySecretStore::new(fallback.to_path_buf()),
    )
}

fn profile() -> ProfileName {
    ProfileName::new("default").unwrap()
}

fn content(file: &NamedTempFile) -> String {
    std::fs::read_to_string(file.path()).unwrap()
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
fn a_secret_in_the_fallback_is_read_replaced_and_deleted(
    #[case] credentials: &str,
    #[case] old: Secret,
    #[case] new: Secret,
) {
    let kind = old.kind();
    let primary = file_with("");
    let fallback = file_with(&format!("[default]\norg_id = 'org'\n{credentials}\n"));
    let mut store = store(primary.path(), fallback.path());

    assert_eq!(Some(old), store.get(&profile(), kind).unwrap());

    store.set(&profile(), new.clone()).unwrap();
    assert_eq!(Some(new.clone()), store.get(&profile(), kind).unwrap());
    assert_eq!(
        Some(new),
        LegacySecretStore::new(fallback.path().to_path_buf())
            .get(&profile(), kind)
            .unwrap()
    );

    store.delete(&profile()).unwrap();
    assert_eq!(None, store.get(&profile(), kind).unwrap());
    assert_eq!("[default]\norg_id = \"org\"\n", content(&fallback));
}

/// A fallback the Go Atlas CLI cleared holds no copy to keep in step.
#[rstest]
#[case::no_credentials("[default]\norg_id = 'org'\n")]
#[case::logged_out("[default]\npublic_api_key = ''\nprivate_api_key = ''\n")]
#[case::moved_to_the_keyring("[default]\n[default.public_api_key]\n[default.private_api_key]\n")]
fn a_secret_the_fallback_does_not_hold_is_not_written_to_it(#[case] fallback_content: &str) {
    let new = Secret::ApiKeys(ApiKeys::new("new".into(), "new".into()));
    let primary = file_with("");
    let fallback = file_with(fallback_content);
    let mut store = store(primary.path(), fallback.path());

    store.set(&profile(), new.clone()).unwrap();

    assert_eq!(fallback_content, content(&fallback));
    assert_eq!(
        Some(new),
        store.get(&profile(), SecretKind::ApiKeys).unwrap()
    );
}
