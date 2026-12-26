use std::sync::{Arc, Mutex};

use mockall::predicate::always;

use super::*;
use crate::secrets::{ApiKeys, CachedAccessToken, UserAccount, secret::test_service_account};

const SERVICE: &str = "atlascli_default";

fn unavailable(reason: &str) -> SecretStoreError {
    SecretStoreError::KeyStoreUnavailable {
        reason: reason.into(),
    }
}

fn store(backend: MockKeyringBackend) -> KeyringSecretStore<MockKeyringBackend> {
    KeyringSecretStore { backend }
}

/// A backend that holds `items` of the default profile and nothing else.
fn backend_with(items: &'static [(&'static str, &'static str)]) -> MockKeyringBackend {
    let mut backend = MockKeyringBackend::new();
    backend.expect_get().returning(move |service, account| {
        assert_eq!(service.as_str(), SERVICE);
        Ok(items
            .iter()
            .find(|(stored, _)| *stored == account.as_str())
            .map(|(_, value)| value.to_string()))
    });
    backend
}

/// A backend that records every write as `set <account>` or `delete <account>`.
fn recording_backend() -> (MockKeyringBackend, Arc<Mutex<Vec<String>>>) {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let mut backend = MockKeyringBackend::new();
    let recorded = calls.clone();
    backend.expect_set().returning(move |_, account, _| {
        recorded
            .lock()
            .unwrap()
            .push(format!("set {}", account.as_str()));
        Ok(())
    });
    let recorded = calls.clone();
    backend.expect_delete().returning(move |_, account| {
        recorded
            .lock()
            .unwrap()
            .push(format!("delete {}", account.as_str()));
        Ok(())
    });
    (backend, calls)
}

#[test]
fn keychain_service_matches_go_atlas_cli_naming() {
    let service = KeychainService::for_profile(&ProfileName::default());
    assert_eq!(service.as_str(), SERVICE);
}

#[rstest::rstest]
#[case(true)]
#[case(false)]
fn there_is_only_a_store_when_the_backend_is_available(#[case] available: bool) {
    let mut backend = MockKeyringBackend::new();
    backend
        .expect_is_available()
        .withf(|service, account| service.as_str() == SERVICE && account.as_str() == "test")
        .return_const(available);

    assert_eq!(
        KeyringSecretStore::with_backend(backend).is_some(),
        available
    );
}

#[test]
fn a_secret_is_read_from_the_items_of_its_profile() {
    let store = store(backend_with(&[
        ("public_api_key", "PUBL1C"),
        ("private_api_key", "PR1V4T3"),
    ]));

    let secret = store
        .get(&ProfileName::default(), SecretKind::ApiKeys)
        .unwrap();

    let expected = ApiKeys::new("PUBL1C".parse().unwrap(), "PR1V4T3".parse().unwrap());
    assert_eq!(secret, Some(expected.into()));
}

#[test]
fn set_clears_the_stale_token_before_it_writes_the_new_credentials() {
    let (backend, calls) = recording_backend();

    store(backend)
        .set(&ProfileName::default(), test_service_account(None))
        .unwrap();

    assert_eq!(
        *calls.lock().unwrap(),
        [
            "delete service_account_access_token",
            "delete service_account_token_expires_at",
            "delete service_account_token_client_id",
            "set client_id",
            "set client_secret",
        ]
    );
}

#[test]
fn set_writes_the_refresh_token_before_the_access_token() {
    let (backend, calls) = recording_backend();
    let account = UserAccount::new("access".parse().unwrap(), "refresh".parse().unwrap());

    store(backend)
        .set(&ProfileName::default(), Secret::UserAccount(account))
        .unwrap();

    assert_eq!(
        *calls.lock().unwrap(),
        ["set refresh_token", "set access_token"]
    );
}

#[test]
fn set_writes_nothing_when_clearing_a_stale_value_fails() {
    let mut backend = MockKeyringBackend::new();
    backend
        .expect_delete()
        .times(1)
        .returning(|_, _| Err(unavailable("locked")));

    let result = store(backend).set(&ProfileName::default(), test_service_account(None));

    assert!(matches!(
        result,
        Err(SecretStoreError::KeyStoreUnavailable { .. })
    ));
}

#[test]
fn set_stores_every_value_under_its_key() {
    let mut backend = MockKeyringBackend::new();
    backend
        .expect_set()
        .with(always(), always(), always())
        .times(5)
        .returning(|service, account, value| {
            let expected = match account.as_str() {
                "client_id" => "CLIENT",
                "client_secret" => "S3CR3T",
                "service_account_access_token" => "T0K3N",
                "service_account_token_expires_at" => "1700000000",
                "service_account_token_client_id" => "CLIENT",
                other => panic!("unexpected account {other}"),
            };
            assert_eq!(service.as_str(), SERVICE);
            assert_eq!(value, expected);
            Ok(())
        });
    let secret = test_service_account(Some(CachedAccessToken {
        token: "T0K3N".parse().unwrap(),
        expires_at: Some("1700000000".parse().unwrap()),
    }));

    store(backend).set(&ProfileName::default(), secret).unwrap();
}

#[test]
fn delete_tries_every_key_and_returns_the_first_error() {
    let mut backend = MockKeyringBackend::new();
    backend
        .expect_delete()
        .times(SecretKey::ALL.len())
        .returning(|_, account| match account.as_str() {
            "refresh_token" => Err(unavailable("first")),
            "client_id" => Err(unavailable("second")),
            _ => Ok(()),
        });

    let error = store(backend).delete(&ProfileName::default()).unwrap_err();

    assert!(
        matches!(&error, SecretStoreError::KeyStoreUnavailable { reason } if reason == "first"),
        "{error}"
    );
}
