use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use super::*;
use crate::secrets::secret::{test_service_account, test_service_account_token};
use crate::secrets::{ApiKeys, UserAccount};

const SERVICE: &str = "atlascli_default";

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
        .set(&ProfileName::default(), test_service_account())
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
        .returning(|_, _| Err(SecretStoreError::unavailable("locked")));

    let result = store(backend).set(&ProfileName::default(), test_service_account());

    assert!(matches!(
        result,
        Err(SecretStoreError::KeyStoreUnavailable { .. })
    ));
}

#[test]
fn set_stores_every_value_under_its_key() {
    let mut backend = MockKeyringBackend::new();
    backend.expect_delete().returning(|_, _| Ok(()));
    backend
        .expect_set()
        .times(3)
        .returning(|service, account, value| {
            let expected = match account.as_str() {
                "service_account_access_token" => "T0K3N",
                "service_account_token_expires_at" => "1700000000",
                "service_account_token_client_id" => "CLIENT",
                other => panic!("unexpected account {other}"),
            };
            assert_eq!(service.as_str(), SERVICE);
            assert_eq!(value, expected);
            Ok(())
        });
    let secret = test_service_account_token(Some(1_700_000_000));

    store(backend).set(&ProfileName::default(), secret).unwrap();
}

#[test]
fn a_service_account_token_loses_its_client_id_before_anything_else() {
    let (backend, calls) = recording_backend();

    store(backend)
        .set(&ProfileName::default(), test_service_account_token(None))
        .unwrap();

    assert_eq!(
        *calls.lock().unwrap(),
        [
            "delete service_account_token_client_id",
            "delete service_account_token_expires_at",
            "set service_account_access_token",
            "set service_account_token_client_id",
        ]
    );
}

/// A backend that keeps `items` and fails the write with index `failing`.
fn backend_that_fails_a_write(items: &[(&str, &str)], failing: usize) -> MockKeyringBackend {
    let items: HashMap<String, String> = items
        .iter()
        .map(|(account, value)| (account.to_string(), value.to_string()))
        .collect();
    let items = Arc::new(Mutex::new(items));
    let mut backend = MockKeyringBackend::new();
    let stored = items.clone();
    backend
        .expect_get()
        .returning(move |_, account| Ok(stored.lock().unwrap().get(account.as_str()).cloned()));
    let stored = items.clone();
    backend.expect_delete().returning(move |_, account| {
        stored.lock().unwrap().remove(account.as_str());
        Ok(())
    });
    let mut writes = 0;
    backend.expect_set().returning(move |_, account, value| {
        if writes == failing {
            return Err(SecretStoreError::unavailable("locked"));
        }
        writes += 1;
        items
            .lock()
            .unwrap()
            .insert(account.as_str().to_string(), value.to_string());
        Ok(())
    });
    backend
}

/// Otherwise it would pass for a token of the client before it.
#[rstest::rstest]
fn a_service_account_token_that_is_only_half_written_is_not_read(
    #[values(0, 1, 2)] failing: usize,
) {
    let mut store = store(backend_that_fails_a_write(
        &[
            ("service_account_access_token", "OLD-TOKEN"),
            ("service_account_token_expires_at", "1600000000"),
            ("service_account_token_client_id", "OLD-CLIENT"),
        ],
        failing,
    ));

    let written = store.set(
        &ProfileName::default(),
        test_service_account_token(Some(1_700_000_000)),
    );

    assert!(written.is_err());
    let read = store.get(&ProfileName::default(), SecretKind::ServiceAccountToken);
    assert_eq!(read.unwrap(), None);
}

#[test]
fn delete_tries_every_key_and_returns_the_first_error() {
    let mut backend = MockKeyringBackend::new();
    backend
        .expect_delete()
        .times(SecretKey::ALL.len())
        .returning(|_, account| match account.as_str() {
            "refresh_token" => Err(SecretStoreError::unavailable("first")),
            "client_id" => Err(SecretStoreError::unavailable("second")),
            _ => Ok(()),
        });

    let error = store(backend).delete(&ProfileName::default()).unwrap_err();

    assert!(
        matches!(&error, SecretStoreError::KeyStoreUnavailable { reason } if reason == "first"),
        "{error}"
    );
}

/// Without the refresh token the new access token must not be written either.
#[test]
fn set_stops_at_a_value_that_cannot_be_written() {
    let mut backend = MockKeyringBackend::new();
    backend
        .expect_set()
        .withf(|_, account, _| account.as_str() == "refresh_token")
        .times(1)
        .returning(|_, _, _| Err(SecretStoreError::unavailable("locked")));
    let account = UserAccount::new("access".parse().unwrap(), "refresh".parse().unwrap());

    let result = store(backend).set(&ProfileName::default(), account.into());

    assert!(matches!(
        result,
        Err(SecretStoreError::KeyStoreUnavailable { .. })
    ));
}

fn other_profile() -> ProfileName {
    "other".parse().unwrap()
}

fn is_of_other_profile(service: &KeychainService) -> bool {
    service.as_str() == "atlascli_other"
}

#[test]
fn get_reads_the_items_of_the_given_profile() {
    let mut backend = MockKeyringBackend::new();
    backend
        .expect_get()
        .withf(|service, _| is_of_other_profile(service))
        .times(1..)
        .returning(|_, _| Ok(None));

    let secret = store(backend).get(&other_profile(), SecretKind::ApiKeys);

    assert!(secret.unwrap().is_none());
}

#[test]
fn set_writes_the_items_of_the_given_profile() {
    let mut backend = MockKeyringBackend::new();
    backend
        .expect_set()
        .withf(|service, _, _| is_of_other_profile(service))
        .times(2)
        .returning(|_, _, _| Ok(()));
    // The values that go with the old credentials.
    backend
        .expect_delete()
        .withf(|service, _| is_of_other_profile(service))
        .returning(|_, _| Ok(()));

    let result = store(backend).set(&other_profile(), test_service_account());

    result.unwrap();
}

#[test]
fn delete_removes_the_items_of_the_given_profile() {
    let mut backend = MockKeyringBackend::new();
    backend
        .expect_delete()
        .withf(|service, _| is_of_other_profile(service))
        .times(SecretKey::ALL.len())
        .returning(|_, _| Ok(()));

    let result = store(backend).delete(&other_profile());

    result.unwrap();
}
