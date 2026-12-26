//! Secret store backend for Linux and Windows, built on the `keyring` crate.
//!
//! Naming follows zalando/go-keyring (used by the official Atlas CLI) so both
//! CLIs read and write the same credentials:
//! - Linux: secret-service items searched by `service` + `username`. go-keyring
//!   writes only those two attributes, into the `login` collection, or the
//!   default one when there is no `login`; keyring-rs additionally tags items
//!   it creates with `target`/`application`, but falls back to a `service` +
//!   `username`-only search of the default collection (the `default` alias
//!   points at `login` on stock GNOME Keyring), so
//!   both sides find and update each other's items in place.
//! - Windows: Credential Manager target `<service>:<account>`.
//!
//! Secrets go through the raw-bytes API: go-keyring stores UTF-8 bytes, while
//! the crate's `set_password` would write UTF-16LE on Windows.

use keyring::Entry;

use crate::secrets::{
    SecretStoreError,
    keyring::{KeychainAccount, KeychainService, KeyringBackend},
};

/// The keyring of the OS, through the `keyring` crate.
pub struct KeyringCrate;

impl KeyringBackend for KeyringCrate {
    fn is_available(&self, service: &KeychainService, account: KeychainAccount) -> bool {
        let Ok(entry) = entry(service, account) else {
            return false;
        };
        is_reachable(entry.get_secret())
    }

    fn get(
        &self,
        service: &KeychainService,
        account: KeychainAccount,
    ) -> Result<Option<String>, SecretStoreError> {
        match entry(service, account)?.get_secret() {
            Ok(bytes) => super::backend::utf8(bytes).map(Some),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(backend_error(e)),
        }
    }

    fn set(
        &self,
        service: &KeychainService,
        account: KeychainAccount,
        value: &str,
    ) -> Result<(), SecretStoreError> {
        entry(service, account)?
            .set_secret(value.as_bytes())
            .map_err(|e| write_error(e, value.len()))
    }

    fn delete(
        &self,
        service: &KeychainService,
        account: KeychainAccount,
    ) -> Result<(), SecretStoreError> {
        delete_entry(&entry(service, account)?)?;
        // Releases before the go-keyring naming fix stored Windows credentials under
        // keyring-rs's default `<account>.<service>` target. Drop those too so
        // `logout` doesn't leave live keys behind in Credential Manager.
        #[cfg(windows)]
        delete_entry(&Entry::new(service.as_str(), account.as_str()).map_err(invalid_entry)?)?;
        Ok(())
    }
}

fn delete_entry(entry: &Entry) -> Result<(), SecretStoreError> {
    match entry.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(backend_error(e)),
    }
}

fn entry(service: &KeychainService, account: KeychainAccount) -> Result<Entry, SecretStoreError> {
    // keyring-rs defaults to `<account>.<service>`; go-keyring uses `<service>:<account>`.
    #[cfg(windows)]
    let entry = Entry::new_with_target(
        &windows_target_name(service, account),
        service.as_str(),
        account.as_str(),
    );
    #[cfg(not(windows))]
    let entry = Entry::new(service.as_str(), account.as_str());
    entry.map_err(invalid_entry)
}

fn invalid_entry(e: keyring::Error) -> SecretStoreError {
    SecretStoreError::InvalidKeyStoreFormat {
        reason: e.to_string(),
    }
}

// Also compiled under `test`, so the go-keyring naming contract is checked on
// Linux too. Not on macOS: this module is not built there.
#[cfg(any(windows, test))]
fn windows_target_name(service: &KeychainService, account: KeychainAccount) -> String {
    format!("{}:{}", service.as_str(), account.as_str())
}

// A missing probe item still proves the backend answered; only "no backend"
// class errors mean we must fall back to the file store.
fn is_reachable(probe: Result<Vec<u8>, keyring::Error>) -> bool {
    !matches!(
        probe,
        Err(keyring::Error::NoStorageAccess(_) | keyring::Error::PlatformFailure(_))
    )
}

/// The error of writing a secret of `actual` bytes. Windows limits the size of
/// a secret. The sizes tell that it was the secret that is too long: the name
/// in the error is only text for people.
fn write_error(e: keyring::Error, actual: usize) -> SecretStoreError {
    match e {
        keyring::Error::TooLong(_, max) if actual > max as usize => {
            SecretStoreError::SecretTooLarge {
                actual,
                max: max as usize,
            }
        }
        e => backend_error(e),
    }
}

fn backend_error(e: keyring::Error) -> SecretStoreError {
    match e {
        // Duplicate items are a store-content problem the user can fix (e.g. in
        // Seahorse), not an unavailable backend.
        keyring::Error::Ambiguous(matches) => SecretStoreError::InvalidKeyStoreFormat {
            reason: format!(
                "{} keyring items match the same service and account; remove the duplicates",
                matches.len()
            ),
        },
        e => SecretStoreError::KeyStoreUnavailable {
            reason: e.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::any::Any;
    use std::collections::HashMap;
    use std::sync::{Arc, LazyLock, Mutex};

    use keyring::credential::{Credential, CredentialApi, CredentialBuilderApi};

    use super::*;
    use crate::profile_name::ProfileName;
    use crate::secrets::SecretKey;

    /// The service whose items a [`MemoryKeyring`] cannot reach.
    const LOCKED_SERVICE: &str = "atlascli_locked";

    /// The target, the service and the user of an item.
    type ItemKey = (Option<String>, String, String);
    type Items = Arc<Mutex<HashMap<ItemKey, Vec<u8>>>>;

    /// A keyring that keeps its items in memory. The
    /// mock of the `keyring` crate keeps nothing.
    #[derive(Clone, Default)]
    struct MemoryKeyring(Items);

    impl CredentialBuilderApi for MemoryKeyring {
        fn build(
            &self,
            target: Option<&str>,
            service: &str,
            user: &str,
        ) -> keyring::Result<Box<Credential>> {
            Ok(Box::new(MemoryItem {
                items: self.0.clone(),
                key: (
                    target.map(String::from),
                    service.to_string(),
                    user.to_string(),
                ),
            }))
        }

        fn as_any(&self) -> &dyn Any {
            self
        }
    }

    struct MemoryItem {
        items: Items,
        key: ItemKey,
    }

    impl MemoryItem {
        fn check_unlocked(&self) -> keyring::Result<()> {
            if self.key.1 == LOCKED_SERVICE {
                return Err(keyring::Error::NoStorageAccess("locked".into()));
            }
            Ok(())
        }
    }

    impl CredentialApi for MemoryItem {
        fn set_secret(&self, secret: &[u8]) -> keyring::Result<()> {
            self.check_unlocked()?;
            let mut items = self.items.lock().unwrap();
            items.insert(self.key.clone(), secret.to_vec());
            Ok(())
        }

        fn get_secret(&self) -> keyring::Result<Vec<u8>> {
            self.check_unlocked()?;
            let items = self.items.lock().unwrap();
            items.get(&self.key).cloned().ok_or(keyring::Error::NoEntry)
        }

        fn delete_credential(&self) -> keyring::Result<()> {
            self.check_unlocked()?;
            let mut items = self.items.lock().unwrap();
            items
                .remove(&self.key)
                .map(drop)
                .ok_or(keyring::Error::NoEntry)
        }

        fn as_any(&self) -> &dyn Any {
            self
        }
    }

    /// Installs the one keyring of all tests and returns its items. The
    /// `keyring` crate has one default keyring for the whole process, so each
    /// test uses a profile of its own.
    fn memory_keyring() -> &'static Items {
        static KEYRING: LazyLock<MemoryKeyring> = LazyLock::new(MemoryKeyring::default);
        keyring::set_default_credential_builder(Box::new(KEYRING.clone()));
        &KEYRING.0
    }

    /// The access token of `profile`.
    fn item(profile: &str) -> (KeychainService, KeychainAccount) {
        (
            KeychainService::for_profile(&profile.parse().unwrap()),
            KeychainAccount::from(SecretKey::AccessToken),
        )
    }

    /// An item that is not in the keyring.
    fn missing_item() -> (KeychainService, KeychainAccount) {
        memory_keyring();
        item("missing")
    }

    #[test]
    fn a_value_is_stored_as_utf8_under_the_names_go_keyring_uses() {
        let items = memory_keyring();
        let (service, account) = item("stored");

        KeyringCrate.set(&service, account, "é").unwrap();

        let key = (
            cfg!(windows).then(|| "atlascli_stored:access_token".to_string()),
            "atlascli_stored".to_string(),
            "access_token".to_string(),
        );
        let stored = items.lock().unwrap().get(&key).cloned();
        assert_eq!(stored.as_deref(), Some("é".as_bytes()));
    }

    #[test]
    fn a_stored_value_is_read_back() {
        memory_keyring();
        let (service, account) = item("read");
        KeyringCrate.set(&service, account, "é").unwrap();

        let value = KeyringCrate.get(&service, account).unwrap();

        assert_eq!(value.as_deref(), Some("é"));
    }

    #[test]
    fn a_deleted_value_is_gone() {
        memory_keyring();
        let (service, account) = item("deleted");
        KeyringCrate.set(&service, account, "é").unwrap();

        KeyringCrate.delete(&service, account).unwrap();

        assert!(matches!(KeyringCrate.get(&service, account), Ok(None)));
    }

    #[test]
    fn the_keyring_is_not_available_when_it_cannot_be_reached() {
        memory_keyring();
        let (service, account) = item("locked");

        assert!(!KeyringCrate.is_available(&service, account));
    }

    #[test]
    fn a_value_that_is_not_utf8_is_an_error() {
        memory_keyring();
        let (service, account) = item("not-utf8");
        let stored = entry(&service, account).unwrap();
        stored.set_secret(b"\xff").unwrap();

        let value = KeyringCrate.get(&service, account);

        assert!(matches!(
            value,
            Err(SecretStoreError::InvalidKeyStoreFormat { .. })
        ));
    }

    #[test]
    fn a_locked_keyring_is_an_error_for_every_operation() {
        memory_keyring();
        let (service, account) = item("locked");

        let results = [
            KeyringCrate.get(&service, account).map(drop),
            KeyringCrate.set(&service, account, "a"),
            KeyringCrate.delete(&service, account),
        ];

        for result in results {
            assert!(
                matches!(result, Err(SecretStoreError::KeyStoreUnavailable { .. })),
                "{result:?}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn delete_also_removes_the_item_an_earlier_release_stored() {
        let items = memory_keyring();
        let (service, account) = item("earlier");
        let earlier = Entry::new(service.as_str(), account.as_str()).unwrap();
        earlier.set_secret(b"a").unwrap();

        KeyringCrate.delete(&service, account).unwrap();

        let key = (
            None,
            "atlascli_earlier".to_string(),
            "access_token".to_string(),
        );
        assert!(!items.lock().unwrap().contains_key(&key));
    }

    #[test]
    fn the_keyring_is_available_when_the_probe_item_is_missing() {
        let (service, account) = missing_item();

        assert!(KeyringCrate.is_available(&service, account));
    }

    #[test]
    fn an_item_that_is_not_in_the_keyring_is_none() {
        let (service, account) = missing_item();

        assert!(matches!(KeyringCrate.get(&service, account), Ok(None)));
    }

    #[test]
    fn deleting_an_item_that_is_not_in_the_keyring_is_not_an_error() {
        let (service, account) = missing_item();

        assert!(KeyringCrate.delete(&service, account).is_ok());
    }

    #[test]
    fn windows_target_name_matches_go_keyring_cred_name() {
        assert_eq!(
            windows_target_name(
                &KeychainService::for_profile(&ProfileName::default()),
                SecretKey::AccessToken.into()
            ),
            "atlascli_default:access_token"
        );
    }

    #[rstest::rstest]
    #[case::item_exists(Ok(b"value".to_vec()), true)]
    #[case::item_is_missing(Err(keyring::Error::NoEntry), true)]
    #[case::no_storage_access(Err(keyring::Error::NoStorageAccess("locked".into())), false)]
    #[case::platform_failure(
        Err(keyring::Error::PlatformFailure("no secret service".into())),
        false
    )]
    fn is_reachable_unless_the_backend_is_missing(
        #[case] probe: Result<Vec<u8>, keyring::Error>,
        #[case] expected: bool,
    ) {
        assert_eq!(is_reachable(probe), expected);
    }

    #[test]
    fn a_secret_over_the_platform_limit_is_too_large() {
        let error = write_error(keyring::Error::TooLong("anything".to_string(), 2560), 3000);

        assert!(matches!(
            error,
            SecretStoreError::SecretTooLarge {
                actual: 3000,
                max: 2560
            }
        ));
    }

    #[rstest::rstest]
    #[case::a_smaller_secret(3000)]
    #[case::a_secret_as_long_as_the_limit(32_767)]
    fn another_attribute_over_its_limit_is_not_a_secret_that_is_too_large(#[case] actual: usize) {
        let error = write_error(
            keyring::Error::TooLong("target".to_string(), 32_767),
            actual,
        );

        assert!(matches!(
            error,
            SecretStoreError::KeyStoreUnavailable { .. }
        ));
    }

    #[rstest::rstest]
    #[case::duplicates(
        keyring::Error::Ambiguous(Vec::new()),
        |e: &SecretStoreError| matches!(e, SecretStoreError::InvalidKeyStoreFormat { reason } if reason.contains("duplicates"))
    )]
    #[case::anything_else(
        keyring::Error::NoStorageAccess("locked".into()),
        |e: &SecretStoreError| matches!(e, SecretStoreError::KeyStoreUnavailable { .. })
    )]
    fn backend_error_tells_a_content_problem_from_an_unavailable_backend(
        #[case] error: keyring::Error,
        #[case] is_expected: fn(&SecretStoreError) -> bool,
    ) {
        let error = backend_error(error);

        assert!(is_expected(&error), "{error}");
    }
}
