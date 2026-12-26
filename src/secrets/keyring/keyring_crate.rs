//! Secret store backend for Linux and Windows, built on the `keyring` crate.
//!
//! Naming follows zalando/go-keyring (used by the official Atlas CLI) so both
//! CLIs read and write the same credentials:
//! - Linux: secret-service items searched by `service` + `username`. go-keyring
//!   writes only those two attributes into the `login` collection; keyring-rs
//!   additionally tags items it creates with `target`/`application`, but falls
//!   back to a `service` + `username`-only search of the default collection (the
//!   `default` alias points at `login` on stock GNOME Keyring / KWallet), so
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
            .map_err(backend_error)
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

fn backend_error(e: keyring::Error) -> SecretStoreError {
    match e {
        // Duplicate items are a store-content problem the user can fix (e.g. in
        // Seahorse / Credential Manager), not an unavailable backend.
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
    use super::*;
    use crate::profile_name::ProfileName;
    use crate::secrets::SecretKey;

    /// An item of the mock keyring of the `keyring` crate. That keyring is
    /// empty and keeps nothing, so the item is never there.
    fn missing_item() -> (KeychainService, KeychainAccount) {
        keyring::set_default_credential_builder(keyring::mock::default_credential_builder());
        (
            KeychainService::for_profile(&ProfileName::default()),
            KeychainAccount::from(SecretKey::AccessToken),
        )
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
    fn a_value_can_be_written() {
        let (service, account) = missing_item();

        assert!(KeyringCrate.set(&service, account, "v").is_ok());
    }

    #[test]
    fn test_windows_target_name_matches_go_keyring_cred_name() {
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
