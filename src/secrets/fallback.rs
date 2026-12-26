use tracing::warn;

use super::{Secret, SecretKind, SecretStore, SecretStoreError};
use crate::profile_name::ProfileName;

/// Reads from `primary` and, when it has no secret, from `fallback`.
///
/// With the keyring as `primary` and the config file as `fallback` this is
/// how the Go Atlas CLI finds the credentials of a profile that was never
/// migrated to the keyring, like every profile of config version 1.
///
/// A [`Secret::ServiceAccountToken`] is only read from `primary`: it is a cache,
/// and one in `fallback` can be of credentials that were replaced in `primary`.
///
/// `set` writes to `primary`. If `fallback` already holds a secret of that
/// kind, `set` then replaces it there too; otherwise `fallback` is not
/// written. A copy in `fallback` that cannot be read as that kind counts as
/// one to replace: otherwise it would stop every write. `primary` goes
/// first: when the write to `fallback` fails `get` still reads the new secret.
/// When the write to `primary` fails, `set` returns the error and only
/// replaces the copy in `fallback` if that is the one `get` reads: after a
/// refresh the old refresh token in it is used up. A copy that `get` does not
/// read can be of another login, so it is left alone.
/// `delete` deletes from `fallback` first, then from `primary`: when the
/// delete from `fallback` fails, `primary` still holds the secret, instead
/// of `get` reading back the copy that was left in `fallback`.
///
/// The copy in `fallback` is kept in step because a stale one would come
/// back when something else clears only `primary`, and the Go Atlas CLI would
/// move it over the newer one when it migrates.
pub struct FallbackSecretStore<P, F> {
    primary: P,
    fallback: F,
}

impl<P, F> FallbackSecretStore<P, F> {
    pub fn new(primary: P, fallback: F) -> Self {
        Self { primary, fallback }
    }
}

impl<P: SecretStore, F: SecretStore> SecretStore for FallbackSecretStore<P, F> {
    fn get(
        &self,
        profile_name: &ProfileName,
        kind: SecretKind,
    ) -> Result<Option<Secret>, SecretStoreError> {
        match self.primary.get(profile_name, kind)? {
            None if is_read_from_fallback(kind) => self.fallback.get(profile_name, kind),
            secret => Ok(secret),
        }
    }

    fn set(&mut self, profile_name: &ProfileName, secret: Secret) -> Result<(), SecretStoreError> {
        let kind = secret.kind();
        let copy = match self.fallback.get(profile_name, kind) {
            Ok(None) => return self.primary.set(profile_name, secret),
            Ok(copy) => copy,
            Err(SecretStoreError::InvalidKeyStoreFormat { .. }) => None,
            Err(error) => return Err(error),
        };

        if let Err(error) = self.primary.set(profile_name, secret.clone()) {
            let copy_is_read = is_read_from_fallback(kind)
                && matches!(self.primary.get(profile_name, kind), Ok(None));
            if copy_is_read
                && copy.as_ref() != Some(&secret)
                && let Err(e) = self.fallback.set(profile_name, secret)
            {
                warn!(error = %e, "failed to replace the copy of the secret");
            }
            return Err(error);
        }
        self.fallback.set(profile_name, secret)
    }

    fn delete(&mut self, profile_name: &ProfileName) -> Result<(), SecretStoreError> {
        self.fallback.delete(profile_name)?;
        self.primary.delete(profile_name)
    }
}

fn is_read_from_fallback(kind: SecretKind) -> bool {
    kind != SecretKind::ServiceAccountToken
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;
    use crate::secrets::secret::test_service_account_token;
    use crate::secrets::{ApiKeys, MockSecretStore};

    fn secret(public_api_key: &str) -> Secret {
        ApiKeys::new(public_api_key.parse().unwrap(), "private".parse().unwrap()).into()
    }

    fn is_unavailable<T>(result: Result<T, SecretStoreError>) -> bool {
        matches!(result, Err(SecretStoreError::KeyStoreUnavailable { .. }))
    }

    /// A store that is asked once for API keys and answers `found`.
    fn store_with(found: Result<Option<Secret>, SecretStoreError>) -> MockSecretStore {
        let mut store = MockSecretStore::new();
        store
            .expect_get()
            .withf(|_, kind| *kind == SecretKind::ApiKeys)
            .times(1)
            .return_once(move |_, _| found);
        store
    }

    fn expect_set(mut store: MockSecretStore) -> MockSecretStore {
        store
            .expect_set()
            .withf(|_, new| *new == secret("new"))
            .times(1)
            .returning(|_, _| Ok(()));
        store
    }

    fn get(
        primary: MockSecretStore,
        fallback: MockSecretStore,
    ) -> Result<Option<Secret>, SecretStoreError> {
        FallbackSecretStore::new(primary, fallback)
            .get(&ProfileName::default(), SecretKind::ApiKeys)
    }

    #[test]
    fn reads_the_primary_store_first() {
        let found = get(
            store_with(Ok(Some(secret("primary")))),
            MockSecretStore::new(),
        );

        assert_eq!(found.unwrap(), Some(secret("primary")));
    }

    #[test]
    fn reads_the_fallback_when_the_primary_has_no_secret() {
        let found = get(
            store_with(Ok(None)),
            store_with(Ok(Some(secret("fallback")))),
        );

        assert_eq!(found.unwrap(), Some(secret("fallback")));
    }

    /// It can be of credentials that were replaced in the primary.
    #[test]
    fn a_service_account_token_is_not_read_from_the_fallback() {
        let mut primary = MockSecretStore::new();
        primary.expect_get().times(1).returning(|_, _| Ok(None));

        let found = FallbackSecretStore::new(primary, MockSecretStore::new())
            .get(&ProfileName::default(), SecretKind::ServiceAccountToken);

        assert_eq!(found.unwrap(), None);
    }

    /// `get` does not read that copy.
    #[test]
    fn a_failing_primary_write_leaves_a_service_account_token_in_the_fallback_alone() {
        let mut fallback = MockSecretStore::new();
        fallback
            .expect_get()
            .times(1)
            .returning(|_, _| Ok(Some(test_service_account_token(None))));
        let mut store =
            FallbackSecretStore::new(expect_failing_set(MockSecretStore::new()), fallback);

        assert!(is_unavailable(store.set(
            &ProfileName::default(),
            test_service_account_token(Some(1_700_000_000)),
        )));
    }

    #[test]
    fn has_no_secret_when_neither_store_has_one() {
        let found = get(store_with(Ok(None)), store_with(Ok(None)));

        assert_eq!(found.unwrap(), None);
    }

    #[test]
    fn a_failing_primary_is_an_error_and_the_fallback_is_not_read() {
        let found = get(
            store_with(Err(SecretStoreError::unavailable("locked"))),
            MockSecretStore::new(),
        );

        assert!(is_unavailable(found));
    }

    #[test]
    fn a_secret_the_fallback_does_not_hold_is_only_written_to_the_primary() {
        let mut store =
            FallbackSecretStore::new(expect_set(MockSecretStore::new()), store_with(Ok(None)));

        store.set(&ProfileName::default(), secret("new")).unwrap();
    }

    #[test]
    fn a_secret_the_fallback_holds_is_replaced_there_too() {
        let mut store = FallbackSecretStore::new(
            expect_set(MockSecretStore::new()),
            expect_set(store_with(Ok(Some(secret("old"))))),
        );

        store.set(&ProfileName::default(), secret("new")).unwrap();
    }

    #[test]
    fn a_copy_in_the_fallback_that_cannot_be_read_is_replaced() {
        let unreadable = SecretStoreError::InvalidKeyStoreFormat {
            reason: "not a string".to_string(),
        };
        let mut store = FallbackSecretStore::new(
            expect_set(MockSecretStore::new()),
            expect_set(store_with(Err(unreadable))),
        );

        store
            .set(&ProfileName::default(), secret("new"))
            .expect("both stores are written");
    }

    #[test]
    fn a_failing_fallback_read_is_an_error_and_the_primary_is_not_written() {
        let mut store = FallbackSecretStore::new(
            MockSecretStore::new(),
            store_with(Err(SecretStoreError::unavailable("locked"))),
        );

        assert!(is_unavailable(
            store.set(&ProfileName::default(), secret("new"))
        ));
    }

    /// A `primary` whose write fails.
    fn expect_failing_set(mut store: MockSecretStore) -> MockSecretStore {
        store
            .expect_set()
            .times(1)
            .returning(|_, _| Err(SecretStoreError::unavailable("locked")));
        store
    }

    #[test]
    fn a_failing_primary_write_is_an_error_and_the_copy_that_is_read_is_replaced() {
        let mut store = FallbackSecretStore::new(
            expect_failing_set(store_with(Ok(None))),
            expect_set(store_with(Ok(Some(secret("old"))))),
        );

        assert!(is_unavailable(
            store.set(&ProfileName::default(), secret("new"))
        ));
    }

    /// Otherwise every retry of the write to the primary rewrites the file.
    #[test]
    fn a_failing_primary_write_does_not_write_the_same_copy_again() {
        let mut store = FallbackSecretStore::new(
            expect_failing_set(store_with(Ok(None))),
            store_with(Ok(Some(secret("new")))),
        );

        assert!(is_unavailable(
            store.set(&ProfileName::default(), secret("new"))
        ));
    }

    /// The copy in the fallback can be of another login.
    #[rstest]
    #[case::holds_a_secret(Ok(Some(secret("old"))))]
    #[case::cannot_be_read(Err(SecretStoreError::unavailable("locked")))]
    fn a_failing_primary_write_leaves_a_copy_that_is_not_read_alone(
        #[case] in_primary: Result<Option<Secret>, SecretStoreError>,
    ) {
        let mut store = FallbackSecretStore::new(
            expect_failing_set(store_with(in_primary)),
            store_with(Ok(Some(secret("another login")))),
        );

        assert!(is_unavailable(
            store.set(&ProfileName::default(), secret("new"))
        ));
    }

    #[test]
    fn a_failing_primary_write_does_not_put_the_secret_in_a_fallback_without_a_copy() {
        let mut store = FallbackSecretStore::new(
            expect_failing_set(MockSecretStore::new()),
            store_with(Ok(None)),
        );

        assert!(is_unavailable(
            store.set(&ProfileName::default(), secret("new"))
        ));
    }

    /// A stale copy in the fallback would come back after a delete of the
    /// primary, so it may not be left behind silently.
    #[test]
    fn a_failing_fallback_write_is_an_error() {
        let mut fallback = store_with(Ok(Some(secret("old"))));
        fallback
            .expect_set()
            .times(1)
            .returning(|_, _| Err(SecretStoreError::unavailable("locked")));
        let mut store = FallbackSecretStore::new(expect_set(MockSecretStore::new()), fallback);

        assert!(is_unavailable(
            store.set(&ProfileName::default(), secret("new"))
        ));
    }

    #[test]
    fn deletes_from_both_stores() {
        let mut primary = MockSecretStore::new();
        primary.expect_delete().times(1).returning(|_| Ok(()));
        let mut fallback = MockSecretStore::new();
        fallback.expect_delete().times(1).returning(|_| Ok(()));
        let mut store = FallbackSecretStore::new(primary, fallback);

        store.delete(&ProfileName::default()).unwrap();
    }

    #[test]
    fn a_failing_fallback_delete_is_an_error_and_the_primary_keeps_its_secret() {
        let mut fallback = MockSecretStore::new();
        fallback
            .expect_delete()
            .times(1)
            .returning(|_| Err(SecretStoreError::unavailable("locked")));
        let mut store = FallbackSecretStore::new(MockSecretStore::new(), fallback);

        assert!(is_unavailable(store.delete(&ProfileName::default())));
    }

    #[test]
    fn a_failing_fallback_read_is_an_error_when_the_primary_has_no_secret() {
        let found = get(
            store_with(Ok(None)),
            store_with(Err(SecretStoreError::unavailable("locked"))),
        );

        assert!(is_unavailable(found));
    }

    #[test]
    fn a_failing_primary_delete_is_an_error() {
        let mut primary = MockSecretStore::new();
        primary
            .expect_delete()
            .times(1)
            .returning(|_| Err(SecretStoreError::unavailable("locked")));
        let mut fallback = MockSecretStore::new();
        fallback.expect_delete().times(1).returning(|_| Ok(()));
        let mut store = FallbackSecretStore::new(primary, fallback);

        assert!(is_unavailable(store.delete(&ProfileName::default())));
    }

    #[test]
    fn a_failing_primary_write_replaces_a_copy_that_cannot_be_read() {
        let unreadable = SecretStoreError::InvalidKeyStoreFormat {
            reason: "not a string".to_string(),
        };
        let mut store = FallbackSecretStore::new(
            expect_failing_set(store_with(Ok(None))),
            expect_set(store_with(Err(unreadable))),
        );

        let result = store.set(&ProfileName::default(), secret("new"));

        assert!(is_unavailable(result));
    }

    fn other_profile() -> ProfileName {
        "other".parse().unwrap()
    }

    #[test]
    fn get_asks_both_stores_for_the_given_profile() {
        let empty_store = || {
            let mut store = MockSecretStore::new();
            store
                .expect_get()
                .withf(|profile_name, _| *profile_name == other_profile())
                .times(1)
                .returning(|_, _| Ok(None));
            store
        };
        let store = FallbackSecretStore::new(empty_store(), empty_store());

        let found = store.get(&other_profile(), SecretKind::ApiKeys);

        assert!(found.unwrap().is_none());
    }

    #[test]
    fn set_replaces_the_secret_of_the_given_profile_in_both_stores() {
        let mut store = FallbackSecretStore::new(
            store_of_other_profile(None, Ok(())),
            store_of_other_profile(Some(secret("old")), Ok(())),
        );

        let result = store.set(&other_profile(), secret("new"));

        result.unwrap();
    }

    /// A store that has `found` and answers a write with `written`, both only
    /// for the other profile.
    fn store_of_other_profile(
        found: Option<Secret>,
        written: Result<(), SecretStoreError>,
    ) -> MockSecretStore {
        let mut store = MockSecretStore::new();
        store
            .expect_get()
            .withf(|profile_name, _| *profile_name == other_profile())
            .returning(move |_, _| Ok(found.clone()));
        store
            .expect_set()
            .withf(|profile_name, _| *profile_name == other_profile())
            .times(1)
            .return_once(move |_, _| written);
        store
    }

    #[test]
    fn set_without_a_copy_writes_the_given_profile_to_the_primary() {
        let mut fallback = MockSecretStore::new();
        fallback.expect_get().returning(|_, _| Ok(None));
        let mut store = FallbackSecretStore::new(store_of_other_profile(None, Ok(())), fallback);

        let result = store.set(&other_profile(), secret("new"));

        result.unwrap();
    }

    #[test]
    fn a_failing_primary_write_replaces_the_copy_of_the_given_profile() {
        let locked = Err(SecretStoreError::unavailable("locked"));
        let mut store = FallbackSecretStore::new(
            store_of_other_profile(None, locked),
            store_of_other_profile(Some(secret("old")), Ok(())),
        );

        let result = store.set(&other_profile(), secret("new"));

        assert!(is_unavailable(result));
    }

    #[test]
    fn delete_removes_the_given_profile_from_both_stores() {
        let store_to_delete_from = || {
            let mut store = MockSecretStore::new();
            store
                .expect_delete()
                .withf(|profile_name| *profile_name == other_profile())
                .times(1)
                .returning(|_| Ok(()));
            store
        };
        let mut store = FallbackSecretStore::new(store_to_delete_from(), store_to_delete_from());

        let result = store.delete(&other_profile());

        result.unwrap();
    }
}
