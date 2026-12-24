use crate::config::AuthType;

use super::{ProfileName, Secret, SecretStore, SecretStoreError};

/// Reads from `primary` and, when it has no secret, from `fallback`.
///
/// With the keyring as `primary` and the config file as `fallback` this is
/// how the Go Atlas CLI finds the credentials of a profile that was never
/// migrated to the keyring, like every profile of config version 1.
///
/// A secret is written to `primary`. The copy `fallback` holds is replaced
/// too and deleted too: a stale copy would come back after a delete, and
/// the Go Atlas CLI would move it over the newer one when it migrates.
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
        auth_type: AuthType,
    ) -> Result<Option<Secret>, SecretStoreError> {
        match self.primary.get(profile_name, auth_type)? {
            Some(secret) => Ok(Some(secret)),
            None => self.fallback.get(profile_name, auth_type),
        }
    }

    fn set(&mut self, profile_name: &ProfileName, secret: Secret) -> Result<(), SecretStoreError> {
        let fallback_has_a_copy = self
            .fallback
            .get(profile_name, stored_as(&secret))?
            .is_some();
        if fallback_has_a_copy {
            self.fallback.set(profile_name, secret.clone())?;
        }
        self.primary.set(profile_name, secret)
    }

    fn delete(&mut self, profile_name: &ProfileName) -> Result<(), SecretStoreError> {
        self.primary.delete(profile_name)?;
        self.fallback.delete(profile_name)
    }
}

/// An auth type whose secret is stored the way `secret` is.
fn stored_as(secret: &Secret) -> AuthType {
    match secret {
        Secret::ApiKeys(_) => AuthType::ApiKeys,
        Secret::ServiceAccount(_) => AuthType::ServiceAccount,
        // Both user account auth types store their tokens under the same keys.
        Secret::UserAccount(_) => AuthType::UserAccountLegacy,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::{ApiKeys, MockSecretStore};

    fn secret(public_api_key: &str) -> Secret {
        ApiKeys::new(public_api_key.into(), "private".into()).into()
    }

    fn store_with(found: Option<Secret>) -> MockSecretStore {
        let mut store = MockSecretStore::new();
        store.expect_get().return_once(move |_, _| Ok(found));
        store
    }

    fn get(primary: MockSecretStore, fallback: MockSecretStore) -> Option<Secret> {
        FallbackSecretStore::new(primary, fallback)
            .get(&ProfileName::new("default").unwrap(), AuthType::ApiKeys)
            .unwrap()
    }

    #[test]
    fn reads_the_primary_store_first() {
        let found = get(store_with(Some(secret("primary"))), MockSecretStore::new());

        assert_eq!(found, Some(secret("primary")));
    }

    #[test]
    fn reads_the_fallback_when_the_primary_has_no_secret() {
        let found = get(store_with(None), store_with(Some(secret("fallback"))));

        assert_eq!(found, Some(secret("fallback")));
    }

    #[test]
    fn has_no_secret_when_neither_store_has_one() {
        assert_eq!(get(store_with(None), store_with(None)), None);
    }

    #[test]
    fn a_failing_primary_is_an_error_and_the_fallback_is_not_read() {
        let mut primary = MockSecretStore::new();
        primary.expect_get().return_once(|_, _| {
            Err(SecretStoreError::KeyStoreUnavailable {
                reason: "locked".into(),
            })
        });

        let result = FallbackSecretStore::new(primary, MockSecretStore::new())
            .get(&ProfileName::new("default").unwrap(), AuthType::ApiKeys);

        assert!(matches!(
            result,
            Err(SecretStoreError::KeyStoreUnavailable { .. })
        ));
    }

    fn primary_expecting_set() -> MockSecretStore {
        let mut primary = MockSecretStore::new();
        primary
            .expect_set()
            .withf(|_, new| *new == secret("new"))
            .times(1)
            .returning(|_, _| Ok(()));
        primary
    }

    #[test]
    fn a_secret_the_fallback_does_not_hold_is_only_written_to_the_primary() {
        let mut store = FallbackSecretStore::new(primary_expecting_set(), store_with(None));

        store
            .set(&ProfileName::new("default").unwrap(), secret("new"))
            .unwrap();
    }

    #[test]
    fn a_secret_the_fallback_holds_is_replaced_there_too() {
        let mut fallback = store_with(Some(secret("old")));
        fallback
            .expect_set()
            .withf(|_, new| *new == secret("new"))
            .times(1)
            .returning(|_, _| Ok(()));
        let mut store = FallbackSecretStore::new(primary_expecting_set(), fallback);

        store
            .set(&ProfileName::new("default").unwrap(), secret("new"))
            .unwrap();
    }

    #[test]
    fn deletes_from_both_stores() {
        let mut primary = MockSecretStore::new();
        primary.expect_delete().times(1).returning(|_| Ok(()));
        let mut fallback = MockSecretStore::new();
        fallback.expect_delete().times(1).returning(|_| Ok(()));
        let mut store = FallbackSecretStore::new(primary, fallback);

        store.delete(&ProfileName::new("default").unwrap()).unwrap();
    }
}
