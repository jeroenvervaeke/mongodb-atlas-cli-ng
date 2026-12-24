use crate::config::AuthType;

use super::{ProfileName, Secret, SecretStore, SecretStoreError};

/// Reads from `primary` and, when it has no secret, from `fallback`. Writes
/// and deletes only reach `primary`.
///
/// With the keyring as `primary` and the config file as `fallback` this is
/// how the Go Atlas CLI finds the credentials of a profile that was never
/// migrated to the keyring, like every profile of config version 1.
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
        self.primary.set(profile_name, secret)
    }

    fn delete(&mut self, profile_name: &ProfileName) -> Result<(), SecretStoreError> {
        self.primary.delete(profile_name)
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
    fn writes_and_deletes_only_reach_the_primary() {
        let profile = ProfileName::new("default").unwrap();
        let mut primary = MockSecretStore::new();
        primary.expect_set().times(1).returning(|_, _| Ok(()));
        primary.expect_delete().times(1).returning(|_| Ok(()));
        let mut store = FallbackSecretStore::new(primary, MockSecretStore::new());

        store.set(&profile, secret("new")).unwrap();
        store.delete(&profile).unwrap();
    }
}
