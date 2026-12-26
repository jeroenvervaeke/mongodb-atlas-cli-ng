use super::{Secret, SecretKind, SecretStoreError};
use crate::profile_name::ProfileName;

/// Trait for reading and writing authentication secrets.
///
/// `Send` is required because the authentication middleware keeps the
/// secret store behind a mutex that the tasks of its requests share.
/// Nothing in this crate needs `Sync`: it lets a caller share a store
/// between threads.
#[cfg_attr(test, mockall::automock)]
pub trait SecretStore: Send + Sync {
    /// The secret of `kind` that is stored for the profile. `None` when the
    /// profile has none, or only a part of it.
    fn get(
        &self,
        profile_name: &ProfileName,
        kind: SecretKind,
    ) -> Result<Option<Secret>, SecretStoreError>;

    /// Stores `secret` for the profile. It replaces the secret of the same
    /// kind. A [`Secret::ServiceAccount`] also removes the stored
    /// [`Secret::ServiceAccountToken`], which was acquired with the replaced
    /// credentials.
    fn set(&mut self, profile_name: &ProfileName, secret: Secret) -> Result<(), SecretStoreError>;

    /// Removes every kind of secret of the profile. A profile without secrets
    /// is not an error.
    fn delete(&mut self, profile_name: &ProfileName) -> Result<(), SecretStoreError>;
}
