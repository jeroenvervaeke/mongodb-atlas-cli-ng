use super::{ProfileName, Secret, SecretKind};

#[derive(thiserror::Error, Debug)]
pub enum SecretStoreError {
    #[error("Key store unavailable: {reason}")]
    KeyStoreUnavailable { reason: String },
    #[error("Invalid key store format: {reason}")]
    InvalidKeyStoreFormat { reason: String },
    #[error("Failed to serialize key store: {reason}")]
    Serialization { reason: String },
    #[error("Secret too large for the key store: {actual} bytes, max {max}")]
    SecretTooLarge { actual: usize, max: usize },
}

/// Trait for reading and writing authentication secrets.
///
/// The `Send + Sync` supertraits are required because the authentication
/// middleware shares the secret store between the tasks of its requests.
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
    /// kind.
    fn set(&mut self, profile_name: &ProfileName, secret: Secret) -> Result<(), SecretStoreError>;

    /// Removes every kind of secret of the profile. A profile without secrets
    /// is not an error.
    fn delete(&mut self, profile_name: &ProfileName) -> Result<(), SecretStoreError>;
}
