/// Why a [`SecretStore`](super::SecretStore) could not read or write.
#[derive(thiserror::Error, Debug)]
pub enum SecretStoreError {
    #[error("Key store unavailable: {reason}")]
    KeyStoreUnavailable { reason: String },
    #[error("Invalid key store format: {reason}")]
    InvalidKeyStoreFormat { reason: String },
    #[error("Failed to serialize key store: {reason}")]
    Serialization { reason: String },
    #[error("Secret too large for the key store: storing it takes {actual} bytes, max {max}")]
    SecretTooLarge { actual: usize, max: usize },
}

#[cfg(test)]
impl SecretStoreError {
    /// A store that cannot be reached, for a test.
    pub(crate) fn unavailable(reason: &str) -> Self {
        Self::KeyStoreUnavailable {
            reason: reason.to_string(),
        }
    }
}
