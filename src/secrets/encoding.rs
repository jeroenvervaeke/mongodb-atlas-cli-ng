use std::string::FromUtf8Error;

#[cfg(target_os = "macos")]
use base64::{DecodeError, Engine, prelude::*};
use hex::FromHexError;
use thiserror::Error;

use crate::secrets::SecretStoreError;

#[cfg(target_os = "macos")]
const HEX_ENCODING_PREFIX: &str = "go-keyring-encoded:";
#[cfg(target_os = "macos")]
const BASE64_ENCODING_PREFIX: &str = "go-keyring-base64:";

/// A secret exactly as it sits in the OS keychain: on macOS base64 behind a
/// go-keyring prefix, elsewhere the raw value.
///
/// Only [`encode_password`] produces one and only [`decode_password`] turns
/// it back into a plain `String`, so skipping or doubling either step does
/// not type-check.
#[derive(Clone, PartialEq, Eq)]
pub struct EncodedSecret(pub(crate) String);

impl EncodedSecret {
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for EncodedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EncodedSecret([redacted])")
    }
}

#[derive(Debug, Error)]
pub enum DecodePasswordError {
    #[error("Invalid hex value: {0}")]
    InvalidHexValue(#[from] FromHexError),
    #[error("Invalid utf8 value: {0}")]
    InvalidUtf8Value(#[from] FromUtf8Error),
    #[cfg(target_os = "macos")]
    #[error("Invalid base64 value: {0}")]
    InvalidBase64Value(#[from] DecodeError),
}

impl From<DecodePasswordError> for SecretStoreError {
    fn from(error: DecodePasswordError) -> Self {
        SecretStoreError::Serialization {
            reason: (error.to_string()),
        }
    }
}

#[cfg(target_os = "macos")]
pub fn decode_password(password: EncodedSecret) -> Result<String, DecodePasswordError> {
    let password = password.0;
    if let Some(hex_encoded_value) = password.strip_prefix(HEX_ENCODING_PREFIX) {
        let hex = hex::decode(hex_encoded_value)?;
        return Ok(String::from_utf8(hex)?);
    }

    if let Some(base64_encoded_value) = password.strip_prefix(BASE64_ENCODING_PREFIX) {
        let base64 = BASE64_STANDARD.decode(base64_encoded_value)?;
        return Ok(String::from_utf8(base64)?);
    }

    Ok(password)
}

#[cfg(not(target_os = "macos"))]
pub fn decode_password(password: EncodedSecret) -> Result<String, DecodePasswordError> {
    Ok(password.0)
}

#[cfg(target_os = "macos")]
pub fn encode_password(password: &str) -> EncodedSecret {
    // We picked base64 as the default encoding because it is what the zalando keyring library uses by default
    let base64 = BASE64_STANDARD.encode(password);
    EncodedSecret(format!("{}{}", BASE64_ENCODING_PREFIX, base64))
}

#[cfg(not(target_os = "macos"))]
pub fn encode_password(password: &str) -> EncodedSecret {
    EncodedSecret(password.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(encoded: &str) -> Result<String, DecodePasswordError> {
        decode_password(EncodedSecret(encoded.to_string()))
    }

    #[cfg(target_os = "macos")]
    #[rstest::rstest]
    #[case::hex("go-keyring-encoded:616263", "abc")]
    #[case::base64("go-keyring-base64:YWJj", "abc")]
    #[case::empty_base64("go-keyring-base64:", "")]
    fn decodes_what_go_keyring_encoded(#[case] encoded: &str, #[case] expected: &str) {
        assert_eq!(decode(encoded).unwrap(), expected);
    }

    #[rstest::rstest]
    #[case("abc")]
    #[case("")]
    fn a_value_without_prefix_is_decoded_as_it_is(#[case] value: &str) {
        assert_eq!(decode(value).unwrap(), value);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn rejects_a_value_that_is_not_what_its_prefix_says() {
        assert!(matches!(
            decode("go-keyring-base64:!!!"),
            Err(DecodePasswordError::InvalidBase64Value(_))
        ));
        assert!(matches!(
            decode("go-keyring-encoded:zz"),
            Err(DecodePasswordError::InvalidHexValue(_))
        ));
        assert!(matches!(
            decode("go-keyring-encoded:ff"),
            Err(DecodePasswordError::InvalidUtf8Value(_))
        ));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_encode_password() {
        let encoded = encode_password("abc");
        assert_eq!(encoded.as_str(), "go-keyring-base64:YWJj");
    }

    #[test]
    fn test_debug_does_not_print_payload() {
        let encoded = encode_password("hunter2");
        assert!(!format!("{encoded:?}").contains("hunter2"));
    }
}
