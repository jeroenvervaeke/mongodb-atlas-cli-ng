//! How zalando/go-keyring encodes a value in the macOS keychain.

use std::string::FromUtf8Error;

use base64::{DecodeError, Engine, prelude::*};
use hex::FromHexError;
use thiserror::Error;

use crate::secrets::SecretStoreError;

const HEX_ENCODING_PREFIX: &str = "go-keyring-encoded:";
const BASE64_ENCODING_PREFIX: &str = "go-keyring-base64:";

#[derive(Debug, Error)]
pub(super) enum DecodePasswordError {
    #[error("Invalid hex value: {0}")]
    Hex(#[from] FromHexError),
    #[error("Invalid utf8 value: {0}")]
    Utf8(#[from] FromUtf8Error),
    #[error("Invalid base64 value: {0}")]
    Base64(#[from] DecodeError),
}

impl From<DecodePasswordError> for SecretStoreError {
    fn from(error: DecodePasswordError) -> Self {
        SecretStoreError::Serialization {
            reason: (error.to_string()),
        }
    }
}

/// The plain value of a keychain item. go-keyring wrote it as base64 or hex
/// behind a prefix; an item without prefix holds the plain value.
pub(super) fn decode_password(password: String) -> Result<String, DecodePasswordError> {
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

/// The value as go-keyring writes it to the keychain.
// Only the macOS backend writes; the tests pin the format on every OS.
#[cfg(any(target_os = "macos", test))]
pub(super) fn encode_password(password: &str) -> String {
    // We picked base64 as the default encoding because it is what the zalando keyring library uses by default
    let base64 = BASE64_STANDARD.encode(password);
    format!("{}{}", BASE64_ENCODING_PREFIX, base64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(encoded: &str) -> Result<String, DecodePasswordError> {
        decode_password(encoded.to_string())
    }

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

    #[rstest::rstest]
    #[case::base64("go-keyring-base64:!!!", |e: &DecodePasswordError| matches!(e, DecodePasswordError::Base64(_)))]
    #[case::hex("go-keyring-encoded:zz", |e: &DecodePasswordError| matches!(e, DecodePasswordError::Hex(_)))]
    #[case::utf8("go-keyring-encoded:ff", |e: &DecodePasswordError| matches!(e, DecodePasswordError::Utf8(_)))]
    fn rejects_a_value_that_is_not_what_its_prefix_says(
        #[case] encoded: &str,
        #[case] is_expected: fn(&DecodePasswordError) -> bool,
    ) {
        let error = decode(encoded).unwrap_err();

        assert!(is_expected(&error), "{error}");
    }

    #[test]
    fn encodes_as_base64_behind_the_go_keyring_prefix() {
        assert_eq!(encode_password("abc"), "go-keyring-base64:YWJj");
    }
}
