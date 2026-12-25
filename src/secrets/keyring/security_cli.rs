//! macOS secret store backend that drives `/usr/bin/security`, exactly like
//! zalando/go-keyring (used by the official Atlas CLI) does.
//!
//! Why not the native Security.framework API: the legacy keychain ACL trusts
//! the *application that created an item*. For an unsigned `cargo install`
//! binary that identity is the binary hash, so every rebuild re-prompts
//! "wants to access your confidential information". Items created through
//! `security` trust `/usr/bin/security` (Apple-signed, stable), so neither
//! this CLI nor the Go CLI ever re-prompts, and both share the same items.
//! The protected-data keychain is not an option yet: it needs a provisioning
//! profile (-34018 otherwise) and is invisible to the Go CLI. Tracked as
//! future work in https://github.com/jeroenvervaeke/mongodb-atlas-cli-ng/issues/50.

use std::process::Output;

use crate::secrets::SecretStoreError;
use crate::secrets::keyring::{KeychainAccount, KeychainService};

// Only macOS runs `security`. What reads and builds its input and output is
// plain text handling, compiled wherever its tests run.
#[cfg(target_os = "macos")]
mod backend;
mod encoding;
#[cfg(target_os = "macos")]
pub use backend::SecurityCli;
use encoding::decode_password;

/// The exit code of `security` for errSecItemNotFound.
const ITEM_NOT_FOUND_EXIT_CODE: i32 = 44;
// Same per-command limit go-keyring enforces for `security -i`; keeps behaviour identical.
const MAX_COMMAND_LEN: usize = 4096;

/// The decoded value of the item `security find-generic-password` printed.
fn parse_find_output(output: &Output) -> Result<Option<String>, SecretStoreError> {
    if is_not_found(output) {
        return Ok(None);
    }
    if !output.status.success() {
        return Err(unavailable(output));
    }
    // Strict decoding, matching the keyring-crate backend: a lossy conversion
    // would hand a silently mangled secret to the caller.
    let value = String::from_utf8(output.stdout.clone()).map_err(|e| {
        SecretStoreError::InvalidKeyStoreFormat {
            reason: format!("secret is not valid UTF-8: {e}"),
        }
    })?;
    Ok(Some(decode_password(value.trim().to_string())?))
}

fn build_add_command(
    service: &KeychainService,
    account: KeychainAccount,
    value: &str,
) -> Result<String, SecretStoreError> {
    // `security -i` splits its input into commands on line breaks *before*
    // quote parsing, so single-quoting cannot neutralise an embedded newline:
    // it would terminate this command and run the remainder as a new one.
    // The service and the account cannot hold one, by their types.
    if value.contains(['\n', '\r']) {
        return Err(SecretStoreError::InvalidKeyStoreFormat {
            reason: "a secret must not contain line breaks".to_string(),
        });
    }
    let command = format!(
        "add-generic-password -U -s {} -a {} -w {}\n",
        quote(service.as_str()),
        quote(account.as_str()),
        quote(value)
    );
    if command.len() > MAX_COMMAND_LEN {
        return Err(SecretStoreError::SecretTooLarge {
            actual: command.len(),
            max: MAX_COMMAND_LEN,
        });
    }
    Ok(command)
}

/// Quote a token for `security -i`; mirrors go-keyring's shellescape.Quote.
fn quote(s: &str) -> String {
    if s.is_empty() {
        return "''".to_string();
    }
    let is_safe = |c: char| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c);
    if s.chars().all(is_safe) {
        return s.to_string();
    }
    format!("'{}'", s.replace('\'', "'\"'\"'"))
}

fn is_not_found(output: &Output) -> bool {
    output.status.code() == Some(ITEM_NOT_FOUND_EXIT_CODE)
}

fn unavailable(output: &Output) -> SecretStoreError {
    SecretStoreError::KeyStoreUnavailable {
        reason: format!(
            "security exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::process::ExitStatus;

    use super::*;
    use crate::secrets::ProfileName;

    fn service(profile: &str) -> KeychainService {
        KeychainService::for_profile(&ProfileName::new(profile).unwrap())
    }

    /// The command that stores `value` in an item with short names.
    fn add_command(value: &str) -> Result<String, SecretStoreError> {
        build_add_command(&service("s"), KeychainAccount::for_test("a"), value)
    }

    #[cfg(unix)]
    fn exit_status(code: i32) -> ExitStatus {
        use std::os::unix::process::ExitStatusExt;
        ExitStatus::from_raw(code << 8)
    }

    #[cfg(windows)]
    fn exit_status(code: i32) -> ExitStatus {
        use std::os::windows::process::ExitStatusExt;
        ExitStatus::from_raw(code as u32)
    }

    fn output(code: i32, stdout: &str, stderr: &str) -> Output {
        Output {
            status: exit_status(code),
            stdout: stdout.into(),
            stderr: stderr.into(),
        }
    }

    #[test]
    fn test_parse_find_output_returns_the_decoded_password() {
        let parsed = parse_find_output(&output(0, "go-keyring-base64:YWJj\n", "")).unwrap();
        assert_eq!(parsed, Some("abc".to_string()));
    }

    #[test]
    fn test_parse_find_output_rejects_a_password_that_cannot_be_decoded() {
        let err = parse_find_output(&output(0, "go-keyring-base64:!!!\n", "")).unwrap_err();
        assert!(matches!(err, SecretStoreError::Serialization { .. }));
    }

    #[test]
    fn test_parse_find_output_returns_none_when_item_missing() {
        let stderr = "security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.\n";
        let parsed = parse_find_output(&output(44, "", stderr)).unwrap();
        assert_eq!(parsed, None);
    }

    #[test]
    fn test_parse_find_output_returns_error_on_other_failure() {
        let err =
            parse_find_output(&output(51, "", "User interaction is not allowed.")).unwrap_err();
        assert!(
            matches!(err, SecretStoreError::KeyStoreUnavailable { reason } if reason.contains("User interaction"))
        );
    }

    #[test]
    fn test_parse_find_output_returns_empty_string_when_stdout_is_blank() {
        // Downstream an empty value is no secret; this pins the contract it relies on.
        let parsed = parse_find_output(&output(0, "\n", "")).unwrap();
        assert_eq!(parsed, Some(String::new()));
    }

    #[test]
    fn test_parse_find_output_rejects_invalid_utf8() {
        let raw = Output {
            status: exit_status(0),
            stdout: vec![0xff, 0xfe, b'\n'],
            stderr: Vec::new(),
        };
        let err = parse_find_output(&raw).unwrap_err();
        assert!(
            matches!(err, SecretStoreError::InvalidKeyStoreFormat { reason } if reason.contains("UTF-8"))
        );
    }

    #[test]
    fn test_is_not_found_goes_by_the_exit_code_not_the_message() {
        assert!(is_not_found(&output(44, "", "")));
        assert!(!is_not_found(&output(0, "", "could not be found")));
        assert!(!is_not_found(&output(51, "", "could not be found")));
    }

    #[test]
    fn test_build_add_command_leaves_safe_tokens_unquoted() {
        let cmd = build_add_command(
            &service("default"),
            KeychainAccount::for_test("access_token"),
            "go-keyring-base64:YWJj",
        )
        .unwrap();
        assert_eq!(
            cmd,
            "add-generic-password -U -s atlascli_default -a access_token -w go-keyring-base64:YWJj\n"
        );
    }

    #[test]
    fn test_build_add_command_quotes_unsafe_tokens() {
        let cmd = build_add_command(
            &service("my profile"),
            KeychainAccount::for_test("it's"),
            "a b",
        )
        .unwrap();
        assert_eq!(
            cmd,
            "add-generic-password -U -s 'atlascli_my profile' -a 'it'\"'\"'s' -w 'a b'\n"
        );
    }

    #[test]
    fn test_build_add_command_accepts_command_at_exact_limit() {
        let value = "x".repeat(padding_to_reach(MAX_COMMAND_LEN));
        let cmd = add_command(&value).unwrap();
        assert_eq!(cmd.len(), MAX_COMMAND_LEN);
    }

    #[test]
    fn test_build_add_command_rejects_command_one_byte_over_limit() {
        let value = "x".repeat(padding_to_reach(MAX_COMMAND_LEN) + 1);
        let err = add_command(&value).unwrap_err();
        assert!(matches!(
            err,
            SecretStoreError::SecretTooLarge { actual, max } if actual == MAX_COMMAND_LEN + 1 && max == MAX_COMMAND_LEN
        ));
    }

    #[rstest::rstest]
    #[case::line_feed("v\ndelete-generic-password -s x")]
    #[case::carriage_return("v\r")]
    fn test_build_add_command_rejects_a_line_break_in_the_value(#[case] value: &str) {
        let err = add_command(value).unwrap_err();
        assert!(
            matches!(err, SecretStoreError::InvalidKeyStoreFormat { reason } if reason.contains("line breaks"))
        );
    }

    /// Number of `x` bytes that makes `add_command(value)` exactly `target` long.
    fn padding_to_reach(target: usize) -> usize {
        let with_one_byte = add_command("x").unwrap().len();
        target - with_one_byte + 1
    }

    #[test]
    fn test_quote_empty_string() {
        assert_eq!(quote(""), "''");
    }

    #[test]
    fn test_quote_leaves_entire_safe_charset_unquoted() {
        let safe = "abcXYZ019_@%+=:,./-";
        assert_eq!(quote(safe), safe);
    }

    #[rstest::rstest]
    #[case("my profile", "'my profile'")]
    #[case("!lead", "'!lead'")]
    #[case("trail!", "'trail!'")]
    #[case("a\nb", "'a\nb'")]
    #[case("é", "'é'")]
    fn test_quote_wraps_unsafe_characters(#[case] input: &str, #[case] expected: &str) {
        assert_eq!(quote(input), expected);
    }

    #[test]
    fn test_quote_escapes_single_quotes_like_go_keyring() {
        assert_eq!(quote("it's"), "'it'\"'\"'s'");
    }
}
