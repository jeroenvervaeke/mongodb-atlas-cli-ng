//! macOS secret store backend that drives `/usr/bin/security`, like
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
use encoding::{DecodePasswordError, decode_password, encode_password};

/// The exit code of `security` for errSecItemNotFound.
const ITEM_NOT_FOUND_EXIT_CODE: i32 = 44;
/// The longest line, newline included, that `security -i` reads whole: the
/// rest of a longer one is read as a second command, which can hide that the
/// first one failed. go-keyring has the same limit.
const MAX_COMMAND_LEN: usize = 4095;

/// The decoded value of the item `security find-generic-password` printed.
fn parse_find_output(output: &Output) -> Result<Option<String>, SecretStoreError> {
    if is_not_found(output) {
        return Ok(None);
    }
    if !output.status.success() {
        return Err(unavailable(output));
    }
    let value = super::backend::utf8(output.stdout.clone())?;
    Ok(Some(decode_password(value.trim().to_string())?))
}

impl From<DecodePasswordError> for SecretStoreError {
    fn from(error: DecodePasswordError) -> Self {
        // Stored data that is not valid, like a value that is not UTF-8.
        SecretStoreError::InvalidKeyStoreFormat {
            reason: error.to_string(),
        }
    }
}

/// The `security -i` command that stores `value`, in the form go-keyring
/// writes, in the item of `service` and `account`.
fn build_add_command(
    service: &KeychainService,
    account: KeychainAccount,
    value: &str,
) -> Result<String, SecretStoreError> {
    let command = format!(
        "add-generic-password -U -s {} -a {} -w {}\n",
        quote(service.as_str())?,
        quote(account.as_str())?,
        quote(&encode_password(value))?
    );
    if command.len() > MAX_COMMAND_LEN {
        return Err(SecretStoreError::SecretTooLarge {
            actual: command.len(),
            max: MAX_COMMAND_LEN,
        });
    }
    Ok(command)
}

/// Quotes a token for `security -i`, as go-keyring's shellescape.Quote does.
///
/// A single quote or a backslash is refused. go-keyring quotes them for a
/// shell, but `security -i` does not read quotes as a shell does: with a
/// quote the command fails, and with a backslash it writes to the service of
/// another profile. A line break or a NUL is refused too: `security -i` ends a
/// command at a line break, quoted or not. Only a profile name can
/// hold a quote or a backslash, and nothing holds a line break or a NUL:
/// `ProfileName` refuses those, the account is a fixed name and the value is
/// base64.
fn quote(s: &str) -> Result<String, SecretStoreError> {
    if s.contains(['\'', '\\', '\n', '\r', '\0']) {
        return Err(SecretStoreError::KeyStoreUnavailable {
            reason: "the macOS keychain cannot hold a profile whose name contains a quote, a backslash or a line break".to_string(),
        });
    }
    let is_safe = |c: char| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c);
    if s.chars().all(is_safe) {
        return Ok(s.to_string());
    }
    Ok(format!("'{s}'"))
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
    use crate::profile_name::ProfileName;

    fn service(profile: &str) -> KeychainService {
        KeychainService::for_profile(&ProfileName::new(profile).unwrap())
    }

    /// The command that stores `value` in an item with short names.
    fn add_command(value: &str) -> Result<String, SecretStoreError> {
        build_add_command(&service("s"), KeychainAccount::for_test("account"), value)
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
    fn parse_find_output_returns_the_decoded_password() {
        let parsed = parse_find_output(&output(0, "go-keyring-base64:YWJj\n", "")).unwrap();
        assert_eq!(parsed, Some("abc".to_string()));
    }

    #[test]
    fn parse_find_output_rejects_a_password_that_cannot_be_decoded() {
        let err = parse_find_output(&output(0, "go-keyring-base64:!!!\n", "")).unwrap_err();
        assert!(matches!(
            err,
            SecretStoreError::InvalidKeyStoreFormat { .. }
        ));
    }

    #[test]
    fn parse_find_output_returns_none_when_item_missing() {
        let stderr = "security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.\n";
        let parsed = parse_find_output(&output(44, "", stderr)).unwrap();
        assert_eq!(parsed, None);
    }

    #[test]
    fn parse_find_output_returns_error_on_other_failure() {
        let err =
            parse_find_output(&output(51, "", "User interaction is not allowed.")).unwrap_err();
        assert!(
            matches!(err, SecretStoreError::KeyStoreUnavailable { reason } if reason.contains("User interaction"))
        );
    }

    #[test]
    fn parse_find_output_returns_empty_string_when_stdout_is_blank() {
        // Downstream an empty value is no secret; this pins the contract it relies on.
        let parsed = parse_find_output(&output(0, "\n", "")).unwrap();
        assert_eq!(parsed, Some(String::new()));
    }

    #[test]
    fn parse_find_output_rejects_invalid_utf8() {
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
    fn is_not_found_goes_by_the_exit_code_not_the_message() {
        assert!(is_not_found(&output(44, "", "")));
        assert!(!is_not_found(&output(0, "", "could not be found")));
        assert!(!is_not_found(&output(51, "", "could not be found")));
    }

    #[test]
    fn build_add_command_stores_the_value_as_go_keyring_encodes_it() {
        let cmd = build_add_command(
            &service("default"),
            KeychainAccount::for_test("access_token"),
            "abc",
        )
        .unwrap();
        assert_eq!(
            cmd,
            "add-generic-password -U -s atlascli_default -a access_token -w go-keyring-base64:YWJj\n"
        );
    }

    #[test]
    fn build_add_command_quotes_unsafe_tokens() {
        let cmd = build_add_command(
            &service("my profile"),
            KeychainAccount::for_test("an account"),
            "a b",
        )
        .unwrap();
        assert_eq!(
            cmd,
            "add-generic-password -U -s 'atlascli_my profile' -a 'an account' -w go-keyring-base64:YSBi\n"
        );
    }

    /// A line break in a value would end the command and start another one,
    /// if it were sent as it is.
    #[test]
    fn build_add_command_keeps_a_line_break_of_the_value_out_of_the_command() {
        let cmd = add_command("v\ndelete-generic-password -s x").unwrap();

        assert_eq!(cmd.matches('\n').count(), 1);
        assert!(cmd.ends_with('\n'));
    }

    #[rstest::rstest]
    #[case::quote("it's")]
    #[case::backslash("a\\b")]
    fn build_add_command_refuses_a_profile_it_cannot_quote_for_certain(#[case] profile: &str) {
        let err =
            build_add_command(&service(profile), KeychainAccount::for_test("a"), "v").unwrap_err();

        assert!(
            matches!(err, SecretStoreError::KeyStoreUnavailable { reason } if reason.contains("a quote, a backslash or a line break"))
        );
    }

    #[test]
    fn build_add_command_accepts_command_at_exact_limit() {
        let cmd = add_command(&"x".repeat(LONGEST_VALUE)).unwrap();
        assert_eq!(cmd.len(), MAX_COMMAND_LEN);
    }

    #[test]
    fn build_add_command_rejects_command_over_limit() {
        let err = add_command(&"x".repeat(LONGEST_VALUE + 1)).unwrap_err();
        assert!(matches!(
            err,
            SecretStoreError::SecretTooLarge { actual, max } if actual > MAX_COMMAND_LEN && max == MAX_COMMAND_LEN
        ));
    }

    /// The longest value `add_command` takes: its command is exactly
    /// `MAX_COMMAND_LEN` long. Base64 writes 4 characters for every 3 bytes.
    const LONGEST_VALUE: usize = (MAX_COMMAND_LEN
        - "add-generic-password -U -s atlascli_s -a account -w go-keyring-base64:\n".len())
        / 4
        * 3;

    #[test]
    fn quote_leaves_entire_safe_charset_unquoted() {
        let safe = "abcXYZ019_@%+=:,./-";
        assert_eq!(quote(safe).unwrap(), safe);
    }

    #[rstest::rstest]
    #[case("my profile", "'my profile'")]
    #[case("!lead", "'!lead'")]
    #[case("trail!", "'trail!'")]
    #[case("é", "'é'")]
    fn quote_wraps_unsafe_characters(#[case] input: &str, #[case] expected: &str) {
        assert_eq!(quote(input).unwrap(), expected);
    }

    /// `security -i` ends a command at a line break, also inside quotes. No
    /// profile name holds one, so only `quote` itself can be asked.
    #[rstest::rstest]
    #[case::line_feed("a\nb")]
    #[case::carriage_return("a\rb")]
    #[case::nul("a\0b")]
    fn quote_refuses_what_would_end_the_command(#[case] input: &str) {
        assert!(quote(input).is_err());
    }
}
