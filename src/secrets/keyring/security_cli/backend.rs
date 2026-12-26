//! The part that runs `/usr/bin/security`, which only exists on macOS.

use std::io::Write;
use std::process::{Command, Output, Stdio};

use super::{build_add_command, is_not_found, parse_find_output, unavailable};
use crate::secrets::SecretStoreError;
use crate::secrets::keyring::{KeychainAccount, KeychainService, KeyringBackend};

const SECURITY_BIN: &str = "/usr/bin/security";

/// The login keychain, through `/usr/bin/security`.
pub struct SecurityCli;

impl KeyringBackend for SecurityCli {
    fn is_available(&self, service: &KeychainService, account: KeychainAccount) -> bool {
        // A missing item still proves `security` runs and can reach the keychain.
        self.get(service, account).is_ok()
    }

    fn get(
        &self,
        service: &KeychainService,
        account: KeychainAccount,
    ) -> Result<Option<String>, SecretStoreError> {
        let output = Command::new(SECURITY_BIN)
            // `-wa` is `-w` (print only the password) and `-a <account>` in one,
            // written the way go-keyring passes them.
            .args([
                "find-generic-password",
                "-s",
                service.as_str(),
                "-wa",
                account.as_str(),
            ])
            .output()
            .map_err(io_error)?;
        parse_find_output(&output)
    }

    fn set(
        &self,
        service: &KeychainService,
        account: KeychainAccount,
        value: &str,
    ) -> Result<(), SecretStoreError> {
        let command = build_add_command(service, account, value)?;
        let output = run_interactive(&command)?;
        if !output.status.success() {
            return Err(unavailable(&output));
        }
        Ok(())
    }

    fn delete(
        &self,
        service: &KeychainService,
        account: KeychainAccount,
    ) -> Result<(), SecretStoreError> {
        let output = Command::new(SECURITY_BIN)
            .args([
                "delete-generic-password",
                "-s",
                service.as_str(),
                "-a",
                account.as_str(),
            ])
            .output()
            .map_err(io_error)?;
        if output.status.success() || is_not_found(&output) {
            Ok(())
        } else {
            Err(unavailable(&output))
        }
    }
}

/// Runs `command` through `security -i`, which keeps it out of argv (and thus
/// out of `ps`). A failed exit status is returned in the `Output`, not as an
/// error. A failed write to its stdin is only an error when `security` still
/// exited with success: otherwise its exit status and stderr say more.
fn run_interactive(command: &str) -> Result<Output, SecretStoreError> {
    let mut child = Command::new(SECURITY_BIN)
        .arg("-i")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(io_error)?;
    let Some(mut stdin) = child.stdin.take() else {
        return Err(SecretStoreError::KeyStoreUnavailable {
            reason: format!("{SECURITY_BIN} did not expose a stdin pipe"),
        });
    };
    // Always reap the child, even when the write fails (EPIPE when `security`
    // exits early): otherwise it lingers as a zombie and its stderr, which is
    // the only explanation of what went wrong, is lost.
    let write_result = stdin.write_all(command.as_bytes());
    drop(stdin);
    let output = child.wait_with_output().map_err(io_error)?;
    if output.status.success() {
        write_result.map_err(io_error)?;
    }
    Ok(output)
}

fn io_error(e: std::io::Error) -> SecretStoreError {
    SecretStoreError::KeyStoreUnavailable {
        reason: format!("failed to run {SECURITY_BIN}: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs against the real login keychain; pins the whole `security` interop
    /// contract (find/add/update/delete, exit codes, not-found detection).
    #[test]
    fn test_round_trip_against_real_keychain() {
        use crate::profile_name::ProfileName;
        let profile =
            ProfileName::new(format!("test-security-cli-{}", std::process::id())).unwrap();
        let service = KeychainService::for_profile(&profile);
        let account = KeychainAccount::for_test("smoke");
        let abc = "abc";
        let xyz = "xyz";

        let backend = SecurityCli;

        assert_eq!(backend.get(&service, account).unwrap(), None);
        assert!(backend.is_available(&service, account));

        backend.set(&service, account, abc).unwrap();
        assert_eq!(
            backend.get(&service, account).unwrap(),
            Some(abc.to_string())
        );

        // `-U` must update in place rather than fail on the existing item.
        backend.set(&service, account, xyz).unwrap();
        assert_eq!(
            backend.get(&service, account).unwrap(),
            Some(xyz.to_string())
        );

        backend.delete(&service, account).unwrap();
        assert_eq!(backend.get(&service, account).unwrap(), None);
        backend.delete(&service, account).unwrap();
    }

    /// `set` relies on `security -i` exiting non-zero when a command fails.
    #[test]
    fn test_interactive_mode_propagates_command_failure() {
        let output =
            run_interactive("delete-generic-password -s atlascli_test-missing -a nope\n").unwrap();

        assert!(!output.status.success());
        assert!(is_not_found(&output));
    }
}
