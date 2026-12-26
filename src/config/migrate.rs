//! Converts the profile of an older config file to the latest format.
//!
//! These are the migrations of the Go Atlas CLI, applied to what was read
//! instead of to the file: loading a config never changes it.
//!
//! Two things are left out. Moving the credentials to the keyring: they
//! stay in the file, where the store of `get_secret_store` reads them. And the
//! credentials at the top level of the file: the Go Atlas CLI also derives
//! the auth type from those, here only the profile's own credentials count,
//! as they are the only ones the secret stores read.
//!
//! One thing is added: an `auth_type` at the top level is renamed too.

use toml::{Table, Value};

use super::version::ConfigVersion;
use crate::secrets::SecretKey;

const AUTH_TYPE: &str = "auth_type";
const USER_ACCOUNT: &str = "user_account";
const USER_ACCOUNT_LEGACY: &str = "user_account_legacy";

/// The auth type of version 2 that each pair of credentials stands for, in
/// the order the Go Atlas CLI looks for them.
const AUTH_TYPE_OF_CREDENTIALS: [([SecretKey; 2], &str); 3] = [
    (
        [SecretKey::PublicApiKey, SecretKey::PrivateApiKey],
        "api_keys",
    ),
    (
        [SecretKey::AccessToken, SecretKey::RefreshToken],
        USER_ACCOUNT,
    ),
    (
        [SecretKey::ClientId, SecretKey::ClientSecret],
        "service_account",
    ),
];

/// Rewrites `profile`, as written by `version`, to the latest version.
pub(super) fn to_latest(version: ConfigVersion, profile: &mut Table) {
    if version < ConfigVersion::V2 {
        set_auth_type_from_credentials(profile);
    }
    if version < ConfigVersion::V3 {
        rename_user_account_to_legacy(profile);
    }
}

/// Rewrites the global properties of a file, as written by `version`, to
/// the latest version. Credentials at the top level are not looked at (see
/// the module doc), so only an `auth_type` that is written there changes.
pub(super) fn global_to_latest(version: ConfigVersion, global: &mut Table) {
    if version < ConfigVersion::V3 {
        rename_user_account_to_legacy(global);
    }
}

/// Version 1 has no `auth_type`: a profile authenticates with the
/// credentials it holds. A profile without credentials is left alone.
fn set_auth_type_from_credentials(profile: &mut Table) {
    let auth_type = AUTH_TYPE_OF_CREDENTIALS
        .into_iter()
        .find(|(credentials, _)| credentials.iter().all(|key| is_set(profile, *key)))
        .map(|(_, auth_type)| auth_type);

    if let Some(auth_type) = auth_type {
        profile.insert(AUTH_TYPE.to_string(), auth_type.into());
    }
}

/// Whether a profile of the config file holds a value for `key`.
///
/// The Go Atlas CLI clears a secret by writing an empty string, or an empty
/// table when it moved the secret to the keyring.
fn is_set(profile: &Table, key: SecretKey) -> bool {
    match profile.get(key.as_str()) {
        None => false,
        Some(Value::String(value)) => !value.is_empty(),
        Some(Value::Table(value)) => !value.is_empty(),
        Some(_) => true,
    }
}

/// Version 3 gave `user_account` to the Authorization Code flow. What
/// earlier versions call `user_account` is the device flow.
fn rename_user_account_to_legacy(profile: &mut Table) {
    if profile.get(AUTH_TYPE).and_then(Value::as_str) == Some(USER_ACCOUNT) {
        profile.insert(AUTH_TYPE.to_string(), USER_ACCOUNT_LEGACY.into());
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case::absent("", false)]
    #[case::empty_string("access_token = ''", false)]
    #[case::empty_table("[access_token]", false)]
    #[case::string("access_token = 'a'", true)]
    #[case::not_a_string("access_token = 1", true)]
    #[case::table("[access_token]\nx = 1", true)]
    fn a_secret_key_is_set_unless_absent_or_cleared(#[case] profile: &str, #[case] expected: bool) {
        let profile: Table = toml::from_str(profile).unwrap();

        assert_eq!(is_set(&profile, SecretKey::AccessToken), expected);
    }

    fn migrated(version: ConfigVersion, profile: &str) -> Table {
        let mut profile: Table = toml::from_str(profile).unwrap();
        to_latest(version, &mut profile);
        profile
    }

    fn auth_type(profile: &Table) -> Option<&str> {
        profile.get(AUTH_TYPE).and_then(Value::as_str)
    }

    #[rstest]
    #[case::api_keys("public_api_key = 'a'\nprivate_api_key = 'b'", Some("api_keys"))]
    #[case::tokens("access_token = 'a'\nrefresh_token = 'b'", Some("user_account_legacy"))]
    #[case::service_account("client_id = 'a'\nclient_secret = 'b'", Some("service_account"))]
    #[case::api_keys_win_over_tokens(
        "public_api_key = 'a'\nprivate_api_key = 'b'\naccess_token = 'c'\nrefresh_token = 'd'",
        Some("api_keys")
    )]
    #[case::tokens_win_over_service_account(
        "access_token = 'a'\nrefresh_token = 'b'\nclient_id = 'c'\nclient_secret = 'd'",
        Some("user_account_legacy")
    )]
    #[case::no_credentials("org_id = 'a'", None)]
    #[case::only_public_api_key("public_api_key = 'a'", None)]
    #[case::only_private_api_key("private_api_key = 'a'", None)]
    #[case::only_access_token("access_token = 'a'", None)]
    #[case::only_refresh_token("refresh_token = 'a'", None)]
    #[case::only_client_id("client_id = 'a'", None)]
    #[case::only_client_secret("client_secret = 'a'", None)]
    #[case::credentials_win_over_a_stored_auth_type(
        "auth_type = 'service_account'\npublic_api_key = 'a'\nprivate_api_key = 'b'",
        Some("api_keys")
    )]
    #[case::a_stored_auth_type_without_credentials_is_kept(
        "auth_type = 'api_keys'",
        Some("api_keys")
    )]
    fn version_1_gets_its_auth_type_from_the_credentials(
        #[case] profile: &str,
        #[case] expected: Option<&str>,
    ) {
        assert_eq!(auth_type(&migrated(ConfigVersion::V1, profile)), expected);
    }

    #[rstest]
    #[case("user_account", "user_account_legacy")]
    #[case("api_keys", "api_keys")]
    #[case("service_account", "service_account")]
    fn version_2_user_account_becomes_user_account_legacy(
        #[case] stored: &str,
        #[case] expected: &str,
    ) {
        let profile = migrated(ConfigVersion::V2, &format!("auth_type = '{stored}'"));

        assert_eq!(auth_type(&profile), Some(expected));
    }

    #[test]
    fn version_2_does_not_derive_an_auth_type_from_credentials() {
        let profile = migrated(
            ConfigVersion::V2,
            "public_api_key = 'a'\nprivate_api_key = 'b'",
        );

        assert_eq!(auth_type(&profile), None);
    }

    #[test]
    fn the_latest_version_is_left_as_it_is() {
        let profile = "auth_type = 'user_account'\naccess_token = 'a'\nrefresh_token = 'b'";

        assert_eq!(
            migrated(ConfigVersion::V3, profile),
            toml::from_str(profile).unwrap()
        );
    }
}
