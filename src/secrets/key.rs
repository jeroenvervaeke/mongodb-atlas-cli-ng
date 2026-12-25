use toml::{Table, Value};

/// Defines [`SecretKey`] from one list, so a new key cannot be left out of
/// [`SecretKey::ALL`] or [`SecretKey::as_str`].
macro_rules! secret_keys {
    ($($variant:ident => $name:literal),+ $(,)?) => {
        /// The per-profile entries a [`Secret`](super::Secret) is split into
        /// when stored.
        ///
        /// The names double as keyring account names and legacy TOML keys,
        /// shared with the Go Atlas CLI, so they must not change.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(crate) enum SecretKey {
            $($variant),+
        }

        impl SecretKey {
            pub(crate) const ALL: &[SecretKey] = &[$(SecretKey::$variant),+];

            pub(crate) fn as_str(self) -> &'static str {
                match self {
                    $(SecretKey::$variant => $name),+
                }
            }
        }
    };
}

secret_keys! {
    AccessToken => "access_token",
    RefreshToken => "refresh_token",
    PublicApiKey => "public_api_key",
    PrivateApiKey => "private_api_key",
    ClientId => "client_id",
    ClientSecret => "client_secret",
    ServiceAccountAccessToken => "service_account_access_token",
    ServiceAccountTokenExpiresAt => "service_account_token_expires_at",
}

impl SecretKey {
    /// Whether a profile of the config file holds a value for this key.
    ///
    /// The Go Atlas CLI clears a secret by writing an empty string, or an
    /// empty table when it moved the secret to the keyring.
    pub(crate) fn is_set_in(self, profile: &Table) -> bool {
        match profile.get(self.as_str()) {
            None => false,
            Some(Value::String(value)) => !value.is_empty(),
            Some(Value::Table(value)) => !value.is_empty(),
            Some(_) => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[rstest::rstest]
    #[case::absent("", false)]
    #[case::empty_string("access_token = ''", false)]
    #[case::empty_table("[access_token]", false)]
    #[case::string("access_token = 'a'", true)]
    #[case::not_a_string("access_token = 1", true)]
    #[case::table("[access_token]\nx = 1", true)]
    fn a_secret_key_is_set_unless_absent_or_cleared(#[case] profile: &str, #[case] expected: bool) {
        let profile: Table = toml::from_str(profile).unwrap();

        assert_eq!(SecretKey::AccessToken.is_set_in(&profile), expected);
    }

    /// The names are a contract with the Go Atlas CLI.
    #[test]
    fn the_keys_have_the_names_the_go_atlas_cli_uses() {
        let names: Vec<_> = SecretKey::ALL.iter().map(|key| key.as_str()).collect();

        assert_eq!(
            names,
            [
                "access_token",
                "refresh_token",
                "public_api_key",
                "private_api_key",
                "client_id",
                "client_secret",
                "service_account_access_token",
                "service_account_token_expires_at",
            ]
        );
    }
}
