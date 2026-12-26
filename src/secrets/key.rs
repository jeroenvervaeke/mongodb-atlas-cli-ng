/// Defines [`SecretKey`] from one list, so a new key cannot be left out of
/// [`SecretKey::ALL`] or [`SecretKey::as_str`].
macro_rules! secret_keys {
    ($($variant:ident => $name:literal),+ $(,)?) => {
        /// The per-profile entries a [`Secret`](super::Secret) is split into
        /// when stored.
        ///
        /// The names double as keyring account names and legacy TOML keys, so
        /// they must not change: the Go Atlas CLI shares them, except for the
        /// `service_account_*` ones, which only this crate stores.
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
    // Which client `service_account_access_token` was issued to.
    ServiceAccountTokenClientId => "service_account_token_client_id",
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The names are a contract with the Go Atlas CLI and with what earlier
    /// versions of this crate stored.
    #[test]
    fn the_keys_keep_their_stored_names() {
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
                "service_account_token_client_id",
            ]
        );
    }
}
