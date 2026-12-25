//! Building the layer from a profile of the Atlas CLI config.

use tracing::debug;

use super::{AuthenticationLayer, TokenPersistence};
use crate::config::{AtlasCLIConfig, AuthType, UserAccountSessionStore};
use crate::secrets::{ProfileName, Secret, SecretStore, SecretStoreError};

/// The device-flow endpoint that refreshes `UserAccountLegacy` tokens.
const USER_ACCOUNT_LEGACY_TOKEN_PATH: &str = "/api/private/unauth/account/device/token";
/// The endpoint that issues `ServiceAccount` tokens.
const SERVICE_ACCOUNT_TOKEN_PATH: &str = "/api/oauth/token";

/// Errors that can occur when constructing an [`AuthenticationLayer`]
/// from an [`AtlasCLIConfig`].
///
/// These are *setup-time* errors (not per-request errors like [`AuthError`](crate::client::AuthError)).
/// They indicate that the config or secret store doesn't contain enough
/// information to construct the authentication layer.
#[derive(Debug, thiserror::Error)]
pub enum FromConfigError {
    /// The config doesn't specify an `auth_type`.
    #[error("auth_type is not set in the config")]
    MissingAuthType,

    /// No secret was found in the secret store for the configured profile
    /// and auth type.
    #[error("no credentials found in the secret store for this profile and auth type")]
    SecretNotFound,

    /// The secret store answered with another kind of secret than the one
    /// it was asked for. The stores of this crate never do: a profile that
    /// holds credentials of another kind is a
    /// [`SecretNotFound`](Self::SecretNotFound).
    #[error("secret type in store doesn't match the configured auth_type")]
    AuthTypeMismatch,

    /// An error from the secret store.
    #[error("secret store error: {0}")]
    SecretStoreError(#[from] SecretStoreError),
}

impl AuthenticationLayer {
    /// Create an authentication layer from the Atlas CLI config.
    ///
    /// This is the recommended constructor for CLI usage. It reads the
    /// `auth_type` from the config, looks up the matching credentials
    /// in the provided secret store, and wires everything together
    /// with the endpoint that issues the tokens: one under the configured
    /// base URL, or for `UserAccount` the Authorization Server that issued
    /// them.
    ///
    /// The caller creates the stores (via
    /// [`get_secret_store()`](crate::secrets::get_secret_store) and
    /// [`get_session_store()`](crate::config::get_session_store), or its own
    /// implementations): this function opens none itself.
    ///
    /// # Arguments
    ///
    /// * `config` - The loaded CLI config (from [`load_config`](crate::config::load_config)).
    /// * `profile_name` - The CLI profile the credentials belong to.
    /// * `secret_store` - The secret store to read the credentials from, and
    ///   to persist refreshed or acquired tokens into (every auth type but
    ///   `ApiKeys`).
    /// * `session_store` - Where `UserAccount` auth persists what the
    ///   profile records about refreshed tokens.
    ///
    /// # Errors
    ///
    /// Returns [`FromConfigError`] if:
    /// - `auth_type` is not set in the config
    /// - No credentials are found in the secret store for this profile
    /// - The secret type doesn't match the `auth_type`
    /// - The secret store cannot be read
    ///
    /// # Example
    ///
    /// ```rust,ignore
    /// use mongodb_atlas_cli::{
    ///     client::AuthenticationLayer,
    ///     config,
    ///     secrets::{ProfileName, get_secret_store},
    /// };
    ///
    /// let profile = ProfileName::default();
    /// let config = config::load_config(&profile).unwrap();
    /// let secret_store = get_secret_store().unwrap();
    /// let session_store = config::get_session_store(&profile).unwrap();
    ///
    /// let auth_layer = AuthenticationLayer::from_config(
    ///     &config,
    ///     &profile,
    ///     secret_store,
    ///     session_store,
    /// ).unwrap();
    /// ```
    pub fn from_config(
        config: &AtlasCLIConfig,
        profile_name: &ProfileName,
        secret_store: Box<dyn SecretStore>,
        session_store: Box<dyn UserAccountSessionStore>,
    ) -> Result<Self, FromConfigError> {
        let auth_type = config.auth_type.ok_or(FromConfigError::MissingAuthType)?;

        let secret = secret_store
            .get(profile_name, auth_type.into())?
            .ok_or(FromConfigError::SecretNotFound)?;

        let base_url = config.base_url();
        let profile_name = profile_name.clone();

        match (auth_type, secret) {
            (AuthType::UserAccount, Secret::UserAccount(account)) => {
                // Tokens are refreshed where they were issued. Only a login
                // that is not bound to an issuer follows the config.
                let session = config.user_account_session.clone();
                let issuer = session
                    .auth_server_issuer
                    .clone()
                    .unwrap_or_else(|| config.auth_server_issuer());
                debug!(
                    issuer = %issuer,
                    token_expiry = ?session.token_expiry,
                    "loaded UserAccount credentials from secret store"
                );
                Ok(Self::user_account(
                    account,
                    session,
                    issuer,
                    config.auth_code_client_id(),
                    secret_store,
                    session_store,
                    profile_name,
                ))
            }
            (AuthType::UserAccountLegacy, Secret::UserAccount(account)) => {
                let token_endpoint = base_url.endpoint(USER_ACCOUNT_LEGACY_TOKEN_PATH);
                debug!(
                    token_endpoint = %token_endpoint,
                    "loaded UserAccountLegacy credentials from secret store"
                );
                Ok(Self::user_account_legacy(
                    account,
                    token_endpoint,
                    config.cli_client_id(),
                    secret_store,
                    profile_name,
                ))
            }
            (AuthType::ServiceAccount, Secret::ServiceAccount(account)) => {
                Ok(Self::service_account(
                    account,
                    base_url.endpoint(SERVICE_ACCOUNT_TOKEN_PATH),
                    Some(TokenPersistence {
                        secret_store,
                        profile_name,
                    }),
                ))
            }
            (AuthType::ApiKeys, Secret::ApiKeys(keys)) => Ok(Self::api_keys(keys)),
            // Config says one auth type, but the stored secret is a different type.
            _ => Err(FromConfigError::AuthTypeMismatch),
        }
    }
}

#[cfg(test)]
mod tests {
    use chrono::{TimeDelta, Utc};
    use rstest::rstest;

    use super::*;
    use crate::client::test_support::{
        API_URL, authorization, call_api, fresh_metadata, issuer, stored_tokens,
        token_endpoint_response,
    };
    use crate::config::session::MockUserAccountSessionStore;
    use crate::config::{Service, UserAccountSession};
    use crate::https_url::HttpsUrl;
    use crate::secrets::{ApiKeys, MockSecretStore, SecretKind, ServiceAccount};
    use crate::test_http::{
        CapturedRequest, MockHttpService, ok_response, response, unauthorized_response,
    };

    fn config_with(auth_type: AuthType) -> AtlasCLIConfig {
        AtlasCLIConfig {
            auth_type: Some(auth_type),
            ..Default::default()
        }
    }

    /// A store that has `secret` for the default profile.
    fn store_with(secret: Option<Secret>) -> MockSecretStore {
        let mut store = MockSecretStore::new();
        store
            .expect_get()
            .withf(|profile, _| profile == "default")
            .returning(move |_, _| Ok(secret.clone()));
        store.expect_set().returning(|_, _| Ok(()));
        store
    }

    fn from_config(
        config: &AtlasCLIConfig,
        secret: Option<Secret>,
    ) -> Result<AuthenticationLayer, FromConfigError> {
        AuthenticationLayer::from_config(
            config,
            &ProfileName::default(),
            Box::new(store_with(secret)),
            Box::new(MockUserAccountSessionStore::new()),
        )
    }

    fn service_account() -> Secret {
        ServiceAccount::new(
            "my-client-id".parse().unwrap(),
            "my-client-secret".parse().unwrap(),
        )
        .into()
    }

    fn api_keys() -> Secret {
        ApiKeys::new("public".parse().unwrap(), "private".parse().unwrap()).into()
    }

    /// The requests a layer built by `from_config` makes when its first
    /// request is answered with a 401 and its second with a 404.
    /// The `client_id` in the form of a token request.
    fn client_id_of(request: &CapturedRequest) -> Option<String> {
        url::form_urlencoded::parse(&request.body)
            .find(|(key, _)| key == "client_id")
            .map(|(_, value)| value.into_owned())
    }

    async fn requests(config: &AtlasCLIConfig, secret: Secret) -> Vec<CapturedRequest> {
        let layer = from_config(config, Some(secret)).unwrap();
        let mock_svc = MockHttpService::new(vec![
            unauthorized_response(),
            response(http::StatusCode::NOT_FOUND, ""),
        ]);
        // Only the requests are of interest, not the outcome.
        let _outcome = call_api(&layer, &mock_svc).await;
        mock_svc.take_captured_requests()
    }

    #[tokio::test]
    async fn an_acquired_service_account_token_is_persisted_for_the_profile() {
        let mut store = MockSecretStore::new();
        store
            .expect_get()
            .returning(|_, _| Ok(Some(service_account())));
        store
            .expect_set()
            .withf(|profile, secret| {
                profile == "other"
                    && matches!(secret, Secret::ServiceAccount(account) if account.cached_token.is_some())
            })
            .times(1)
            .returning(|_, _| Ok(()));
        let layer = AuthenticationLayer::from_config(
            &config_with(AuthType::ServiceAccount),
            &"other".parse().unwrap(),
            Box::new(store),
            Box::new(MockUserAccountSessionStore::new()),
        )
        .unwrap();
        let mock_svc = MockHttpService::new(vec![
            token_endpoint_response("token", None, Some(3600)),
            ok_response(),
        ]);

        let status = call_api(&layer, &mock_svc).await.unwrap();

        assert_eq!(status, http::StatusCode::OK);
    }

    /// The session of a login whose access token expired an hour ago.
    fn expired(session: UserAccountSession) -> UserAccountSession {
        UserAccountSession {
            token_expiry: Some(Utc::now() - TimeDelta::hours(1)),
            ..session
        }
    }

    #[rstest]
    #[case::no_auth_type(
        AtlasCLIConfig::default(),
        Some(api_keys()),
        |e: &FromConfigError| matches!(e, FromConfigError::MissingAuthType)
    )]
    #[case::no_secret(
        config_with(AuthType::ApiKeys),
        None,
        |e: &FromConfigError| matches!(e, FromConfigError::SecretNotFound)
    )]
    #[case::another_kind_of_secret(
        config_with(AuthType::ApiKeys),
        Some(stored_tokens().into()),
        |e: &FromConfigError| matches!(e, FromConfigError::AuthTypeMismatch)
    )]
    fn rejects_a_profile_without_matching_credentials(
        #[case] config: AtlasCLIConfig,
        #[case] secret: Option<Secret>,
        #[case] is_expected: fn(&FromConfigError) -> bool,
    ) {
        let Err(error) = from_config(&config, secret) else {
            panic!("expected an error");
        };

        assert!(is_expected(&error), "{error}");
    }

    #[test]
    fn a_secret_store_that_cannot_be_read_is_an_error() {
        let mut store = MockSecretStore::new();
        store.expect_get().returning(|_, _| {
            Err(SecretStoreError::KeyStoreUnavailable {
                reason: "locked".to_string(),
            })
        });

        let result = AuthenticationLayer::from_config(
            &config_with(AuthType::ApiKeys),
            &ProfileName::default(),
            Box::new(store),
            Box::new(MockUserAccountSessionStore::new()),
        );

        assert!(matches!(result, Err(FromConfigError::SecretStoreError(_))));
    }

    #[test]
    fn reads_the_kind_of_secret_of_the_auth_type() {
        let mut store = MockSecretStore::new();
        store
            .expect_get()
            .withf(|_, kind| *kind == SecretKind::ServiceAccount)
            .times(1)
            .returning(|_, _| Ok(Some(service_account())));

        let layer = AuthenticationLayer::from_config(
            &config_with(AuthType::ServiceAccount),
            &ProfileName::default(),
            Box::new(store),
            Box::new(MockUserAccountSessionStore::new()),
        );

        assert!(layer.is_ok());
    }

    #[tokio::test]
    async fn a_service_account_gets_its_token_at_the_oauth_endpoint_of_the_base_url() {
        let requests = requests(&config_with(AuthType::ServiceAccount), service_account()).await;

        assert_eq!(requests[0].method, http::Method::POST);
        assert_eq!(requests[0].uri, "https://cloud.mongodb.com/api/oauth/token");
        assert_eq!(&requests[0].body[..], b"grant_type=client_credentials");
    }

    #[tokio::test]
    async fn a_user_account_legacy_login_is_refreshed_at_the_device_flow_endpoint() {
        let config = AtlasCLIConfig {
            service: Some(Service::CloudGov),
            ..config_with(AuthType::UserAccountLegacy)
        };

        let requests = requests(&config, stored_tokens().into()).await;

        assert_eq!(
            requests[1].uri,
            "https://cloud.mongodbgov.com/api/private/unauth/account/device/token"
        );
    }

    #[tokio::test]
    async fn a_user_account_legacy_login_is_refreshed_with_the_device_flow_client_id() {
        let config = AtlasCLIConfig {
            service: Some(Service::CloudGov),
            ..config_with(AuthType::UserAccountLegacy)
        };

        let requests = requests(&config, stored_tokens().into()).await;

        assert_eq!(
            client_id_of(&requests[1]).as_deref(),
            Some("0oabtyfelbTBdoucy297")
        );
    }

    #[tokio::test]
    async fn a_user_account_is_refreshed_with_the_auth_code_client_id() {
        // Fresh metadata: the first request is the refresh, not a discovery.
        let config = AtlasCLIConfig {
            user_account_session: expired(UserAccountSession {
                auth_server_issuer: Some(issuer()),
                auth_server_metadata: Some(fresh_metadata()),
                ..Default::default()
            }),
            ..config_with(AuthType::UserAccount)
        };

        let requests = requests(&config, stored_tokens().into()).await;

        assert_eq!(
            client_id_of(&requests[0]).as_deref(),
            Some("https://mongodb.com/products/tools/atlas-cli")
        );
    }

    #[tokio::test]
    async fn a_user_account_legacy_login_ignores_the_session() {
        // A device-flow token has no known expiry: it is used until rejected.
        let config = AtlasCLIConfig {
            user_account_session: expired(UserAccountSession::default()),
            ..config_with(AuthType::UserAccountLegacy)
        };

        let requests = requests(&config, stored_tokens().into()).await;

        assert_eq!(requests[0].uri, API_URL);
        assert_eq!(authorization(&requests[0]), "Bearer old-access-token");
    }

    #[tokio::test]
    async fn a_user_account_token_is_used_until_the_expiry_in_the_config() {
        let config = AtlasCLIConfig {
            user_account_session: UserAccountSession {
                token_expiry: Some(Utc::now() + TimeDelta::hours(1)),
                ..Default::default()
            },
            ..config_with(AuthType::UserAccount)
        };

        let requests = requests(&config, stored_tokens().into()).await;

        assert_eq!(requests[0].uri, API_URL);
        assert_eq!(authorization(&requests[0]), "Bearer old-access-token");
    }

    #[tokio::test]
    async fn a_user_account_is_refreshed_at_the_issuer_of_its_tokens() {
        let config = AtlasCLIConfig {
            auth_server_url: Some(HttpsUrl::new("https://configured.example.com").unwrap()),
            user_account_session: expired(UserAccountSession {
                auth_server_issuer: Some(HttpsUrl::new("https://authorize.example.com").unwrap()),
                ..Default::default()
            }),
            ..config_with(AuthType::UserAccount)
        };

        let requests = requests(&config, stored_tokens().into()).await;

        assert_eq!(
            requests[0].uri,
            "https://authorize.example.com/.well-known/oauth-authorization-server"
        );
    }

    #[tokio::test]
    async fn a_user_account_without_issuer_is_refreshed_at_the_configured_one() {
        let config = AtlasCLIConfig {
            service: Some(Service::CloudGov),
            user_account_session: expired(UserAccountSession::default()),
            ..config_with(AuthType::UserAccount)
        };

        let requests = requests(&config, stored_tokens().into()).await;

        assert_eq!(
            requests[0].uri,
            "https://authorize.mongodbgov.com/.well-known/oauth-authorization-server"
        );
    }

    #[tokio::test]
    async fn api_keys_send_the_request_without_credentials_first() {
        let requests = requests(&config_with(AuthType::ApiKeys), api_keys()).await;

        assert_eq!(requests.len(), 1);
        assert!(
            !requests[0]
                .headers
                .contains_key(http::header::AUTHORIZATION)
        );
    }
}
