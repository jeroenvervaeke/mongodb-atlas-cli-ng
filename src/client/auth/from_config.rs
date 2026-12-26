//! Building the layer from a profile of the Atlas CLI config.

use tracing::{debug, warn};

use super::{AuthenticationLayer, TokenPersistence};
use crate::config::{AtlasCLIConfig, AuthType, UserAccountSessionStore};
use crate::profile_name::ProfileName;
use crate::secrets::{Secret, SecretKind, SecretStore, SecretStoreError, ServiceAccountToken};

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
    ///     profile_name::ProfileName,
    ///     secrets::get_secret_store,
    /// };
    ///
    /// let profile = ProfileName::default();
    /// let config = config::load_config(&profile).unwrap();
    /// let secret_store = get_secret_store().unwrap();
    /// let session_store = config::get_session_store().unwrap();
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
        let persistence = TokenPersistence {
            secret_store,
            profile_name: profile_name.clone(),
        };

        match (auth_type, secret) {
            (AuthType::UserAccount, Secret::UserAccount(account)) => Ok(Self::user_account(
                account,
                config.user_account_session.clone(),
                config.auth_server_issuer(),
                config.auth_code_client_id(),
                persistence,
                session_store,
            )),
            (AuthType::UserAccountLegacy, Secret::UserAccount(account)) => {
                debug!(
                    base_url = %base_url,
                    "loaded UserAccountLegacy credentials from secret store"
                );
                Ok(Self::user_account_legacy(
                    account,
                    &base_url,
                    config.cli_client_id(),
                    persistence,
                ))
            }
            (AuthType::ServiceAccount, Secret::ServiceAccount(account)) => {
                let cached_token =
                    stored_service_account_token(persistence.secret_store.as_ref(), profile_name)?;
                Ok(Self::service_account(
                    account,
                    cached_token,
                    &base_url,
                    Some(persistence),
                ))
            }
            (AuthType::ApiKeys, Secret::ApiKeys(keys)) => Ok(Self::api_keys(keys)),
            // Config says one auth type, but the stored secret is a different type.
            _ => Err(FromConfigError::AuthTypeMismatch),
        }
    }
}

/// The token an earlier process stored for the service account of the
/// profile. A stored token that cannot be read as one is ignored: it is only
/// a cache, and the token that is requested instead replaces it.
fn stored_service_account_token(
    secret_store: &dyn SecretStore,
    profile_name: &ProfileName,
) -> Result<Option<ServiceAccountToken>, SecretStoreError> {
    match secret_store.get(profile_name, SecretKind::ServiceAccountToken) {
        Ok(Some(Secret::ServiceAccountToken(token))) => Ok(Some(token)),
        Ok(_) => Ok(None),
        Err(SecretStoreError::InvalidKeyStoreFormat { reason }) => {
            warn!(reason = %reason, "ignoring the stored service account token, a new one is requested");
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use chrono::{TimeDelta, Utc};
    use rstest::rstest;

    use super::*;
    use crate::client::test_support::{
        API_URL, authorization, call_api, expired, fresh_metadata, issuer, stored_tokens,
        token_endpoint_response,
    };
    use crate::config::session::MockUserAccountSessionStore;
    use crate::config::{Service, UserAccountSession};
    use crate::https_url::Issuer;
    use crate::secrets::{ApiKeys, MockSecretStore, ServiceAccount};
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
        store: MockSecretStore,
    ) -> Result<AuthenticationLayer, FromConfigError> {
        AuthenticationLayer::from_config(
            config,
            &ProfileName::default(),
            Box::new(store),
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

    /// The `client_id` in the form of a token request.
    fn client_id_of(request: &CapturedRequest) -> Option<String> {
        url::form_urlencoded::parse(&request.body)
            .find(|(key, _)| key == "client_id")
            .map(|(_, value)| value.into_owned())
    }

    /// The requests a layer built by `from_config` makes when its first
    /// request is answered with a 401 and its second with a 404.
    async fn requests(config: &AtlasCLIConfig, secret: Secret) -> Vec<CapturedRequest> {
        let layer = from_config(config, store_with(Some(secret))).unwrap();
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
                profile == "other" && matches!(secret, Secret::ServiceAccountToken(_))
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
        let Err(error) = from_config(&config, store_with(secret)) else {
            panic!("expected an error");
        };

        assert!(is_expected(&error), "{error}");
    }

    #[test]
    fn a_secret_store_that_cannot_be_read_is_an_error() {
        let mut store = MockSecretStore::new();
        store
            .expect_get()
            .returning(|_, _| Err(SecretStoreError::unavailable("locked")));

        let result = from_config(&config_with(AuthType::ApiKeys), store);

        assert!(matches!(result, Err(FromConfigError::SecretStoreError(_))));
    }

    #[test]
    fn reads_the_kind_of_secret_of_the_auth_type() {
        let layer = from_config(
            &config_with(AuthType::ServiceAccount),
            service_account_store(Ok(None)),
        );

        assert!(layer.is_ok());
    }

    /// A store that holds the service account, and answers with `token`
    /// when it is asked for the stored token of that account.
    fn service_account_store(
        token: Result<Option<ServiceAccountToken>, SecretStoreError>,
    ) -> MockSecretStore {
        let mut store = MockSecretStore::new();
        store
            .expect_get()
            .withf(|_, kind| *kind == SecretKind::ServiceAccount)
            .times(1)
            .returning(|_, _| Ok(Some(service_account())));
        store
            .expect_get()
            .withf(|_, kind| *kind == SecretKind::ServiceAccountToken)
            .times(1)
            .return_once(move |_, _| token.map(|token| token.map(Secret::from)));
        store
    }

    #[tokio::test]
    async fn a_stored_token_of_the_service_account_is_used_without_a_token_request() {
        let token = ServiceAccountToken {
            issued_to: "my-client-id".parse().unwrap(),
            token: "stored-token".parse().unwrap(),
            expires_at: None,
        };
        let layer = from_config(
            &config_with(AuthType::ServiceAccount),
            service_account_store(Ok(Some(token))),
        )
        .unwrap();
        let mock_svc = MockHttpService::new(vec![ok_response()]);

        call_api(&layer, &mock_svc).await.unwrap();

        let requests = mock_svc.take_captured_requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(authorization(&requests[0]), "Bearer stored-token");
    }

    #[tokio::test]
    async fn a_stored_token_that_cannot_be_read_as_one_is_ignored_and_a_new_one_is_requested() {
        let unreadable = SecretStoreError::InvalidKeyStoreFormat {
            reason: "invalid service_account_token_expires_at".to_string(),
        };
        let layer = from_config(
            &config_with(AuthType::ServiceAccount),
            service_account_store(Err(unreadable)),
        )
        .unwrap();
        let mock_svc = MockHttpService::new(vec![unauthorized_response()]);

        // The 401 of the token endpoint ends the call: only the request counts.
        let _outcome = call_api(&layer, &mock_svc).await;

        let requests = mock_svc.take_captured_requests();
        assert_eq!(requests[0].uri, "https://cloud.mongodb.com/api/oauth/token");
    }

    #[test]
    fn a_store_that_cannot_give_the_stored_token_is_an_error() {
        let result = from_config(
            &config_with(AuthType::ServiceAccount),
            service_account_store(Err(SecretStoreError::unavailable("locked"))),
        );

        assert!(matches!(result, Err(FromConfigError::SecretStoreError(_))));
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
            auth_server_url: Some(Issuer::new("https://configured.example.com").unwrap()),
            user_account_session: expired(UserAccountSession {
                auth_server_issuer: Some(Issuer::new("https://authorize.example.com").unwrap()),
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
