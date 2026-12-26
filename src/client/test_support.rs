//! What the tests of the auth flows share: the tokens, metadata and stores
//! they use, and how they call the API through a layer.

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use tower::{Layer, ServiceExt};
use url::Url;

use crate::client::AuthenticationLayer;
use crate::client::auth::TokenPersistence;
use crate::client::error::AuthError;
use crate::config::UserAccountSession;
use crate::config::auth_server::CachedAuthServerMetadata;
use crate::https_url::Issuer;
use crate::profile_name::ProfileName;
use crate::secrets::{
    ApiKeys, MockSecretStore, Secret, SecretStoreError, ServiceAccount, UserAccount,
};
use crate::test_http::{CapturedRequest, MockHttpService, TransportError, response};

pub(crate) const API_URL: &str = "http://api.example.com/test";
pub(crate) const TOKEN_ENDPOINT: &str = "https://example.com/token";
pub(crate) const ISSUER: &str = "https://authorize.example.com";

/// A token endpoint response.
pub(crate) fn token_endpoint_response(
    access_token: &str,
    refresh_token: Option<&str>,
    expires_in: Option<u64>,
) -> Response<Full<Bytes>> {
    let mut json = serde_json::json!({ "access_token": access_token });
    if let Some(refresh_token) = refresh_token {
        json["refresh_token"] = serde_json::json!(refresh_token);
    }
    if let Some(expires_in) = expires_in {
        json["expires_in"] = serde_json::json!(expires_in);
    }
    response(StatusCode::OK, json.to_string())
}

/// Writes the tokens of the default profile to `secret_store`.
pub(crate) fn persistence(secret_store: MockSecretStore) -> TokenPersistence {
    TokenPersistence {
        secret_store: Box::new(secret_store),
        profile_name: ProfileName::default(),
    }
}

pub(crate) fn token_endpoint() -> Url {
    TOKEN_ENDPOINT.parse().unwrap()
}

/// The tokens of a login, as they come from the secret store.
pub(crate) fn stored_tokens() -> UserAccount {
    UserAccount::new(
        "old-access-token".parse().unwrap(),
        "old-refresh-token".parse().unwrap(),
    )
}

/// The API keys of the tests that only need some.
pub(crate) fn api_keys() -> ApiKeys {
    ApiKeys::new("public".parse().unwrap(), "private".parse().unwrap())
}

/// The service account of the tests that only need one.
pub(crate) fn service_account() -> ServiceAccount {
    ServiceAccount::new("id".parse().unwrap(), "secret".parse().unwrap())
}

pub(crate) fn issuer() -> Issuer {
    Issuer::new(ISSUER).unwrap()
}

/// The discovery document of the Authorization Server `issuer`.
pub(crate) fn metadata_document(issuer: &str) -> serde_json::Value {
    serde_json::json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
    })
}

/// Metadata of the Authorization Server [`ISSUER`] that is not stale.
pub(crate) fn fresh_metadata() -> CachedAuthServerMetadata {
    CachedAuthServerMetadata {
        metadata: serde_json::from_value(metadata_document(ISSUER)).unwrap(),
        cache_expiry: chrono::Utc::now() + chrono::TimeDelta::days(1),
    }
}

/// An empty secret store that expects one `set` with these tokens, for the default
/// profile.
pub(crate) fn store_expecting_tokens(
    access_token: &'static str,
    refresh_token: &'static str,
) -> MockSecretStore {
    let mut store = MockSecretStore::new();
    store.expect_get().returning(|_, _| Ok(None));
    store
        .expect_set()
        .withf(move |profile, secret| {
            profile.as_str() == "default"
                && *secret
                    == Secret::UserAccount(UserAccount::new(
                        access_token.parse().unwrap(),
                        refresh_token.parse().unwrap(),
                    ))
        })
        .times(1)
        .returning(|_, _| Ok(()));
    store
}

/// Sends a GET to [`API_URL`] through `layer` on top of `mock_svc`.
pub(crate) async fn call_api(
    layer: &AuthenticationLayer,
    mock_svc: &MockHttpService,
) -> Result<StatusCode, AuthError<TransportError>> {
    call_url(layer, mock_svc, API_URL).await
}

/// Sends a GET to `url` through `layer` on top of `mock_svc`.
pub(crate) async fn call_url(
    layer: &AuthenticationLayer,
    mock_svc: &MockHttpService,
    url: &str,
) -> Result<StatusCode, AuthError<TransportError>> {
    let request = Request::get(url).body(Full::new(Bytes::new())).unwrap();
    call_request(layer, mock_svc, request).await
}

/// Sends `request` through `layer` on top of `mock_svc`.
pub(crate) async fn call_request(
    layer: &AuthenticationLayer,
    mock_svc: &MockHttpService,
    request: Request<Full<Bytes>>,
) -> Result<StatusCode, AuthError<TransportError>> {
    let response = layer.layer(mock_svc.clone()).oneshot(request).await?;
    Ok(response.status())
}

/// A POST to [`API_URL`] with an `Accept` header and a JSON body.
pub(crate) fn post_request() -> Request<Full<Bytes>> {
    Request::post(API_URL)
        .header(
            http::header::ACCEPT,
            "application/vnd.atlas.2024-08-05+json",
        )
        .body(Full::new(Bytes::from_static(br#"{"name":"c0"}"#)))
        .unwrap()
}

/// The value of the `Authorization` header of `request`.
pub(crate) fn authorization(request: &CapturedRequest) -> &str {
    request.headers[http::header::AUTHORIZATION]
        .to_str()
        .unwrap()
}

/// The session of a login whose access token expired an hour ago.
pub(crate) fn expired(session: UserAccountSession) -> UserAccountSession {
    UserAccountSession {
        token_expiry: Some(chrono::Utc::now() - chrono::TimeDelta::hours(1)),
        ..session
    }
}

/// A store that fails `failures` times and then stores what it is given.
/// It expects exactly `writes` writes.
pub(crate) fn store_failing(failures: usize, writes: usize) -> MockSecretStore {
    let mut store = MockSecretStore::new();
    store.expect_get().returning(|_, _| Ok(None));
    let mut calls = 0;
    store.expect_set().times(writes).returning(move |_, _| {
        calls += 1;
        if calls <= failures {
            Err(SecretStoreError::unavailable("locked"))
        } else {
            Ok(())
        }
    });
    store
}
