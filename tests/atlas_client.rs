//! `AtlasClient` on a native target, end to end.
//!
//! A TCP server inside the test plays the Atlas API, so every request goes
//! through the real stack: the hyper client, decompression, authentication
//! and the operation layer. The config and the credentials live in a
//! temporary copy of a config file. Only the `user_account` test answers
//! from memory: its Authorization Server has to be an https URL.
#![cfg(not(target_os = "wasi"))]

use std::collections::VecDeque;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use chrono::Utc;
use http::header::USER_AGENT;
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use mongodb_atlas_cli::atlas::OperationError;
use mongodb_atlas_cli::atlas::client::{AtlasClient, TransportError};
use mongodb_atlas_cli::base_url::BaseUrl;
use mongodb_atlas_cli::client::{AuthError, AuthenticationLayer};
use mongodb_atlas_cli::config::{
    ConfigFileSessionStore, EnvironmentVariables, load_config_from_file,
};
use mongodb_atlas_cli::secrets::legacy::LegacySecretStore;
use mongodb_atlas_cli::secrets::{Secret, SecretKind, SecretStore};
use tempfile::NamedTempFile;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket};

mod helper;
mod http_stub;
mod operations;
mod scenarios;
use helper::{copy_of_fixture, profile_name};
use http_stub::{Answer, parse_request};
use operations::get_cluster;
use scenarios::Requests;

const PROFILE: &str = "default";
const PROFILE_WITHOUT_TOKEN: &str = "without_token";
const PROFILE_WITH_API_KEYS: &str = "with_api_keys";

#[tokio::test]
async fn get_returns_the_parsed_response() {
    let atlas = AtlasStub::bind().await;
    let client = TestClient::new(PROFILE, &atlas.base_url());

    scenarios::get_returns_the_parsed_response(&client.atlas, |answers| atlas.answer(answers))
        .await;
}

#[tokio::test]
async fn every_request_names_the_client_in_its_user_agent() {
    let atlas = AtlasStub::bind().await;
    let client = TestClient::new(PROFILE, &atlas.base_url());
    let requests = atlas.answer([Answer::json(StatusCode::OK, r#"{"name":"cluster0"}"#)]);

    client.atlas.execute(get_cluster()).await.unwrap();

    let request = requests.try_recv().unwrap();
    assert_eq!(
        request.headers()[USER_AGENT],
        scenarios::USER_AGENT_OF_THE_CLIENT
    );
}

#[tokio::test]
async fn post_sends_the_request_body() {
    let atlas = AtlasStub::bind().await;
    let client = TestClient::new(PROFILE, &atlas.base_url());

    scenarios::post_sends_the_request_body(&client.atlas, |answers| atlas.answer(answers)).await;
}

#[tokio::test]
async fn gzip_response_is_decompressed() {
    let atlas = AtlasStub::bind().await;
    let client = TestClient::new(PROFILE, &atlas.base_url());

    scenarios::gzip_response_is_decompressed(&client.atlas, |answers| atlas.answer(answers)).await;
}

#[tokio::test]
async fn service_account_without_a_token_acquires_one_and_stores_it_in_the_config_file() {
    let atlas = AtlasStub::bind().await;
    let client = TestClient::new(PROFILE_WITHOUT_TOKEN, &atlas.base_url());

    scenarios::service_account_without_a_token_acquires_one(&client.atlas, |answers| {
        atlas.answer(answers)
    })
    .await;

    match client.stored_secret(PROFILE_WITHOUT_TOKEN) {
        Some(Secret::ServiceAccount(account)) => {
            let token = account.cached_token.expect("the token is persisted");
            assert_eq!(token.token.expose(), "new-token");
            assert!(token.expires_at.is_some());
        }
        other => panic!("expected a service account, got {other:?}"),
    }
}

#[tokio::test]
async fn api_keys_answer_the_digest_challenge() {
    let atlas = AtlasStub::bind().await;
    let client = TestClient::new(PROFILE_WITH_API_KEYS, &atlas.base_url());

    scenarios::api_keys_answer_the_digest_challenge(&client.atlas, |answers| atlas.answer(answers))
        .await;
}

#[tokio::test]
async fn atlas_error_response_is_an_atlas_error() {
    let atlas = AtlasStub::bind().await;
    let client = TestClient::new(PROFILE, &atlas.base_url());

    scenarios::atlas_error_response_is_an_atlas_error(&client.atlas, |answers| {
        atlas.answer(answers)
    })
    .await;
}

#[tokio::test]
async fn unreachable_server_is_a_service_error() {
    // Bound but never listening, so the port refuses connections and no
    // other test can be handed it.
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let base_url = format!("http://{}", socket.local_addr().unwrap());
    let client = TestClient::new(PROFILE, &base_url);

    let cluster = client.atlas.execute(get_cluster()).await;

    assert!(
        matches!(
            cluster,
            Err(OperationError::Service(AuthError::Inner(
                TransportError { .. }
            )))
        ),
        "cluster = {cluster:?}"
    );
}

/// A `user_account` login is refreshed at its Authorization Server, which is
/// always an https URL, so the TCP stub cannot play it: here the answers come
/// from memory. The stores are the real ones, on one config file.
#[tokio::test]
async fn user_account_refresh_stores_the_new_tokens_and_the_session_in_the_config_file() {
    const USER_ACCOUNT_PROFILE: &str = "profile_with_user_account";
    // The token expiry and the metadata cache of this profile are in the past.
    let config_file = copy_of_fixture("05-all-credential-types.toml");
    let path = config_file.path();
    let profile = profile_name(USER_ACCOUNT_PROFILE);
    let load = || load_config_from_file(path, EnvironmentVariables::Ignore, &profile).unwrap();
    let config = load();
    let auth_layer = AuthenticationLayer::from_config(
        &config,
        &profile,
        Box::new(LegacySecretStore::new(path.to_path_buf())),
        Box::new(ConfigFileSessionStore::new(path, profile.clone())),
    )
    .unwrap();
    let client = AtlasClient::with_service(
        config,
        auth_layer,
        answering([
            r#"{"issuer":"https://authorize.mongodb.com","authorization_endpoint":"https://authorize.mongodb.com/authorize","token_endpoint":"https://authorize.mongodb.com/token"}"#,
            r#"{"access_token":"new-access","refresh_token":"new-refresh","expires_in":3600}"#,
            r#"{"name":"cluster0"}"#,
        ]),
    );

    client.execute(get_cluster()).await.unwrap();

    let stored = LegacySecretStore::new(path.to_path_buf())
        .get(&profile, SecretKind::UserAccount)
        .unwrap();
    match stored {
        Some(Secret::UserAccount(account)) => {
            assert_eq!(account.access_token.expose(), "new-access");
            assert_eq!(account.refresh_token.expose(), "new-refresh");
        }
        other => panic!("expected a user account, got {other:?}"),
    }
    let session = load().user_account_session;
    assert!(
        session
            .token_expiry
            .is_some_and(|expiry| expiry > Utc::now())
    );
    assert!(
        session
            .auth_server_metadata
            .is_some_and(|metadata| metadata.cache_expiry > Utc::now())
    );
}

/// A service that answers its requests with these bodies, in order.
fn answering<const N: usize>(
    bodies: [&'static str; N],
) -> impl tower::Service<
    Request<Full<Bytes>>,
    Response = Response<Full<Bytes>>,
    Error = Infallible,
    Future: Send,
> + Clone
+ Send
+ 'static {
    let bodies = Arc::new(Mutex::new(VecDeque::from(bodies)));
    tower::service_fn(move |_request: Request<Full<Bytes>>| {
        let body = bodies
            .lock()
            .unwrap()
            .pop_front()
            .expect("an answer for every request");
        std::future::ready(Ok(Response::new(Full::new(Bytes::from_static(
            body.as_bytes(),
        )))))
    })
}

/// A client for one profile of a fresh copy of the config file.
struct TestClient {
    atlas: AtlasClient,
    /// Holds the config and, as config version 1 does, the credentials.
    config_file: NamedTempFile,
}

impl TestClient {
    fn new(profile: &str, base_url: &str) -> Self {
        let config_file = copy_of_fixture("wasi.toml");
        let profile = profile_name(profile);
        let mut config =
            load_config_from_file(config_file.path(), EnvironmentVariables::Ignore, &profile)
                .unwrap();
        config.ops_manager_url = Some(BaseUrl::new(base_url).unwrap());

        let atlas = AtlasClient::new(
            config,
            &profile,
            Box::new(LegacySecretStore::new(config_file.path().to_path_buf())),
            Box::new(ConfigFileSessionStore::new(
                config_file.path(),
                profile.clone(),
            )),
        )
        .unwrap();

        Self { atlas, config_file }
    }

    fn stored_secret(&self, profile: &str) -> Option<Secret> {
        LegacySecretStore::new(self.config_file.path().to_path_buf())
            .get(&profile_name(profile), SecretKind::ServiceAccount)
            .unwrap()
    }
}

/// Plays the Atlas API on a local port.
struct AtlasStub {
    listener: TcpListener,
    address: SocketAddr,
}

impl AtlasStub {
    async fn bind() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        Self { listener, address }
    }

    fn base_url(&self) -> String {
        format!("http://{}", self.address)
    }

    /// Answers one request per answer, in the background.
    ///
    /// Each request is in the returned channel before its answer goes out, so
    /// it is there once the client has the response.
    fn answer(self, answers: impl IntoIterator<Item = Answer>) -> Requests {
        let answers: Vec<Answer> = answers.into_iter().collect();
        let (received, requests) = std::sync::mpsc::channel();
        tokio::spawn(async move {
            for answer in answers {
                let (mut connection, _peer) = self.listener.accept().await.unwrap();
                let mut bytes = Vec::new();
                let request = loop {
                    if let Some(request) = parse_request(&bytes) {
                        break request;
                    }
                    let read = connection.read_buf(&mut bytes).await.unwrap();
                    assert_ne!(read, 0, "connection closed in the middle of a request");
                };
                received.send(request).unwrap();

                connection.write_all(&answer.into_response()).await.unwrap();
                connection.shutdown().await.unwrap();
            }
        });
        requests
    }
}
