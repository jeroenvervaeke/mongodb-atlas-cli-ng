//! `AtlasClient` on a native target, end to end.
//!
//! A TCP server inside the test plays the Atlas API, so every request goes
//! through the real stack: the hyper client, decompression, authentication
//! and the operation layer. The config and the credentials live in a
//! temporary copy of a config file.
#![cfg(not(target_os = "wasi"))]

use std::net::SocketAddr;

use http::header::{AUTHORIZATION, CONTENT_LENGTH, USER_AGENT};
use http::{Method, Request, StatusCode};
use mongodb_atlas_cli::atlas::{OperationError, client::AtlasClient, operation};
use mongodb_atlas_cli::base_url::BaseUrl;
use mongodb_atlas_cli::config::{ConfigFileSessionStore, load_config_from_file};
use mongodb_atlas_cli::secrets::legacy::LegacySecretStore;
use mongodb_atlas_cli::secrets::{ProfileName, Secret, SecretKind, SecretStore};
use serde::Deserialize;
use tempfile::NamedTempFile;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

mod helper;
mod http_stub;
use helper::copy_of_fixture;
use http_stub::{Answer, GZIPPED_CLUSTER, parse_request};

const PROFILE: &str = "default";
const PROFILE_WITHOUT_TOKEN: &str = "without_token";

#[derive(Debug)]
#[operation(method = GET, version = "2024-08-05")]
#[url("/api/atlas/v2/groups/{group_id}/clusters/{cluster_name}")]
#[response(Cluster)]
struct GetClusterRequest {}

#[derive(Debug)]
#[operation(method = POST, version = "2024-08-05")]
#[url("/api/atlas/v2/groups/{group_id}/clusters")]
#[response(Cluster)]
struct CreateClusterRequest {
    name: String,
}

#[derive(Debug, Deserialize, PartialEq)]
pub struct Cluster {
    name: String,
}

#[tokio::test]
async fn get_returns_the_parsed_response() {
    let atlas = AtlasStub::bind().await;
    let client = TestClient::new(PROFILE, &atlas.base_url());
    let mut requests = atlas.answer([Answer::json(StatusCode::OK, r#"{"name":"cluster0"}"#)]);

    let cluster = client.atlas.execute(get_cluster()).await;

    assert_eq!(
        cluster.unwrap(),
        Cluster {
            name: "cluster0".to_string()
        }
    );
    let request = requests.try_recv().unwrap();
    assert_eq!(request.method(), Method::GET);
    assert_eq!(
        request.uri(),
        "/api/atlas/v2/groups/group0/clusters/cluster0"
    );
    assert_eq!(request.headers()[AUTHORIZATION], "Bearer access-token");
}

#[tokio::test]
async fn every_request_names_the_client_in_its_user_agent() {
    let atlas = AtlasStub::bind().await;
    let client = TestClient::new(PROFILE, &atlas.base_url());
    let mut requests = atlas.answer([Answer::json(StatusCode::OK, r#"{"name":"cluster0"}"#)]);

    client.atlas.execute(get_cluster()).await.unwrap();

    let request = requests.try_recv().unwrap();
    assert_eq!(
        request.headers()[USER_AGENT],
        concat!("mongodb-atlas-cli-ng/", env!("CARGO_PKG_VERSION"))
    );
}

#[tokio::test]
async fn post_sends_the_request_body() {
    let atlas = AtlasStub::bind().await;
    let client = TestClient::new(PROFILE, &atlas.base_url());
    let mut requests = atlas.answer([Answer::json(StatusCode::CREATED, r#"{"name":"clüster0"}"#)]);
    let create_cluster = CreateClusterOperation::builder()
        .url_parameters(
            CreateClusterOperationUrlParams::builder()
                .group_id("group0".to_string())
                .build(),
        )
        .body(CreateClusterRequest {
            name: "clüster0".to_string(),
        })
        .build();

    client.atlas.execute(create_cluster).await.unwrap();

    let request = requests.try_recv().unwrap();
    // 19 characters: the ü takes two bytes.
    assert_eq!(request.headers()[CONTENT_LENGTH], "20");
    assert_eq!(request.body(), r#"{"name":"clüster0"}"#);
}

#[tokio::test]
async fn gzip_response_is_decompressed() {
    let atlas = AtlasStub::bind().await;
    let client = TestClient::new(PROFILE, &atlas.base_url());
    let _requests = atlas.answer([Answer {
        status: StatusCode::OK,
        content_encoding: "gzip",
        body: GZIPPED_CLUSTER,
    }]);

    let cluster = client.atlas.execute(get_cluster()).await;

    assert_eq!(
        cluster.unwrap(),
        Cluster {
            name: "cluster0".to_string()
        }
    );
}

#[tokio::test]
async fn service_account_without_a_token_acquires_one_and_stores_it_in_the_config_file() {
    let atlas = AtlasStub::bind().await;
    let client = TestClient::new(PROFILE_WITHOUT_TOKEN, &atlas.base_url());
    let mut requests = atlas.answer([
        Answer::json(
            StatusCode::OK,
            r#"{"access_token":"new-token","expires_in":3600}"#,
        ),
        Answer::json(StatusCode::OK, r#"{"name":"cluster0"}"#),
    ]);

    client.atlas.execute(get_cluster()).await.unwrap();

    let token_request = requests.try_recv().unwrap();
    assert_eq!(token_request.method(), Method::POST);
    assert_eq!(token_request.uri(), "/api/oauth/token");
    assert_eq!(token_request.body(), "grant_type=client_credentials");
    let api_request = requests.try_recv().unwrap();
    assert_eq!(api_request.headers()[AUTHORIZATION], "Bearer new-token");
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
async fn atlas_error_response_is_an_atlas_error() {
    let atlas = AtlasStub::bind().await;
    let client = TestClient::new(PROFILE, &atlas.base_url());
    let _requests = atlas.answer([Answer::json(
        StatusCode::NOT_FOUND,
        r#"{"error":404,"errorCode":"CLUSTER_NOT_FOUND","detail":"no such cluster"}"#,
    )]);

    let cluster = client.atlas.execute(get_cluster()).await;

    match cluster {
        Err(OperationError::Atlas { status, error }) => {
            assert_eq!(status, StatusCode::NOT_FOUND);
            assert_eq!(error.error_code.as_deref(), Some("CLUSTER_NOT_FOUND"));
        }
        other => panic!("expected an Atlas error, got {other:?}"),
    }
}

#[tokio::test]
async fn unreachable_server_is_a_service_error() {
    // Dropping the stub closes its port, so it refuses connections.
    let base_url = AtlasStub::bind().await.base_url();
    let client = TestClient::new(PROFILE, &base_url);

    let cluster = client.atlas.execute(get_cluster()).await;

    assert!(
        matches!(cluster, Err(OperationError::Service(_))),
        "cluster = {cluster:?}"
    );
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
        let profile: ProfileName = profile.parse().unwrap();
        let mut config = load_config_from_file(config_file.path(), false, Some(&profile)).unwrap();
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
            .get(&profile.parse().unwrap(), SecretKind::ServiceAccount)
            .unwrap()
    }
}

fn get_cluster() -> GetClusterOperation {
    GetClusterOperation::builder()
        .url_parameters(
            GetClusterOperationUrlParams::builder()
                .group_id("group0".to_string())
                .cluster_name("cluster0".to_string())
                .build(),
        )
        .build()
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
    fn answer<const N: usize>(self, answers: [Answer; N]) -> UnboundedReceiver<Request<String>> {
        let (received, requests) = unbounded_channel();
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
