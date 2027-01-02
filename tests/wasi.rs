//! `AtlasClient` on wasm32-wasip3, end to end.
//!
//! A TCP server inside the test plays the Atlas API, so every request leaves
//! the component through `wasi:http` and comes back in through `wasi:sockets`.
//! The config and the credentials live in the default config file, in the
//! directory the runner in `.cargo/config.toml` maps to `tests/wasi-config`.
//!
//! ```sh
//! cargo test --target wasm32-wasip3 --features wasi,derive --test wasi
//! ```
#![cfg(target_os = "wasi")]

use std::fs;
use std::sync::mpsc::{Receiver, channel};

use http::header::{AUTHORIZATION, CONTENT_LENGTH, TRANSFER_ENCODING};
use http::{Method, Request, StatusCode};
use mongodb_atlas_cli::atlas::{OperationError, client::AtlasClient, operation};
use mongodb_atlas_cli::config::{AuthType, get_session_store, load_config};
use mongodb_atlas_cli::path;
use mongodb_atlas_cli::secrets::{ProfileName, Secret, get_secret_store};
use secrecy::ExposeSecret;
use serde::Deserialize;
use wasip3::sockets::types::{IpAddressFamily, IpSocketAddress, Ipv4SocketAddress, TcpSocket};
use wasip3::wit_bindgen::{StreamReader, StreamResult, block_on, spawn_local};
use wasip3::wit_stream;

const CONFIG: &str = include_str!("fixtures/wasi.toml");
const PROFILE: &str = "default";
const PROFILE_WITHOUT_TOKEN: &str = "without_token";

#[derive(Debug)]
#[operation(
    method = GET,
    version = "2024-08-05",
    url = "/api/atlas/v2/groups/{group_id}/clusters/{cluster_name}",
    response(type = Cluster),
)]
struct GetClusterRequest {}

#[derive(Debug)]
#[operation(
    method = POST,
    version = "2024-08-05",
    url = "/api/atlas/v2/groups/{group_id}/clusters",
    response(type = Cluster),
)]
struct CreateClusterRequest {
    name: String,
}

#[derive(Debug)]
#[operation(
    method = DELETE,
    version = "2024-08-05",
    url = "/api/atlas/v2/groups/{group_id}/clusters/{cluster_name}",
    response(type = Deleted),
)]
struct DeleteClusterRequest {}

#[derive(Debug, Deserialize, PartialEq)]
pub struct Cluster {
    name: String,
}

#[derive(Debug, Deserialize)]
pub struct Deleted {}

#[test]
fn get_returns_the_parsed_response() {
    block_on(async {
        let atlas = AtlasStub::bind();
        let client = client_for(PROFILE, &atlas.base_url());
        let requests = atlas.answer([Answer::json(StatusCode::OK, r#"{"name":"cluster0"}"#)]);

        let cluster = client.execute(get_cluster()).await;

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
    });
}

#[test]
fn post_sends_the_request_body() {
    block_on(async {
        let atlas = AtlasStub::bind();
        let client = client_for(PROFILE, &atlas.base_url());
        let requests = atlas.answer([Answer::json(StatusCode::CREATED, r#"{"name":"clüster0"}"#)]);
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

        client.execute(create_cluster).await.unwrap();

        let request = requests.try_recv().unwrap();
        // 19 characters: the ü takes two bytes.
        assert_eq!(request.headers()[CONTENT_LENGTH], "20");
        assert_eq!(request.body(), r#"{"name":"clüster0"}"#);
    });
}

#[test]
fn gzip_response_is_decompressed() {
    // `{"name":"cluster0"}`, compressed with gzip.
    const GZIPPED_CLUSTER: &[u8] = &[
        0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xff, 0xab, 0x56, 0xca, 0x4b, 0xcc,
        0x4d, 0x55, 0xb2, 0x52, 0x4a, 0xce, 0x29, 0x2d, 0x2e, 0x49, 0x2d, 0x32, 0x50, 0xaa, 0x05,
        0x00, 0x63, 0xba, 0x44, 0xa4, 0x13, 0x00, 0x00, 0x00,
    ];

    block_on(async {
        let atlas = AtlasStub::bind();
        let client = client_for(PROFILE, &atlas.base_url());
        let _requests = atlas.answer([Answer {
            status: StatusCode::OK,
            content_encoding: "gzip",
            body: GZIPPED_CLUSTER,
        }]);

        let cluster = client.execute(get_cluster()).await;

        assert_eq!(
            cluster.unwrap(),
            Cluster {
                name: "cluster0".to_string()
            }
        );
    });
}

#[test]
fn request_without_a_body_is_not_sent_chunked() {
    block_on(async {
        let atlas = AtlasStub::bind();
        let client = client_for(PROFILE, &atlas.base_url());
        let requests = atlas.answer([Answer::json(StatusCode::ACCEPTED, "{}")]);
        let delete_cluster = DeleteClusterOperation::builder()
            .url_parameters(
                DeleteClusterOperationUrlParams::builder()
                    .group_id("group0".to_string())
                    .cluster_name("cluster0".to_string())
                    .build(),
            )
            .build();

        client.execute(delete_cluster).await.unwrap();

        let request = requests.try_recv().unwrap();
        assert_eq!(request.method(), Method::DELETE);
        // Not chunked: `parse_request` panics on a transfer-encoding header.
        assert_eq!(request.headers()[CONTENT_LENGTH], "0");
    });
}

#[test]
fn service_account_without_a_token_acquires_one_and_stores_it_in_the_config_file() {
    block_on(async {
        let atlas = AtlasStub::bind();
        let client = client_for(PROFILE_WITHOUT_TOKEN, &atlas.base_url());
        let requests = atlas.answer([
            Answer::json(
                StatusCode::OK,
                r#"{"access_token":"new-token","expires_in":3600}"#,
            ),
            Answer::json(StatusCode::OK, r#"{"name":"cluster0"}"#),
        ]);

        client.execute(get_cluster()).await.unwrap();

        let token_request = requests.try_recv().unwrap();
        assert_eq!(token_request.method(), Method::POST);
        assert_eq!(token_request.uri(), "/api/oauth/token");
        assert_eq!(token_request.body(), "grant_type=client_credentials");
        let api_request = requests.try_recv().unwrap();
        assert_eq!(api_request.headers()[AUTHORIZATION], "Bearer new-token");
        let profile = ProfileName::new(PROFILE_WITHOUT_TOKEN).unwrap();
        let stored = get_secret_store()
            .unwrap()
            .get(&profile, AuthType::ServiceAccount.into())
            .unwrap();
        match stored {
            Some(Secret::ServiceAccount(account)) => {
                assert_eq!(
                    account
                        .access_token
                        .as_ref()
                        .map(ExposeSecret::expose_secret),
                    Some("new-token")
                );
            }
            other => panic!("expected a service account, got {other:?}"),
        }
    });
}

#[test]
fn atlas_error_response_is_an_atlas_error() {
    block_on(async {
        let atlas = AtlasStub::bind();
        let client = client_for(PROFILE, &atlas.base_url());
        let _requests = atlas.answer([Answer::json(
            StatusCode::NOT_FOUND,
            r#"{"error":404,"errorCode":"CLUSTER_NOT_FOUND","detail":"no such cluster"}"#,
        )]);

        let cluster = client.execute(get_cluster()).await;

        match cluster {
            Err(OperationError::Atlas { status, error }) => {
                assert_eq!(status, StatusCode::NOT_FOUND);
                assert_eq!(error.error_code.as_deref(), Some("CLUSTER_NOT_FOUND"));
            }
            other => panic!("expected an Atlas error, got {other:?}"),
        }
    });
}

#[test]
fn unreachable_server_is_a_service_error() {
    block_on(async {
        // Bound but never listening, so the port refuses connections.
        let atlas = AtlasStub::bind();
        let client = client_for(PROFILE, &atlas.base_url());

        let cluster = client.execute(get_cluster()).await;

        assert!(
            matches!(cluster, Err(OperationError::Service(_))),
            "cluster = {cluster:?}"
        );
    });
}

/// A client for `profile` of a fresh copy of the config file.
fn client_for(profile: &str, base_url: &str) -> AtlasClient {
    fs::create_dir_all(path::home_directory().unwrap()).unwrap();
    fs::write(path::config_file().unwrap(), CONFIG).unwrap();
    let mut config = load_config(Some(profile)).unwrap();
    config.ops_manager_url = Some(base_url.to_string());

    AtlasClient::new(
        config,
        profile,
        get_secret_store().unwrap(),
        get_session_store(profile).unwrap(),
    )
    .unwrap()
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
    listener: TcpSocket,
}

/// One response of the stub.
struct Answer {
    status: StatusCode,
    content_encoding: &'static str,
    body: &'static [u8],
}

impl Answer {
    fn json(status: StatusCode, body: &'static str) -> Self {
        Self {
            status,
            content_encoding: "identity",
            body: body.as_bytes(),
        }
    }
}

impl AtlasStub {
    fn bind() -> Self {
        let listener = TcpSocket::create(IpAddressFamily::Ipv4).unwrap();
        listener
            .bind(IpSocketAddress::Ipv4(Ipv4SocketAddress {
                port: 0,
                address: (127, 0, 0, 1),
            }))
            .unwrap();
        Self { listener }
    }

    fn base_url(&self) -> String {
        match self.listener.get_local_address().unwrap() {
            IpSocketAddress::Ipv4(address) => format!("http://127.0.0.1:{}", address.port),
            IpSocketAddress::Ipv6(address) => panic!("bound to IPv4, got {address:?}"),
        }
    }

    /// Answers one request per answer, in the background.
    ///
    /// Each request is in the returned channel before its answer goes out, so
    /// it is there once the client has the response. It is not there when the
    /// client never reached the stub.
    fn answer(
        self,
        answers: impl IntoIterator<Item = Answer> + 'static,
    ) -> Receiver<Request<String>> {
        let mut connections = self.listener.listen().unwrap();
        let (received, requests) = channel();
        spawn_local(async move {
            for answer in answers {
                let connection = connections.next().await.unwrap();
                let (mut incoming, _received) = connection.receive();
                received.send(read_request(&mut incoming).await).unwrap();

                let mut response = format!(
                    "HTTP/1.1 {}\r\ncontent-type: application/json\r\ncontent-encoding: {}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    answer.status,
                    answer.content_encoding,
                    answer.body.len()
                )
                .into_bytes();
                response.extend(answer.body);
                let (mut outgoing, data) = wit_stream::new();
                let sent = connection.send(data);
                // `write_all` returns what the client did not take.
                assert!(outgoing.write_all(response).await.is_empty());
                // Ends the stream, else `sent` never completes.
                drop(outgoing);
                sent.await.unwrap();
            }
        });
        requests
    }
}

async fn read_request(incoming: &mut StreamReader<u8>) -> Request<String> {
    let mut received = Vec::new();
    loop {
        if let Some(request) = parse_request(&received) {
            return request;
        }
        let (result, chunk) = incoming.read(Vec::with_capacity(4096)).await;
        assert!(
            matches!(result, StreamResult::Complete(_)),
            "connection closed after {:?}",
            String::from_utf8_lossy(&received)
        );
        received.extend(chunk);
    }
}

/// `None` until the head and the whole body have been received.
fn parse_request(received: &[u8]) -> Option<Request<String>> {
    let mut header_buffer = [httparse::EMPTY_HEADER; 32];
    let mut head = httparse::Request::new(&mut header_buffer);
    let httparse::Status::Complete(head_length) = head.parse(received).unwrap() else {
        return None;
    };
    let mut request = Request::builder()
        .method(head.method.unwrap())
        .uri(head.path.unwrap());
    for header in head.headers {
        request = request.header(header.name, header.value);
    }

    let headers = request.headers_ref().unwrap();
    assert!(
        !headers.contains_key(TRANSFER_ENCODING),
        "the stub only reads a body that has a content-length"
    );
    let content_length = headers
        .get(CONTENT_LENGTH)
        .map_or(0, |length| length.to_str().unwrap().parse().unwrap());
    let body = &received[head_length..];
    (body.len() >= content_length).then(|| {
        request
            .body(String::from_utf8(body.to_vec()).unwrap())
            .unwrap()
    })
}
