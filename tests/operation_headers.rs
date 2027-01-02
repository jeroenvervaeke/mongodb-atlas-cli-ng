//! `AtlasClient::execute` sends the headers of an `Operation`, end to end.
//!
//! A TCP server inside the test plays the Atlas API.
#![cfg(not(target_os = "wasi"))]

use std::cell::Cell;

use bytes::Bytes;
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, USER_AGENT};
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use mongodb_atlas_cli::atlas::{Operation, OperationError, Version, client::AtlasClient};
use mongodb_atlas_cli::config::{AtlasCLIConfig, AuthType, ConfigFileSessionStore};
use mongodb_atlas_cli::secrets::legacy::LegacySecretStore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

mod helper;
use helper::fixture_path;

const EFFECTIVE_FIELDS: HeaderName = HeaderName::from_static("use-effective-instance-fields");

#[tokio::test]
async fn execute_sends_operation_headers_and_keeps_the_client_headers() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = client_for(format!("http://{}", listener.local_addr().unwrap()));

    let server = tokio::spawn(answer_one(listener));

    client.execute(GetCluster).await.unwrap();

    let sent = server.await.unwrap();
    assert_eq!(all(&sent, EFFECTIVE_FIELDS), ["true"]);
    assert_eq!(
        all(&sent, ACCEPT),
        ["application/vnd.atlas.2024-08-05+json"]
    );
    assert_eq!(
        all(&sent, USER_AGENT),
        [concat!("mongodb-atlas-cli-ng/", env!("CARGO_PKG_VERSION"))]
    );
    assert_eq!(all(&sent, AUTHORIZATION), ["Bearer access-token"]);
    assert!(all(&sent, CONTENT_TYPE).is_empty());
}

#[test]
fn execute_can_be_spawned_for_an_operation_that_is_not_sync() {
    fn assert_send(_: &impl Send) {}
    let client = client_for("http://localhost".to_string());

    assert_send(&client.execute(NotSync(Cell::new(()))));
}

/// `Send` but not `Sync`, because of the `Cell`.
struct NotSync(Cell<()>);

impl Operation for NotSync {
    type Response = ();

    fn method(&self) -> Method {
        Method::GET
    }
    fn url(&self) -> String {
        "/cluster".to_string()
    }
    fn version(&self) -> Version {
        Version::Date(jiff::civil::date(2024, 8, 5))
    }
    fn parse_response(_: Bytes) -> Result<(), OperationError> {
        Ok(())
    }
}

/// Sets a header of its own, and every header the client sets for a request
/// without a body.
struct GetCluster;

impl Operation for GetCluster {
    type Response = ();

    fn method(&self) -> Method {
        Method::GET
    }
    fn url(&self) -> String {
        "/cluster".to_string()
    }
    fn version(&self) -> Version {
        Version::Date(jiff::civil::date(2024, 8, 5))
    }
    fn headers(&self) -> HeaderMap {
        HeaderMap::from_iter([
            (EFFECTIVE_FIELDS, HeaderValue::from_static("true")),
            (ACCEPT, HeaderValue::from_static("operation")),
            (USER_AGENT, HeaderValue::from_static("operation")),
            (AUTHORIZATION, HeaderValue::from_static("operation")),
        ])
    }
    fn parse_response(_: Bytes) -> Result<(), OperationError> {
        Ok(())
    }
}

/// A client with the service account of a fixture, which has an access token.
fn client_for(base_url: String) -> AtlasClient {
    let config = AtlasCLIConfig {
        auth_type: Some(AuthType::ServiceAccount),
        ops_manager_url: Some(base_url),
        ..Default::default()
    };
    let credentials = fixture_path("wasi.toml");
    AtlasClient::new(
        config,
        "default",
        Box::new(LegacySecretStore::new(credentials.clone())),
        Box::new(ConfigFileSessionStore::new(credentials, "default")),
    )
    .unwrap()
}

/// Answers one request without a body with an empty 200, and returns the
/// headers it had.
async fn answer_one(listener: TcpListener) -> HeaderMap {
    let (mut connection, _) = listener.accept().await.unwrap();
    let mut received = Vec::new();
    let headers = loop {
        let read = connection.read_buf(&mut received).await.unwrap();
        assert_ne!(read, 0, "connection closed before the end of the headers");
        if let Some(headers) = parse_headers(&received) {
            break headers;
        }
    };
    connection
        .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
        .await
        .unwrap();
    headers
}

/// `None` when `received` does not hold all headers yet.
fn parse_headers(received: &[u8]) -> Option<HeaderMap> {
    let mut parsed = [httparse::EMPTY_HEADER; 32];
    let mut request = httparse::Request::new(&mut parsed);
    if request.parse(received).unwrap().is_partial() {
        return None;
    }
    let mut headers = HeaderMap::new();
    for header in request.headers {
        headers.append(
            HeaderName::from_bytes(header.name.as_bytes()).unwrap(),
            HeaderValue::from_bytes(header.value).unwrap(),
        );
    }
    Some(headers)
}

fn all(headers: &HeaderMap, name: HeaderName) -> Vec<&str> {
    headers
        .get_all(name)
        .iter()
        .map(|value| value.to_str().unwrap())
        .collect()
}
