//! `AtlasClient::execute` sends the headers of an `Operation`, end to end.
//!
//! A TCP server inside the test plays the Atlas API.
#![cfg(not(target_os = "wasi"))]

use bytes::Bytes;
use http::header::{ACCEPT, AUTHORIZATION, USER_AGENT};
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use mongodb_atlas_cli::atlas::{Operation, OperationError, Version, client::AtlasClient};
use mongodb_atlas_cli::config::{
    AtlasCLIConfig, AuthType, SaveUserAccountSessionError, UserAccountSession,
    UserAccountSessionStore,
};
use mongodb_atlas_cli::secrets::{
    ProfileName, Secret, SecretKind, SecretStore, SecretStoreError, ServiceAccount,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

const EFFECTIVE_FIELDS: HeaderName = HeaderName::from_static("use-effective-instance-fields");

#[tokio::test]
async fn execute_sends_operation_headers_and_keeps_the_client_headers() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = client_for(format!("http://{}", listener.local_addr().unwrap()));

    let (response, sent) = tokio::join!(client.execute(GetCluster), answer_one(listener));

    response.unwrap();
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
        Version::date(2024, 8, 5)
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

/// Holds a service account with a cached access token.
struct StubStore;

impl SecretStore for StubStore {
    fn get(&self, _: &ProfileName, _: SecretKind) -> Result<Option<Secret>, SecretStoreError> {
        let mut account = ServiceAccount::new("id".to_string(), "secret".to_string());
        account.access_token = Some("access-token".to_string());
        Ok(Some(Secret::ServiceAccount(account)))
    }
    fn set(&mut self, _: &ProfileName, _: Secret) -> Result<(), SecretStoreError> {
        Ok(())
    }
    fn delete(&mut self, _: &ProfileName) -> Result<(), SecretStoreError> {
        Ok(())
    }
}

impl UserAccountSessionStore for StubStore {
    fn save(&mut self, _: &UserAccountSession) -> Result<(), SaveUserAccountSessionError> {
        Ok(())
    }
}

fn client_for(base_url: String) -> AtlasClient {
    let config = AtlasCLIConfig {
        auth_type: Some(AuthType::ServiceAccount),
        ops_manager_url: Some(base_url),
        ..Default::default()
    };
    AtlasClient::new(config, "default", Box::new(StubStore), Box::new(StubStore)).unwrap()
}

/// Answers one request with an empty 200 and returns the headers it had.
async fn answer_one(listener: TcpListener) -> HeaderMap {
    let (connection, _) = listener.accept().await.unwrap();
    let mut connection = BufReader::new(connection);
    let mut headers = HeaderMap::new();
    let mut line = String::new();
    connection.read_line(&mut line).await.unwrap();
    loop {
        line.clear();
        connection.read_line(&mut line).await.unwrap();
        let Some((name, value)) = line.trim_end().split_once(": ") else {
            break;
        };
        headers.append(
            name.parse::<HeaderName>().unwrap(),
            value.parse::<HeaderValue>().unwrap(),
        );
    }
    connection
        .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
        .await
        .unwrap();
    headers
}

fn all(headers: &HeaderMap, name: HeaderName) -> Vec<&str> {
    headers
        .get_all(name)
        .iter()
        .map(|value| value.to_str().unwrap())
        .collect()
}
