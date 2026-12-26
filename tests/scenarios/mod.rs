//! The end-to-end tests the native and the WASI client share, so both check
//! the same thing. Each target brings its client and its stub server.
//!
//! `answer` starts the stub: it answers one request per answer and returns
//! the requests it received.

use std::sync::mpsc::Receiver;

use http::header::{AUTHORIZATION, CONTENT_LENGTH, USER_AGENT};
use http::{Method, Request, StatusCode};
use mongodb_atlas_cli::atlas::OperationError;
use mongodb_atlas_cli::atlas::client::{AtlasClient, TransportError};
use mongodb_atlas_cli::client::AuthError;
use mongodb_atlas_cli::secrets::Secret;

use crate::http_stub::{Answer, GZIPPED_CLUSTER};
use crate::operations::{Cluster, create_cluster, get_cluster};

/// The requests a stub received, in order.
pub type Requests = Receiver<Request<String>>;

pub const USER_AGENT_OF_THE_CLIENT: &str =
    concat!("mongodb-atlas-cli-ng/", env!("CARGO_PKG_VERSION"));

fn cluster0() -> Cluster {
    Cluster {
        name: "cluster0".to_string(),
    }
}

pub async fn get_returns_the_parsed_response(
    client: &AtlasClient,
    answer: impl FnOnce(Vec<Answer>) -> Requests,
) {
    let requests = answer(vec![Answer::json(StatusCode::OK, r#"{"name":"cluster0"}"#)]);

    let cluster = client.execute(get_cluster()).await;

    assert_eq!(cluster.unwrap(), cluster0());
    let request = requests.try_recv().unwrap();
    assert_eq!(request.method(), Method::GET);
    assert_eq!(
        request.uri(),
        "/api/atlas/v2/groups/group0/clusters/cluster0"
    );
    assert_eq!(request.headers()[AUTHORIZATION], "Bearer access-token");
}

pub async fn post_sends_the_request_body(
    client: &AtlasClient,
    answer: impl FnOnce(Vec<Answer>) -> Requests,
) {
    let requests = answer(vec![Answer::json(
        StatusCode::CREATED,
        r#"{"name":"clüster0"}"#,
    )]);

    client.execute(create_cluster("clüster0")).await.unwrap();

    let request = requests.try_recv().unwrap();
    // 19 characters: the ü takes two bytes.
    assert_eq!(request.headers()[CONTENT_LENGTH], "20");
    assert_eq!(request.body(), r#"{"name":"clüster0"}"#);
}

pub async fn gzip_response_is_decompressed(
    client: &AtlasClient,
    answer: impl FnOnce(Vec<Answer>) -> Requests,
) {
    let _requests = answer(vec![Answer {
        content_encoding: "gzip",
        body: GZIPPED_CLUSTER,
        ..Answer::json(StatusCode::OK, "")
    }]);

    let cluster = client.execute(get_cluster()).await;

    assert_eq!(cluster.unwrap(), cluster0());
}

pub async fn atlas_error_response_is_an_atlas_error(
    client: &AtlasClient,
    answer: impl FnOnce(Vec<Answer>) -> Requests,
) {
    let _requests = answer(vec![Answer::json(
        StatusCode::NOT_FOUND,
        r#"{"error":404,"errorCode":"CLUSTER_NOT_FOUND","detail":"no such cluster"}"#,
    )]);

    let cluster = client.execute(get_cluster()).await;

    match cluster {
        Err(OperationError::Atlas { status, error }) => {
            assert_eq!(status, StatusCode::NOT_FOUND);
            assert_eq!(error.error_code, "CLUSTER_NOT_FOUND");
        }
        other => panic!("expected an Atlas error, got {other:?}"),
    }
}

/// `client` is for a service account without a token. `stored` reads the
/// token its profile holds afterwards: each target has its own config
/// file.
pub async fn service_account_without_a_token_acquires_one(
    client: &AtlasClient,
    answer: impl FnOnce(Vec<Answer>) -> Requests,
    stored: impl FnOnce() -> Option<Secret>,
) {
    let requests = answer(vec![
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
    assert_eq!(
        token_request.headers()[USER_AGENT],
        USER_AGENT_OF_THE_CLIENT
    );
    let api_request = requests.try_recv().unwrap();
    assert_eq!(api_request.headers()[AUTHORIZATION], "Bearer new-token");
    match stored() {
        Some(Secret::ServiceAccountToken(token)) => {
            assert_eq!(token.token.expose(), "new-token");
            assert_eq!(token.issued_to.as_str(), "client-id");
            assert!(token.expires_at.is_some());
        }
        other => panic!("expected a service account token, got {other:?}"),
    }
}

/// `client` talks to an address that refuses connections.
pub async fn unreachable_server_is_a_service_error(client: &AtlasClient) {
    let cluster = client.execute(get_cluster()).await;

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

/// `client` is for API keys with the public key `public`.
pub async fn api_keys_answer_the_digest_challenge(
    client: &AtlasClient,
    answer: impl FnOnce(Vec<Answer>) -> Requests,
) {
    let requests = answer(vec![
        Answer {
            www_authenticate: Some(r#"Digest realm="r", qop="auth", algorithm=MD5, nonce="n""#),
            ..Answer::json(StatusCode::UNAUTHORIZED, "{}")
        },
        Answer::json(StatusCode::OK, r#"{"name":"cluster0"}"#),
    ]);

    let cluster = client.execute(get_cluster()).await;

    assert_eq!(cluster.unwrap(), cluster0());
    let probe = requests.try_recv().unwrap();
    assert!(!probe.headers().contains_key(AUTHORIZATION));
    let retry = requests.try_recv().unwrap();
    assert_eq!(retry.uri(), probe.uri());
    let authorization = retry.headers()[AUTHORIZATION].to_str().unwrap();
    let answer = digest_auth::AuthorizationHeader::parse(authorization).unwrap();
    assert_eq!(answer.username, "public");
}
