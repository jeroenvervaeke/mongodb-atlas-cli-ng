use http::Method;
use http::header::{ACCEPT, CONTENT_TYPE};
use http_body_util::BodyExt;
use tower::ServiceExt;
use tower::limit::ConcurrencyLimit;

use super::*;
use crate::atlas::{ResponseType, Version};
use crate::test_http::{
    MockHttpService, NeverReady, TransportError, broken_body_service, response,
};

fn base_url() -> BaseUrl {
    BaseUrl::new("https://example.com").unwrap()
}

fn layer() -> OperationLayer {
    OperationLayer::new(base_url())
}

struct TestOperation {
    response_type: ResponseType,
    body: &'static str,
}

impl TestOperation {
    fn json() -> Self {
        Self {
            response_type: ResponseType::Json,
            body: "",
        }
    }
}

impl Operation for TestOperation {
    type Response = String;

    fn method(&self) -> Method {
        Method::PATCH
    }

    fn path(&self) -> String {
        "/api/atlas/v2/groups/g1".to_string()
    }

    fn query(&self) -> Vec<(&'static str, String)> {
        vec![("pretty", "true".to_string())]
    }

    fn version(&self) -> Version {
        Version::Preview
    }

    fn response_type(&self) -> ResponseType {
        self.response_type
    }

    fn request_body(&self) -> Result<Bytes, serde_json::Error> {
        Ok(Bytes::from_static(self.body.as_bytes()))
    }

    fn parse_response(bytes: Bytes) -> Result<String, serde_json::Error> {
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }
}

fn request(op: &TestOperation) -> Request<Full<Bytes>> {
    http_request(&base_url(), op).unwrap()
}

#[test]
fn request_goes_to_the_path_and_query_of_the_operation_under_the_base_url() {
    let request = request(&TestOperation::json());

    assert_eq!(request.method(), Method::PATCH);
    assert_eq!(
        request.uri(),
        "https://example.com/api/atlas/v2/groups/g1?pretty=true"
    );
}

#[rstest::rstest]
#[case(ResponseType::Json, "application/vnd.atlas.preview+json")]
#[case(ResponseType::Gzip, "application/vnd.atlas.preview+gzip")]
fn request_accepts_the_version_in_the_format_of_the_operation(
    #[case] response_type: ResponseType,
    #[case] expected: &str,
) {
    let request = request(&TestOperation {
        response_type,
        body: "",
    });

    assert_eq!(request.headers()[ACCEPT], expected);
}

#[rstest::rstest]
#[case("", None)]
#[case("{}", Some("application/vnd.atlas.preview+json"))]
fn request_has_a_json_content_type_only_with_a_body(
    #[case] body: &'static str,
    #[case] expected: Option<&str>,
    #[values(ResponseType::Json, ResponseType::Gzip)] response_type: ResponseType,
) {
    let request = request(&TestOperation {
        response_type,
        body,
    });

    let content_type = request
        .headers()
        .get(CONTENT_TYPE)
        .map(|value| value.to_str().unwrap());
    assert_eq!(content_type, expected);
}

#[tokio::test]
async fn request_carries_the_body_of_the_operation() {
    let request = request(&TestOperation {
        response_type: ResponseType::Json,
        body: "{}",
    });

    let body = request.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body, "{}");
}

/// A GET of a path, with a `filter` in its query, that answers with a number.
struct NumberAt {
    path: String,
    filter: Option<&'static str>,
}

impl NumberAt {
    fn path(path: &str) -> Self {
        Self {
            path: path.to_string(),
            filter: None,
        }
    }
}

impl Operation for NumberAt {
    type Response = u32;

    fn method(&self) -> Method {
        Method::GET
    }

    fn path(&self) -> String {
        self.path.clone()
    }

    fn query(&self) -> Vec<(&'static str, String)> {
        self.filter
            .map(|filter| ("filter", filter.to_string()))
            .into_iter()
            .collect()
    }

    fn version(&self) -> Version {
        Version::Preview
    }

    fn parse_response(bytes: Bytes) -> Result<u32, serde_json::Error> {
        serde_json::from_slice(&bytes)
    }
}

#[test]
fn request_without_a_query_has_no_question_mark() {
    let request = http_request(&base_url(), &NumberAt::path("/x")).unwrap();

    assert_eq!(request.uri(), "https://example.com/x");
}

#[test]
fn a_query_value_cannot_add_a_parameter() {
    let operation = NumberAt {
        path: "/x".to_string(),
        filter: Some("a&b=c d"),
    };

    let request = http_request(&base_url(), &operation).unwrap();

    assert_eq!(request.uri(), "https://example.com/x?filter=a%26b%3Dc+d");
}

/// A hand-written operation cannot reach another host, and a `?` or `#` in
/// its path starts no query or fragment.
#[rstest::rstest]
#[case(".evil.example/x", "https://example.com/.evil.example/x")]
#[case("/groups#top", "https://example.com/groups%23top")]
#[case("/groups?a=b", "https://example.com/groups%3Fa=b")]
fn the_path_of_an_operation_is_only_a_path(#[case] path: &str, #[case] expected: &str) {
    let request = http_request(&base_url(), &NumberAt::path(path)).unwrap();

    assert_eq!(request.uri(), expected);
}

#[rstest::rstest]
#[case("/groups/../../x")]
#[case("/groups/%2e%2e/x")]
#[case("/groups\\..\\x")]
fn request_fails_when_the_path_of_the_operation_has_a_dot_segment(#[case] path: &str) {
    let error = http_request(&base_url(), &NumberAt::path(path)).unwrap_err();

    assert!(matches!(error, HttpRequestError::InvalidPath(_)));
}

#[test]
fn request_fails_when_the_url_of_the_operation_is_too_long_for_a_uri() {
    let path = format!("/{}", "a".repeat(usize::from(u16::MAX)));

    let error = http_request(&base_url(), &NumberAt::path(&path)).unwrap_err();

    assert!(matches!(error, HttpRequestError::BuildRequest(_)));
}

#[tokio::test]
async fn nothing_is_sent_when_the_body_cannot_be_serialized() {
    struct Unserializable;

    impl Operation for Unserializable {
        type Response = ();

        fn method(&self) -> Method {
            Method::POST
        }

        fn path(&self) -> String {
            "/".to_string()
        }

        fn version(&self) -> Version {
            Version::Preview
        }

        fn request_body(&self) -> Result<Bytes, serde_json::Error> {
            let invalid_json = serde_json::from_str::<()>("x").unwrap_err();
            Err(invalid_json)
        }

        fn parse_response(_: Bytes) -> Result<(), serde_json::Error> {
            Ok(())
        }
    }

    // Panics when it gets a request, as it has no answer.
    let service = layer().layer(MockHttpService::new(vec![]));

    let error = service.oneshot(Unserializable).await.unwrap_err();

    assert!(matches!(error, OperationError::SerializeBody(_)));
}

#[test]
fn error_status_with_an_atlas_body_is_an_atlas_error() {
    let error =
        status_error::<TransportError>(StatusCode::NOT_FOUND, br#"{"errorCode":"X","detail":"d"}"#);

    let OperationError::Atlas { status, error } = error else {
        panic!("expected an Atlas error, got {error:?}");
    };
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(error.to_string(), "[X] d");
}

#[rstest::rstest]
#[case::text("oops")]
#[case::json_of_a_proxy(r#"{"message":"upstream unavailable"}"#)]
fn error_status_with_another_body_is_an_unexpected_status(#[case] proxy_body: &str) {
    let error = status_error::<TransportError>(StatusCode::BAD_GATEWAY, proxy_body.as_bytes());

    let OperationError::UnexpectedStatus { status, body } = error else {
        panic!("expected an unexpected status, got {error:?}");
    };
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(body, proxy_body);
}

async fn execute(server: &MockHttpService) -> Result<String, OperationError<TransportError>> {
    layer()
        .layer(server.clone())
        .oneshot(TestOperation::json())
        .await
}

#[rstest::rstest]
#[case::ok(StatusCode::OK)]
#[case::created(StatusCode::CREATED)]
#[tokio::test]
async fn success_is_the_parsed_response_of_one_request(#[case] status: StatusCode) {
    let server = MockHttpService::new(vec![response(status, "hello")]);

    let parsed = execute(&server).await.unwrap();

    assert_eq!(parsed, "hello");
    let requests = server.take_captured_requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].uri,
        "https://example.com/api/atlas/v2/groups/g1?pretty=true"
    );
}

#[rstest::rstest]
#[case::redirect(StatusCode::FOUND)]
#[case::server_error(StatusCode::BAD_GATEWAY)]
#[tokio::test]
async fn a_status_that_is_no_success_is_not_parsed_as_a_response(#[case] status: StatusCode) {
    let server = MockHttpService::new(vec![response(status, "oops")]);

    let error = execute(&server).await.unwrap_err();

    assert!(matches!(error, OperationError::UnexpectedStatus { .. }));
}

#[tokio::test]
async fn error_of_the_inner_service_is_a_service_error() {
    let server = MockHttpService::with_results(vec![Err("connection refused")]);

    let error = execute(&server).await.unwrap_err();

    let OperationError::Service(source) = error else {
        panic!("expected a service error, got {error:?}");
    };
    assert_eq!(source, "connection refused");
}

#[tokio::test]
async fn a_body_that_cannot_be_read_is_a_body_error() {
    let error = layer()
        .layer(broken_body_service())
        .oneshot(TestOperation::json())
        .await
        .unwrap_err();

    let OperationError::Body(source) = error else {
        panic!("expected a body error, got {error:?}");
    };
    assert_eq!(source.to_string(), "connection reset");
}

#[tokio::test]
async fn the_service_that_was_polled_ready_is_the_one_that_is_called() {
    // Panics when it is called without `poll_ready`, and a clone is not ready.
    let server = ConcurrencyLimit::new(
        MockHttpService::new(vec![response(StatusCode::OK, "hello")]),
        1,
    );

    let result = layer().layer(server).oneshot(TestOperation::json()).await;

    assert_eq!(result.unwrap(), "hello");
}

#[tokio::test]
async fn a_response_that_cannot_be_parsed_is_a_deserialize_error() {
    let server = MockHttpService::new(vec![response(StatusCode::OK, "hello")]);

    let error = layer()
        .layer(server)
        .oneshot(NumberAt::path("/x"))
        .await
        .unwrap_err();

    assert!(matches!(error, OperationError::Deserialize(_)));
}

#[tokio::test]
async fn an_inner_service_that_is_not_ready_is_a_service_error() {
    let error = layer()
        .layer(NeverReady)
        .oneshot(TestOperation::json())
        .await
        .unwrap_err();

    let OperationError::Service(source) = error else {
        panic!("expected a service error, got {error:?}");
    };
    assert_eq!(source, "not ready");
}
