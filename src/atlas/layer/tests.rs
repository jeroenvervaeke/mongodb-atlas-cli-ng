use http::Method;
use http::header::{ACCEPT, CONTENT_TYPE};
use tower::ServiceExt;

use super::*;
use crate::atlas::{ResponseType, Version};
use crate::test_http::{MockHttpService, NeedsReady, NeverReady, broken_body_service, response};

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

    fn url(&self) -> String {
        "/api/atlas/v2/groups/g1?pretty=true".to_string()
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
    let base_url = BaseUrl::new("https://example.com").unwrap();
    http_request(&base_url, op).unwrap()
}

#[test]
fn request_goes_to_the_operation_path_under_the_base_url() {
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
fn request_has_a_content_type_only_with_a_body(
    #[case] body: &'static str,
    #[case] expected: Option<&str>,
) {
    let request = request(&TestOperation {
        response_type: ResponseType::Json,
        body,
    });

    let content_type = request
        .headers()
        .get(CONTENT_TYPE)
        .map(|value| value.to_str().unwrap());
    assert_eq!(content_type, expected);
}

/// A GET of `url` that answers with a number.
struct NumberAt(&'static str);

impl Operation for NumberAt {
    type Response = u32;

    fn method(&self) -> Method {
        Method::GET
    }

    fn url(&self) -> String {
        self.0.to_string()
    }

    fn version(&self) -> Version {
        Version::Preview
    }

    fn parse_response(bytes: Bytes) -> Result<u32, serde_json::Error> {
        serde_json::from_slice(&bytes)
    }
}

#[test]
fn request_fails_when_the_path_of_the_operation_has_no_leading_slash() {
    let base_url = BaseUrl::new("https://example.com").unwrap();
    let error = http_request(&base_url, &NumberAt(".evil.example/x")).unwrap_err();

    assert!(matches!(error, OperationError::InvalidUrl(_)));
}

#[test]
fn request_fails_when_the_url_of_the_operation_is_not_a_uri() {
    let base_url = BaseUrl::new("https://example.com").unwrap();
    let error = http_request(&base_url, &NumberAt("/a b")).unwrap_err();

    assert!(matches!(error, OperationError::BuildRequest(_)));
}

#[test]
fn request_fails_when_the_body_cannot_be_serialized() {
    struct Unserializable;

    impl Operation for Unserializable {
        type Response = ();

        fn method(&self) -> Method {
            Method::POST
        }

        fn url(&self) -> String {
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

    let base_url = BaseUrl::new("https://example.com").unwrap();
    let error = http_request(&base_url, &Unserializable).unwrap_err();

    assert!(matches!(error, OperationError::SerializeBody(_)));
}

#[test]
fn error_status_with_an_atlas_body_is_an_atlas_error() {
    let error = status_error(StatusCode::NOT_FOUND, br#"{"errorCode":"X","detail":"d"}"#);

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
    let error = status_error(StatusCode::BAD_GATEWAY, proxy_body.as_bytes());

    let OperationError::UnexpectedStatus { status, body } = error else {
        panic!("expected an unexpected status, got {error:?}");
    };
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(body, proxy_body);
}

async fn execute(server: &MockHttpService) -> Result<String, OperationError> {
    OperationLayer::new(BaseUrl::new("https://example.com").unwrap())
        .layer(server.clone())
        .oneshot(TestOperation::json())
        .await
}

#[tokio::test]
async fn success_is_the_parsed_response_of_one_request() {
    let server = MockHttpService::new(vec![response(StatusCode::OK, "hello")]);

    let parsed = execute(&server).await.unwrap();

    assert_eq!(parsed, "hello");
    let requests = server.take_captured_requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].uri,
        "https://example.com/api/atlas/v2/groups/g1?pretty=true"
    );
}

#[tokio::test]
async fn error_status_is_not_parsed_as_a_response() {
    let server = MockHttpService::new(vec![response(StatusCode::BAD_GATEWAY, "oops")]);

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
    assert_eq!(source.to_string(), "connection refused");
}

#[tokio::test]
async fn a_body_that_cannot_be_read_is_a_body_error() {
    let error = OperationLayer::new(BaseUrl::new("https://example.com").unwrap())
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
    let server = NeedsReady::new(MockHttpService::new(vec![response(
        StatusCode::OK,
        "hello",
    )]));

    let result = OperationLayer::new(BaseUrl::new("https://example.com").unwrap())
        .layer(server)
        .oneshot(TestOperation::json())
        .await;

    assert_eq!(result.unwrap(), "hello");
}

#[tokio::test]
async fn a_response_that_cannot_be_parsed_is_a_deserialize_error() {
    let server = MockHttpService::new(vec![response(StatusCode::OK, "hello")]);

    let error = OperationLayer::new(BaseUrl::new("https://example.com").unwrap())
        .layer(server)
        .oneshot(NumberAt("/x"))
        .await
        .unwrap_err();

    assert!(matches!(error, OperationError::Deserialize(_)));
}

#[tokio::test]
async fn an_inner_service_that_is_not_ready_is_a_service_error() {
    let error = OperationLayer::new(BaseUrl::new("https://example.com").unwrap())
        .layer(NeverReady)
        .oneshot(TestOperation::json())
        .await
        .unwrap_err();

    let OperationError::Service(source) = error else {
        panic!("expected a service error, got {error:?}");
    };
    assert_eq!(source.to_string(), "not ready");
}
