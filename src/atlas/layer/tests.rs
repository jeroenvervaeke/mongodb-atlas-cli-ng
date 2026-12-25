use std::future::{Ready, ready};
use std::sync::{Arc, Mutex};

use http::Method;
use http::header::{ACCEPT, CONTENT_TYPE};
use tower::ServiceExt;

use super::*;
use crate::atlas::{ResponseType, Version};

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

    fn request_body(&self) -> Result<Bytes, OperationError> {
        Ok(Bytes::from_static(self.body.as_bytes()))
    }

    fn parse_response(bytes: Bytes) -> Result<String, OperationError> {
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

        fn request_body(&self) -> Result<Bytes, OperationError> {
            let invalid_json = serde_json::from_str::<()>("x").unwrap_err();
            Err(OperationError::SerializeBody(invalid_json))
        }

        fn parse_response(_: Bytes) -> Result<(), OperationError> {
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

/// Answers every request with a fixed result and records what it was sent.
#[derive(Clone)]
struct StubService {
    result: Result<(StatusCode, &'static str), &'static str>,
    requests: Arc<Mutex<Vec<Request<Full<Bytes>>>>>,
}

impl StubService {
    fn new(result: Result<(StatusCode, &'static str), &'static str>) -> Self {
        Self {
            result,
            requests: Arc::default(),
        }
    }
}

impl Service<Request<Full<Bytes>>> for StubService {
    type Response = Response<Full<Bytes>>;
    type Error = &'static str;
    type Future = Ready<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: Request<Full<Bytes>>) -> Self::Future {
        self.requests.lock().unwrap().push(request);
        ready(self.result.map(|(status, body)| {
            let mut response = Response::new(Full::new(Bytes::from_static(body.as_bytes())));
            *response.status_mut() = status;
            response
        }))
    }
}

async fn execute(stub: &StubService) -> Result<String, OperationError> {
    OperationLayer::new(BaseUrl::new("https://example.com").unwrap())
        .layer(stub.clone())
        .oneshot(TestOperation::json())
        .await
}

#[tokio::test]
async fn success_is_the_parsed_response_of_one_request() {
    let stub = StubService::new(Ok((StatusCode::OK, "hello")));

    let response = execute(&stub).await.unwrap();

    assert_eq!(response, "hello");
    let requests = stub.requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].uri(),
        "https://example.com/api/atlas/v2/groups/g1?pretty=true"
    );
}

#[tokio::test]
async fn error_status_is_not_parsed_as_a_response() {
    let stub = StubService::new(Ok((StatusCode::BAD_GATEWAY, "oops")));

    let error = execute(&stub).await.unwrap_err();

    assert!(matches!(error, OperationError::UnexpectedStatus { .. }));
}

#[tokio::test]
async fn error_of_the_inner_service_is_a_service_error() {
    let stub = StubService::new(Err("connection refused"));

    let error = execute(&stub).await.unwrap_err();

    let OperationError::Service(source) = error else {
        panic!("expected a service error, got {error:?}");
    };
    assert_eq!(source.to_string(), "connection refused");
}
