//! Integration tests for the `#[operation]` macro: generated code compiles and behaves correctly.

use http::{HeaderMap, HeaderName, HeaderValue, Method};
use serde::Deserialize;

use mongodb_atlas_cli::atlas::{Operation, operation};

#[derive(Debug)]
#[operation(
    method = GET,
    version = "2024-08-05",
    url = "/api/atlas/v2/groups/{group_id}/clusters",
    response(paginated, type = ClusterSummary),
)]
struct ListGroupClusterRequest {}

#[allow(dead_code)]
#[derive(Deserialize)]
pub struct ClusterSummary {
    name: String,
}

#[test]
fn generated_operation_has_correct_method() {
    let op = ListGroupClusterOperation {
        url_parameters: ListGroupClusterOperationUrlParams {
            group_id: "my-group".to_string(),
        },
        pagination: Default::default(),
    };
    assert_eq!(op.method(), Method::GET);
}

#[test]
fn generated_operation_builds_url_with_params() {
    let op = ListGroupClusterOperation {
        url_parameters: ListGroupClusterOperationUrlParams {
            group_id: "abc123".to_string(),
        },
        pagination: Default::default(),
    };
    let url = op.url();
    assert!(url.contains("/groups/abc123/clusters"), "url = {}", url);
}

#[test]
fn generated_operation_version() {
    let op = ListGroupClusterOperation {
        url_parameters: ListGroupClusterOperationUrlParams {
            group_id: "x".to_string(),
        },
        pagination: Default::default(),
    };
    let v = op.version();
    let s = v.to_string();
    assert!(s.contains("2024-08-05"), "version = {}", s);
}

#[operation(
    method = GET,
    version = "2024-08-05",
    url = "/api/atlas/v2/clusters",
    response(paginated, type = ClusterSummary),
)]
#[derive(Debug)]
struct ListClusterRequest {
    #[header(name = "Use-Effective-Instance-Fields")]
    use_effective_instance_fields: Option<bool>,
    #[header(name = "Use-Effective-Fields-Replication-Specs")]
    use_effective_fields_replication_specs: Option<bool>,
}

#[test]
fn generated_operation_returns_the_header_parameters_that_are_set() {
    let op = ListClusterOperation::builder()
        .header_parameters(
            ListClusterOperationHeaderParams::builder()
                .use_effective_instance_fields(true)
                .use_effective_fields_replication_specs(false)
                .build(),
        )
        .build();

    let expected = HeaderMap::from_iter([
        (
            HeaderName::from_static("use-effective-instance-fields"),
            HeaderValue::from_static("true"),
        ),
        (
            HeaderName::from_static("use-effective-fields-replication-specs"),
            HeaderValue::from_static("false"),
        ),
    ]);
    assert_eq!(op.headers(), expected);
}

#[test]
fn generated_operation_has_no_headers_when_none_are_set() {
    let op = ListClusterOperation::builder().build();
    assert_eq!(op.headers(), HeaderMap::new());
}

#[operation(
    method = POST,
    version = "2024-08-05",
    url = "/api/atlas/v2/clusters",
    response(type = ClusterSummary),
)]
#[derive(Debug)]
struct CreateClusterRequest {
    name: String,
    #[header(name = "Use-Effective-Instance-Fields")]
    use_effective_instance_fields: Option<bool>,
}

#[test]
fn header_parameters_are_not_part_of_the_request_body() {
    let op = CreateClusterOperation::builder()
        .header_parameters(
            CreateClusterOperationHeaderParams::builder()
                .use_effective_instance_fields(true)
                .build(),
        )
        .body(CreateClusterRequest {
            name: "cluster0".to_string(),
        })
        .build();

    assert_eq!(op.request_body(), r#"{"name":"cluster0"}"#);
    assert_eq!(op.headers()["use-effective-instance-fields"], "true");
}
