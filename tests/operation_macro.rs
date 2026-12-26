//! Integration tests for the `#[operation]` macro: the generated code compiles
//! and behaves as an [`Operation`].

use std::num::NonZeroU32;

use bytes::Bytes;
use http::Method;
use serde::Deserialize;

use mongodb_atlas_cli::atlas::paginated::PaginationRequest;
use mongodb_atlas_cli::atlas::{Operation, PathParameter, ResponseType, Version, operation};

#[derive(Debug, Deserialize, PartialEq)]
pub struct Cluster {
    name: String,
}

// The macro only sees, and forwards, the derives that are below it.
#[operation(method = GET, version = "2024-08-05")]
#[derive(Debug, Clone)]
#[url("/api/atlas/v2/groups/{group_id}/clusters")]
#[derive(PartialEq, Eq)]
#[response(paginated, Cluster)]
struct ListClustersRequest {}

#[derive(Debug)]
#[operation(method = POST, version = "2024-10-23")]
#[url("/api/atlas/v2/groups/{group_id}/clusters")]
#[response(Cluster)]
struct CreateClusterRequest {
    name: String,
}

// Atlas bodies are camelCase: the request keeps its own serde attributes.
#[operation(method = PATCH, version = "2024-10-23")]
#[derive(Debug)]
#[serde(rename_all = "camelCase")]
#[url("/api/atlas/v2/groups/{group_id}/clusters/{cluster_name}")]
#[response(Cluster)]
struct UpdateClusterRequest {
    cluster_type: String,
}

#[derive(Debug)]
#[operation(method = GET, version = "2025-01-01.upcoming")]
#[url("/api/atlas/v2/groups/{group_id}/clusters/{host_name}/logs/{log_name}.gz")]
#[response(gzip)]
struct DownloadLogRequest {}

#[derive(Debug)]
#[operation(method = DELETE, version = "preview")]
#[url("/api/atlas/v2/groups/{group_id}/clusters/{cluster_name}")]
#[response(empty)]
struct DeleteClusterRequest {}

fn parameter(value: &str) -> PathParameter {
    PathParameter::new(value).unwrap()
}

fn list_clusters(group_id: &str, pagination: PaginationRequest) -> ListClustersOperation {
    ListClustersOperation::builder()
        .url_parameters(
            ListClustersOperationUrlParams::builder()
                .group_id(parameter(group_id))
                .build(),
        )
        .pagination(pagination)
        .build()
}

fn create_cluster(name: &str) -> CreateClusterOperation {
    CreateClusterOperation {
        url_parameters: CreateClusterOperationUrlParams {
            group_id: parameter("abc123"),
        },
        body: CreateClusterRequest {
            name: name.to_string(),
        },
    }
}

fn download_log() -> DownloadLogOperation {
    DownloadLogOperation {
        url_parameters: DownloadLogOperationUrlParams {
            group_id: parameter("abc123"),
            host_name: parameter("host-0"),
            log_name: parameter("mongodb"),
        },
    }
}

fn delete_cluster(cluster_name: &str) -> DeleteClusterOperation {
    DeleteClusterOperation {
        url_parameters: DeleteClusterOperationUrlParams {
            group_id: parameter("abc123"),
            cluster_name: parameter(cluster_name),
        },
    }
}

#[test]
fn method_is_the_method_of_the_attribute() {
    assert_eq!(create_cluster("c0").method(), Method::POST);
}

#[test]
fn path_fills_in_the_url_parameters() {
    assert_eq!(
        download_log().path(),
        "/api/atlas/v2/groups/abc123/clusters/host-0/logs/mongodb.gz"
    );
}

#[test]
fn path_percent_encodes_the_url_parameters() {
    assert_eq!(
        delete_cluster("a/b c").path(),
        "/api/atlas/v2/groups/abc123/clusters/a%2Fb%20c"
    );
}

#[test]
fn query_of_a_paginated_operation_is_the_pagination() {
    let pagination = PaginationRequest {
        page_num: NonZeroU32::new(2),
        ..Default::default()
    };

    assert_eq!(
        list_clusters("abc123", pagination).query(),
        [("pageNum", "2".to_string())]
    );
}

#[test]
fn an_operation_that_is_not_paginated_has_no_query() {
    assert!(download_log().query().is_empty());
}

#[test]
fn version_is_the_version_of_the_attribute() {
    assert_eq!(
        Some(create_cluster("c0").version()),
        Version::date(2024, 10, 23).ok()
    );
    assert_eq!(
        Some(download_log().version()),
        Version::upcoming(2025, 1, 1).ok()
    );
    assert_eq!(delete_cluster("c0").version(), Version::Preview);
}

#[test]
fn request_body_is_the_request_struct_as_json() {
    assert_eq!(
        create_cluster("c0").request_body().unwrap(),
        Bytes::from_static(br#"{"name":"c0"}"#)
    );
}

#[test]
fn request_body_follows_the_serde_attributes_of_the_request() {
    let update = UpdateClusterOperation {
        url_parameters: UpdateClusterOperationUrlParams {
            group_id: parameter("abc123"),
            cluster_name: parameter("c0"),
        },
        body: UpdateClusterRequest {
            cluster_type: "REPLICASET".to_string(),
        },
    };

    assert_eq!(
        update.request_body().unwrap(),
        Bytes::from_static(br#"{"clusterType":"REPLICASET"}"#)
    );
}

#[test]
fn request_body_is_empty_without_a_body() {
    assert_eq!(delete_cluster("c0").request_body().unwrap(), Bytes::new());
}

#[test]
fn json_response_is_deserialized() {
    let response =
        CreateClusterOperation::parse_response(Bytes::from_static(br#"{"name":"c0"}"#)).unwrap();

    assert_eq!(
        response,
        Cluster {
            name: "c0".to_string()
        }
    );
}

#[test]
fn json_response_of_another_shape_is_an_error() {
    let error = CreateClusterOperation::parse_response(Bytes::from_static(b"{}")).unwrap_err();

    assert!(error.is_data());
}

#[test]
fn paginated_response_is_a_page_of_the_response_type() {
    let page = ListClustersOperation::parse_response(Bytes::from_static(
        br#"{"results":[{"name":"a"}],"totalCount":1}"#,
    ))
    .unwrap();

    assert_eq!(
        page.results,
        [Cluster {
            name: "a".to_string()
        }]
    );
    assert_eq!(page.total_count, Some(1));
}

#[test]
fn gzip_response_asks_for_gzip_and_returns_the_bytes_as_they_are() {
    let bytes = Bytes::from_static(&[0x1f, 0x8b, 0x08]);

    assert_eq!(download_log().response_type(), ResponseType::Gzip);
    assert_eq!(
        DownloadLogOperation::parse_response(bytes.clone()).unwrap(),
        bytes
    );
}

#[test]
fn empty_response_does_not_read_the_body() {
    assert!(DeleteClusterOperation::parse_response(Bytes::new()).is_ok());
    assert!(DeleteClusterOperation::parse_response(Bytes::from_static(b"{}")).is_ok());
}

#[test]
fn derives_of_the_request_are_forwarded_to_the_operation() {
    let operation = list_clusters("abc123", PaginationRequest::default());

    assert_eq!(operation.clone(), operation);
}
