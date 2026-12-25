//! The operations the end-to-end tests of the native and the WASI client
//! send, so both test the same thing.

use mongodb_atlas_cli::atlas::{PathParameter, operation};
use serde::Deserialize;

#[derive(Debug)]
#[operation(method = GET, version = "2024-08-05")]
#[url("/api/atlas/v2/groups/{group_id}/clusters/{cluster_name}")]
#[response(Cluster)]
pub struct GetClusterRequest {}

#[derive(Debug)]
#[operation(method = POST, version = "2024-08-05")]
#[url("/api/atlas/v2/groups/{group_id}/clusters")]
#[response(Cluster)]
pub struct CreateClusterRequest {
    pub name: String,
}

#[derive(Debug, Deserialize, PartialEq)]
pub struct Cluster {
    pub name: String,
}

pub fn parameter(value: &str) -> PathParameter {
    PathParameter::new(value).unwrap()
}

/// Gets `cluster0` of `group0`.
pub fn get_cluster() -> GetClusterOperation {
    GetClusterOperation::builder()
        .url_parameters(
            GetClusterOperationUrlParams::builder()
                .group_id(parameter("group0"))
                .cluster_name(parameter("cluster0"))
                .build(),
        )
        .build()
}

/// Creates a cluster in `group0`.
pub fn create_cluster(name: &str) -> CreateClusterOperation {
    CreateClusterOperation::builder()
        .url_parameters(
            CreateClusterOperationUrlParams::builder()
                .group_id(parameter("group0"))
                .build(),
        )
        .body(CreateClusterRequest {
            name: name.to_string(),
        })
        .build()
}
