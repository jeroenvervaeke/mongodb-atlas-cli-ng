//! The errors of an [`Operation`](super::Operation).

use std::fmt;

use http::StatusCode;
use serde::Deserialize;
use tower::BoxError;

use crate::base_url::InvalidEndpointPath;

/// Error body returned by the Atlas Admin API on non-2xx responses.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AtlasApiError {
    /// What went wrong, in a sentence for a person.
    pub detail: Option<String>,
    /// The HTTP status code, repeated in the body.
    pub error: Option<u16>,
    /// Atlas always sends it, which tells its errors apart from the JSON of a
    /// proxy in between.
    pub error_code: String,
    /// The reason phrase of the HTTP status, like `Not Found`.
    pub reason: Option<String>,
}

impl fmt::Display for AtlasApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] ", self.error_code)?;
        if let Some(detail) = &self.detail {
            write!(f, "{detail}")?;
        } else if let Some(reason) = &self.reason {
            write!(f, "{reason}")?;
        }
        Ok(())
    }
}

/// Why [`AtlasClient::execute`](super::client::AtlasClient::execute) failed.
///
/// `E` is the error of the service the operation is sent through. For an
/// [`AtlasClient`](super::client::AtlasClient) that is the
/// [`AuthError`](crate::client::AuthError) of the authentication layer, so a
/// rejected login can be told from a broken connection by matching on it.
#[derive(thiserror::Error, Debug)]
pub enum OperationError<E> {
    #[error("atlas API error (HTTP {status}): {error}")]
    Atlas {
        status: StatusCode,
        error: AtlasApiError,
    },

    #[error("non-success response (HTTP {status}) with unparseable body: {body}")]
    UnexpectedStatus { status: StatusCode, body: String },

    #[error("service error: {0}")]
    Service(E),

    #[error("failed to collect response body: {0}")]
    Body(BoxError),

    #[error("response deserialization failed: {0}")]
    Deserialize(serde_json::Error),

    #[error("request body serialization failed: {0}")]
    SerializeBody(serde_json::Error),

    #[error("invalid path of the operation: {0}")]
    InvalidPath(InvalidEndpointPath),

    #[error("failed to build HTTP request: {0}")]
    BuildRequest(http::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atlas_api_error_reads_the_camel_case_body_of_the_api() {
        let error: AtlasApiError = serde_json::from_str(
            r#"{"detail":"No cluster named c0.","error":404,"errorCode":"CLUSTER_NOT_FOUND","reason":"Not Found"}"#,
        )
        .unwrap();

        assert_eq!(error.detail.as_deref(), Some("No cluster named c0."));
        assert_eq!(error.error, Some(404));
        assert_eq!(error.error_code, "CLUSTER_NOT_FOUND");
        assert_eq!(error.reason.as_deref(), Some("Not Found"));
    }

    #[rstest::rstest]
    #[case(Some("d"), Some("r"), "[X] d")]
    #[case(None, Some("r"), "[X] r")]
    #[case(None, None, "[X] ")]
    fn atlas_api_error_displays_the_code_and_the_detail_or_else_the_reason(
        #[case] detail: Option<&str>,
        #[case] reason: Option<&str>,
        #[case] expected: &str,
    ) {
        let error = AtlasApiError {
            detail: detail.map(String::from),
            error: None,
            error_code: "X".to_string(),
            reason: reason.map(String::from),
        };

        assert_eq!(error.to_string(), expected);
    }
}
