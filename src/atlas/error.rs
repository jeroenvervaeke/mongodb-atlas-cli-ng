//! The errors of an [`Operation`](super::Operation).

use std::fmt;

use http::StatusCode;
use serde::Deserialize;

/// Error body returned by the Atlas Admin API on non-2xx responses.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AtlasApiError {
    pub detail: Option<String>,
    pub error: Option<u16>,
    pub error_code: Option<String>,
    pub reason: Option<String>,
}

impl fmt::Display for AtlasApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(code) = &self.error_code {
            write!(f, "[{code}] ")?;
        }
        if let Some(detail) = &self.detail {
            write!(f, "{detail}")?;
        } else if let Some(reason) = &self.reason {
            write!(f, "{reason}")?;
        }
        Ok(())
    }
}

#[derive(thiserror::Error, Debug)]
pub enum OperationError {
    #[error("atlas API error (HTTP {status}): {error}")]
    Atlas {
        status: StatusCode,
        error: AtlasApiError,
    },

    #[error("non-success response (HTTP {status}) with unparseable body: {body}")]
    UnexpectedStatus { status: StatusCode, body: String },

    #[error("service error: {0}")]
    Service(Box<dyn std::error::Error + Send + Sync>),

    #[error("failed to collect response body: {0}")]
    Body(Box<dyn std::error::Error + Send + Sync>),

    #[error("response deserialization failed: {0}")]
    Deserialize(#[from] serde_json::Error),

    #[error("request body serialization failed: {0}")]
    SerializeBody(serde_json::Error),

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
        assert_eq!(error.error_code.as_deref(), Some("CLUSTER_NOT_FOUND"));
        assert_eq!(error.reason.as_deref(), Some("Not Found"));
    }

    #[rstest::rstest]
    #[case(Some("X"), Some("d"), Some("r"), "[X] d")]
    #[case(Some("X"), None, Some("r"), "[X] r")]
    #[case(None, Some("d"), None, "d")]
    #[case(None, None, None, "")]
    fn atlas_api_error_displays_the_code_and_the_detail_or_else_the_reason(
        #[case] error_code: Option<&str>,
        #[case] detail: Option<&str>,
        #[case] reason: Option<&str>,
        #[case] expected: &str,
    ) {
        let error = AtlasApiError {
            detail: detail.map(String::from),
            error: None,
            error_code: error_code.map(String::from),
            reason: reason.map(String::from),
        };

        assert_eq!(error.to_string(), expected);
    }
}
