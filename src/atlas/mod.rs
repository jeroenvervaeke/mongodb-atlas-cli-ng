use std::fmt;

use bytes::Bytes;
use http::{HeaderMap, Method};

#[cfg(feature = "derive")]
pub use mongodb_atlas_cli_macros::operation;

pub mod client;
mod execute;
pub mod paginated;
mod version;

pub use execute::{AtlasApiError, OperationError};
pub use version::Version;

/// For the code that `#[operation]` generates.
#[doc(hidden)]
pub use jiff::civil::date as __date;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ResponseType {
    #[default]
    Json,
    Gzip,
}

impl fmt::Display for ResponseType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ResponseType::Json => write!(f, "json"),
            ResponseType::Gzip => write!(f, "gzip"),
        }
    }
}

pub trait Operation {
    type Response;

    fn method(&self) -> Method;
    fn url(&self) -> String;
    fn version(&self) -> Version;
    fn response_type(&self) -> ResponseType {
        ResponseType::Json
    }
    fn request_body(&self) -> Bytes {
        Bytes::new()
    }
    /// Extra headers to send with the request.
    ///
    /// The client sets `Accept`, `User-Agent` and `Authorization`, and
    /// `Content-Type` when there is a body. Its values replace the ones
    /// returned here. Don't return `Host` or `Content-Length`: they belong to
    /// the transport.
    fn headers(&self) -> HeaderMap {
        HeaderMap::new()
    }
    /// Convert raw response bytes into `Self::Response`.
    ///
    /// The macro generates this automatically:
    /// - JSON operations deserialize with `serde_json`.
    /// - Gzip / binary operations return the bytes as-is.
    fn parse_response(bytes: Bytes) -> Result<Self::Response, OperationError>;
}
