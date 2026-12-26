use std::fmt;

use bytes::Bytes;
use http::Method;

#[cfg(feature = "derive")]
pub use mongodb_atlas_cli_macros::operation;

#[cfg(feature = "derive")]
#[doc(hidden)]
pub mod __private;
pub mod client;
mod error;
pub mod layer;
pub mod paginated;
mod path_parameter;
mod version;

pub use error::{AtlasApiError, OperationError};
pub use path_parameter::{InvalidPathParameter, PathParameter};
pub use version::{Date, InvalidDate, Version};

/// The response format an operation asks for in the `Accept` header.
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

/// One call to the Atlas Admin API: what to send and how to read the answer.
pub trait Operation {
    /// What a successful call returns.
    type Response;

    /// The HTTP method of the request.
    fn method(&self) -> Method;
    /// The path under the base URL of the config, starting with `/`. Only
    /// the path: a `?` or `#` in it is sent as part of the path.
    ///
    /// A path with a `.` or `..` segment, a `\`, a tab or a line break is
    /// refused with [`OperationError::InvalidPath`].
    fn path(&self) -> String;
    /// The parameters of the query string, as they are before encoding. None
    /// by default.
    fn query(&self) -> Vec<(&'static str, String)> {
        Vec::new()
    }
    /// The API version, sent in the `Accept` and `Content-Type` headers.
    fn version(&self) -> Version;
    /// The format asked for in the `Accept` header. JSON unless overridden.
    fn response_type(&self) -> ResponseType {
        ResponseType::Json
    }
    /// The JSON request body. Empty (the default) sends no body and no
    /// `Content-Type` header.
    fn request_body(&self) -> Result<Bytes, serde_json::Error> {
        Ok(Bytes::new())
    }
    /// Convert raw response bytes into `Self::Response`.
    ///
    /// The macro generates this automatically:
    /// - JSON operations deserialize with `serde_json`.
    /// - Gzip / binary operations return the bytes as-is.
    /// - Operations without a response body ignore the bytes.
    fn parse_response(bytes: Bytes) -> Result<Self::Response, serde_json::Error>;
}
