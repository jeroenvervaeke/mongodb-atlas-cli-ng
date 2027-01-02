//! The HTTP client that carries requests to the Atlas API.
//!
//! Every backend exposes the same two items: `HttpClient`, a Tower service
//! for `Request<Full<Bytes>>`, and `http_client()` to build one. Only the
//! native backend can fail to build one.

#[cfg(not(target_os = "wasi"))]
mod native;
#[cfg(not(target_os = "wasi"))]
pub use native::HttpClientError;
#[cfg(not(target_os = "wasi"))]
pub(crate) use native::{HttpClient, http_client};

#[cfg(target_os = "wasi")]
mod wasi;
#[cfg(target_os = "wasi")]
pub(crate) use wasi::{HttpClient, http_client};
