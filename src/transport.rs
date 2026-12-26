//! The HTTP client that carries requests to the Atlas API.
//!
//! Every backend exposes the same two items: `HttpClient`, a Tower service
//! for `Request<Full<Bytes>>`, and `http_client()` to build one. The
//! `HttpClient` of every backend fails with [`TransportError`], so the error
//! of the default client is the same type on every target.

use std::time::Duration;

use tower::BoxError;

/// Why the HTTP client got no response: no connection, a timeout, or a
/// failure of the backend that sends the request.
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct TransportError(#[from] BoxError);

/// The dial timeout of the Go Atlas CLI (`timeout` in `transport/transport.go`
/// of mongodb/atlas-cli-core).
const DIAL_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the server may stay silent: before the response starts, and
/// between two parts of its body. It is not a limit on the whole request, so
/// a long download is not cut off as long as data keeps coming. The Go Atlas
/// CLI has no such limit: this one only keeps a silent server from hanging
/// the caller forever.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(300);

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
