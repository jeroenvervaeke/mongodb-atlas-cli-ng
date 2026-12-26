//! Library to talk to the MongoDB Atlas Admin API with the config and the
//! credentials of the Atlas CLI.
//!
//! - [`atlas`]: [`atlas::client::AtlasClient`] and the operations it executes.
//! - [`client`]: the Tower middleware that authenticates requests.
//! - [`config`]: the config file of the Atlas CLI.
//! - [`secrets`]: where the credentials of a profile are kept.
//! - [`profile_name`]: the name that selects a profile in both.
//! - [`base_url`] and [`https_url`]: the URL types the config and the client share.
//! - [`path`]: where the config file of the Atlas CLI is.

#[cfg(all(target_os = "wasi", not(all(target_env = "p3", feature = "wasi"))))]
compile_error!("on WASI, only the wasm32-wasip3 target with the `wasi` feature is supported");

pub mod atlas;
pub mod base_url;
mod body;
pub mod client;
pub mod config;
pub mod https_url;
pub mod path;
pub mod profile_name;
pub mod secrets;
// WASI has no temp directory: `tempfile::tempdir()` and `NamedTempFile::new()` panic there.
#[cfg(all(test, not(target_os = "wasi")))]
mod test_files;
#[cfg(test)]
mod test_http;
mod toml_file;
mod transport;
mod url_rules;
