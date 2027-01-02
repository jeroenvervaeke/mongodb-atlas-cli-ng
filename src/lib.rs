// Code outside tests must not panic.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_in_result,
        clippy::panic_in_result_fn,
        clippy::get_unwrap,
        clippy::string_slice,
        clippy::arithmetic_side_effects
    )
)]

#[cfg(all(target_os = "wasi", not(all(target_env = "p3", feature = "wasi"))))]
compile_error!("on WASI, only the wasm32-wasip3 target with the `wasi` feature is supported");

pub mod atlas;
pub mod client;
pub mod config;
pub mod https_url;
pub mod path;
pub mod secrets;
mod toml_file;
mod transport;
