# mongodb-atlas-cli

[![crates.io](https://img.shields.io/crates/v/mongodb-atlas-cli.svg)](https://crates.io/crates/mongodb-atlas-cli)
[![docs.rs](https://docs.rs/mongodb-atlas-cli/badge.svg)](https://docs.rs/mongodb-atlas-cli)

> Opinionated alternative CLI to interact with the MongoDB Atlas Admin API written in Rust

> [!WARNING]
> This project is a **work in progress** and is **not production ready**. APIs and functionality may change without notice.

## Overview

`mongodb-atlas-cli` is an alternative to the official [MongoDB Atlas CLI](https://www.mongodb.com/docs/atlas/cli/stable/) that aims to provide both a command-line interface and a Rust library to interact with MongoDB Atlas. For now it is a library: there is no command-line interface yet.

### Goals

- **Drop-in replacement**: Configuration is fully compatible with the existing Atlas CLI, making migration seamless
- **Better UX**: Improved user experience with more intuitive commands and outputs
- **Library support**: Use as a Rust library to programmatically interact with MongoDB Atlas

## Using as a Library

### Adding to your project

Add the following to your `Cargo.toml`:

```toml
[dependencies]
mongodb-atlas-cli = "0.4.0"
```

The `#[operation]` macro needs the `derive` feature: `mongodb-atlas-cli = { version = "0.4.0", features = ["derive"] }`.

### Examples

Check out the [`examples/`](examples/) directory for usage examples. You can run them with:

```bash
cargo run --example print_default_profile
```

The examples that define operations need `--features derive`: `cargo run --features derive --example list_clusters`.

### WebAssembly (WASI 0.3)

The library builds for the `wasm32-wasip3` target when the `wasi` feature is enabled:

```toml
[dependencies]
mongodb-atlas-cli = { version = "0.4.0", features = ["wasi"] }
```

A component differs from a native build in these ways:

- Requests are sent through the `wasi:http` interface of the host.
- WASI has no OS keyring, so credentials are read from and written to the config file. Credentials that a native build stored in the OS keyring are not visible to the component.
- The config directory is `$XDG_CONFIG_HOME/atlascli`, or `$HOME/.config/atlascli` when `XDG_CONFIG_HOME` is not set. The host has to set one of the two variables to an absolute path and give the component access to that directory.
- The futures of the client only make progress on the async runtime of the component model, for example inside `wasip3::wit_bindgen::block_on`. A tokio runtime does not drive them.

[`tests/wasi.rs`](tests/wasi.rs) contains a complete client. This runs a component with [Wasmtime](https://wasmtime.dev) against the Atlas CLI config file of a Linux host, which has to hold the credentials:

```bash
wasmtime run -S p3 -S http \
  --env XDG_CONFIG_HOME=/config --dir ~/.config::/config \
  component.wasm
```

## Development

### Building

```bash
cargo build
```

### Running tests

```bash
cargo test --features derive
```

The tests for `wasm32-wasip3` run in [Wasmtime](https://wasmtime.dev) 52.0.1, which has to be on the `PATH`:

```bash
rustup target add wasm32-wasip3
cargo test --target wasm32-wasip3 --features wasi,derive --lib --test wasi
```

### Running examples

```bash
cargo run --example print_default_profile
```

The examples that define operations need `--features derive`: `cargo run --features derive --example list_clusters`.

## License

See [LICENSE](LICENSE) for details.

