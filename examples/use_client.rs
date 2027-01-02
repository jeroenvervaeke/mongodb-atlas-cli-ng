//! Example: Make an authenticated request to the MongoDB Atlas API.
//!
//! This example demonstrates the full setup of an authenticated HTTP client:
//! 1. Load the CLI config (profile + auth type)
//! 2. Build an `AuthenticationLayer` from the config (reads secrets automatically)
//! 3. Compose a Tower service stack with auth + user-agent + decompression
//! 4. Make a request to the Atlas API
//!
//! # Prerequisites
//!
//! You need a valid Atlas CLI config at the default config path
//! (e.g., `~/Library/Application Support/atlascli/config.toml` on macOS)
//! with credentials stored in the OS keychain or the legacy config file.
//!
//! The easiest way to set this up is to run `atlas auth login` with the
//! official Atlas CLI first, then run this example.
//!
//! # Usage
//!
//! ```sh
//! cargo run --example use_client
//! ```

use anyhow::Context;
use bytes::Bytes;
use http::{HeaderValue, Request, header::USER_AGENT};
use http_body_util::{BodyExt, Full};
use hyper_util::{client::legacy::Client, rt::TokioExecutor};
use tower::{Service, ServiceBuilder, ServiceExt};
use tower_http::{decompression::DecompressionLayer, set_header::SetRequestHeaderLayer};

use mongodb_atlas_cli::{client::AuthenticationLayer, config, secrets::get_secret_store};

/// `from_static` panics on an invalid value. In a const that is a compile
/// error, and it cannot happen in the running program.
const USER_AGENT_VALUE: HeaderValue = HeaderValue::from_static("mongodb-atlas-cli-ng/0.0.1");

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Initialize tracing. Control verbosity via the RUST_LOG env var:
    //   RUST_LOG=debug cargo run --example use_client
    //   RUST_LOG=mongodb_atlas_cli=debug cargo run --example use_client
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("mongodb_atlas_cli=info")),
        )
        .init();

    let profile = "default";
    println!("Using profile: {profile}");

    // Step 1: Load the CLI config for the default profile.
    let cfg = config::load_config(Some(profile)).context("Failed to load config")?;
    println!("Auth type:  {:?}", cfg.auth_type);
    println!("Service:    {:?}", cfg.service);
    println!("Base URL:   {}", cfg.base_url());

    // Step 2: Get the secret store and build the authentication layer.
    //
    // The secret store reads credentials from the OS keychain (preferred)
    // or falls back to the legacy config file.
    let secret_store = get_secret_store().context("Failed to open secret store")?;

    // The session store keeps the non-secret part of a `user_account` login
    // (token expiry, authorization server) in the profile of the config file.
    let session_store =
        config::get_session_store(profile).context("Failed to locate config file")?;

    // No token acquirer needed — the middleware handles OAuth token refresh
    // internally by using the inner Tower service.
    let auth_layer = AuthenticationLayer::from_config(&cfg, profile, secret_store, session_store)
        .context("Failed to create auth layer")?;

    // Step 3: Build the Tower service stack with an HTTPS-capable client.
    //
    // hyper-rustls provides TLS support using rustls with the aws-lc-rs crypto provider (no OpenSSL).
    // Bundled webpki roots provide Mozilla's trusted certificate authorities.
    let https_connector = hyper_rustls::HttpsConnectorBuilder::new()
        .with_provider_and_webpki_roots(rustls::crypto::aws_lc_rs::default_provider())
        .context("aws-lc-rs does not support the default TLS versions")?
        .https_or_http()
        .enable_http1()
        .build();
    let http_client = Client::builder(TokioExecutor::new()).build(https_connector);

    // Layers are applied bottom-to-top: the request flows through
    // SetRequestHeader → AuthenticationLayer → DecompressionLayer → Client.
    let mut client = ServiceBuilder::new()
        .layer(SetRequestHeaderLayer::overriding(
            USER_AGENT,
            USER_AGENT_VALUE,
        ))
        .layer(auth_layer)
        .layer(DecompressionLayer::new())
        .service(http_client);

    // Step 4: Make an authenticated request.
    //
    // The URI is built from the config's base URL so that dev/staging
    // environments are supported automatically.
    let uri = format!("{}/api/atlas/v2/groups", cfg.base_url());
    println!("\nRequesting: {uri}");

    let request = Request::builder()
        .method("GET")
        .uri(uri)
        .header("Accept", "application/vnd.atlas.2024-08-05+json")
        .body(Full::<Bytes>::default())?;

    let ready_client = client.ready().await.context("Service not ready")?;
    let response = ready_client.call(request).await.context("Request failed")?;

    println!("Status: {}", response.status());
    let body = response.into_body().collect().await;
    let bytes = body.map_err(anyhow::Error::from_boxed)?.to_bytes();
    println!("Body: {}", String::from_utf8_lossy(&bytes));
    Ok(())
}
