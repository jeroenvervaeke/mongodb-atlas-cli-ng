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

use bytes::Bytes;
use http::{
    HeaderValue, Method, Request,
    header::{ACCEPT, USER_AGENT},
};
use http_body_util::{BodyExt, Full};
use hyper_util::{client::legacy::Client, rt::TokioExecutor};
use tower::{ServiceBuilder, ServiceExt};
use tower_http::{decompression::DecompressionLayer, set_header::SetRequestHeaderLayer};

use mongodb_atlas_cli::{
    atlas::{ResponseType, Version},
    client::AuthenticationLayer,
    config,
    profile_name::ProfileName,
    secrets::get_secret_store,
};

#[tokio::main]
async fn main() {
    // Initialize tracing. Control verbosity via the RUST_LOG env var:
    //   RUST_LOG=debug cargo run --example use_client
    //   RUST_LOG=mongodb_atlas_cli=debug cargo run --example use_client
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "mongodb_atlas_cli=info".parse().unwrap()),
        )
        .init();

    let profile = &ProfileName::default();
    println!("Using profile: {profile}");

    // Step 1: Load the CLI config for the default profile.
    let cfg = config::load_config(profile).unwrap_or_else(|e| {
        eprintln!("Failed to load config: {e}");
        std::process::exit(1);
    });
    println!("Auth type:  {:?}", cfg.auth_type);
    println!("Service:    {:?}", cfg.service);
    println!("Base URL:   {}", cfg.base_url());

    // Step 2: Get the secret store and build the authentication layer.
    //
    // The secret store reads credentials from the OS keychain (preferred)
    // or falls back to the legacy config file.
    let secret_store = get_secret_store().unwrap_or_else(|e| {
        eprintln!("Failed to open secret store: {e}");
        std::process::exit(1);
    });

    // The session store keeps the non-secret part of a `user_account` login
    // (token expiry, authorization server) in the profile of the config file.
    let session_store = config::get_session_store(profile).unwrap_or_else(|e| {
        eprintln!("Failed to locate config file: {e}");
        std::process::exit(1);
    });

    // The layer needs no HTTP client of its own: it refreshes OAuth tokens
    // through the inner Tower service it is put on top of.
    let auth_layer = AuthenticationLayer::from_config(&cfg, profile, secret_store, session_store)
        .unwrap_or_else(|e| {
            eprintln!("Failed to create auth layer: {e}");
            std::process::exit(1);
        });

    // Step 3: Build the Tower service stack with an HTTPS-capable client.
    //
    // hyper-rustls provides TLS support using rustls with the aws-lc-rs crypto provider (no OpenSSL).
    // Bundled webpki roots provide Mozilla's trusted certificate authorities.
    let https_connector = hyper_rustls::HttpsConnectorBuilder::new()
        .with_provider_and_webpki_roots(rustls::crypto::aws_lc_rs::default_provider())
        .expect("aws-lc-rs supports the default TLS versions")
        .https_or_http()
        .enable_http1()
        .build();
    let http_client = Client::builder(TokioExecutor::new()).build(https_connector);

    // The request passes the layers in the order they are listed:
    // AuthenticationLayer → SetRequestHeader → DecompressionLayer → Client.
    // The header layer is below the auth layer, so the token requests the
    // auth layer makes itself get the User-Agent too.
    let client = ServiceBuilder::new()
        .layer(auth_layer)
        .layer(SetRequestHeaderLayer::overriding(
            USER_AGENT,
            HeaderValue::from_static(concat!("mongodb-atlas-cli-ng/", env!("CARGO_PKG_VERSION"))),
        ))
        .layer(DecompressionLayer::new())
        .service(http_client);

    // Step 4: Make an authenticated request.
    //
    // The URI is built from the config's base URL so that dev/staging
    // environments are supported automatically.
    let uri = cfg
        .base_url()
        .endpoint("/api/atlas/v2/groups")
        .expect("the literal has no dot segment");
    println!("\nRequesting: {uri}");

    let version = Version::date(2024, 8, 5).expect("a calendar date");
    let request = Request::builder()
        .method(Method::GET)
        .uri(uri.as_str())
        .header(ACCEPT, format!("{version}+{}", ResponseType::Json))
        .body(Full::<Bytes>::default())
        .unwrap();

    match client.oneshot(request).await {
        Ok(response) => {
            println!("Status: {}", response.status());
            let body = response.into_body();
            let bytes = body.collect().await.unwrap().to_bytes();
            println!("Body: {}", String::from_utf8_lossy(&bytes));
        }
        Err(e) => {
            eprintln!("Request failed: {e}");
        }
    }
}
