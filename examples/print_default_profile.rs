//! Example: Print the config and the stored credentials of the default profile.
//!
//! # Prerequisites
//!
//! A valid Atlas CLI config at the default config path with credentials stored
//! in the OS keychain or the legacy config file. The easiest way is to run
//! `atlas auth login` with the official CLI first.
//!
//! # Usage
//!
//! ```sh
//! cargo run --example print_default_profile
//! ```

use mongodb_atlas_cli::{config, profile_name::ProfileName, secrets::get_secret_store};

pub fn main() {
    let profile = ProfileName::default();

    // Load the config
    let config = config::load_config(&profile).unwrap();
    println!("{:#?}", config);

    // Get the authentication type used in the config
    let Some(auth_type) = config.auth_type else {
        eprintln!("Authentication type not set in config, exiting");
        return;
    };

    // Get the secret store
    let secret_store = get_secret_store().unwrap();
    let secret = secret_store
        .get(&profile, auth_type.into())
        .unwrap()
        .unwrap();

    // Print the secret (secret fields are redacted in Debug output)
    println!("{:#?}", secret);
}
