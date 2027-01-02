use anyhow::Context;
use mongodb_atlas_cli::{
    config,
    secrets::{ProfileName, get_secret_store},
};

pub fn main() -> anyhow::Result<()> {
    // Load the config
    let config = config::load_config(Some("default"))?;
    println!("{:#?}", config);

    // Get the authentication type used in the config
    let Some(auth_type) = config.auth_type else {
        eprintln!("Authentication type not set in config, exiting");
        return Ok(());
    };

    // Get the secret store
    let secret_store = get_secret_store()?;
    let profile = ProfileName::new("default")?;
    let secret = secret_store
        .get(&profile, auth_type.into())?
        .context("the default profile has no secret")?;

    // Print the secret (secret fields are redacted in Debug output)
    println!("{:#?}", secret);
    Ok(())
}
