use std::path::Path;
use std::process::Command;

#[cfg(unix)]
use mongodb_atlas_cli::atlas::client::AtlasClient;
use mongodb_atlas_cli::config::{self, EnvironmentVariables};
use mongodb_atlas_cli::profile_name::ProfileName;
#[cfg(unix)]
use mongodb_atlas_cli::secrets::{SecretKind, get_secret_store};
use pretty_assertions::assert_eq;
use rstest::rstest;

mod helper;
use helper::{copy_of_fixture, file_with, fixture_path, profile_name};

fn try_load(
    path: impl AsRef<Path>,
    profile: &ProfileName,
) -> Result<config::AtlasCLIConfig, config::LoadCLIConfigError> {
    config::load_config_from_file(path, EnvironmentVariables::Ignore, profile)
}

fn load(fixture: &str, profile: &ProfileName) -> config::AtlasCLIConfig {
    try_load(fixture_path(fixture), profile).expect("should be able to load config file")
}

#[test]
fn minimal_config() {
    let expected = config::AtlasCLIConfig::default();

    let actual = load("00-minimal.toml", &ProfileName::default());

    // Assert that the actual config is equal to the expected config
    assert_eq!(expected, actual);
}

/// The global properties that the fixtures `01-global-properties.toml` and
/// `03-all-options.toml` share.
fn global_properties() -> config::AtlasCLIConfig {
    config::AtlasCLIConfig {
        local_deployment_image: Some(
            "my-registry.internal:5000/atlas-cli-local:latest".to_string(),
        ),
        mongosh_path: Some("/home/user/mdb-tools/mongosh".into()),
        telemetry_enabled: Some(true),
        skip_update_check: Some(true),
        ..Default::default()
    }
}

#[test]
fn global_properties_config() {
    let expected = global_properties();

    let actual = load("01-global-properties.toml", &ProfileName::default());

    // Assert that the actual config is equal to the expected config
    assert_eq!(expected, actual);
}

#[test]
fn user_account_profile_config() {
    let expected = config::AtlasCLIConfig {
        skip_update_check: Some(true),
        auth_type: Some(config::AuthType::UserAccount),
        org_id: Some("689eeba6559f4608e426b000".parse().unwrap()),
        project_id: Some("689eebca5ebb720663a2d123".parse().unwrap()),
        service: Some(config::Service::Cloud),
        output: Some(config::OutputFormat::Json),
        ..Default::default()
    };

    let actual = load("02-user-account.toml", &profile_name("profile_1"));

    // Assert that the actual config is equal to the expected config
    assert_eq!(expected, actual);
}

#[test]
fn all_options_config_profile_with_user_account() {
    let expected = config::AtlasCLIConfig {
        auth_type: Some(config::AuthType::UserAccount),
        org_id: Some("689eeba6559f4608e426b000".parse().unwrap()),
        project_id: Some("689eebca5ebb720663a2d123".parse().unwrap()),
        service: Some(config::Service::Cloud),
        output: Some(config::OutputFormat::Json),
        ops_manager_url: Some("http://localhost:8080".parse().unwrap()),
        client_id: Some("custom-client".parse().unwrap()),
        auth_server_url: Some("https://authorize.example.com".parse().unwrap()),
        auth_client_id: Some("custom-auth-client".parse().unwrap()),
        ..global_properties()
    };

    let actual = load(
        "03-all-options.toml",
        &profile_name("profile_with_user_account"),
    );

    // Assert that the actual config is equal to the expected config
    assert_eq!(expected, actual);
}

#[test]
fn all_options_config_profile_with_user_account_legacy() {
    let actual = load(
        "03-all-options.toml",
        &profile_name("profile_with_user_account_legacy"),
    );

    assert_eq!(Some(config::AuthType::UserAccountLegacy), actual.auth_type);
}

#[test]
fn all_options_config_profile_with_api_keys() {
    let expected = config::AtlasCLIConfig {
        auth_type: Some(config::AuthType::ApiKeys),
        ..global_properties()
    };

    let actual = load(
        "03-all-options.toml",
        &profile_name("profile_with_api_keys"),
    );

    // Assert that the actual config is equal to the expected config
    assert_eq!(expected, actual);
}

#[test]
fn all_options_config_profile_with_service_account() {
    let expected = config::AtlasCLIConfig {
        auth_type: Some(config::AuthType::ServiceAccount),
        service: Some(config::Service::CloudGov),
        output: Some(config::OutputFormat::Plaintext),
        ..global_properties()
    };

    let actual = load(
        "03-all-options.toml",
        &profile_name("profile_with_service_account"),
    );

    // Assert that the actual config is equal to the expected config
    assert_eq!(expected, actual);
}

#[rstest]
#[case("profile_with_user_account", Some(config::AuthType::UserAccountLegacy))]
#[case("profile_with_service_account", Some(config::AuthType::ServiceAccount))]
#[case("profile_without_credentials", None)]
fn older_versions_load_as_the_latest_auth_types(
    #[values("07-version-1.toml", "08-version-2.toml")] fixture: &str,
    #[case] profile: &str,
    #[case] expected: Option<config::AuthType>,
) {
    let actual = load(fixture, &profile_name(profile));

    assert_eq!(expected, actual.auth_type);
}

#[rstest]
#[case::version_1(
    "07-version-1.toml",
    config::AtlasCLIConfig { skip_update_check: Some(true), ..Default::default() }
)]
#[case::version_2(
    "08-version-2.toml",
    config::AtlasCLIConfig { telemetry_enabled: Some(false), ..Default::default() }
)]
fn an_older_version_loads_its_profile_and_global_properties(
    #[case] fixture: &str,
    #[case] global_properties: config::AtlasCLIConfig,
) {
    let expected = config::AtlasCLIConfig {
        auth_type: Some(config::AuthType::ApiKeys),
        org_id: Some("689eeba6559f4608e426b000".parse().unwrap()),
        project_id: Some("689eebca5ebb720663a2d123".parse().unwrap()),
        service: Some(config::Service::Cloud),
        output: Some(config::OutputFormat::Json),
        ..global_properties
    };

    let actual = load(fixture, &profile_name("profile_with_api_keys"));

    assert_eq!(expected, actual);
}

#[test]
fn loading_an_older_version_leaves_the_file_as_it_is() {
    let fixture = std::fs::read_to_string(fixture_path("07-version-1.toml")).unwrap();
    let file = copy_of_fixture("07-version-1.toml");

    try_load(file.path(), &profile_name("profile_with_user_account"))
        .expect("should be able to load config file");

    assert_eq!(fixture, std::fs::read_to_string(file.path()).unwrap());
}

#[test]
fn an_empty_file_is_an_empty_version_1_config() {
    let file = file_with("");

    let actual =
        try_load(file.path(), &ProfileName::default()).expect("should be able to load config file");

    assert_eq!(config::AtlasCLIConfig::default(), actual);
}

#[rstest]
#[case::not_an_integer(
    "04-invalid-version.toml",
    config::InvalidConfigVersion::NotAnInteger("string")
)]
#[case::newer("06-newer-version.toml", config::InvalidConfigVersion::Unsupported(4))]
fn rejects_a_version_it_cannot_read(
    #[case] fixture: &str,
    #[case] expected: config::InvalidConfigVersion,
) {
    let result = try_load(fixture_path(fixture), &ProfileName::default());

    assert!(matches!(
        result,
        Err(config::LoadCLIConfigError::FailedToReadConfigFile(
            config::ReadConfigFileError::InvalidVersion(actual)
        )) if actual == expected
    ));
}

#[test]
fn a_missing_file_is_an_error() {
    let dir = tempfile::tempdir().unwrap();

    let result = try_load(dir.path().join("config.toml"), &ProfileName::default());

    assert!(matches!(
        result,
        Err(config::LoadCLIConfigError::FailedToReadConfigFile(
            config::ReadConfigFileError::ReadFile(..)
        ))
    ));
}

#[test]
fn rejects_a_file_that_is_not_toml() {
    let file = file_with("version = ");

    let result = try_load(file.path(), &ProfileName::default());

    assert!(matches!(
        result,
        Err(config::LoadCLIConfigError::FailedToReadConfigFile(
            config::ReadConfigFileError::InvalidToml(_)
        ))
    ));
}

#[test]
fn rejects_a_profile_that_is_not_a_table() {
    let file = file_with("default = 'cloud'");

    let result = try_load(file.path(), &ProfileName::default());

    assert!(matches!(
        result,
        Err(config::LoadCLIConfigError::InvalidProfile(_))
    ));
}

/// The Go Atlas CLI leaves an empty table where a secret was.
#[test]
fn a_secret_the_go_cli_moved_to_the_keyring_is_not_a_config_value() {
    let file = file_with(
        "version = 3\n[default]\nauth_type = 'service_account'\n[default.client_id]\n[default.client_secret]\n",
    );

    let actual =
        try_load(file.path(), &ProfileName::default()).expect("should be able to load config file");

    assert_eq!(None, actual.client_id);
    assert_eq!(Some(config::AuthType::ServiceAccount), actual.auth_type);
}

/// Set in the child process of [`passes_in_a_child_process`]. `MCLI_` wins
/// over any `MONGODB_ATLAS_` variable the developer has set.
const VARIABLE: &str = "MCLI_ORG_ID";
const ORG_ID: &str = "689eebca5ebb720663a2d123";

fn is_child_process() -> bool {
    std::env::var(VARIABLE).as_deref() == Ok(ORG_ID)
}

/// Runs a test of this file again in a child process that has the variable
/// and what `prepare` adds: changing the environment of a process with several
/// threads is unsafe.
fn passes_in_a_child_process(test: &str, prepare: impl FnOnce(&mut Command)) {
    let mut child = Command::new(std::env::current_exe().unwrap());
    child.args(["--exact", test]).env(VARIABLE, ORG_ID);
    prepare(&mut child);
    let child = child.output().unwrap();
    // The runner also succeeds when no test has the name.
    let output = String::from_utf8_lossy(&child.stdout);
    assert!(output.contains("1 passed"), "{output}");
}

/// A variable that is not text must not stop the load.
#[test]
fn environment_variables_are_a_layer_only_when_asked_for() {
    if !is_child_process() {
        return passes_in_a_child_process(
            "environment_variables_are_a_layer_only_when_asked_for",
            |_child| {
                #[cfg(unix)]
                _child.env(
                    "NOT_TEXT",
                    <std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(b"\xff"),
                );
            },
        );
    }
    let org_id = |variables| {
        let path = fixture_path("02-user-account.toml");
        config::load_config_from_file(path, variables, &profile_name("profile_1"))
            .unwrap()
            .org_id
    };

    assert_eq!(
        org_id(EnvironmentVariables::Load),
        Some(ORG_ID.parse().unwrap())
    );
    assert_eq!(
        org_id(EnvironmentVariables::Ignore),
        Some("689eeba6559f4608e426b000".parse().unwrap())
    );
}

#[cfg(unix)]
#[test]
fn the_default_stores_use_the_default_config_file() {
    if !is_child_process() {
        let home = tempfile::tempdir().unwrap();
        return passes_in_a_child_process(
            "the_default_stores_use_the_default_config_file",
            |child| {
                child
                    .env("HOME", home.path())
                    .env("XDG_CONFIG_HOME", home.path());
            },
        );
    }
    let profile = profile_name("default-stores-test");
    let path = mongodb_atlas_cli::path::config_file().unwrap();
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(
        &path,
        "version = 3\n[default-stores-test]\n\
         public_api_key = 'public'\nprivate_api_key = 'private'\n",
    )
    .unwrap();
    let session = config::UserAccountSession {
        auth_server_issuer: Some("https://issuer.example.com".parse().unwrap()),
        ..Default::default()
    };

    let secret = get_secret_store()
        .unwrap()
        .get(&profile, SecretKind::ApiKeys)
        .unwrap();
    config::get_session_store()
        .unwrap()
        .save(&profile, &session)
        .unwrap();

    assert!(secret.is_some());
    let written = std::fs::read_to_string(path).unwrap();
    assert!(written.contains("https://issuer.example.com"), "{written}");
}

#[cfg(unix)]
#[test]
fn the_default_config_file_is_read_with_the_environment_variables() {
    if !is_child_process() {
        let home = tempfile::tempdir().unwrap();
        return passes_in_a_child_process(
            "the_default_config_file_is_read_with_the_environment_variables",
            |child| {
                child
                    .env("HOME", home.path())
                    .env("XDG_CONFIG_HOME", home.path());
            },
        );
    }
    let profile = profile_name("default-config-test");
    let path = mongodb_atlas_cli::path::config_file().unwrap();
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(
        path,
        "version = 3\n[default-config-test]\nauth_type = 'api_keys'\n\
         public_api_key = 'public'\nprivate_api_key = 'private'\n",
    )
    .unwrap();

    let config = config::load_config(&profile).unwrap();
    let client = AtlasClient::with_profile(&profile).unwrap();

    assert_eq!(config.org_id, Some(ORG_ID.parse().unwrap()));
    assert_eq!(client.config(), &config);
}

#[test]
fn rejects_an_ops_manager_url_that_is_not_http() {
    let file = file_with("[default]\nops_manager_url = 'ftp://x'\n");

    let result = try_load(file.path(), &ProfileName::default());

    assert!(matches!(
        result,
        Err(config::LoadCLIConfigError::FailedToBuildConfig(_))
    ));
}

#[test]
fn the_error_of_a_config_file_that_is_not_toml_shows_nothing_of_the_file() {
    let file = file_with("[default]\nclient_secret = 'S3CR3T-1'\nprivate_api_key = 'S3CR3T-2\n");

    let error = try_load(file.path(), &ProfileName::default()).unwrap_err();

    assert!(!error.to_string().contains("S3CR3T"));
    assert!(!format!("{error:?}").contains("S3CR3T"));
}
