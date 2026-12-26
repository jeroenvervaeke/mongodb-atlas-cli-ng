use std::path::Path;

use mongodb_atlas_cli::config::{self, EnvironmentVariables};
use mongodb_atlas_cli::profile_name::ProfileName;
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
fn user_account_session_is_read_from_the_profile() {
    let metadata = r#"{"metadata":{"issuer":"https://authorize.mongodb.com","authorization_endpoint":"https://authorize.mongodb.com/authorize","token_endpoint":"https://authorize.mongodb.com/token","revocation_endpoint":"https://authorize.mongodb.com/revoke","code_challenge_methods_supported":["S256"]},"cache_expiry":"2026-11-25T10:00:00Z"}"#;
    let expected = config::UserAccountSession {
        token_expiry: Some("2026-11-18T10:00:00Z".parse().unwrap()),
        auth_server_issuer: Some("https://authorize.mongodb.com".parse().unwrap()),
        auth_server_metadata: Some(metadata.parse().unwrap()),
    };

    let actual = load(
        "05-all-credential-types.toml",
        &profile_name("profile_with_user_account"),
    );

    assert_eq!(expected, actual.user_account_session);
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

#[test]
fn a_global_property_wins_over_the_one_of_a_profile() {
    let file = file_with(
        "org_id = '689eeba6559f4608e426b000'\n[default]\norg_id = '689eebca5ebb720663a2d123'\n",
    );

    let actual =
        try_load(file.path(), &ProfileName::default()).expect("should be able to load config file");

    assert_eq!(
        Some("689eeba6559f4608e426b000".parse().unwrap()),
        actual.org_id
    );
}

/// The test runs itself again in a child process that has the variable:
/// changing the environment of a process with several threads is unsafe.
/// `MCLI_` wins over any `MONGODB_ATLAS_` variable the developer has set. A
/// variable that is not text must not stop the load.
#[test]
fn environment_variables_are_a_layer_only_when_asked_for() {
    const VARIABLE: &str = "MCLI_ORG_ID";
    const ORG_ID: &str = "689eebca5ebb720663a2d123";
    if std::env::var(VARIABLE).as_deref() != Ok(ORG_ID) {
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        #[cfg(unix)]
        child.env(
            "NOT_TEXT",
            <std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(b"\xff"),
        );
        let child = child
            .args([
                "--exact",
                "environment_variables_are_a_layer_only_when_asked_for",
            ])
            .env(VARIABLE, ORG_ID)
            .output()
            .unwrap();
        // The runner also succeeds when no test has the name above.
        let output = String::from_utf8_lossy(&child.stdout);
        assert!(output.contains("1 passed"), "{output}");
        return;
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
