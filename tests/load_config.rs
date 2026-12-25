use mongodb_atlas_cli::config::{self, EnvironmentVariables};
use mongodb_atlas_cli::secrets::ProfileName;
use pretty_assertions::assert_eq;
use rstest::rstest;

mod helper;
use helper::{copy_of_fixture, file_with, fixture_path, profile_name};

fn load(fixture: &str, profile: &ProfileName) -> config::AtlasCLIConfig {
    config::load_config_from_file(fixture_path(fixture), EnvironmentVariables::Ignore, profile)
        .expect("should be able to load config file")
}

#[test]
fn minimal_config() {
    let expected = config::AtlasCLIConfig::default();

    let actual = load("00-minimal.toml", &ProfileName::default());

    // Assert that the actual config is equal to the expected config
    assert_eq!(expected, actual);
}

#[test]
fn global_properties_config() {
    let expected = config::AtlasCLIConfig {
        local_deployment_image: Some(
            "my-registry.internal:5000/atlas-cli-local:latest".to_string(),
        ),
        mongosh_path: Some("/home/user/mdb-tools/mongosh".into()),
        telemetry_enabled: Some(true),
        skip_update_check: Some(true),
        ..Default::default()
    };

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
        local_deployment_image: Some(
            "my-registry.internal:5000/atlas-cli-local:latest".to_string(),
        ),
        mongosh_path: Some("/home/user/mdb-tools/mongosh".into()),
        telemetry_enabled: Some(true),
        skip_update_check: Some(true),
        auth_type: Some(config::AuthType::UserAccount),
        org_id: Some("689eeba6559f4608e426b000".parse().unwrap()),
        project_id: Some("689eebca5ebb720663a2d123".parse().unwrap()),
        service: Some(config::Service::Cloud),
        output: Some(config::OutputFormat::Json),
        ops_manager_url: Some("http://localhost:8080".parse().unwrap()),
        client_id: Some("custom-client".parse().unwrap()),
        auth_server_url: Some("https://authorize.example.com".parse().unwrap()),
        auth_client_id: Some("custom-auth-client".parse().unwrap()),
        user_account_session: config::UserAccountSession::default(),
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
        local_deployment_image: Some(
            "my-registry.internal:5000/atlas-cli-local:latest".to_string(),
        ),
        mongosh_path: Some("/home/user/mdb-tools/mongosh".into()),
        telemetry_enabled: Some(true),
        skip_update_check: Some(true),
        auth_type: Some(config::AuthType::ApiKeys),
        ..Default::default()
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
        local_deployment_image: Some(
            "my-registry.internal:5000/atlas-cli-local:latest".to_string(),
        ),
        mongosh_path: Some("/home/user/mdb-tools/mongosh".into()),
        telemetry_enabled: Some(true),
        skip_update_check: Some(true),
        auth_type: Some(config::AuthType::ServiceAccount),
        service: Some(config::Service::CloudGov),
        output: Some(config::OutputFormat::Plaintext),
        ..Default::default()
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

    config::load_config_from_file(
        file.path(),
        EnvironmentVariables::Ignore,
        &profile_name("profile_with_user_account"),
    )
    .expect("should be able to load config file");

    assert_eq!(fixture, std::fs::read_to_string(file.path()).unwrap());
}

#[test]
fn an_empty_file_is_an_empty_version_1_config() {
    let file = file_with("");

    let actual = config::load_config_from_file(
        file.path(),
        EnvironmentVariables::Ignore,
        &ProfileName::default(),
    )
    .expect("should be able to load config file");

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
    let result = config::load_config_from_file(
        fixture_path(fixture),
        EnvironmentVariables::Ignore,
        &ProfileName::default(),
    );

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

    let result = config::load_config_from_file(
        dir.path().join("config.toml"),
        EnvironmentVariables::Ignore,
        &ProfileName::default(),
    );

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

    let result = config::load_config_from_file(
        file.path(),
        EnvironmentVariables::Ignore,
        &ProfileName::default(),
    );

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

    let result = config::load_config_from_file(
        file.path(),
        EnvironmentVariables::Ignore,
        &ProfileName::default(),
    );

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

    let actual = config::load_config_from_file(
        file.path(),
        EnvironmentVariables::Ignore,
        &ProfileName::default(),
    )
    .expect("should be able to load config file");

    assert_eq!(None, actual.client_id);
    assert_eq!(Some(config::AuthType::ServiceAccount), actual.auth_type);
}

#[test]
fn a_profile_property_wins_over_a_global_one() {
    let file = file_with(
        "org_id = '689eeba6559f4608e426b000'\n[default]\norg_id = '689eebca5ebb720663a2d123'\n",
    );

    let actual = config::load_config_from_file(
        file.path(),
        EnvironmentVariables::Ignore,
        &ProfileName::default(),
    )
    .expect("should be able to load config file");

    assert_eq!(
        Some("689eebca5ebb720663a2d123".parse().unwrap()),
        actual.org_id
    );
}

#[test]
fn rejects_an_ops_manager_url_that_is_not_http() {
    let file = file_with("[default]\nops_manager_url = 'ftp://x'\n");

    let result = config::load_config_from_file(
        file.path(),
        EnvironmentVariables::Ignore,
        &ProfileName::default(),
    );

    assert!(matches!(
        result,
        Err(config::LoadCLIConfigError::FailedToBuildConfig(_))
    ));
}
