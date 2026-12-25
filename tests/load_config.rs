use mongodb_atlas_cli::config;
use mongodb_atlas_cli::secrets::ProfileName;
use pretty_assertions::assert_eq;
use rstest::rstest;

mod helper;
use helper::{copy_of_fixture, file_with, fixture_path};

#[test]
fn minimal_config() {
    let expected = config::AtlasCLIConfig::default();

    let actual = config::load_config_from_file(fixture_path("00-minimal.toml"), false, None)
        .expect("should be able to load config file");

    // Assert that the actual config is equal to the expected config
    assert_eq!(expected, actual);
}

#[test]
fn global_properties_config() {
    let expected = config::AtlasCLIConfig {
        local_deployment_image: Some(
            "my-registry.internal:5000/atlas-cli-local:latest".to_string(),
        ),
        mongosh_path: Some("/home/user/mdb-tools/mongosh".to_string()),
        telemetry_enabled: Some(true),
        skip_update_check: Some(true),
        ..Default::default()
    };

    let actual =
        config::load_config_from_file(fixture_path("01-global-properties.toml"), false, None)
            .expect("should be able to load config file");

    // Assert that the actual config is equal to the expected config
    assert_eq!(expected, actual);
}

#[test]
fn user_account_profile_config() {
    let expected = config::AtlasCLIConfig {
        skip_update_check: Some(true),
        auth_type: Some(config::AuthType::UserAccount),
        org_id: Some("689eeba6559f4608e426b000".to_string()),
        project_id: Some("689eebca5ebb720663a2d123".to_string()),
        service: Some(config::Service::Cloud),
        output: Some(config::OutputFormat::Json),
        ..Default::default()
    };

    let actual = config::load_config_from_file(
        fixture_path("02-user-account.toml"),
        false,
        Some(&profile_name("profile_1")),
    )
    .expect("should be able to load config file");

    // Assert that the actual config is equal to the expected config
    assert_eq!(expected, actual);
}

#[test]
fn all_options_config_profile_with_user_account() {
    let expected = config::AtlasCLIConfig {
        local_deployment_image: Some(
            "my-registry.internal:5000/atlas-cli-local:latest".to_string(),
        ),
        mongosh_path: Some("/home/user/mdb-tools/mongosh".to_string()),
        telemetry_enabled: Some(true),
        skip_update_check: Some(true),
        auth_type: Some(config::AuthType::UserAccount),
        org_id: Some("689eeba6559f4608e426b000".to_string()),
        project_id: Some("689eebca5ebb720663a2d123".to_string()),
        service: Some(config::Service::Cloud),
        output: Some(config::OutputFormat::Json),
        ops_manager_url: None,
        client_id: None,
        auth_server_url: None,
        auth_client_id: None,
        user_account_session: config::UserAccountSession::default(),
    };

    let actual = config::load_config_from_file(
        fixture_path("03-all-options.toml"),
        false,
        Some(&profile_name("profile_with_user_account")),
    )
    .expect("should be able to load config file");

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

    let actual = config::load_config_from_file(
        fixture_path("05-all-credential-types.toml"),
        false,
        Some(&profile_name("profile_with_user_account")),
    )
    .expect("should be able to load config file");

    assert_eq!(expected, actual.user_account_session);
}

#[test]
fn all_options_config_profile_with_user_account_legacy() {
    let actual = config::load_config_from_file(
        fixture_path("03-all-options.toml"),
        false,
        Some(&profile_name("profile_with_user_account_legacy")),
    )
    .expect("should be able to load config file");

    assert_eq!(Some(config::AuthType::UserAccountLegacy), actual.auth_type);
}

#[test]
fn all_options_config_profile_with_api_keys() {
    let expected = config::AtlasCLIConfig {
        local_deployment_image: Some(
            "my-registry.internal:5000/atlas-cli-local:latest".to_string(),
        ),
        mongosh_path: Some("/home/user/mdb-tools/mongosh".to_string()),
        telemetry_enabled: Some(true),
        skip_update_check: Some(true),
        auth_type: Some(config::AuthType::ApiKeys),
        ..Default::default()
    };

    let actual = config::load_config_from_file(
        fixture_path("03-all-options.toml"),
        false,
        Some(&profile_name("profile_with_api_keys")),
    )
    .expect("should be able to load config file");

    // Assert that the actual config is equal to the expected config
    assert_eq!(expected, actual);
}

#[test]
fn all_options_config_profile_with_service_account() {
    let expected = config::AtlasCLIConfig {
        local_deployment_image: Some(
            "my-registry.internal:5000/atlas-cli-local:latest".to_string(),
        ),
        mongosh_path: Some("/home/user/mdb-tools/mongosh".to_string()),
        telemetry_enabled: Some(true),
        skip_update_check: Some(true),
        auth_type: Some(config::AuthType::ServiceAccount),
        service: Some(config::Service::CloudGov),
        output: Some(config::OutputFormat::Plaintext),
        ..Default::default()
    };

    let actual = config::load_config_from_file(
        fixture_path("03-all-options.toml"),
        false,
        Some(&profile_name("profile_with_service_account")),
    )
    .expect("should be able to load config file");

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
    let actual =
        config::load_config_from_file(fixture_path(fixture), false, Some(&profile_name(profile)))
            .expect("should be able to load config file");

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
        org_id: Some("689eeba6559f4608e426b000".to_string()),
        project_id: Some("689eebca5ebb720663a2d123".to_string()),
        service: Some(config::Service::Cloud),
        output: Some(config::OutputFormat::Json),
        ..global_properties
    };

    let actual = config::load_config_from_file(
        fixture_path(fixture),
        false,
        Some(&profile_name("profile_with_api_keys")),
    )
    .expect("should be able to load config file");

    assert_eq!(expected, actual);
}

#[test]
fn loading_an_older_version_leaves_the_file_as_it_is() {
    let fixture = std::fs::read_to_string(fixture_path("07-version-1.toml")).unwrap();
    let file = copy_of_fixture("07-version-1.toml");

    config::load_config_from_file(
        file.path(),
        false,
        Some(&profile_name("profile_with_user_account")),
    )
    .expect("should be able to load config file");

    assert_eq!(fixture, std::fs::read_to_string(file.path()).unwrap());
}

#[test]
fn an_empty_file_is_an_empty_version_1_config() {
    let file = file_with("");

    let actual = config::load_config_from_file(file.path(), false, None)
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
    let result = config::load_config_from_file(fixture_path(fixture), false, None);

    assert!(matches!(
        result,
        Err(config::LoadCLIConfigError::FailedToReadConfigFile(
            config::ReadConfigFileError::Parse(config::ParseConfigFileError::InvalidVersion(actual))
        )) if actual == expected
    ));
}

#[test]
fn a_missing_file_is_an_error() {
    let dir = tempfile::tempdir().unwrap();

    let result = config::load_config_from_file(dir.path().join("config.toml"), false, None);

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

    let result = config::load_config_from_file(file.path(), false, None);

    assert!(matches!(
        result,
        Err(config::LoadCLIConfigError::FailedToReadConfigFile(
            config::ReadConfigFileError::Parse(config::ParseConfigFileError::InvalidToml(_))
        ))
    ));
}

#[test]
fn rejects_a_profile_that_is_not_a_table() {
    let file = file_with("default = 'cloud'");

    let result = config::load_config_from_file(file.path(), false, None);

    assert!(matches!(
        result,
        Err(config::LoadCLIConfigError::InvalidProfile(_))
    ));
}

fn profile_name(name: &str) -> ProfileName {
    name.parse().expect("a valid profile name")
}
