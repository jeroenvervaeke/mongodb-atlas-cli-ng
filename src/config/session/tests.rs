use pretty_assertions::assert_eq;
use rstest::rstest;
use tempfile::NamedTempFile;

use super::*;
use crate::config::{AtlasCLIConfig, AuthType, EnvironmentVariables, load_config_from_file};
use crate::test_files::{content, file_with, io_error, profile_name, serialize_error};

const PROFILE: &str = "profile_with_user_account";

/// A config file with a `user_account` profile that has a session.
const FIXTURE: &str = r#"version = 3

[profile_with_user_account]
auth_type = 'user_account'
org_id = '689eeba6559f4608e426b000'
token_expiry = '2026-11-18T11:00:00+01:00'
auth_server_issuer = 'https://authorize.mongodb.com'
auth_server_metadata = '{"metadata":{"issuer":"https://authorize.mongodb.com","authorization_endpoint":"https://authorize.mongodb.com/authorize","token_endpoint":"https://authorize.mongodb.com/token"},"cache_expiry":"2026-11-25T10:00:00Z"}'
"#;

fn load(config_file: &NamedTempFile) -> AtlasCLIConfig {
    load_config_from_file(
        config_file.path(),
        EnvironmentVariables::Ignore,
        &profile_name(PROFILE),
    )
    .expect("should be able to load config file")
}

fn session(toml: &str) -> Result<UserAccountSession, toml::de::Error> {
    toml::from_str(toml)
}

#[test]
fn reads_the_session_of_a_profile() {
    let expected = UserAccountSession {
        token_expiry: Some("2026-11-18T10:00:00Z".parse().unwrap()),
        auth_server_issuer: Some("https://authorize.mongodb.com".parse().unwrap()),
        auth_server_metadata: Some(
            r#"{"metadata":{"issuer":"https://authorize.mongodb.com","authorization_endpoint":"https://authorize.mongodb.com/authorize","token_endpoint":"https://authorize.mongodb.com/token"},"cache_expiry":"2026-11-25T10:00:00Z"}"#
                .parse()
                .unwrap(),
        ),
    };

    assert_eq!(expected, load(&file_with(FIXTURE)).user_account_session);
}

#[test]
fn treats_cleared_and_unreadable_values_as_absent() {
    let session = session(
        "token_expiry = 'yesterday'\n\
         auth_server_issuer = ''\n\
         auth_server_metadata = '{}'",
    )
    .unwrap();

    assert_eq!(session, UserAccountSession::default());
}

/// A refresh restores both, so a value of another type must not stop the
/// config from loading.
#[rstest::rstest]
#[case("token_expiry = 1700000000")]
#[case("token_expiry = true")]
#[case("auth_server_metadata = 1")]
fn treats_a_value_that_is_not_text_as_absent(#[case] toml: &str) {
    assert_eq!(session(toml).unwrap(), UserAccountSession::default());
}

#[test]
fn rejects_an_issuer_that_is_not_an_https_url() {
    assert!(session("auth_server_issuer = 'http://example.com'").is_err());
}

/// What a token refresh saves is what the next config load reads, and the
/// rest of the profile is left alone.
#[test]
fn saved_session_is_read_back_by_load_config() {
    let config_file = file_with(FIXTURE);
    let before = load(&config_file);
    let refreshed = UserAccountSession {
        token_expiry: Some("2026-11-18T12:00:00Z".parse().unwrap()),
        ..before.user_account_session.clone()
    };

    ConfigFileSessionStore::new(config_file.path())
        .save(&profile_name(PROFILE), &refreshed)
        .expect("should be able to save the session");

    let expected = AtlasCLIConfig {
        user_account_session: refreshed,
        ..before
    };
    assert_eq!(expected, load(&config_file));
    assert_eq!(Some(AuthType::UserAccount), expected.auth_type);
}

/// The file is a contract with the Go Atlas CLI: it reads this format.
#[test]
fn the_token_expiry_is_saved_in_utc_without_fractions() {
    let config_file = file_with(FIXTURE);
    let session = UserAccountSession {
        token_expiry: Some("2026-11-18T13:00:00.25+01:00".parse().unwrap()),
        ..UserAccountSession::default()
    };

    ConfigFileSessionStore::new(config_file.path())
        .save(&profile_name(PROFILE), &session)
        .expect("should be able to save the session");

    let saved: toml::Table = content(&config_file).parse().unwrap();
    assert_eq!(
        saved[PROFILE]["token_expiry"].as_str(),
        Some("2026-11-18T12:00:00Z")
    );
}

#[test]
fn saving_an_empty_session_removes_it_from_the_profile() {
    let config_file = file_with(FIXTURE);

    ConfigFileSessionStore::new(config_file.path())
        .save(&profile_name(PROFILE), &UserAccountSession::default())
        .expect("should be able to save the session");

    assert_eq!(
        UserAccountSession::default(),
        load(&config_file).user_account_session
    );
    let content = content(&config_file);
    assert!(!content.contains("token_expiry"), "{content}");
}

#[test]
fn saving_creates_a_profile_that_is_not_in_the_file() {
    let config_file = file_with(FIXTURE);
    // A whole session: the expiry, the issuer and the metadata.
    let session = load(&config_file).user_account_session;

    ConfigFileSessionStore::new(config_file.path())
        .save(&profile_name("new_profile"), &session)
        .expect("should be able to save the session");

    let loaded = load_config_from_file(
        config_file.path(),
        EnvironmentVariables::Ignore,
        &profile_name("new_profile"),
    )
    .expect("should be able to load config file");
    assert_eq!(session, loaded.user_account_session);
}

#[test]
fn saving_to_a_profile_that_is_not_a_table_fails_and_leaves_the_file_as_it_is() {
    let original = "default = 'cloud'\n";
    let config_file = file_with(original);

    let result = ConfigFileSessionStore::new(config_file.path())
        .save(&profile_name("default"), &UserAccountSession::default());

    assert!(matches!(
        result,
        Err(SaveUserAccountSessionError::InvalidFormat { .. })
    ));
    assert_eq!(original, content(&config_file));
}

#[test]
fn saving_without_a_config_file_fails_and_creates_none() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");

    let result = ConfigFileSessionStore::new(&path)
        .save(&profile_name(PROFILE), &UserAccountSession::default());

    assert!(matches!(
        result,
        Err(SaveUserAccountSessionError::Unavailable { .. })
    ));
    assert!(!path.exists());
}

#[test]
fn saving_to_a_config_file_that_is_not_toml_fails_and_leaves_the_file_as_it_is() {
    let original = "version = ";
    let config_file = file_with(original);

    let result = ConfigFileSessionStore::new(config_file.path())
        .save(&profile_name("default"), &UserAccountSession::default());

    assert!(matches!(
        result,
        Err(SaveUserAccountSessionError::InvalidFormat { .. })
    ));
    assert_eq!(original, content(&config_file));
}

#[rstest]
#[case::lock(UpdateTomlFileError::Lock(PathBuf::new(), io_error()))]
#[case::read(ReadTomlFileError::Read(PathBuf::new(), io_error()).into())]
#[case::write(WriteTomlFileError::Write(PathBuf::new(), io_error()).into())]
fn a_file_that_cannot_be_locked_read_or_written_is_unavailable(
    #[case] error: UpdateTomlFileError<SaveUserAccountSessionError>,
) {
    assert!(matches!(
        SaveUserAccountSessionError::from(error),
        SaveUserAccountSessionError::Unavailable { .. }
    ));
}

#[test]
fn a_config_that_cannot_be_serialized_is_a_serialization_error() {
    let error = UpdateTomlFileError::Write(serialize_error());

    assert!(matches!(
        SaveUserAccountSessionError::from(error),
        SaveUserAccountSessionError::Serialization { .. }
    ));
}

#[test]
fn the_error_of_a_config_file_that_is_not_toml_shows_nothing_of_the_file() {
    let config_file = file_with(crate::test_files::NOT_TOML_WITH_A_SECRET);

    let error = ConfigFileSessionStore::new(config_file.path())
        .save(&profile_name("default"), &UserAccountSession::default())
        .unwrap_err();

    assert!(!crate::test_files::shows_the_secret(&error));
}
