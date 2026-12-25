use mongodb_atlas_cli::config::{
    self, AuthType, ConfigFileSessionStore, SaveUserAccountSessionError, UserAccountSession,
    UserAccountSessionStore,
};
use mongodb_atlas_cli::secrets::ProfileName;
use pretty_assertions::assert_eq;
use tempfile::NamedTempFile;

mod helper;
use helper::{copy_of_fixture, file_with};

const PROFILE: &str = "profile_with_user_account";

fn temp_config() -> NamedTempFile {
    copy_of_fixture("05-all-credential-types.toml")
}

fn load(config_file: &NamedTempFile) -> config::AtlasCLIConfig {
    config::load_config_from_file(config_file.path(), false, Some(&profile_name(PROFILE)))
        .expect("should be able to load config file")
}

/// What a token refresh saves is what the next config load reads, and the
/// rest of the profile is left alone.
#[test]
fn saved_session_is_read_back_by_load_config() {
    let config_file = temp_config();
    let before = load(&config_file);
    let refreshed = UserAccountSession {
        token_expiry: Some("2026-11-18T12:00:00Z".parse().unwrap()),
        ..before.user_account_session.clone()
    };

    ConfigFileSessionStore::new(config_file.path(), profile_name(PROFILE))
        .save(&refreshed)
        .expect("should be able to save the session");

    let expected = config::AtlasCLIConfig {
        user_account_session: refreshed,
        ..before
    };
    assert_eq!(expected, load(&config_file));
    assert_eq!(Some(AuthType::UserAccount), expected.auth_type);
}

#[test]
fn saving_an_empty_session_removes_it_from_the_profile() {
    let config_file = temp_config();

    ConfigFileSessionStore::new(config_file.path(), profile_name(PROFILE))
        .save(&UserAccountSession::default())
        .expect("should be able to save the session");

    assert_eq!(
        UserAccountSession::default(),
        load(&config_file).user_account_session
    );
    let content = std::fs::read_to_string(config_file.path()).unwrap();
    assert!(!content.contains("token_expiry"), "{content}");
}

#[test]
fn saving_creates_a_profile_that_is_not_in_the_file() {
    let config_file = temp_config();
    let session = UserAccountSession {
        token_expiry: Some("2026-11-18T12:00:00Z".parse().unwrap()),
        ..UserAccountSession::default()
    };

    ConfigFileSessionStore::new(config_file.path(), profile_name("new_profile"))
        .save(&session)
        .expect("should be able to save the session");

    let loaded = config::load_config_from_file(
        config_file.path(),
        false,
        Some(&profile_name("new_profile")),
    )
    .expect("should be able to load config file");
    assert_eq!(session, loaded.user_account_session);
}

#[test]
fn saving_to_a_profile_that_is_not_a_table_fails_and_leaves_the_file_as_it_is() {
    let original = "default = 'cloud'\n";
    let config_file = file_with(original);

    let result = ConfigFileSessionStore::new(config_file.path(), profile_name("default"))
        .save(&UserAccountSession::default());

    assert!(matches!(
        result,
        Err(SaveUserAccountSessionError::ProfileNotATable(profile)) if profile == "default"
    ));
    assert_eq!(
        original,
        std::fs::read_to_string(config_file.path()).unwrap()
    );
}

#[test]
fn saving_without_a_config_file_fails_and_creates_none() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");

    let result = ConfigFileSessionStore::new(&path, profile_name(PROFILE))
        .save(&UserAccountSession::default());

    assert!(matches!(
        result,
        Err(SaveUserAccountSessionError::ReadFile(..))
    ));
    assert!(!path.exists());
}

fn profile_name(name: &str) -> ProfileName {
    name.parse().expect("a valid profile name")
}
