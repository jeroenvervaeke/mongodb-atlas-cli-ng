//! The part of a `user_account` login that is not secret.
//!
//! The Go Atlas CLI keeps it in the profile of the config file, also when
//! the tokens themselves live in the keyring.

use std::path::PathBuf;

use chrono::{DateTime, SecondsFormat, Utc};
use serde::Deserialize;

use super::auth_server::CachedAuthServerMetadata;
use super::property::{absent_if_empty, absent_if_unreadable};
use crate::{
    https_url::Issuer,
    path::{GetCLICfgFilePathError, config_file},
    profile_name::ProfileName,
    toml_file::{self, ReadTomlFileError, UpdateTomlFileError, WriteTomlFileError, set_or_remove},
};

const TOKEN_EXPIRY: &str = "token_expiry";
const AUTH_SERVER_ISSUER: &str = "auth_server_issuer";
const AUTH_SERVER_METADATA: &str = "auth_server_metadata";

/// What a profile records about the tokens of a `user_account` login.
///
/// Everything is optional because a token refresh restores it. Like the Go
/// Atlas CLI, an unreadable token expiry or metadata cache counts as absent.
/// An unreadable issuer is an error: falling back to another issuer would
/// send the refresh token to a server that did not issue it.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct UserAccountSession {
    /// When the access token expires.
    #[serde(default, deserialize_with = "absent_if_unreadable")]
    pub token_expiry: Option<DateTime<Utc>>,
    /// The Authorization Server that issued the tokens.
    #[serde(default, deserialize_with = "absent_if_empty")]
    pub auth_server_issuer: Option<Issuer>,
    /// The cached discovery document of the Authorization Server.
    #[serde(default, deserialize_with = "absent_if_unreadable")]
    pub auth_server_metadata: Option<CachedAuthServerMetadata>,
}

/// Persists the [`UserAccountSession`] of a profile.
#[cfg_attr(test, mockall::automock)]
pub trait UserAccountSessionStore: Send + Sync {
    /// Replaces the stored session of the profile. Absent values are
    /// removed.
    ///
    /// The profile is passed per call, as for a
    /// [`SecretStore`](crate::secrets::SecretStore): the tokens and their
    /// session then cannot end up in two different profiles.
    fn save(
        &mut self,
        profile_name: &ProfileName,
        session: &UserAccountSession,
    ) -> Result<(), SaveUserAccountSessionError>;
}

/// Why a session could not be saved, in terms every store can use.
#[derive(thiserror::Error, Debug)]
pub enum SaveUserAccountSessionError {
    #[error("Session store unavailable: {reason}")]
    Unavailable { reason: String },

    #[error("Invalid session store format: {reason}")]
    InvalidFormat { reason: String },

    #[error("Failed to serialize the session: {reason}")]
    Serialization { reason: String },
}

/// The session store in the default config file.
pub fn get_session_store() -> Result<Box<dyn UserAccountSessionStore>, GetCLICfgFilePathError> {
    Ok(Box::new(ConfigFileSessionStore::new(config_file()?)))
}

/// Stores a session in the table of its profile in a config file.
#[derive(Clone, Debug)]
pub struct ConfigFileSessionStore {
    path: PathBuf,
}

impl ConfigFileSessionStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

impl UserAccountSessionStore for ConfigFileSessionStore {
    fn save(
        &mut self,
        profile_name: &ProfileName,
        session: &UserAccountSession,
    ) -> Result<(), SaveUserAccountSessionError> {
        let auth_server_metadata = session
            .auth_server_metadata
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| SaveUserAccountSessionError::Serialization {
                reason: format!("authorization server metadata: {e}"),
            })?;

        toml_file::update(&self.path, |config| {
            let mut config = config.ok_or_else(|| SaveUserAccountSessionError::Unavailable {
                reason: format!("config file {} does not exist", self.path.display()),
            })?;
            let Some(profile) = toml_file::table_mut(&mut config, profile_name.as_str()) else {
                return Err(SaveUserAccountSessionError::InvalidFormat {
                    reason: format!("Profile {profile_name} is not a table"),
                });
            };

            set_or_remove(
                profile,
                TOKEN_EXPIRY,
                session
                    .token_expiry
                    .map(|expiry| expiry.to_rfc3339_opts(SecondsFormat::Secs, true)),
            );
            set_or_remove(
                profile,
                AUTH_SERVER_ISSUER,
                session.auth_server_issuer.clone().map(String::from),
            );
            set_or_remove(profile, AUTH_SERVER_METADATA, auth_server_metadata.clone());

            Ok(Some(config))
        })?;
        Ok(())
    }
}

impl From<UpdateTomlFileError<SaveUserAccountSessionError>> for SaveUserAccountSessionError {
    fn from(error: UpdateTomlFileError<SaveUserAccountSessionError>) -> Self {
        let reason = error.to_string();
        match error {
            UpdateTomlFileError::Change(e) => e,
            UpdateTomlFileError::Lock(..)
            | UpdateTomlFileError::Read(ReadTomlFileError::Read(..))
            | UpdateTomlFileError::Write(WriteTomlFileError::Write(..)) => {
                SaveUserAccountSessionError::Unavailable { reason }
            }
            UpdateTomlFileError::Read(
                ReadTomlFileError::NotUtf8(_) | ReadTomlFileError::Parse { .. },
            ) => SaveUserAccountSessionError::InvalidFormat { reason },
            UpdateTomlFileError::Write(WriteTomlFileError::Serialize(..)) => {
                SaveUserAccountSessionError::Serialization { reason }
            }
        }
    }
}

// WASI has no temp directory: `tempfile::tempdir()` and `NamedTempFile::new()` panic there.
#[cfg(all(test, not(target_os = "wasi")))]
mod tests;
