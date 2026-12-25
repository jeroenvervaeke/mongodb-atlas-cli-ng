//! The part of a `user_account` login that is not secret.
//!
//! The Go Atlas CLI keeps it in the profile of the config file, also when
//! the tokens themselves live in the keyring.

use std::{fmt, path::PathBuf, str::FromStr};

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Deserializer, de};
use tracing::warn;

use super::auth_server::CachedAuthServerMetadata;
use crate::{
    https_url::HttpsUrl,
    path::{GetCLICfgFilePathError, config_file},
    secrets::ProfileName,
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
    pub auth_server_issuer: Option<HttpsUrl>,
    /// The cached discovery document of the Authorization Server.
    #[serde(default, deserialize_with = "absent_if_unreadable")]
    pub auth_server_metadata: Option<CachedAuthServerMetadata>,
}

/// Persists the [`UserAccountSession`] of one profile.
#[cfg_attr(test, mockall::automock)]
pub trait UserAccountSessionStore: Send + Sync {
    /// Replaces the stored session. Absent values are removed.
    fn save(&mut self, session: &UserAccountSession) -> Result<(), SaveUserAccountSessionError>;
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

/// The session store for `profile_name` in the default config file.
pub fn get_session_store(
    profile_name: &ProfileName,
) -> Result<Box<dyn UserAccountSessionStore>, GetCLICfgFilePathError> {
    Ok(Box::new(ConfigFileSessionStore::new(
        config_file()?,
        profile_name.clone(),
    )))
}

/// Stores the session in the table of one profile of a config file.
#[derive(Clone, Debug)]
pub struct ConfigFileSessionStore {
    path: PathBuf,
    profile_name: ProfileName,
}

impl ConfigFileSessionStore {
    pub fn new(path: impl Into<PathBuf>, profile_name: ProfileName) -> Self {
        Self {
            path: path.into(),
            profile_name,
        }
    }
}

impl UserAccountSessionStore for ConfigFileSessionStore {
    fn save(&mut self, session: &UserAccountSession) -> Result<(), SaveUserAccountSessionError> {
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
            let Some(profile) = toml_file::table_mut(&mut config, self.profile_name.as_str())
            else {
                return Err(SaveUserAccountSessionError::InvalidFormat {
                    reason: format!("Profile {} is not a table", self.profile_name),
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
            set_or_remove(profile, AUTH_SERVER_METADATA, auth_server_metadata);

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
            UpdateTomlFileError::Read(ReadTomlFileError::Parse(..)) => {
                SaveUserAccountSessionError::InvalidFormat { reason }
            }
            UpdateTomlFileError::Write(WriteTomlFileError::Serialize(..)) => {
                SaveUserAccountSessionError::Serialization { reason }
            }
        }
    }
}

/// The Go Atlas CLI clears a property by writing an empty string.
fn non_empty_string<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    Ok(Option::<String>::deserialize(deserializer)?.filter(|value| !value.is_empty()))
}

pub(super) fn absent_if_empty<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: FromStr,
    T::Err: fmt::Display,
{
    non_empty_string(deserializer)?
        .map(|value| value.parse().map_err(de::Error::custom))
        .transpose()
}

fn absent_if_unreadable<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: FromStr,
    T::Err: fmt::Display,
{
    Ok(non_empty_string(deserializer)?.and_then(|value| {
        value
            .parse()
            .inspect_err(|e| warn!(error = %e, "ignoring unreadable profile property"))
            .ok()
    }))
}

// `tempfile` does not build for WASI.
#[cfg(all(test, not(target_os = "wasi")))]
mod tests;
