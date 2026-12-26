//! Temp files for the unit tests of what reads and writes the config file.

use std::path::PathBuf;

use tempfile::NamedTempFile;

use crate::profile_name::ProfileName;
use crate::toml_file::WriteTomlFileError;

/// A temp file with `content`.
pub(crate) fn file_with(content: &str) -> NamedTempFile {
    let file = NamedTempFile::new().expect("should be able to create temp file");
    std::fs::write(file.path(), content).expect("should be able to write temp file");
    file
}

/// What is in `file` now.
pub(crate) fn content(file: &NamedTempFile) -> String {
    std::fs::read_to_string(file.path()).expect("should be able to read temp file")
}

/// What both credentials in [`NOT_TOML_WITH_A_SECRET`] start with.
pub(crate) const SECRET: &str = "S3CR3T";

/// A config file with a credential on the line that is not TOML, and one on
/// a line that is.
pub(crate) const NOT_TOML_WITH_A_SECRET: &str =
    "[default]\nclient_secret = 'S3CR3T-1'\nprivate_api_key = 'S3CR3T-2\n";

/// Whether the message or the `Debug` output of `error` shows [`SECRET`].
pub(crate) fn shows_the_secret(error: &(impl std::fmt::Display + std::fmt::Debug)) -> bool {
    error.to_string().contains(SECRET) || format!("{error:?}").contains(SECRET)
}

pub(crate) fn profile_name(name: &str) -> ProfileName {
    name.parse().expect("a valid profile name")
}

/// Why a file could not be locked, read or written.
pub(crate) fn io_error() -> std::io::Error {
    std::io::ErrorKind::PermissionDenied.into()
}

/// A config that could not be written as TOML.
pub(crate) fn serialize_error() -> WriteTomlFileError {
    WriteTomlFileError::Serialize(
        PathBuf::new(),
        <toml::ser::Error as serde::ser::Error>::custom("x"),
    )
}
