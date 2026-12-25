//! Reads and writes a TOML file as a whole, like the config file.

use std::{
    fs,
    io::{self, ErrorKind, Write},
    path::{Path, PathBuf},
};

use toml::Table;
use tracing::warn;

#[derive(thiserror::Error, Debug)]
pub(crate) enum ReadTomlFileError {
    #[error("failed to read {0}: {1}")]
    Read(PathBuf, io::Error),
    #[error("failed to parse {0}: {1}")]
    Parse(PathBuf, toml::de::Error),
}

#[derive(thiserror::Error, Debug)]
pub(crate) enum WriteTomlFileError {
    #[error("failed to serialize {0}: {1}")]
    Serialize(PathBuf, toml::ser::Error),
    #[error("failed to write {0}: {1}")]
    Write(PathBuf, io::Error),
}

/// `None` when the file does not exist.
pub(crate) fn read(path: &Path) -> Result<Option<Table>, ReadTomlFileError> {
    let content = match fs::read_to_string(path) {
        Ok(content) => content,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(ReadTomlFileError::Read(path.to_path_buf(), e)),
    };
    toml::from_str(&content)
        .map(Some)
        .map_err(|e| ReadTomlFileError::Parse(path.to_path_buf(), e))
}

/// Replaces the file in one step: a crash or a full disk halfway leaves the
/// old content, never a truncated file.
///
/// Comments and formatting of the old file are lost.
pub(crate) fn write(path: &Path, table: &Table) -> Result<(), WriteTomlFileError> {
    let content =
        toml::to_string(table).map_err(|e| WriteTomlFileError::Serialize(path.to_path_buf(), e))?;
    let temp_path = temp_path(path);

    let written =
        write_temp_file(&temp_path, path, &content).and_then(|()| fs::rename(&temp_path, path));

    written.map_err(|e| {
        remove_temp_file(&temp_path);
        WriteTomlFileError::Write(path.to_path_buf(), e)
    })
}

/// Sets `key` to `value`, or removes it when there is no value.
pub(crate) fn set_or_remove(table: &mut Table, key: &str, value: Option<String>) {
    match value {
        Some(value) => {
            table.insert(key.to_string(), value.into());
        }
        None => {
            table.remove(key);
        }
    }
}

/// Next to the target, so the rename stays on one file system.
fn temp_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(format!(".{}.tmp", writer_id()));
    PathBuf::from(name)
}

/// Keeps two processes from writing the same temp file.
#[cfg(not(target_os = "wasi"))]
fn writer_id() -> u32 {
    std::process::id()
}

/// A component has no process id.
#[cfg(target_os = "wasi")]
fn writer_id() -> u32 {
    0
}

fn write_temp_file(temp_path: &Path, target: &Path, content: &str) -> io::Result<()> {
    let mut file = permissions::create(temp_path, target)?;
    file.write_all(content.as_bytes())?;
    file.sync_all()
}

fn remove_temp_file(temp_path: &Path) {
    match fs::remove_file(temp_path) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => warn!(path = %temp_path.display(), error = %e, "failed to remove temp file"),
    }
}

#[cfg(unix)]
mod permissions {
    use std::{
        fs::{self, File, OpenOptions},
        io::{self, ErrorKind},
        os::unix::fs::OpenOptionsExt,
        path::Path,
    };

    /// The file can hold credentials: only its owner may read a new one.
    const NEW_FILE_MODE: u32 = 0o600;

    /// Creates `path` with the permissions of `target`, or for its owner
    /// only when `target` does not exist.
    pub(super) fn create(path: &Path, target: &Path) -> io::Result<File> {
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(NEW_FILE_MODE)
            .open(path)?;
        match fs::metadata(target) {
            Ok(metadata) => file.set_permissions(metadata.permissions())?,
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        Ok(file)
    }
}

#[cfg(not(unix))]
mod permissions {
    use std::{fs::File, io, path::Path};

    /// Creates `path`. There are no permissions to take over from `_target`.
    pub(super) fn create(path: &Path, _target: &Path) -> io::Result<File> {
        File::create(path)
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    fn table(content: &str) -> Table {
        toml::from_str(content).unwrap()
    }

    #[test]
    fn a_written_table_is_read_back() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("config.toml");
        let written = table("version = 3\n[default]\norg_id = 'a'");

        write(&path, &written).unwrap();

        assert_eq!(read(&path).unwrap(), Some(written));
        assert!(!temp_path(&path).exists());
    }

    #[test]
    fn a_missing_file_is_read_as_none() {
        let dir = TempDir::new().unwrap();

        assert_eq!(read(&dir.path().join("config.toml")).unwrap(), None);
    }

    #[test]
    fn a_file_that_is_not_toml_is_a_parse_error() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, "not toml").unwrap();

        assert!(matches!(read(&path), Err(ReadTomlFileError::Parse(..))));
    }

    #[test]
    fn a_failed_write_leaves_the_original_intact() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, "version = 3\n").unwrap();
        // The temp file cannot be created where a directory is in the way.
        fs::create_dir(temp_path(&path)).unwrap();

        let result = write(&path, &table("version = 4"));

        assert!(matches!(result, Err(WriteTomlFileError::Write(..))));
        assert_eq!(fs::read_to_string(&path).unwrap(), "version = 3\n");
    }

    #[cfg(unix)]
    #[rstest::rstest]
    #[case::existing_file(Some(0o640), 0o640)]
    #[case::new_file(None, 0o600)]
    fn a_written_file_keeps_its_permissions(#[case] existing: Option<u32>, #[case] expected: u32) {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("config.toml");
        if let Some(mode) = existing {
            fs::write(&path, "").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        }

        write(&path, &table("version = 3")).unwrap();

        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, expected);
    }

    #[test]
    fn set_or_remove_sets_a_value_and_removes_an_absent_one() {
        let mut profile = table("org_id = 'a'\nproject_id = 'b'");

        set_or_remove(&mut profile, "org_id", Some("c".to_string()));
        set_or_remove(&mut profile, "project_id", None);

        assert_eq!(profile, table("org_id = 'c'"));
    }
}
