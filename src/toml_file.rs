//! Reads and writes a TOML file as a whole, like the config file.

use std::{
    fs,
    io::{self, ErrorKind, Write},
    path::{Path, PathBuf},
};

use toml::{Table, Value};
use tracing::warn;

use crate::profile_name::go_lowercase;

#[derive(thiserror::Error, Debug)]
pub(crate) enum ReadTomlFileError {
    #[error("failed to read {0}: {1}")]
    Read(PathBuf, io::Error),
    /// Without a source: the error of the conversion holds the bytes of the
    /// file, which can be a credential.
    #[error("{0} is not valid UTF-8")]
    NotUtf8(PathBuf),
    /// The source never holds text of the file: that can be a credential.
    #[error("failed to parse {path}, line {line}: {source}")]
    Parse {
        path: PathBuf,
        line: usize,
        source: toml::de::Error,
    },
}

#[derive(thiserror::Error, Debug)]
pub(crate) enum WriteTomlFileError {
    #[error("failed to serialize {0}: {1}")]
    Serialize(PathBuf, toml::ser::Error),
    #[error("failed to write {0}: {1}")]
    Write(PathBuf, io::Error),
}

/// `None` when the file does not exist.
///
/// The names of the global properties, of the profiles and of the properties
/// of a profile are read in lowercase: the Go Atlas CLI ignores their case,
/// so `[Prod]` is the profile `prod`.
pub(crate) fn read(path: &Path) -> Result<Option<Table>, ReadTomlFileError> {
    let content = match fs::read(path) {
        Ok(content) => content,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(ReadTomlFileError::Read(path.to_path_buf(), e)),
    };
    let content =
        String::from_utf8(content).map_err(|_| ReadTomlFileError::NotUtf8(path.to_path_buf()))?;
    let root: Table = toml::from_str(&content).map_err(|e| parse_error(path, &content, e))?;

    Ok(Some(
        root.into_iter()
            .map(|(key, value)| match value {
                Value::Table(profile) => (go_lowercase(&key), Value::Table(lowercase(profile))),
                value => (go_lowercase(&key), value),
            })
            .collect(),
    ))
}

/// The error of a file that is not TOML, without the text of the file.
fn parse_error(path: &Path, content: &str, mut source: toml::de::Error) -> ReadTomlFileError {
    let line = source.span().map_or(1, |span| {
        let before = content.get(..span.start).unwrap_or(content);
        before.matches('\n').count() + 1
    });
    // The error shows the line it is about, and its `Debug` the whole file:
    // both can hold credentials.
    source.set_input(None);

    ReadTomlFileError::Parse {
        path: path.to_path_buf(),
        line,
        source,
    }
}

/// The table with its keys in lowercase. Of two keys that only differ in
/// case, the later one wins.
fn lowercase(table: Table) -> Table {
    table
        .into_iter()
        .map(|(key, value)| (go_lowercase(&key), value))
        .collect()
}

/// Why [`update`] failed. `E` is the error of the change itself.
#[derive(thiserror::Error, Debug)]
pub(crate) enum UpdateTomlFileError<E> {
    #[error("failed to lock {0}: {1}")]
    Lock(PathBuf, io::Error),
    #[error(transparent)]
    Read(#[from] ReadTomlFileError),
    #[error(transparent)]
    Change(E),
    #[error(transparent)]
    Write(#[from] WriteTomlFileError),
}

/// Reads the file, lets `change` decide on its new content and writes that,
/// as one step: no other `update` of the same file runs in between, in this
/// process or another one. WASI is not guarded: it has no file locks.
///
/// `change` gets `None` when the file does not exist, and returns `None` to
/// leave the file as it is. It can run twice when the directory of the file does
/// not exist yet: the first run, with `None`, only tells whether it writes. A
/// symlink is followed, so a write replaces the file it points at and not the
/// link.
pub(crate) fn update<E>(
    path: &Path,
    mut change: impl FnMut(Option<Table>) -> Result<Option<Table>, E>,
) -> Result<(), UpdateTomlFileError<E>> {
    let path = resolve(path).map_err(|e| UpdateTomlFileError::Lock(path.to_path_buf(), e))?;

    if let Some(directory) = missing_directory(&path) {
        // The lock file lives in the directory, so there is nothing to lock
        // yet. This first run only tells whether the change writes: one that
        // does not leaves no directory behind.
        if change(None).map_err(UpdateTomlFileError::Change)?.is_none() {
            return Ok(());
        }
        fs::create_dir_all(directory).map_err(|e| WriteTomlFileError::Write(path.clone(), e))?;
    }
    update_locked(&path, change)
}

/// The update itself. The directory of `path` exists.
fn update_locked<E>(
    path: &Path,
    mut change: impl FnMut(Option<Table>) -> Result<Option<Table>, E>,
) -> Result<(), UpdateTomlFileError<E>> {
    let _lock =
        lock::exclusive(path).map_err(|e| UpdateTomlFileError::Lock(path.to_path_buf(), e))?;
    let current = read(path)?;
    if let Some(changed) = change(current).map_err(UpdateTomlFileError::Change)? {
        write(path, &changed)?;
    }
    Ok(())
}

/// The directory of `path`, when it does not exist.
fn missing_directory(path: &Path) -> Option<&Path> {
    path.parent()
        .filter(|directory| !directory.as_os_str().is_empty() && !directory.exists())
}

/// Replaces the file `target` in one step: a crash or a full disk halfway
/// leaves the old content, never a truncated file.
///
/// Comments and formatting of the old file are lost.
fn write(target: &Path, table: &Table) -> Result<(), WriteTomlFileError> {
    let content = toml::to_string(table)
        .map_err(|e| WriteTomlFileError::Serialize(target.to_path_buf(), e))?;

    replace(&temp_path(target), target, &content)
        .map_err(|e| WriteTomlFileError::Write(target.to_path_buf(), e))
}

/// The file `path` stands for: the target when it is a symlink.
fn resolve(path: &Path) -> io::Result<PathBuf> {
    match fs::canonicalize(path) {
        Ok(target) => Ok(target),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(dangling_target(path)),
        Err(e) => Err(e),
    }
}

/// The file at the end of the symlinks that start at `path`, which does not
/// exist yet. `path` itself when it is not a symlink.
///
/// It ends: a chain of links that loops makes `canonicalize` fail with
/// another error than `NotFound`, so `resolve` never gets here with one.
fn dangling_target(path: &Path) -> PathBuf {
    let mut target = path.to_path_buf();
    while let Ok(next) = fs::read_link(&target) {
        target = match target.parent() {
            Some(directory) => directory.join(next),
            None => next,
        };
    }
    target
}

/// Writes `content` to `temp_path` and moves that over `target`.
fn replace(temp_path: &Path, target: &Path, content: &str) -> io::Result<()> {
    write_temp_file(temp_path, target, content)
        .and_then(|()| fs::rename(temp_path, target))
        .inspect_err(|_| remove_temp_file(temp_path))
}

/// Next to the target, so the rename stays on one file system.
///
/// One name per target is enough: the lock of [`update_locked`] keeps a
/// second writer out.
#[cfg(not(target_os = "wasi"))]
fn temp_path(target: &Path) -> PathBuf {
    target.with_added_extension("tmp")
}

/// Next to the target, so the rename stays on one file system.
///
/// WASI has no lock, so there the name is random: a second component that
/// writes the same file must not truncate the temp file of this one.
#[cfg(target_os = "wasi")]
fn temp_path(target: &Path) -> PathBuf {
    let random = wasip3::random::random::get_random_u64();
    target.with_added_extension(format!("{random:016x}.tmp"))
}

fn write_temp_file(temp_path: &Path, target: &Path, content: &str) -> io::Result<()> {
    // One that a crash left behind can be read-only.
    remove_temp_file(temp_path);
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

// Edits of a table that was read.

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

/// The table under `key`, created when it is missing. `None` when `key` holds
/// something else.
pub(crate) fn table_mut<'a>(root: &'a mut Table, key: &str) -> Option<&'a mut Table> {
    root.entry(key)
        .or_insert_with(|| Value::Table(Table::new()))
        .as_table_mut()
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

    /// Creates `path`, which must not exist yet, with the permissions of
    /// `target`, or for its owner only when `target` does not exist.
    pub(super) fn create(path: &Path, target: &Path) -> io::Result<File> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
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

    /// Creates `path`. The permissions of `_target` are not taken over.
    pub(super) fn create(path: &Path, _target: &Path) -> io::Result<File> {
        File::create(path)
    }
}

#[cfg(not(target_os = "wasi"))]
mod lock {
    use std::{
        fs::{File, OpenOptions},
        io,
        path::Path,
    };

    /// An exclusive lock, held until this is dropped.
    pub(super) struct Guard {
        _file: File,
    }

    /// The lock is on a file of its own next to `path`, because `path` itself
    /// is replaced by every write.
    pub(super) fn exclusive(path: &Path) -> io::Result<Guard> {
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(path.with_added_extension("lock"))?;
        file.lock()?;
        Ok(Guard { _file: file })
    }
}

#[cfg(target_os = "wasi")]
mod lock {
    use std::{io, path::Path};

    /// Guards nothing: WASI has no file locks.
    pub(super) struct Guard;

    /// An update is not guarded against another component that updates the
    /// same file.
    pub(super) fn exclusive(_path: &Path) -> io::Result<Guard> {
        Ok(Guard)
    }
}

// WASI has no temp directory: `tempfile::tempdir()` and `NamedTempFile::new()` panic there.
#[cfg(all(test, not(target_os = "wasi")))]
mod tests {
    use std::convert::Infallible;

    use tempfile::TempDir;

    use super::*;

    fn table(content: &str) -> Table {
        toml::from_str(content).unwrap()
    }

    /// A relative file name has the empty path as its parent, which is the
    /// current directory and not one to create.
    #[test]
    fn a_file_name_without_a_directory_has_no_missing_directory() {
        assert_eq!(missing_directory(Path::new("config.toml")), None);
    }

    #[test]
    fn a_written_table_is_read_back() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("config.toml");
        let written = table("version = 3\n[default]\norg_id = 'a'");

        write(&path, &written).unwrap();

        assert_eq!(read(&path).unwrap(), Some(written));
    }

    #[test]
    fn the_names_of_profiles_and_properties_are_read_in_lowercase() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(
            &path,
            "Version = 3\n[Prod]\nORG_ID = 'a'\n[Prod.Nested]\nKey = 1",
        )
        .unwrap();

        assert_eq!(
            read(&path).unwrap(),
            Some(table(
                "version = 3\n[prod]\norg_id = 'a'\n[prod.nested]\nKey = 1"
            ))
        );
    }

    #[test]
    fn of_two_names_that_only_differ_in_case_the_later_one_is_read() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, "[default]\norg_id = 'a'\nORG_ID = 'b'").unwrap();

        assert_eq!(read(&path).unwrap(), Some(table("[default]\norg_id = 'b'")));
    }

    #[test]
    fn a_write_leaves_no_temp_file_behind() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("config.toml");

        write(&path, &table("version = 3")).unwrap();

        let files: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(files, ["config.toml"]);
    }

    #[test]
    fn a_missing_file_is_read_as_none() {
        let dir = TempDir::new().unwrap();

        assert_eq!(read(&dir.path().join("config.toml")).unwrap(), None);
    }

    #[test]
    fn a_file_that_cannot_be_read_is_a_read_error() {
        let dir = TempDir::new().unwrap();

        assert!(matches!(read(dir.path()), Err(ReadTomlFileError::Read(..))));
    }

    #[test]
    fn a_file_that_is_not_utf8_is_an_error_without_its_bytes() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, b"private_api_key = 'S3CR3T\xff'").unwrap();

        let error = read(&path).unwrap_err();

        assert!(matches!(error, ReadTomlFileError::NotUtf8(_)));
        assert!(!format!("{error} {error:?}").contains("S3CR3T"));
    }

    #[test]
    fn a_file_that_is_not_toml_is_a_parse_error() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, "not toml").unwrap();

        assert!(matches!(read(&path), Err(ReadTomlFileError::Parse { .. })));
    }

    #[test]
    fn a_parse_error_names_the_line_and_shows_nothing_of_the_file() {
        let file = crate::test_files::file_with(crate::test_files::NOT_TOML_WITH_A_SECRET);

        let error = read(file.path()).unwrap_err();

        assert!(error.to_string().contains("line 3"), "{error}");
        assert!(!crate::test_files::shows_the_secret(&error));
    }

    #[test]
    fn a_failed_write_leaves_the_original_intact() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, "version = 3\n").unwrap();
        // The temp file cannot be created where a directory is in the way.
        let temp_path = dir.path().join("in-the-way");
        fs::create_dir(&temp_path).unwrap();

        let result = replace(&temp_path, &path, "version = 4\n");

        assert!(result.is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "version = 3\n");
    }

    #[test]
    fn a_failed_write_leaves_no_temp_file_behind() {
        let dir = TempDir::new().unwrap();
        // The rename fails where a directory is in the way.
        let target = dir.path().join("config.toml");
        fs::create_dir(&target).unwrap();
        let temp_path = dir.path().join("config.toml.tmp");

        let result = replace(&temp_path, &target, "version = 4\n");

        assert!(result.is_err());
        assert!(!temp_path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_write_through_a_symlink_replaces_its_target() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("real.toml");
        let link = dir.path().join("config.toml");
        fs::write(&target, "version = 3\n").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();

        update(&link, |_| Ok::<_, Infallible>(Some(table("version = 4")))).unwrap();

        assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!(fs::read_to_string(&target).unwrap(), "version = 4\n");
    }

    #[cfg(unix)]
    #[test]
    fn a_write_through_a_dangling_symlink_creates_its_target() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("real.toml");
        let link = dir.path().join("config.toml");
        std::os::unix::fs::symlink("real.toml", &link).unwrap();

        update(&link, |_| Ok::<_, Infallible>(Some(table("version = 4")))).unwrap();

        assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!(fs::read_to_string(&target).unwrap(), "version = 4\n");
    }

    #[cfg(unix)]
    #[test]
    fn a_write_through_a_chain_of_dangling_symlinks_creates_the_last_target() {
        let dir = TempDir::new().unwrap();
        let link = dir.path().join("config.toml");
        let second_link = dir.path().join("a.toml");
        std::os::unix::fs::symlink("a.toml", &link).unwrap();
        std::os::unix::fs::symlink("real.toml", &second_link).unwrap();

        update(&link, |_| Ok::<_, Infallible>(Some(table("version = 4")))).unwrap();

        assert!(fs::symlink_metadata(&second_link).unwrap().is_symlink());
        assert_eq!(
            fs::read_to_string(dir.path().join("real.toml")).unwrap(),
            "version = 4\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn an_update_through_a_loop_of_symlinks_is_an_error() {
        let dir = TempDir::new().unwrap();
        let link = dir.path().join("config.toml");
        std::os::unix::fs::symlink("a.toml", &link).unwrap();
        std::os::unix::fs::symlink("config.toml", dir.path().join("a.toml")).unwrap();

        let result = update(&link, |_| Ok::<_, Infallible>(Some(table("version = 4"))));

        assert!(matches!(result, Err(UpdateTomlFileError::Lock(..))));
    }

    #[test]
    fn update_writes_what_the_change_returns() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, "version = 3\n").unwrap();

        update(&path, |current| {
            let mut config = current.unwrap();
            config.insert("org_id".to_string(), "a".into());
            Ok::<_, Infallible>(Some(config))
        })
        .unwrap();

        assert_eq!(
            read(&path).unwrap(),
            Some(table("version = 3\norg_id = 'a'"))
        );
    }

    #[test]
    fn update_gives_the_change_none_for_a_missing_file() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("config.toml");
        let mut seen = None;

        update(&path, |current| {
            seen = Some(current);
            Ok::<_, Infallible>(None)
        })
        .unwrap();

        assert_eq!(seen, Some(None));
    }

    #[test]
    fn update_leaves_the_file_alone_when_the_change_returns_none() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, "# a comment\nversion = 3\n").unwrap();

        update(&path, |_| Ok::<_, Infallible>(None)).unwrap();

        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "# a comment\nversion = 3\n"
        );
    }

    #[test]
    fn update_leaves_the_file_alone_when_the_change_fails() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, "version = 3\n").unwrap();

        let result = update(&path, |_| Err("no"));

        assert!(matches!(result, Err(UpdateTomlFileError::Change("no"))));
        assert_eq!(fs::read_to_string(&path).unwrap(), "version = 3\n");
    }

    #[test]
    fn an_update_that_writes_nothing_creates_nothing_in_a_missing_directory() {
        let dir = TempDir::new().unwrap();
        let directory = dir.path().join("atlascli");

        update(&directory.join("config.toml"), |_| {
            Ok::<_, Infallible>(None)
        })
        .unwrap();

        assert!(!directory.exists());
    }

    #[test]
    fn an_update_that_writes_creates_a_missing_directory() {
        let dir = TempDir::new().unwrap();
        let path = dir
            .path()
            .join("atlascli")
            .join("nested")
            .join("config.toml");

        update(&path, |current| {
            assert_eq!(current, None);
            Ok::<_, Infallible>(Some(table("version = 3")))
        })
        .unwrap();

        assert_eq!(read(&path).unwrap(), Some(table("version = 3")));
    }

    #[test]
    fn concurrent_updates_do_not_lose_a_write() {
        const WRITERS: i64 = 8;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, "n = 0\n").unwrap();

        std::thread::scope(|scope| {
            for _ in 0..WRITERS {
                scope.spawn(|| {
                    update(&path, |current| {
                        let mut config = current.unwrap();
                        let n = config["n"].as_integer().unwrap();
                        // Give the other writers time to read the old value.
                        std::thread::yield_now();
                        config.insert("n".to_string(), (n + 1).into());
                        Ok::<_, Infallible>(Some(config))
                    })
                    .unwrap();
                });
            }
        });

        assert_eq!(read(&path).unwrap(), Some(table(&format!("n = {WRITERS}"))));
    }

    #[test]
    fn concurrent_first_updates_in_a_missing_directory_do_not_lose_a_write() {
        const WRITERS: usize = 8;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("atlascli").join("config.toml");
        let start = std::sync::Barrier::new(WRITERS);

        std::thread::scope(|scope| {
            for writer in 0..WRITERS {
                let (path, start) = (&path, &start);
                scope.spawn(move || {
                    start.wait();
                    update(path, |current| {
                        let mut config = current.unwrap_or_default();
                        config.insert(format!("writer{writer}"), true.into());
                        Ok::<_, Infallible>(Some(config))
                    })
                    .unwrap();
                });
            }
        });

        assert_eq!(read(&path).unwrap().unwrap().len(), WRITERS);
    }

    #[rstest::rstest]
    #[case::missing("", Some(""))]
    #[case::a_table("[default]\norg_id = 'a'", Some("org_id = 'a'"))]
    #[case::not_a_table("default = 'cloud'", None)]
    fn table_mut_is_the_table_under_the_key(#[case] root: &str, #[case] expected: Option<&str>) {
        let mut root = table(root);

        let found = table_mut(&mut root, "default").cloned();

        assert_eq!(found, expected.map(table));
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

    #[cfg(unix)]
    #[test]
    fn a_new_file_is_for_its_owner_only_when_a_temp_file_was_left_behind() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("config.toml");
        let left_behind = temp_path(&path);
        fs::write(&left_behind, "").unwrap();
        fs::set_permissions(&left_behind, fs::Permissions::from_mode(0o644)).unwrap();

        write(&path, &table("version = 3")).unwrap();

        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    /// A temp file has the permissions of its target.
    #[cfg(unix)]
    #[test]
    fn a_read_only_temp_file_that_was_left_behind_is_replaced() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("config.toml");
        for file in [&path, &temp_path(&path)] {
            fs::write(file, "version = 2").unwrap();
            fs::set_permissions(file, fs::Permissions::from_mode(0o400)).unwrap();
        }

        write(&path, &table("version = 3")).unwrap();

        assert_eq!(read(&path).unwrap(), Some(table("version = 3")));
    }

    #[test]
    fn set_or_remove_sets_a_value_and_removes_an_absent_one() {
        let mut profile = table("org_id = 'a'\nproject_id = 'b'");

        set_or_remove(&mut profile, "org_id", Some("c".to_string()));
        set_or_remove(&mut profile, "project_id", None);

        assert_eq!(profile, table("org_id = 'c'"));
    }

    /// On WASI the name of the temp file is random.
    #[cfg(not(target_os = "wasi"))]
    #[test]
    fn an_update_that_cannot_be_written_is_an_error() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("config.toml");
        // The temp file cannot be created where a directory is in the way.
        fs::create_dir(temp_path(&path)).unwrap();

        let result = update(&path, |_| Ok::<_, Infallible>(Some(table("version = 3"))));

        assert!(matches!(
            result,
            Err(UpdateTomlFileError::Write(WriteTomlFileError::Write(..)))
        ));
    }

    /// The new file could be closed to users who could read the old one.
    #[cfg(unix)]
    #[test]
    fn a_file_whose_permissions_cannot_be_read_is_not_replaced() {
        let dir = TempDir::new().unwrap();
        let not_a_directory = dir.path().join("file");
        fs::write(&not_a_directory, "").unwrap();

        let created = permissions::create(
            &dir.path().join("config.toml.tmp"),
            &not_a_directory.join("config.toml"),
        );

        assert!(created.is_err());
    }
}
