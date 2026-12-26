//! Replaces a file as a whole.

use std::{
    fs,
    io::{self, ErrorKind, Write},
    path::{Path, PathBuf},
};

use tracing::warn;

use super::permissions;

/// Writes `content` to `temp_path` and moves that over `target`. Linux refuses
/// to move a file over a mount point.
pub(super) fn replace(temp_path: &Path, target: &Path, content: &str) -> io::Result<()> {
    write_temp_file(temp_path, target, content)
        .and_then(|()| match fs::rename(temp_path, target) {
            #[cfg(unix)]
            Err(e) if e.kind() == ErrorKind::ResourceBusy => {
                write_in_place(target, content)?;
                remove_temp_file(temp_path);
                Ok(())
            }
            renamed => renamed,
        })
        .inspect_err(|_| remove_temp_file(temp_path))
}

/// Overwrites `target`, and puts the old content back when that fails, as on
/// a full disk.
#[cfg(unix)]
fn write_in_place(target: &Path, content: &str) -> io::Result<()> {
    use std::io::{Read, Seek};
    use std::os::unix::fs::MetadataExt;

    let mut file = fs::OpenOptions::new().read(true).write(true).open(target)?;
    // Opening follows a link. One that was put there since `resolve` could make
    // root overwrite any file.
    let (opened, named) = (file.metadata()?, fs::symlink_metadata(target)?);
    if (opened.dev(), opened.ino()) != (named.dev(), named.ino()) {
        return Err(io::Error::other("the file was replaced by a link"));
    }
    let mut old_content = Vec::new();
    file.read_to_end(&mut old_content)?;

    let mut overwrite = |content: &[u8]| {
        file.set_len(0)?;
        file.rewind()?;
        file.write_all(content)?;
        file.sync_all()
    };
    overwrite(content.as_bytes()).inspect_err(|_| {
        if let Err(e) = overwrite(&old_content) {
            warn!(path = %target.display(), error = %e, "failed to restore the file");
        }
    })
}

/// Next to the target, so the rename stays on one file system.
///
/// One name per target is enough: the lock of
/// [`update_locked`](super::update_locked) keeps a second writer out.
#[cfg(not(target_os = "wasi"))]
pub(super) fn temp_path(target: &Path) -> PathBuf {
    target.with_added_extension("tmp")
}

/// Next to the target, so the rename stays on one file system.
///
/// WASI has no lock, so there the name is random: a second component that
/// writes the same file must not truncate the temp file of this one.
#[cfg(target_os = "wasi")]
pub(super) fn temp_path(target: &Path) -> PathBuf {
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

// WASI has no temp directory: `tempfile::tempdir()` and `NamedTempFile::new()` panic there.
#[cfg(all(test, not(target_os = "wasi")))]
mod tests {
    use tempfile::TempDir;

    use super::*;

    /// `config.tmp` could be a file of the user.
    #[test]
    fn the_temp_file_has_the_whole_file_name_with_tmp_added() {
        assert_eq!(
            temp_path(Path::new("config.toml")),
            Path::new("config.toml.tmp")
        );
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
    fn a_file_that_is_written_in_place_has_only_the_new_content() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, "longer than the new content").unwrap();

        write_in_place(&path, "new").unwrap();

        assert_eq!(fs::read_to_string(&path).unwrap(), "new");
    }

    #[cfg(unix)]
    #[test]
    fn a_link_is_not_written_in_place() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target");
        fs::write(&target, "old").unwrap();
        let link = dir.path().join("config.toml");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let result = write_in_place(&link, "new");

        assert!(result.is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), "old");
    }

    #[cfg(target_os = "linux")]
    #[ignore = "needs root"]
    #[test]
    fn a_write_in_place_that_does_not_fit_leaves_the_old_content() {
        let dir = TempDir::new().unwrap();
        mount(&["-t", "tmpfs", "-o", "size=4k", "tmpfs"], dir.path());
        let path = dir.path().join("config.toml");
        fs::write(&path, "old").unwrap();

        let result = write_in_place(&path, &"x".repeat(100_000));

        let left = fs::read_to_string(&path);
        unmount(dir.path());
        assert!(result.is_err());
        assert_eq!(left.unwrap(), "old");
    }

    #[cfg(target_os = "linux")]
    #[ignore = "needs root"]
    #[test]
    fn a_file_that_is_a_mount_point_is_written_in_place() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, "a = 'longer than the new content'").unwrap();
        mount(&["--bind", path.to_str().unwrap()], &path);

        let result = replace(&temp_path(&path), &path, "b = 1");

        let written = fs::read_to_string(&path);
        unmount(&path);
        result.unwrap();
        assert_eq!(written.unwrap(), "b = 1");
        assert!(!temp_path(&path).exists());
    }

    #[cfg(target_os = "linux")]
    fn mount(arguments: &[&str], path: &Path) {
        let mut command = std::process::Command::new("mount");
        assert!(
            command
                .args(arguments)
                .arg(path)
                .status()
                .unwrap()
                .success()
        );
    }

    #[cfg(target_os = "linux")]
    fn unmount(path: &Path) {
        let mut command = std::process::Command::new("umount");
        assert!(command.arg(path).status().unwrap().success());
    }
}
