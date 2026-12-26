//! Creates a file with the owner and the permissions of the one it replaces.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, ErrorKind},
    os::unix::fs::{MetadataExt, OpenOptionsExt, fchown},
    path::Path,
};

use tracing::debug;

/// The file can hold credentials: only its owner may read a new one.
const NEW_FILE_MODE: u32 = 0o600;

/// Creates `path`, which must not exist yet, with the owner and the
/// permissions of `target`, or for its owner only when `target` does not
/// exist.
pub(super) fn create(path: &Path, target: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(NEW_FILE_MODE)
        .open(path)?;
    match fs::metadata(target) {
        Ok(metadata) => {
            // First, as only the owner may be allowed to set them.
            file.set_permissions(metadata.permissions())?;
            keep_owner(&file, &metadata);
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    Ok(file)
}

/// Gives `file` to the owner and the group of `target`. Without it, a user
/// can no longer use their own config file after root has written it. Only
/// root can give a file away, so for anyone else it is no error when this
/// fails.
///
/// `file` must be one that this process has just created: another one can
/// be a link, with which a user makes root give them any file.
pub(super) fn keep_owner(file: &File, target: &fs::Metadata) {
    if let Err(error) = fchown(file, mapped(target.uid()), mapped(target.gid())) {
        debug!(error = %error, "could not keep the owner of the file");
    }
}

/// `None` for `nobody`: a container shows an owner it does not know as
/// that, and giving a file to it would lock everyone out.
pub(super) fn mapped(id: u32) -> Option<u32> {
    const NOBODY: u32 = 65534;
    (id != NOBODY).then_some(id)
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    /// The new file could be closed to users who could read the old one.
    #[test]
    fn a_file_whose_permissions_cannot_be_read_is_not_replaced() {
        let dir = TempDir::new().unwrap();
        let not_a_directory = dir.path().join("file");
        fs::write(&not_a_directory, "").unwrap();

        let created = create(
            &dir.path().join("config.toml.tmp"),
            &not_a_directory.join("config.toml"),
        );

        assert!(created.is_err());
    }

    #[rstest::rstest]
    #[case::root(0, Some(0))]
    #[case::a_user(1000, Some(1000))]
    #[case::nobody(65534, None)]
    fn a_file_is_not_given_to_nobody(#[case] id: u32, #[case] expected: Option<u32>) {
        assert_eq!(mapped(id), expected);
    }
}
