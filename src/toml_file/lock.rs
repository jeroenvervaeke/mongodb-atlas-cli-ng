//! Keeps a second update of the same file out.

use std::{
    fs::{File, OpenOptions},
    io::{self, ErrorKind},
    path::Path,
};

/// An exclusive lock, held until this is dropped.
pub(super) struct Guard {
    _file: File,
}

/// The lock is on a file of its own next to `path`, because `path` itself
/// is replaced by every write.
pub(super) fn exclusive(path: &Path) -> io::Result<Guard> {
    let lock_path = path.with_added_extension("lock");
    // Two opens and not one with `create(true)`: only a lock file that is new
    // is given to the owner of `path`, who has to be able to open it later. One
    // that exists can be a link, with which a user makes root give them any file.
    let created = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&lock_path);
    let file = match created {
        Ok(file) => {
            #[cfg(unix)]
            if let Ok(metadata) = std::fs::metadata(path) {
                super::permissions::keep_owner(&file, &metadata);
            }
            file
        }
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            OpenOptions::new().write(true).open(&lock_path)?
        }
        Err(e) => return Err(e),
    };
    file.lock()?;
    Ok(Guard { _file: file })
}
