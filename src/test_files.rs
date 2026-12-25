//! Temp files for the unit tests of what reads and writes the config file.

use tempfile::NamedTempFile;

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
