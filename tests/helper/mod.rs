use std::path::PathBuf;

use mongodb_atlas_cli::profile_name::ProfileName;
use tempfile::NamedTempFile;

pub fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

/// A temp file with `content`, for tests that write to their config file.
pub fn file_with(content: &str) -> NamedTempFile {
    let file = NamedTempFile::new().expect("should be able to create temp file");
    std::fs::write(file.path(), content).expect("should be able to write temp file");
    file
}

/// A temp file with the content of a fixture.
pub fn copy_of_fixture(name: &str) -> NamedTempFile {
    let content =
        std::fs::read_to_string(fixture_path(name)).expect("should be able to read fixture");
    file_with(&content)
}

pub fn profile_name(name: &str) -> ProfileName {
    name.parse().expect("a valid profile name")
}
