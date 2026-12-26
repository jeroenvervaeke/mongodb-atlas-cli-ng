use std::path::PathBuf;

#[cfg(not(target_os = "wasi"))]
use dirs::config_dir;
use thiserror::Error;
#[cfg(target_os = "wasi")]
use wasi::config_dir;

#[cfg(target_os = "wasi")]
mod wasi;

/// Why [`config_directory`] failed.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum GetCLICfgDirectoryError {
    #[error("Could not determine config directory")]
    CouldNotDetermineConfigDir,
}

/// Get the path to the config directory for the current platform
///
/// - On macOS, this is `~/Library/Application Support/atlascli`
/// - On Linux, this is `$XDG_CONFIG_HOME/atlascli`, else `~/.config/atlascli`
/// - On Windows, this is `%APPDATA%\atlascli`
/// - On WASI, this is `$XDG_CONFIG_HOME/atlascli`, else `$HOME/.config/atlascli`
pub fn config_directory() -> Result<PathBuf, GetCLICfgDirectoryError> {
    // Get the config directory for the current platform
    let config_dir = config_dir().ok_or(GetCLICfgDirectoryError::CouldNotDetermineConfigDir)?;

    // Join the config directory with "atlascli"
    // On macOS, this is ~/Library/Application Support/atlascli
    let cli_config_dir = config_dir.join("atlascli");

    // Return the path to the config directory
    Ok(cli_config_dir)
}

/// Why [`config_file`] failed.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum GetCLICfgFilePathError {
    #[error("Could not determine config directory")]
    CouldNotDetermineConfigDir {
        #[from]
        source: GetCLICfgDirectoryError,
    },
}

/// Get the path to the config file for the current platform
///
/// - On macOS, this is `~/Library/Application Support/atlascli/config.toml`
/// - On Linux, this is `$XDG_CONFIG_HOME/atlascli/config.toml`, else
///   `~/.config/atlascli/config.toml`
/// - On Windows, this is `%APPDATA%\atlascli\config.toml`
/// - On WASI, this is `$XDG_CONFIG_HOME/atlascli/config.toml`, else
///   `$HOME/.config/atlascli/config.toml`
pub fn config_file() -> Result<PathBuf, GetCLICfgFilePathError> {
    // Get the path to the config directory for the current platform
    let cli_config_dir = config_directory()?;

    // Join the config directory with "config.toml"
    // On macOS, this is ~/Library/Application Support/atlascli/config.toml
    let config_file_path = cli_config_dir.join("config.toml");

    // Return the path to the config file
    Ok(config_file_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The location is a contract with the Go Atlas CLI, which keeps its
    /// config in the same file.
    #[test]
    fn the_config_file_is_config_toml_in_the_atlascli_directory() {
        let file = config_file().unwrap();

        assert!(file.ends_with("atlascli/config.toml"));
        assert_eq!(file.parent(), Some(config_directory().unwrap().as_path()));
    }
}
