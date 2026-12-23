//! The config directory on WASI, where `dirs` knows none.

use std::ffi::OsString;
use std::path::PathBuf;

/// WASI has no user database to look the config directory up in, so only the
/// environment can say where it is.
pub(super) fn config_dir() -> Option<PathBuf> {
    config_dir_from_env(
        std::env::var_os("XDG_CONFIG_HOME"),
        std::env::var_os("HOME"),
    )
}

/// A variable that does not hold an absolute path counts as not set. `dirs`
/// has this rule for `XDG_CONFIG_HOME` on Linux. For `HOME` this is stricter
/// than `dirs`, which takes any value that is not empty.
fn config_dir_from_env(
    xdg_config_home: Option<OsString>,
    home: Option<OsString>,
) -> Option<PathBuf> {
    let directory =
        |value: Option<OsString>| value.map(PathBuf::from).filter(|path| path.is_absolute());

    directory(xdg_config_home).or_else(|| directory(home).map(|home| home.join(".config")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_dir_from_env_prefers_xdg_config_home() {
        assert_eq!(
            config_dir_from_env(Some("/config".into()), Some("/home/me".into())),
            Some(PathBuf::from("/config"))
        );
    }

    #[test]
    fn config_dir_from_env_falls_back_to_dot_config_in_home() {
        let expected = Some(PathBuf::from("/home/me/.config"));

        for xdg_config_home in [None, Some(""), Some("config")] {
            assert_eq!(
                config_dir_from_env(xdg_config_home.map(OsString::from), Some("/home/me".into())),
                expected,
                "XDG_CONFIG_HOME = {xdg_config_home:?}"
            );
        }
    }

    #[test]
    fn config_dir_from_env_is_unknown_without_an_absolute_path() {
        for home in [None, Some(""), Some("home/me")] {
            assert_eq!(
                config_dir_from_env(None, home.map(OsString::from)),
                None,
                "HOME = {home:?}"
            );
        }
    }
}
