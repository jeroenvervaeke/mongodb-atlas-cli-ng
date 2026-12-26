use std::{fmt, str::FromStr};

/// A CLI profile name, validated once so every store can rely on it.
///
/// The derived keychain service name (`atlascli_<profile>`) is fed to
/// `security -i` on macOS, which splits its input into commands on line
/// breaks, so those are rejected here instead of deep inside a backend, and
/// a NUL cannot be passed to a process or a keyring API.
///
/// The name is kept in lowercase, as the Go Atlas CLI does: `-P Prod` and
/// `-P prod` are the same profile there, stored as `[prod]`. A dot is
/// rejected, as the Go Atlas CLI does: it separates the profile from its
/// properties there. `version` is rejected too: that name is the config
/// version property of the file, and a profile table under it would make the
/// file unreadable.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ProfileName(String);

/// A value that is not a [`ProfileName`].
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error(
    "invalid profile name {0:?}: must not be empty, be `version` or contain dots, line breaks or NUL characters"
)]
pub struct InvalidProfileName(String);

/// The top-level property that holds the version of the config file. A
/// profile cannot have this name.
pub(crate) const CONFIG_VERSION_PROPERTY: &str = "version";

impl ProfileName {
    pub fn new(name: impl Into<String>) -> Result<Self, InvalidProfileName> {
        let name = name.into();
        let lowercase = go_lowercase(&name);
        if name.is_empty()
            || name.contains(['\n', '\r', '\0', '.'])
            || lowercase == CONFIG_VERSION_PROPERTY
        {
            return Err(InvalidProfileName(name));
        }
        Ok(Self(lowercase))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// `text` in lowercase the way Go's `strings.ToLower` writes it: character
/// by character. `str::to_lowercase` also looks at the place of a character
/// in its word (a final `Σ` becomes `ς`) and writes some characters as more
/// than one (`İ` becomes `i` plus a combining dot), where Go keeps only the
/// first. Either would name another profile than the Go Atlas CLI does.
pub(crate) fn go_lowercase(text: &str) -> String {
    text.chars()
        .map(|c| c.to_lowercase().next().unwrap_or(c))
        .collect()
}

/// The profile named `default`. The Go Atlas CLI uses it when none is named,
/// unless the only profile in the config file has another name.
impl Default for ProfileName {
    fn default() -> Self {
        Self("default".to_string())
    }
}

impl FromStr for ProfileName {
    type Err = InvalidProfileName;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl fmt::Display for ProfileName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case("default")]
    #[case("my profile")]
    fn accepts_a_name_on_one_line(#[case] name: &str) {
        assert_eq!(ProfileName::new(name).unwrap().as_str(), name);
    }

    /// The last two cases are where `str::to_lowercase` differs from Go: it
    /// would end `ΟΔΟΣ` in `ς`, and write `İ` as `i` plus a combining dot.
    #[rstest]
    #[case("Prod", "prod")]
    #[case("ΟΔΟΣ", "οδοσ")]
    #[case("İ", "i")]
    fn a_name_is_kept_in_lowercase_as_go_writes_it(#[case] name: &str, #[case] expected: &str) {
        assert_eq!(ProfileName::new(name).unwrap().as_str(), expected);
    }

    #[rstest]
    #[case("")]
    #[case("a\nb")]
    #[case("a\rb")]
    #[case("a\0b")]
    #[case("a.b")]
    #[case("version")]
    #[case("Version")]
    fn rejects_empty_dots_line_breaks_nul_and_the_version_property(#[case] name: &str) {
        assert_eq!(
            ProfileName::new(name),
            Err(InvalidProfileName(name.to_string()))
        );
    }
}
