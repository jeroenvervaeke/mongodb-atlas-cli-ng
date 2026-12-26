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
/// properties there.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ProfileName(String);

/// A value that is not a [`ProfileName`].
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error(
    "invalid profile name {0:?}: must not be empty or contain dots, line breaks or NUL characters"
)]
pub struct InvalidProfileName(String);

impl ProfileName {
    pub fn new(name: impl Into<String>) -> Result<Self, InvalidProfileName> {
        let name = name.into();
        if name.is_empty() || name.contains(['\n', '\r', '\0', '.']) {
            return Err(InvalidProfileName(name));
        }
        Ok(Self(name.to_lowercase()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The profile the Atlas CLI uses when none is named.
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

impl PartialEq<str> for ProfileName {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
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

    #[test]
    fn a_name_is_kept_in_lowercase() {
        assert_eq!(ProfileName::new("Prod").unwrap().as_str(), "prod");
    }

    #[rstest]
    #[case("")]
    #[case("a\nb")]
    #[case("a\rb")]
    #[case("a\0b")]
    #[case("a.b")]
    fn rejects_empty_dots_line_breaks_and_nul(#[case] name: &str) {
        assert_eq!(
            ProfileName::new(name),
            Err(InvalidProfileName(name.to_string()))
        );
    }
}
