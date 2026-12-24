use std::fmt;

use toml::Value;

/// A version of the config file format this library can read.
///
/// Older versions are converted to the latest one when the file is loaded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ConfigVersion {
    /// No `auth_type`: the auth type follows from the credentials stored in
    /// the profile. The Go Atlas CLI wrote these files without a `version`.
    V1,
    /// `auth_type = "user_account"` is the device flow.
    V2,
    /// `auth_type = "user_account"` is the Authorization Code flow, the
    /// device flow is `user_account_legacy`.
    V3,
}

impl ConfigVersion {
    /// The newest version, the `MaxSupportedVersion` of atlas-cli-core. Every
    /// older file is converted to it when it is loaded.
    pub const LATEST: Self = Self::V3;

    fn number(self) -> i64 {
        match self {
            Self::V1 => 1,
            Self::V2 => 2,
            Self::V3 => 3,
        }
    }

    /// Reads the `version` property of a config file.
    ///
    /// Like the Go Atlas CLI, a file without a version (or with an empty
    /// one) is version 1.
    pub(super) fn from_property(version: Option<&Value>) -> Result<Self, InvalidConfigVersion> {
        match version {
            None => Ok(Self::V1),
            Some(Value::String(version)) if version.is_empty() => Ok(Self::V1),
            Some(Value::Integer(version)) => Self::try_from(*version),
            Some(other) => Err(InvalidConfigVersion::NotAnInteger(other.type_str())),
        }
    }
}

impl fmt::Display for ConfigVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.number().fmt(f)
    }
}

impl TryFrom<i64> for ConfigVersion {
    type Error = InvalidConfigVersion;

    fn try_from(version: i64) -> Result<Self, Self::Error> {
        match version {
            1 => Ok(Self::V1),
            2 => Ok(Self::V2),
            3 => Ok(Self::V3),
            other => Err(InvalidConfigVersion::Unsupported(other)),
        }
    }
}

#[derive(thiserror::Error, Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvalidConfigVersion {
    #[error(
        "config version {0} is not supported, this library reads versions 1 to {latest}",
        latest = ConfigVersion::LATEST
    )]
    Unsupported(i64),

    #[error("the config version must be an integer, found a {0}")]
    NotAnInteger(&'static str),
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case::absent(None, ConfigVersion::V1)]
    #[case::empty(Some(Value::String(String::new())), ConfigVersion::V1)]
    #[case::one(Some(Value::Integer(1)), ConfigVersion::V1)]
    #[case::two(Some(Value::Integer(2)), ConfigVersion::V2)]
    #[case::three(Some(Value::Integer(3)), ConfigVersion::V3)]
    fn reads_every_known_version(#[case] property: Option<Value>, #[case] expected: ConfigVersion) {
        assert_eq!(
            ConfigVersion::from_property(property.as_ref()),
            Ok(expected)
        );
    }

    #[rstest]
    #[case::zero(Value::Integer(0), InvalidConfigVersion::Unsupported(0))]
    #[case::negative(Value::Integer(-1), InvalidConfigVersion::Unsupported(-1))]
    #[case::newer(Value::Integer(4), InvalidConfigVersion::Unsupported(4))]
    #[case::text(Value::String("3".into()), InvalidConfigVersion::NotAnInteger("string"))]
    #[case::float(Value::Float(3.0), InvalidConfigVersion::NotAnInteger("float"))]
    fn rejects_unknown_versions(#[case] property: Value, #[case] expected: InvalidConfigVersion) {
        assert_eq!(ConfigVersion::from_property(Some(&property)), Err(expected));
    }

    #[test]
    fn the_latest_version_is_the_highest_one() {
        let next = ConfigVersion::LATEST.number() + 1;

        assert_eq!(
            ConfigVersion::try_from(next),
            Err(InvalidConfigVersion::Unsupported(next))
        );
    }
}
