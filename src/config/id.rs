//! The ids of the Atlas resources a profile points at.

use std::{fmt, str::FromStr};

/// How long the id of an organization or a project is, in hexadecimal digits.
const ID_LENGTH: usize = 24;

/// A value that is not an Atlas resource id.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("invalid {kind} {value:?}: must be 24 hexadecimal digits")]
pub struct InvalidId {
    kind: &'static str,
    value: String,
}

/// Defines an id type. The types differ so that one kind of id cannot be
/// passed where another is meant.
macro_rules! atlas_id {
    ($(#[$doc:meta])+ $name:ident, $kind:literal) => {
        $(#[$doc])+
        #[derive(Debug, Clone, PartialEq, Eq, Hash)]
        pub struct $name(String);

        impl $name {
            pub fn new(id: impl Into<String>) -> Result<Self, InvalidId> {
                let value = id.into();
                if value.len() == ID_LENGTH && value.bytes().all(|b| b.is_ascii_hexdigit()) {
                    Ok(Self(value))
                } else {
                    Err(InvalidId { kind: $kind, value })
                }
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl FromStr for $name {
            type Err = InvalidId;

            fn from_str(id: &str) -> Result<Self, Self::Err> {
                Self::new(id)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

atlas_id!(
    /// The id of an Atlas organization.
    OrgId,
    "organization id"
);
atlas_id!(
    /// The id of an Atlas project, which the Admin API calls a group.
    ProjectId,
    "project id"
);

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    const VALID: &str = "5e2f1a9b3c4d5e6f7a8b9c0D";

    #[test]
    fn an_org_id_is_24_hexadecimal_digits() {
        assert_eq!(OrgId::new(VALID).unwrap().as_str(), VALID);
    }

    #[test]
    fn a_project_id_is_24_hexadecimal_digits() {
        assert_eq!(ProjectId::new(VALID).unwrap().as_str(), VALID);
    }

    #[rstest]
    #[case::empty("")]
    #[case::too_short("5e2f1a9b3c4d5e6f7a8b9c0")]
    #[case::too_long("5e2f1a9b3c4d5e6f7a8b9c0d1")]
    #[case::not_hex("5e2f1a9b3c4d5e6f7a8b9c0g")]
    #[case::not_ascii("5e2f1a9b3c4d5e6f7a8b9cé")]
    fn rejects_everything_else(#[case] id: &str) {
        assert!(OrgId::new(id).is_err());
        assert!(ProjectId::new(id).is_err());
    }

    #[test]
    fn the_error_names_the_kind_of_id() {
        let error = ProjectId::new("x").unwrap_err();

        assert_eq!(
            error.to_string(),
            r#"invalid project id "x": must be 24 hexadecimal digits"#
        );
    }
}
