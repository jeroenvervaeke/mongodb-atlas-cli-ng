use std::fmt;
use std::str::FromStr;

use url::Url;

use crate::config::{OrgId, ProjectId};

/// The value of one `{parameter}` in the URL of an operation, like a group id
/// or a cluster name.
///
/// It always addresses the endpoint it is filled in for:
///
/// - It is never empty: an empty parameter addresses another endpoint, for
///   example the collection instead of one item.
/// - It is never `.` or `..`: a URL reads those as "this directory" and
///   "the parent", even when they are sent percent-encoded, so encoding
///   them is not enough.
/// - It has no tab or line break: a URL drops those, which changes the value.
///
/// It displays as a single percent-encoded path segment, so a `/`, `?`, `#`
/// or `%` in the value cannot address another endpoint or add query
/// parameters either. [`as_str`](Self::as_str) gives the value as it was
/// passed in.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PathParameter(String);

/// Why a value cannot be a [`PathParameter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InvalidPathParameter {
    #[error("a URL path parameter must not be empty")]
    Empty,

    #[error("a URL path parameter must not be `.` or `..`")]
    DotSegment,

    #[error("a URL path parameter must not contain a tab or a line break")]
    TabOrLineBreak,
}

impl PathParameter {
    pub fn new(value: impl Into<String>) -> Result<Self, InvalidPathParameter> {
        let value = value.into();
        if value.is_empty() {
            return Err(InvalidPathParameter::Empty);
        }
        if matches!(value.as_str(), "." | "..") {
            return Err(InvalidPathParameter::DotSegment);
        }
        if value.contains(['\t', '\n', '\r']) {
            return Err(InvalidPathParameter::TabOrLineBreak);
        }

        Ok(Self(value))
    }

    /// The value as it was passed in, not encoded.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for PathParameter {
    type Err = InvalidPathParameter;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::new(value)
    }
}

impl TryFrom<String> for PathParameter {
    type Error = InvalidPathParameter;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

/// An Atlas id is 24 hexadecimal digits, which is always a valid parameter.
macro_rules! from_id {
    ($id:ty) => {
        impl From<&$id> for PathParameter {
            fn from(id: &$id) -> Self {
                Self::new(id.as_str()).expect("24 hexadecimal digits are a valid path parameter")
            }
        }
    };
}

from_id!(OrgId);
from_id!(ProjectId);

impl fmt::Display for PathParameter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The `url` crate only encodes a path segment as part of a URL, so the
        // value is pushed onto a throwaway one and its path is read back.
        let mut url = Url::parse("https://localhost").map_err(|_| fmt::Error)?;
        url.path_segments_mut()
            .map_err(|()| fmt::Error)?
            .push(&self.0);
        f.write_str(url.path().trim_start_matches('/'))
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case("abc123", "abc123")]
    #[case("my-cluster_0.a~b", "my-cluster_0.a~b")]
    #[case("a/b", "a%2Fb")]
    #[case("a?b=c", "a%3Fb=c")]
    #[case("a#b", "a%23b")]
    #[case("a%2Fb", "a%252Fb")]
    #[case("a b", "a%20b")]
    #[case("é", "%C3%A9")]
    #[case("...", "...")]
    fn displays_as_one_percent_encoded_path_segment(#[case] value: &str, #[case] expected: &str) {
        let parameter = PathParameter::new(value).unwrap();

        assert_eq!(parameter.to_string(), expected);
    }

    #[test]
    fn an_org_id_is_a_parameter_with_the_same_text() {
        let id = OrgId::new("0123456789abcdef01234567").unwrap();

        assert_eq!(PathParameter::from(&id).as_str(), id.as_str());
    }

    #[test]
    fn a_project_id_is_a_parameter_with_the_same_text() {
        let id = ProjectId::new("0123456789abcdef01234567").unwrap();

        assert_eq!(PathParameter::from(&id).as_str(), id.as_str());
    }

    #[test]
    fn as_str_is_the_value_that_was_passed_in() {
        assert_eq!(PathParameter::new("a/b").unwrap().as_str(), "a/b");
    }

    #[rstest]
    #[case("", InvalidPathParameter::Empty)]
    #[case(".", InvalidPathParameter::DotSegment)]
    #[case("..", InvalidPathParameter::DotSegment)]
    #[case("\n", InvalidPathParameter::TabOrLineBreak)]
    #[case(".\n", InvalidPathParameter::TabOrLineBreak)]
    #[case("\t.\n.", InvalidPathParameter::TabOrLineBreak)]
    #[case("prod\n", InvalidPathParameter::TabOrLineBreak)]
    #[case("pr\tod", InvalidPathParameter::TabOrLineBreak)]
    #[case("a\rb", InvalidPathParameter::TabOrLineBreak)]
    fn rejects_a_value_that_would_address_another_endpoint(
        #[case] value: &str,
        #[case] expected: InvalidPathParameter,
    ) {
        assert_eq!(PathParameter::new(value), Err(expected));
    }

    #[rstest]
    #[case::from_str("".parse::<PathParameter>())]
    #[case::try_from(PathParameter::try_from(String::new()))]
    fn every_way_in_goes_through_new(#[case] parsed: Result<PathParameter, InvalidPathParameter>) {
        assert_eq!(parsed, Err(InvalidPathParameter::Empty));
    }
}
