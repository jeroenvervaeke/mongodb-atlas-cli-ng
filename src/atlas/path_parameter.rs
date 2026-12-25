use std::fmt;
use std::str::FromStr;

use url::Url;

/// The value of one `{parameter}` in the URL of an operation, like a group id
/// or a cluster name.
///
/// It is never empty: an empty parameter addresses another endpoint, for
/// example the collection instead of one item.
///
/// It displays as a single percent-encoded path segment, so a `/`, `?`, `#`
/// or `%` in the value cannot address another endpoint or add query
/// parameters either. [`as_str`](Self::as_str) gives the value as it was
/// passed in.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PathParameter(String);

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a URL path parameter must not be empty")]
pub struct EmptyPathParameter;

impl PathParameter {
    pub fn new(value: impl Into<String>) -> Result<Self, EmptyPathParameter> {
        let value = value.into();
        if value.is_empty() {
            return Err(EmptyPathParameter);
        }

        Ok(Self(value))
    }

    /// The value as it was passed in, not encoded.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for PathParameter {
    type Err = EmptyPathParameter;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::new(value)
    }
}

impl TryFrom<String> for PathParameter {
    type Error = EmptyPathParameter;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl fmt::Display for PathParameter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // A segment of only dots means "this directory" or "the parent", and
        // `Url` drops it. Encoded dots stay a plain segment.
        if matches!(self.as_str(), "." | "..") {
            return f.write_str(&self.0.replace('.', "%2E"));
        }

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
    #[case("..", "%2E%2E")]
    #[case(".", "%2E")]
    fn displays_as_one_percent_encoded_path_segment(#[case] value: &str, #[case] expected: &str) {
        let parameter = PathParameter::new(value).unwrap();

        assert_eq!(parameter.to_string(), expected);
    }

    #[test]
    fn as_str_is_the_value_that_was_passed_in() {
        assert_eq!(PathParameter::new("a/b").unwrap().as_str(), "a/b");
    }

    #[test]
    fn rejects_an_empty_value() {
        assert_eq!(PathParameter::new(""), Err(EmptyPathParameter));
    }

    #[rstest]
    #[case::from_str("".parse::<PathParameter>())]
    #[case::try_from(PathParameter::try_from(String::new()))]
    fn every_way_in_goes_through_new(#[case] parsed: Result<PathParameter, EmptyPathParameter>) {
        assert_eq!(parsed, Err(EmptyPathParameter));
    }
}
