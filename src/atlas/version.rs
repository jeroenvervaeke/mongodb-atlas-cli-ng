use std::fmt;
use std::str::FromStr;

use jiff::civil::Date;

const PREFIX: &str = "application/vnd.atlas.";
const PREVIEW_SUFFIX: &str = "preview";
const UPCOMING_SUFFIX: &str = ".upcoming";

/// The version of the Atlas Admin API that a request is written for. It is
/// sent as the media type of the `Accept` header.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Version {
    Date(Date),
    Preview,
    Upcoming(Date),
}

impl Version {
    /// # Panics
    ///
    /// Panics if the date does not exist, like [`jiff::civil::date`]. In a
    /// constant that is a compile error. For a date that is not a literal,
    /// use [`Date::new`] and [`Version::Date`].
    pub const fn date(year: i16, month: i8, day: i8) -> Self {
        Self::Date(jiff::civil::date(year, month, day))
    }

    pub const fn preview() -> Self {
        Self::Preview
    }

    /// # Panics
    ///
    /// Panics if the date does not exist, like [`Version::date`].
    pub const fn upcoming(year: i16, month: i8, day: i8) -> Self {
        Self::Upcoming(jiff::civil::date(year, month, day))
    }
}

#[derive(thiserror::Error, Debug, PartialEq, Eq)]
pub enum VersionError {
    #[error("missing prefix")]
    MissingPrefix,

    #[error("invalid date, expected YYYY-MM-DD")]
    InvalidDate,
}

impl FromStr for Version {
    type Err = VersionError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let value = value
            .strip_prefix(PREFIX)
            .ok_or(VersionError::MissingPrefix)?;

        if value == PREVIEW_SUFFIX {
            return Ok(Version::Preview);
        }
        match value.strip_suffix(UPCOMING_SUFFIX) {
            Some(date) => parse_date(date).map(Version::Upcoming),
            None => parse_date(value).map(Version::Date),
        }
    }
}

impl TryFrom<&str> for Version {
    type Error = VersionError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

/// A calendar date, written as `YYYY-MM-DD`.
fn parse_date(date: &str) -> Result<Date, VersionError> {
    date.parse()
        .ok()
        // jiff also reads other ISO 8601 spellings, like `20240805`.
        .filter(|parsed: &Date| parsed.to_string() == date)
        .ok_or(VersionError::InvalidDate)
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Version::Date(date) => write!(f, "{PREFIX}{date}"),
            Version::Preview => write!(f, "{PREFIX}{PREVIEW_SUFFIX}"),
            Version::Upcoming(date) => write!(f, "{PREFIX}{date}{UPCOMING_SUFFIX}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case::date(Version::date(2024, 10, 23), "application/vnd.atlas.2024-10-23")]
    #[case::padded_date(Version::date(2024, 1, 5), "application/vnd.atlas.2024-01-05")]
    #[case::preview(Version::preview(), "application/vnd.atlas.preview")]
    #[case::upcoming(
        Version::upcoming(2024, 10, 23),
        "application/vnd.atlas.2024-10-23.upcoming"
    )]
    fn a_version_is_written_and_read_as_a_media_type(
        #[case] version: Version,
        #[case] media_type: &str,
    ) {
        assert_eq!(version.to_string(), media_type);
        assert_eq!(media_type.parse(), Ok(version));
        assert_eq!(Version::try_from(media_type), Ok(version));
    }

    #[rstest]
    fn rejects_a_media_type_without_the_atlas_prefix(
        #[values(
            "",
            "2024-01-15",
            "vnd.atlas.2024-01-15",
            "application/vnd.other.2024-01-15"
        )]
        media_type: &str,
    ) {
        assert_eq!(
            media_type.parse::<Version>(),
            Err(VersionError::MissingPrefix)
        );
    }

    #[rstest]
    fn rejects_a_version_that_is_not_a_date(
        #[values(
            "",
            "not-a-date",
            "2024-01",
            "2024-01-15-00",
            "2024-13-01",
            "2024-02-30",
            "2024-1-5",
            "20240115",
            "preview.extra",
            "Preview",
            "2024-01-15.upcoming.extra",
            "2024-01-15.Upcoming"
        )]
        version: &str,
    ) {
        let media_type = format!("{PREFIX}{version}");

        assert_eq!(
            media_type.parse::<Version>(),
            Err(VersionError::InvalidDate)
        );
    }
}
