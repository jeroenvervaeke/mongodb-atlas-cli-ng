use std::fmt;
use std::str::FromStr;

use chrono::NaiveDate;

const PREFIX: &str = "application/vnd.atlas.";
const PREVIEW_SUFFIX: &str = "preview";
const UPCOMING_SUFFIX: &str = ".upcoming";
const DATE_FORMAT: &str = "%Y-%m-%d";

/// A version of the Atlas Admin API, as sent in the `Accept` header.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Version {
    /// A stable version, named after its release date.
    Date(Date),
    /// The preview of what is not released yet.
    Preview,
    /// A version that is announced for a date but not stable yet.
    Upcoming(Date),
}

impl Version {
    pub fn date(year: i32, month: u32, day: u32) -> Result<Self, InvalidDate> {
        Date::new(year, month, day).map(Self::Date)
    }

    pub fn upcoming(year: i32, month: u32, day: u32) -> Result<Self, InvalidDate> {
        Date::new(year, month, day).map(Self::Upcoming)
    }
}

#[derive(thiserror::Error, Debug, PartialEq, Eq)]
pub enum VersionError {
    #[error("missing prefix")]
    MissingPrefix,

    #[error(transparent)]
    InvalidDate(#[from] DateError),
}

impl FromStr for Version {
    type Err = VersionError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        // What is left is YYYY-MM-DD, preview or YYYY-MM-DD.upcoming.
        let value = value
            .strip_prefix(PREFIX)
            .ok_or(VersionError::MissingPrefix)?;

        if value == PREVIEW_SUFFIX {
            return Ok(Version::Preview);
        }

        if let Some(date) = value.strip_suffix(UPCOMING_SUFFIX) {
            return Ok(Version::Upcoming(date.parse()?));
        }

        Ok(Version::Date(value.parse()?))
    }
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

/// A calendar date in the years 0000 to 9999, which is what `YYYY-MM-DD` can
/// spell.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Date(NaiveDate);

#[derive(thiserror::Error, Debug, PartialEq, Eq)]
#[error("{year:04}-{month:02}-{day:02} is not a calendar date in the years 0000 to 9999")]
pub struct InvalidDate {
    year: i32,
    month: u32,
    day: u32,
}

impl Date {
    /// `const` so that the `operation` macro can check a version when the
    /// code is compiled.
    pub const fn new(year: i32, month: u32, day: u32) -> Result<Self, InvalidDate> {
        let invalid = InvalidDate { year, month, day };
        if year < 0 || year > 9999 {
            return Err(invalid);
        }
        match NaiveDate::from_ymd_opt(year, month, day) {
            Some(date) => Ok(Self(date)),
            None => Err(invalid),
        }
    }
}

#[derive(thiserror::Error, Debug, PartialEq, Eq)]
pub enum DateError {
    #[error("invalid date format, expected YYYY-MM-DD")]
    InvalidDateFormat,
}

impl FromStr for Date {
    type Err = DateError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        // Split by hand: chrono also takes a sign, whitespace and a month or
        // day of one digit.
        let mut parts = value.split('-');
        let (Some(year), Some(month), Some(day), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(DateError::InvalidDateFormat);
        };

        let year = digits(year, 4).and_then(|year| i32::try_from(year).ok());
        match (year, digits(month, 2), digits(day, 2)) {
            (Some(year), Some(month), Some(day)) => {
                Self::new(year, month, day).map_err(|_| DateError::InvalidDateFormat)
            }
            _ => Err(DateError::InvalidDateFormat),
        }
    }
}

/// The number that `part` spells with exactly `len` ASCII digits.
fn digits(part: &str, len: usize) -> Option<u32> {
    let is_digits = part.len() == len && part.bytes().all(|byte| byte.is_ascii_digit());
    is_digits.then(|| part.parse().ok()).flatten()
}

impl fmt::Display for Date {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0.format(DATE_FORMAT))
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case("application/vnd.atlas.preview", Version::Preview)]
    #[case("application/vnd.atlas.2024-01-15", Version::date(2024, 1, 15).unwrap())]
    #[case("application/vnd.atlas.0001-01-01", Version::date(1, 1, 1).unwrap())]
    #[case("application/vnd.atlas.2024-02-29", Version::date(2024, 2, 29).unwrap())]
    #[case(
        "application/vnd.atlas.2024-01-15.upcoming",
        Version::upcoming(2024, 1, 15).unwrap()
    )]
    #[case(
        "application/vnd.atlas.9999-12-31.upcoming",
        Version::upcoming(9999, 12, 31).unwrap()
    )]
    fn parses_and_displays_as_the_same_text(#[case] text: &str, #[case] version: Version) {
        assert_eq!(text.parse::<Version>(), Ok(version));
        assert_eq!(version.to_string(), text);
    }

    #[rstest]
    #[case("", VersionError::MissingPrefix)]
    #[case("2024-01-15", VersionError::MissingPrefix)]
    #[case("application/json", VersionError::MissingPrefix)]
    #[case("application/vnd.atlas.", DateError::InvalidDateFormat.into())]
    #[case("application/vnd.atlas.not-a-date", DateError::InvalidDateFormat.into())]
    #[case("application/vnd.atlas.2024-01", DateError::InvalidDateFormat.into())]
    #[case("application/vnd.atlas.2024-1-5", DateError::InvalidDateFormat.into())]
    #[case("application/vnd.atlas.+2024-1-5", DateError::InvalidDateFormat.into())]
    #[case("application/vnd.atlas.2024- 1- 5", DateError::InvalidDateFormat.into())]
    #[case("application/vnd.atlas. 2024-1-15", DateError::InvalidDateFormat.into())]
    #[case("application/vnd.atlas. 024-01-05", DateError::InvalidDateFormat.into())]
    #[case("application/vnd.atlas.2024-13-45", DateError::InvalidDateFormat.into())]
    #[case("application/vnd.atlas.2023-02-29", DateError::InvalidDateFormat.into())]
    #[case("application/vnd.atlas.2024-01-15-01", DateError::InvalidDateFormat.into())]
    #[case("application/vnd.atlas.2024-01-15.preview", DateError::InvalidDateFormat.into())]
    #[case("application/vnd.atlas..upcoming", DateError::InvalidDateFormat.into())]
    fn rejects(#[case] text: &str, #[case] expected: VersionError) {
        assert_eq!(text.parse::<Version>(), Err(expected));
    }

    #[rstest]
    #[case(2024, 13, 1)]
    #[case(2024, 0, 1)]
    #[case(2024, 1, 32)]
    #[case(2023, 2, 29)]
    #[case(-1, 1, 1)]
    #[case(10000, 1, 1)]
    fn date_rejects_what_is_not_a_calendar_date(
        #[case] year: i32,
        #[case] month: u32,
        #[case] day: u32,
    ) {
        assert_eq!(
            Date::new(year, month, day),
            Err(InvalidDate { year, month, day })
        );
    }
}
