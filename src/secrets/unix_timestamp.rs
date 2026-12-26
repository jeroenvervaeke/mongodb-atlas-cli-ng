use std::{fmt, str::FromStr};

use chrono::{DateTime, SubsecRound, Utc};

/// Seconds since the Unix epoch: an instant, as opposed to the OAuth
/// `expires_in` *duration* it is usually derived from.
///
/// Always a moment [`DateTime<Utc>`] can hold, so converting it never fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnixTimestamp(DateTime<Utc>);

/// Why a value cannot be a [`UnixTimestamp`].
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum InvalidUnixTimestamp {
    #[error("{0} seconds since the Unix epoch is out of range")]
    OutOfRange(i64),
    #[error("not a number of seconds: {0}")]
    NotANumber(#[from] std::num::ParseIntError),
}

impl UnixTimestamp {
    pub fn new(secs: i64) -> Result<Self, InvalidUnixTimestamp> {
        DateTime::from_timestamp(secs, 0)
            .map(Self)
            .ok_or(InvalidUnixTimestamp::OutOfRange(secs))
    }

    pub fn as_secs(self) -> i64 {
        self.0.timestamp()
    }
}

impl From<UnixTimestamp> for DateTime<Utc> {
    fn from(timestamp: UnixTimestamp) -> Self {
        timestamp.0
    }
}

/// Drops the part of a second.
impl From<DateTime<Utc>> for UnixTimestamp {
    fn from(time: DateTime<Utc>) -> Self {
        Self(time.trunc_subsecs(0))
    }
}

impl fmt::Display for UnixTimestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_secs().fmt(f)
    }
}

impl FromStr for UnixTimestamp {
    type Err = InvalidUnixTimestamp;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s.parse()?)
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case("0", 0)]
    #[case("1700000000", 1_700_000_000)]
    fn accepts_seconds_a_date_time_can_hold(#[case] input: &str, #[case] secs: i64) {
        let timestamp: UnixTimestamp = input.parse().unwrap();

        assert_eq!(timestamp.as_secs(), secs);
        assert_eq!(timestamp.to_string(), input);
    }

    #[rstest]
    #[case::beyond_date_time("9223372036854775807")]
    #[case::beyond_i64("9223372036854775808")]
    #[case::not_a_number("soon")]
    #[case::empty("")]
    fn rejects_everything_else(#[case] input: &str) {
        assert!(input.parse::<UnixTimestamp>().is_err());
    }

    #[test]
    fn converts_to_and_from_a_date_time() {
        let time: DateTime<Utc> = "2023-11-14T22:13:20.500Z".parse().unwrap();

        let timestamp = UnixTimestamp::from(time);

        assert_eq!(timestamp, UnixTimestamp::new(1_700_000_000).unwrap());
        assert_eq!(
            DateTime::<Utc>::from(timestamp),
            "2023-11-14T22:13:20Z".parse::<DateTime<Utc>>().unwrap()
        );
    }
}
