use std::{fmt, str::FromStr};

use chrono::{DateTime, Utc};

/// Seconds since the Unix epoch: an instant, as opposed to the OAuth
/// `expires_in` *duration* it is usually derived from.
///
/// Always a moment [`DateTime<Utc>`] can hold, so converting it never fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnixTimestamp(DateTime<Utc>);

/// Why a value cannot be a [`UnixTimestamp`].
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum InvalidUnixTimestamp {
    #[error("{0} seconds since the Unix epoch is too far in the future")]
    OutOfRange(u64),
    #[error("{0} is before the Unix epoch")]
    BeforeEpoch(DateTime<Utc>),
    #[error("not a number of seconds: {0}")]
    NotANumber(#[from] std::num::ParseIntError),
}

impl UnixTimestamp {
    pub fn new(secs: u64) -> Result<Self, InvalidUnixTimestamp> {
        i64::try_from(secs)
            .ok()
            .and_then(|secs| DateTime::from_timestamp(secs, 0))
            .map(Self)
            .ok_or(InvalidUnixTimestamp::OutOfRange(secs))
    }

    pub fn as_secs(self) -> u64 {
        // Never negative: `new` only builds moments at or after the epoch.
        self.0.timestamp().unsigned_abs()
    }
}

impl From<UnixTimestamp> for DateTime<Utc> {
    fn from(timestamp: UnixTimestamp) -> Self {
        timestamp.0
    }
}

/// Drops the part of a second.
impl TryFrom<DateTime<Utc>> for UnixTimestamp {
    type Error = InvalidUnixTimestamp;

    fn try_from(time: DateTime<Utc>) -> Result<Self, Self::Error> {
        let secs =
            u64::try_from(time.timestamp()).map_err(|_| InvalidUnixTimestamp::BeforeEpoch(time))?;
        Self::new(secs)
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
    fn accepts_seconds_a_date_time_can_hold(#[case] input: &str, #[case] secs: u64) {
        let timestamp: UnixTimestamp = input.parse().unwrap();

        assert_eq!(timestamp.as_secs(), secs);
        assert_eq!(timestamp.to_string(), input);
    }

    #[rstest]
    #[case::beyond_date_time("18446744073709551615")]
    #[case::beyond_u64("18446744073709551616")]
    #[case::negative("-1")]
    #[case::not_a_number("soon")]
    #[case::empty("")]
    fn rejects_everything_else(#[case] input: &str) {
        assert!(input.parse::<UnixTimestamp>().is_err());
    }

    #[test]
    fn converts_to_and_from_a_date_time() {
        let time: DateTime<Utc> = "2023-11-14T22:13:20.500Z".parse().unwrap();

        let timestamp = UnixTimestamp::try_from(time).unwrap();

        assert_eq!(timestamp, UnixTimestamp::new(1_700_000_000).unwrap());
        assert_eq!(
            DateTime::<Utc>::from(timestamp),
            "2023-11-14T22:13:20Z".parse::<DateTime<Utc>>().unwrap()
        );
    }

    #[test]
    fn a_date_time_before_the_epoch_is_not_a_unix_timestamp() {
        let time: DateTime<Utc> = "1969-12-31T23:59:59Z".parse().unwrap();

        assert_eq!(
            UnixTimestamp::try_from(time),
            Err(InvalidUnixTimestamp::BeforeEpoch(time))
        );
    }
}
