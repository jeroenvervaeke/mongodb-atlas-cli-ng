//! How a profile property is read that the Go Atlas CLI may have cleared, or
//! that may hold something this crate cannot read.

use std::{fmt, str::FromStr};

use serde::{Deserialize, Deserializer, de};
use tracing::warn;

/// The Go Atlas CLI clears a property by writing an empty string.
fn non_empty_string<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    Ok(Option::<String>::deserialize(deserializer)?.filter(|value| !value.is_empty()))
}

/// A property that is absent when it is cleared. Any other value has to
/// parse.
pub(super) fn absent_if_empty<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: FromStr,
    T::Err: fmt::Display,
{
    non_empty_string(deserializer)?
        .map(|value| value.parse().map_err(de::Error::custom))
        .transpose()
}

/// A property as it is in the file: text, or something that is not text.
#[derive(Deserialize)]
#[serde(untagged)]
enum Property {
    Text(String),
    Other(de::IgnoredAny),
}

/// A property that is absent when it is cleared, and also when it does not
/// parse or is not text at all. For what can be restored without it.
pub(super) fn absent_if_unreadable<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: FromStr,
    T::Err: fmt::Display,
{
    let value = match Option::<Property>::deserialize(deserializer)? {
        Some(Property::Text(value)) if !value.is_empty() => value,
        Some(Property::Text(_)) | None => return Ok(None),
        Some(Property::Other(_)) => {
            warn!("ignoring a profile property that is not text");
            return Ok(None);
        }
    };

    Ok(value
        .parse()
        .inspect_err(|e| warn!(error = %e, "ignoring unreadable profile property"))
        .ok())
}
