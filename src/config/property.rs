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
/// parse or is not text at all. Only for a property a token refresh writes
/// again, like the token expiry.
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

/// What the Go Atlas CLI writes as the `auth_type` of a profile that is not
/// logged in.
const NO_AUTH: &str = "no_auth";

/// An `auth_type` that is absent when it is cleared or says the profile is
/// not logged in. Any other value has to parse.
pub(super) fn absent_if_no_auth<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: FromStr,
    T::Err: fmt::Display,
{
    non_empty_string(deserializer)?
        .filter(|value| value != NO_AUTH)
        .map(|value| value.parse().map_err(de::Error::custom))
        .transpose()
}

/// The texts the Go Atlas CLI reads as true. Every other text is false.
const GO_TRUE: [&str; 11] = [
    "t", "T", "true", "True", "TRUE", "y", "Y", "yes", "Yes", "YES", "1",
];

/// A yes/no property as it is in the file or the environment.
#[derive(Deserialize)]
#[serde(untagged)]
enum Flag {
    Bool(bool),
    Text(String),
    Other(de::IgnoredAny),
}

/// A yes/no property, read the way the Go Atlas CLI reads it: it never
/// fails on a text, so that a variable like `MONGODB_ATLAS_SKIP_UPDATE_CHECK=y`
/// does not stop the config from loading. A value that is neither a boolean
/// nor text is ignored.
pub(super) fn go_bool<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<bool>, D::Error> {
    Ok(
        Option::<Flag>::deserialize(deserializer)?.and_then(|flag| match flag {
            Flag::Bool(value) => Some(value),
            Flag::Text(text) => Some(GO_TRUE.contains(&text.as_str())),
            Flag::Other(_) => {
                warn!("ignoring a yes/no property that is not a boolean or text");
                None
            }
        }),
    )
}

/// A value that is not the name of a variant.
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct UnknownVariant(pub(super) serde::de::value::Error);

/// Reads the type from the name serde knows it by, so the names are listed
/// once.
macro_rules! from_str_by_name {
    ($name:ty) => {
        impl FromStr for $name {
            type Err = UnknownVariant;

            fn from_str(name: &str) -> Result<Self, Self::Err> {
                Self::deserialize(name.into_deserializer()).map_err(UnknownVariant)
            }
        }
    };
}

pub(super) use from_str_by_name;
