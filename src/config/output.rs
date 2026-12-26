//! The `output` property of a profile.

use std::{path::PathBuf, str::FromStr};

const JSON_PATH_PREFIX: &str = "json-path=";
const GO_TEMPLATE_PREFIX: &str = "go-template=";
const GO_TEMPLATE_FILE_PREFIX: &str = "go-template-file=";

/// How the Go Atlas CLI prints the result of a command: the values its
/// `--output` flag takes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OutputFormat {
    Json,
    Plaintext,
    /// `json-path=<expression>`: the part of the JSON output the expression
    /// selects.
    JsonPath(String),
    /// `go-template=<template>`: the output rendered through a Go template.
    GoTemplate(String),
    /// `go-template-file=<path>`: the same, with the template read from a
    /// file.
    GoTemplateFile(PathBuf),
}

/// A value that is not an [`OutputFormat`].
#[derive(thiserror::Error, Debug, PartialEq, Eq)]
#[error(
    "Invalid output format: {0}, expected json, plaintext, json-path=<expression>, go-template=<template> or go-template-file=<path>"
)]
pub struct InvalidOutputFormat(String);

impl FromStr for OutputFormat {
    type Err = InvalidOutputFormat;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "json" => return Ok(OutputFormat::Json),
            "plaintext" => return Ok(OutputFormat::Plaintext),
            _ => {}
        }

        if let Some(expression) = value.strip_prefix(JSON_PATH_PREFIX) {
            Ok(OutputFormat::JsonPath(expression.to_string()))
        } else if let Some(path) = value.strip_prefix(GO_TEMPLATE_FILE_PREFIX) {
            Ok(OutputFormat::GoTemplateFile(PathBuf::from(path)))
        } else if let Some(template) = value.strip_prefix(GO_TEMPLATE_PREFIX) {
            Ok(OutputFormat::GoTemplate(template.to_string()))
        } else {
            Err(InvalidOutputFormat(value.to_string()))
        }
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case("json", OutputFormat::Json)]
    #[case("plaintext", OutputFormat::Plaintext)]
    #[case("json-path=$.name", OutputFormat::JsonPath("$.name".to_string()))]
    #[case("json-path=$[?(@.id=='a')]", OutputFormat::JsonPath("$[?(@.id=='a')]".to_string()))]
    #[case("go-template={{.id}}", OutputFormat::GoTemplate("{{.id}}".to_string()))]
    #[case(
        "go-template-file=/tmp/a.tmpl",
        OutputFormat::GoTemplateFile(PathBuf::from("/tmp/a.tmpl"))
    )]
    fn parses_every_form_of_the_output_flag(#[case] value: &str, #[case] expected: OutputFormat) {
        assert_eq!(value.parse(), Ok(expected));
    }

    #[rstest]
    #[case("yaml")]
    #[case("JSON")]
    #[case("json-path")]
    fn rejects_everything_else(#[case] value: &str) {
        assert_eq!(
            value.parse::<OutputFormat>(),
            Err(InvalidOutputFormat(value.to_string()))
        );
    }
}
