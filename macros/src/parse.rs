//! Parses the arguments of `#[operation]` and the `#[header]` fields of a struct.

use std::collections::HashSet;

use darling::{ast::NestedMeta, util::Flag, Error, FromField, FromMeta, Result};
use jiff::civil::Date;
use proc_macro2::TokenStream;
use syn::{Attribute, Field, Fields, Ident, ItemStruct, Type};

/// What `#[operation]` has to generate code for.
#[derive(Debug, Clone)]
pub struct ParsedInput {
    /// The name of the request struct.
    pub request: Ident,
    pub method: Ident,
    pub version: Version,
    pub url: UrlTemplate,
    pub response: Response,
    pub header_params: Vec<HeaderParam>,
}

impl ParsedInput {
    /// Whether the request struct is sent as the body of the request.
    pub fn has_body(&self) -> bool {
        has_body(&self.method)
    }
}

/// The version of the Atlas Admin API that an operation is written for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    Date(Date),
    Preview,
    Upcoming(Date),
}

/// A URL with `{param}` placeholders, like `/groups/{group_id}/clusters`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlTemplate {
    pub template: String,
    pub params: Vec<Ident>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    /// A binary download, always `bytes::Bytes`.
    Gzip,
    Json {
        paginated: bool,
        ty: Box<Type>,
    },
}

impl Response {
    pub fn is_paginated(&self) -> bool {
        matches!(
            self,
            Self::Json {
                paginated: true,
                ..
            }
        )
    }
}

/// An optional boolean header parameter of an operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderParam {
    /// Lowercase, as `HeaderName::from_static` requires.
    pub header_name: String,
    pub field: Ident,
    /// The other attributes of the field, like its docs.
    pub attrs: Vec<Attribute>,
}

/// Parse the arguments of `#[operation(...)]` and the struct below it into `ParsedInput`.
pub fn parse(args: TokenStream, item: &ItemStruct) -> Result<ParsedInput> {
    let args = OperationArgs::from_list(&NestedMeta::parse_meta_list(args)?)?;

    let mut errors = Error::accumulator();
    let header_params = errors.handle(parse_header_params(&item.fields));
    if !has_body(&args.method) {
        errors.handle(reject_unsent_fields(&args.method, &item.fields));
    }
    let header_params = errors.finish_with(header_params)?.unwrap_or_default();

    Ok(ParsedInput {
        request: item.ident.clone(),
        method: args.method,
        version: args.version,
        url: args.url,
        response: args.response,
        header_params,
    })
}

/// Whether a field has the `#[header(name = "Name")]` attribute.
pub fn is_header_param(field: &Field) -> bool {
    field.attrs.iter().any(|a| a.path().is_ident("header"))
}

/// Whether a request with this method sends the request struct as its body.
fn has_body(method: &Ident) -> bool {
    method != "GET" && method != "DELETE"
}

/// The arguments of `#[operation(...)]`.
#[derive(FromMeta)]
struct OperationArgs {
    method: Ident,
    version: Version,
    url: UrlTemplate,
    #[darling(and_then = ResponseArgs::into_response)]
    response: Response,
}

impl FromMeta for Version {
    fn from_string(version: &str) -> Result<Self> {
        if version == "preview" {
            return Ok(Self::Preview);
        }
        match version.strip_suffix(".upcoming") {
            Some(date) => parse_date(date).map(Self::Upcoming),
            None => parse_date(version).map(Self::Date),
        }
        .ok_or_else(|| {
            Error::custom(format!(
                "invalid version `{version}`: expected `YYYY-MM-DD`, `YYYY-MM-DD.upcoming` or `preview`"
            ))
        })
    }
}

impl FromMeta for UrlTemplate {
    fn from_string(template: &str) -> Result<Self> {
        let params = placeholders(template)
            .map(|name| {
                syn::parse_str(name).map_err(|_| {
                    Error::custom(format!(
                        "`{{{name}}}` is not a URL parameter: put a field name between the braces"
                    ))
                })
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            template: template.to_string(),
            params,
        })
    }
}

/// What is between the braces of a template: `/groups/{group_id}/x` gives `group_id`.
fn placeholders(template: &str) -> impl Iterator<Item = &str> {
    template
        .split('{')
        .skip(1)
        .map(|rest| rest.split_once('}').map_or(rest, |(name, _)| name))
}

/// A calendar date, written as `YYYY-MM-DD`.
fn parse_date(date: &str) -> Option<Date> {
    let parsed: Date = date.parse().ok()?;
    // jiff also reads other ISO 8601 spellings, like `20240805`.
    (parsed.to_string() == date).then_some(parsed)
}

/// The arguments of `response(...)`, in any combination.
#[derive(FromMeta)]
struct ResponseArgs {
    paginated: Flag,
    gzip: Flag,
    // `map` because darling reads `Vec<T>` as a `Type`, but not as an `Option<Type>`.
    #[darling(rename = "type", map = Some, default)]
    ty: Option<Type>,
}

impl ResponseArgs {
    fn into_response(self) -> Result<Response> {
        if !self.gzip.is_present() {
            let ty = self.ty.ok_or_else(|| Error::missing_field("type"))?;
            return Ok(Response::Json {
                paginated: self.paginated.is_present(),
                ty: Box::new(ty),
            });
        }

        let mut errors = Error::accumulator();
        if self.paginated.is_present() {
            errors.push(
                Error::custom("a `gzip` response cannot be `paginated`")
                    .with_span(&self.paginated.span()),
            );
        }
        if let Some(ty) = self.ty {
            errors.push(
                Error::custom("a `gzip` response is always `bytes::Bytes`, remove `type`")
                    .with_span(&ty),
            );
        }
        errors.finish_with(Response::Gzip)
    }
}

/// A field with a `#[header(...)]` attribute.
#[derive(FromField)]
#[darling(attributes(header), forward_attrs)]
struct HeaderField {
    ident: Option<Ident>,
    ty: Type,
    attrs: Vec<Attribute>,
    name: String,
}

fn parse_header_params(fields: &Fields) -> Result<Vec<HeaderParam>> {
    let mut errors = Error::accumulator();
    let mut header_names = HashSet::new();
    let mut params = Vec::new();
    for field in fields.iter().filter(|field| is_header_param(field)) {
        let Some(param) = errors.handle(parse_header_param(field)) else {
            continue;
        };
        if !header_names.insert(param.header_name.clone()) {
            errors.push(Error::custom("duplicate header name").with_span(&param.field));
        }
        params.push(param);
    }
    errors.finish_with(params)
}

fn parse_header_param(field: &Field) -> Result<HeaderParam> {
    let HeaderField {
        ident,
        ty,
        attrs,
        name,
    } = HeaderField::from_field(field).map_err(|errors| {
        // A missing argument has no source code of its own to point at.
        Error::multiple(errors.into_iter().map(|e| e.with_span(field)).collect())
    })?;
    let ident =
        ident.ok_or_else(|| Error::custom("a #[header] field needs a name").with_span(field))?;
    let optional_bool: Type = syn::parse_quote!(Option<bool>);
    if ty != optional_bool {
        return Err(Error::custom("a #[header] field has to be an `Option<bool>`").with_span(&ty));
    }
    Ok(HeaderParam {
        header_name: name.to_ascii_lowercase(),
        field: ident,
        attrs,
    })
}

/// Without a body, only the header parameters of the request struct are sent.
fn reject_unsent_fields(method: &Ident, fields: &Fields) -> Result<()> {
    let mut errors = Error::accumulator();
    for field in fields.iter().filter(|field| !is_header_param(field)) {
        errors.push(
            Error::custom(format!(
                "a {method} request has no body, so this field is never sent: \
                 add `#[header(name = \"...\")]` or remove it"
            ))
            .with_span(field),
        );
    }
    errors.finish()
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case::none("/api/foo", &[])]
    #[case::one("/api/groups/{group_id}/clusters", &["group_id"])]
    #[case::several("/groups/{group_id}/clusters/{cluster_id}.gz", &["group_id", "cluster_id"])]
    fn url_parameters_are_the_placeholders_of_the_template(
        #[case] template: &str,
        #[case] expected: &[&str],
    ) {
        let url = UrlTemplate::from_string(template).unwrap();

        assert_eq!(url.params, expected);
        assert_eq!(url.template, template);
    }

    const ARGS: &str = r#"method = POST, version = "2024-08-05", url = "/x", response(type = T)"#;

    fn parse_str(args: &str, item: &str) -> Result<ParsedInput> {
        parse(args.parse().unwrap(), &syn::parse_str(item).unwrap())
    }

    /// `expected` has the message of every mistake and the source code it points at, which is
    /// empty for the whole `#[operation]` attribute.
    #[track_caller]
    fn assert_mistakes(args: &str, item: &str, expected: &[(&str, &str)]) {
        let mistakes = mistakes(args, item);
        let mistakes: Vec<(&str, &str)> = mistakes
            .iter()
            .map(|(message, source)| (message.as_str(), source.as_str()))
            .collect();
        assert_eq!(mistakes, expected);
    }

    fn mistakes(args: &str, item: &str) -> Vec<(String, String)> {
        syn::Error::from(parse_str(args, item).unwrap_err())
            .into_iter()
            .map(|e| (e.to_string(), e.span().source_text().unwrap_or_default()))
            .collect()
    }

    fn json(paginated: bool, ty: &str) -> Response {
        Response::Json {
            paginated,
            ty: Box::new(syn::parse_str(ty).unwrap()),
        }
    }

    #[rstest]
    #[case::json("response(type = T)", json(false, "T"))]
    #[case::paginated("response(paginated, type = T)", json(true, "T"))]
    #[case::generic("response(type = Vec<T>)", json(false, "Vec<T>"))]
    #[case::gzip("response(gzip)", Response::Gzip)]
    fn response_arguments(#[case] response: &str, #[case] expected: Response) {
        let args = format!(r#"method = GET, version = "preview", url = "/x", {response}"#);

        assert_eq!(parse_str(&args, "struct R {}").unwrap().response, expected);
    }

    #[rstest]
    #[case::date("2024-08-05", Version::Date(jiff::civil::date(2024, 8, 5)))]
    #[case::upcoming(
        "2024-08-05.upcoming",
        Version::Upcoming(jiff::civil::date(2024, 8, 5))
    )]
    #[case::preview("preview", Version::Preview)]
    fn version_arguments(#[case] version: &str, #[case] expected: Version) {
        let args =
            format!(r#"method = GET, version = "{version}", url = "/x", response(type = T)"#);

        assert_eq!(parse_str(&args, "struct R {}").unwrap().version, expected);
    }

    #[rstest]
    fn rejects_an_invalid_version(
        #[values(
            "",
            "previw",
            "Preview",
            "2024-08",
            "2024-13-01",
            "2024-02-30",
            "2024-8-5",
            "20240805",
            "2024-08-05T10:00:00",
            "2024-08-05.Upcoming",
            "2024-08-05.upcoming.extra"
        )]
        version: &str,
    ) {
        let message = format!(
            "invalid version `{version}`: expected `YYYY-MM-DD`, `YYYY-MM-DD.upcoming` or `preview`"
        );
        assert_mistakes(
            &format!(r#"method = GET, version = "{version}", url = "/x", response(type = T)"#),
            "struct R {}",
            &[(&message, &format!(r#""{version}""#))],
        );
    }

    #[rstest]
    #[case::misspelled(
        r#"verson = "preview", url = "/x", response(paginatd, type = T)"#,
        &[
            ("Unknown field: `verson`. Did you mean `version`?", r#"verson = "preview""#),
            ("Unknown field: `paginatd`. Did you mean `paginated`?", "paginatd"),
            ("Missing field `version`", ""),
        ]
    )]
    #[case::url_without_quotes(
        r#"version = "preview", url = /x, response(type = T)"#,
        &[("expected an expression", "/")]
    )]
    #[case::url_parameter_is_not_a_field_name(
        r#"version = "preview", url = "/groups/{group-id}/{}", response(type = T)"#,
        &[(
            "`{group-id}` is not a URL parameter: put a field name between the braces",
            r#""/groups/{group-id}/{}""#,
        )]
    )]
    #[case::url_is_a_number(
        r#"version = "preview", url = 5, response(type = T)"#,
        &[("Unexpected type `int`", "5")]
    )]
    #[case::gzip_with_other_arguments(
        r#"version = "preview", url = "/x", response(gzip, paginated, type = T)"#,
        &[
            ("a `gzip` response cannot be `paginated`", "paginated"),
            ("a `gzip` response is always `bytes::Bytes`, remove `type`", "T"),
        ]
    )]
    #[case::response_without_type(
        r#"version = "preview", url = "/x", response(paginated)"#,
        &[("Missing field `type`", "response(paginated)")]
    )]
    fn rejects_invalid_arguments(#[case] args: &str, #[case] expected: &[(&str, &str)]) {
        assert_mistakes(&format!("method = GET, {args}"), "struct R {}", expected);
    }

    #[test]
    fn only_fields_with_a_header_attribute_are_header_params() {
        let parsed = parse_str(
            ARGS,
            r#"struct R {
                name: String,
                /// Docs.
                #[header(name = "Use-Effective-Fields")]
                effective: Option<bool>,
            }"#,
        );

        assert_eq!(
            parsed.unwrap().header_params,
            [HeaderParam {
                header_name: "use-effective-fields".to_string(),
                field: syn::parse_quote!(effective),
                attrs: vec![syn::parse_quote!(#[doc = " Docs."])],
            }]
        );
    }

    #[rstest]
    #[case::not_an_optional_bool(
        r#"struct R { #[header(name = "X-Name")] name: String }"#,
        &[("a #[header] field has to be an `Option<bool>`", "String")]
    )]
    #[case::field_without_a_name(
        r#"struct R(#[header(name = "X")] Option<bool>);"#,
        &[("a #[header] field needs a name", r#"#[header(name = "X")] Option<bool>"#)]
    )]
    #[case::same_header_twice(
        r#"struct R {
            #[header(name = "X-Same")] a: Option<bool>,
            #[header(name = "x-same")] b: Option<bool>,
        }"#,
        &[("duplicate header name", "b")]
    )]
    #[case::no_arguments(
        "struct R { #[header] a: Option<bool> }",
        &[("Missing field `name`", "#[header] a: Option<bool>")]
    )]
    #[case::misspelled(
        r#"struct R { #[header(nam = "X")] a: Option<bool> }"#,
        &[
            ("Unknown field: `nam`. Did you mean `name`?", r#"nam = "X""#),
            ("Missing field `name`", r#"#[header(nam = "X")] a: Option<bool>"#),
        ]
    )]
    fn rejects_invalid_header_fields(#[case] item: &str, #[case] expected: &[(&str, &str)]) {
        assert_mistakes(ARGS, item, expected);
    }

    #[rstest]
    fn rejects_a_field_that_a_request_without_a_body_never_sends(
        #[values("GET", "DELETE")] method: &str,
    ) {
        let message = format!(
            "a {method} request has no body, so this field is never sent: \
             add `#[header(name = \"...\")]` or remove it"
        );
        assert_mistakes(
            &ARGS.replace("POST", method),
            r#"struct R { a: String, #[header(name = "X")] b: Option<bool> }"#,
            &[(&message, "a: String")],
        );
    }
}
