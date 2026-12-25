//! Parses `#[operation]`, `#[url]`, and `#[response]` attributes from a struct into an IR.

use syn::parse::Parser;
use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::{Attribute, Ident, ItemStruct, LitStr, Token, Type};

const INVALID_VERSION: &str = "version must be YYYY-MM-DD, YYYY-MM-DD.upcoming or preview";

/// Intermediate representation after parsing the struct and its attributes.
#[derive(Debug, Clone)]
pub struct ParsedInput {
    pub struct_name: Ident,
    pub method: Method,
    pub version: VersionKind,
    pub url_template: LitStr,
    pub url_param_names: Vec<Ident>,
    pub response: Response,
}

/// The HTTP methods an operation can use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

impl Method {
    fn parse(ident: &Ident) -> syn::Result<Self> {
        match ident.to_string().as_str() {
            "GET" => Ok(Method::Get),
            "POST" => Ok(Method::Post),
            "PUT" => Ok(Method::Put),
            "PATCH" => Ok(Method::Patch),
            "DELETE" => Ok(Method::Delete),
            _ => Err(syn::Error::new(
                ident.span(),
                "method must be GET, POST, PUT, PATCH or DELETE",
            )),
        }
    }

    /// The name of the constant on `http::Method`.
    pub fn as_str(self) -> &'static str {
        match self {
            Method::Get => "GET",
            Method::Post => "POST",
            Method::Put => "PUT",
            Method::Patch => "PATCH",
            Method::Delete => "DELETE",
        }
    }

    /// Whether the annotated struct is sent as the request body.
    pub fn has_body(self) -> bool {
        match self {
            Method::Get | Method::Delete => false,
            Method::Post | Method::Put | Method::Patch => true,
        }
    }
}

/// A calendar date of an API version. The exact day count of the month is
/// checked by the constant the macro generates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Date {
    pub year: i32,
    pub month: u32,
    pub day: u32,
}

/// Version variant for the Accept header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionKind {
    Date(Date),
    Preview,
    Upcoming(Date),
}

/// What `#[response(...)]` says about the response of the operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    /// A JSON document that deserializes into the type.
    Json(Type),
    /// A JSON page whose items deserialize into the type.
    Paginated(Type),
    /// A gzip download, returned as bytes.
    Gzip,
    /// No response body.
    Empty,
}

fn parse_version(lit: &LitStr) -> syn::Result<VersionKind> {
    let value = lit.value();
    let version = if value == "preview" {
        Some(VersionKind::Preview)
    } else if let Some(date) = value.strip_suffix(".upcoming") {
        parse_date(date).map(VersionKind::Upcoming)
    } else {
        parse_date(&value).map(VersionKind::Date)
    };
    version.ok_or_else(|| syn::Error::new(lit.span(), INVALID_VERSION))
}

/// Parses exactly `YYYY-MM-DD`.
fn parse_date(value: &str) -> Option<Date> {
    let mut parts = value.split('-');
    let year = parse_digits(parts.next()?, 4)?;
    let month = parse_digits(parts.next()?, 2)?;
    let day = parse_digits(parts.next()?, 2)?;
    let is_date = parts.next().is_none() && (1..=12).contains(&month) && (1..=31).contains(&day);
    is_date.then_some(Date {
        year: i32::try_from(year).ok()?,
        month,
        day,
    })
}

fn parse_digits(part: &str, len: usize) -> Option<u32> {
    let is_digits = part.len() == len && part.bytes().all(|b| b.is_ascii_digit());
    is_digits.then(|| part.parse().ok()).flatten()
}

/// Extract URL parameter names from a template, e.g. "/groups/{group_id}/x" -> [group_id].
/// A name that is used twice is returned once.
fn parse_url_param_names(template: &LitStr) -> syn::Result<Vec<Ident>> {
    let error = |message: String| syn::Error::new(template.span(), message);
    let value = template.value();
    let mut names: Vec<Ident> = Vec::new();
    let mut rest = value.as_str();
    while let Some((before, after)) = rest.split_once('{') {
        if before.contains('}') {
            return Err(error("unmatched `}` in url template".to_string()));
        }
        let (name, after) = after
            .split_once('}')
            .ok_or_else(|| error("unclosed `{` in url template".to_string()))?;
        let ident = syn::parse_str::<Ident>(name)
            .map_err(|_| error(format!("`{{{name}}}` is not a valid url parameter name")))?;
        let ident = Ident::new(&ident.to_string(), template.span());
        if !names.contains(&ident) {
            names.push(ident);
        }
        rest = after;
    }
    if rest.contains('}') {
        return Err(error("unmatched `}` in url template".to_string()));
    }
    Ok(names)
}

/// The `#[response]` attribute accepts one of:
///   - `#[response(TypeName)]`
///   - `#[response(paginated, TypeName)]`
///   - `#[response(gzip)]`
///   - `#[response(empty)]`
fn parse_response_attr(attr: &Attribute) -> syn::Result<Response> {
    let args = attr.parse_args_with(Punctuated::<Type, Token![,]>::parse_terminated)?;
    let mut args = args.into_iter();
    let error = || {
        syn::Error::new(
            attr.span(),
            "expected #[response(Type)], #[response(paginated, Type)], #[response(gzip)] or #[response(empty)]",
        )
    };
    let first = args.next().ok_or_else(error)?;
    let second = args.next();
    if args.next().is_some() {
        return Err(error());
    }
    match (modifier(&first).as_deref(), second) {
        (Some("gzip"), None) => Ok(Response::Gzip),
        (Some("empty"), None) => Ok(Response::Empty),
        (Some("paginated"), Some(ty)) => Ok(Response::Paginated(ty)),
        (Some("gzip" | "empty" | "paginated"), _) | (_, Some(_)) => Err(error()),
        (_, None) => Ok(Response::Json(first)),
    }
}

/// The name of a type that is a single identifier, which is how a modifier is written.
fn modifier(ty: &Type) -> Option<String> {
    match ty {
        Type::Path(path) if path.qself.is_none() => {
            path.path.get_ident().map(|ident| ident.to_string())
        }
        _ => None,
    }
}

/// Parse the token stream from #[operation(...)] into method and version.
fn parse_operation_args(attr: proc_macro2::TokenStream) -> syn::Result<(Method, VersionKind)> {
    let mut method = None;
    let mut version = None;
    let parser = syn::meta::parser(|meta| {
        if meta.path.is_ident("method") {
            method = Some(Method::parse(&meta.value()?.parse()?)?);
            Ok(())
        } else if meta.path.is_ident("version") {
            version = Some(parse_version(&meta.value()?.parse()?)?);
            Ok(())
        } else {
            Err(meta.error("unknown operation attribute"))
        }
    });
    parser.parse2(attr)?;

    let span = proc_macro2::Span::call_site();
    let method =
        method.ok_or_else(|| syn::Error::new(span, "missing method = ... in #[operation]"))?;
    let version = version
        .ok_or_else(|| syn::Error::new(span, "missing version = \"...\" in #[operation]"))?;
    Ok((method, version))
}

/// Parse the operation attribute args (from the invoking attribute) and the item into `ParsedInput`.
pub fn parse(attr: proc_macro2::TokenStream, item: &ItemStruct) -> syn::Result<ParsedInput> {
    let (method, version) = parse_operation_args(attr)?;

    let mut url_template = None;
    let mut response = None;
    for attr in &item.attrs {
        if attr.path().is_ident("url") {
            url_template = Some(attr.parse_args::<LitStr>()?);
        } else if attr.path().is_ident("response") {
            response = Some(parse_response_attr(attr)?);
        }
    }

    let url_template = url_template
        .ok_or_else(|| syn::Error::new_spanned(&item.ident, "missing #[url(\"...\")]"))?;
    let response =
        response.ok_or_else(|| syn::Error::new_spanned(&item.ident, "missing #[response(...)]"))?;
    let url_param_names = parse_url_param_names(&url_template)?;

    Ok(ParsedInput {
        struct_name: item.ident.clone(),
        method,
        version,
        url_template,
        url_param_names,
        response,
    })
}

/// Parses `#[operation(<attr>)]` on the struct in `item`, as the macro does.
#[cfg(test)]
pub(crate) fn parse_source(attr: &str, item: &str) -> syn::Result<(ParsedInput, ItemStruct)> {
    let item: ItemStruct = syn::parse_str(item).expect("the test source is a struct");
    let attr = attr.parse().expect("the test attribute is valid tokens");
    parse(attr, &item).map(|parsed| (parsed, item))
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    const ITEM: &str = r#"#[url("/x")] #[response(T)] struct R {}"#;

    fn parsed(attr: &str, item: &str) -> ParsedInput {
        parse_source(attr, item).expect("the input is valid").0
    }

    fn url_param_names(template: &str) -> Vec<String> {
        let item = format!(r#"#[url("{template}")] #[response(T)] struct R {{}}"#);
        parsed(r#"method = GET, version = "preview""#, &item)
            .url_param_names
            .iter()
            .map(Ident::to_string)
            .collect()
    }

    #[rstest]
    #[case::none("/api/foo", &[])]
    #[case::single("/api/groups/{group_id}/clusters", &["group_id"])]
    #[case::multiple("/groups/{group_id}/clusters/{cluster_id}", &["group_id", "cluster_id"])]
    #[case::repeated("/groups/{id}/clusters/{id}", &["id"])]
    fn extracts_url_param_names(#[case] template: &str, #[case] expected: &[&str]) {
        assert_eq!(url_param_names(template), expected);
    }

    #[rstest]
    #[case::date("2024-08-05", VersionKind::Date(Date { year: 2024, month: 8, day: 5 }))]
    #[case::preview("preview", VersionKind::Preview)]
    #[case::upcoming(
        "2025-01-01.upcoming",
        VersionKind::Upcoming(Date { year: 2025, month: 1, day: 1 })
    )]
    fn parses_version(#[case] version: &str, #[case] expected: VersionKind) {
        let attr = format!(r#"method = GET, version = "{version}""#);
        assert_eq!(parsed(&attr, ITEM).version, expected);
    }

    #[rstest]
    #[case::json("T", Response::Json(syn::parse_quote!(T)))]
    #[case::unit("()", Response::Json(syn::parse_quote!(())))]
    #[case::paginated("paginated, T", Response::Paginated(syn::parse_quote!(T)))]
    #[case::gzip("gzip", Response::Gzip)]
    #[case::empty("empty", Response::Empty)]
    fn parses_response(#[case] args: &str, #[case] expected: Response) {
        let item = format!(r#"#[url("/x")] #[response({args})] struct R {{}}"#);
        let attr = r#"method = GET, version = "preview""#;
        assert_eq!(parsed(attr, &item).response, expected);
    }

    #[rstest]
    #[case::get("GET", Method::Get)]
    #[case::post("POST", Method::Post)]
    #[case::put("PUT", Method::Put)]
    #[case::patch("PATCH", Method::Patch)]
    #[case::delete("DELETE", Method::Delete)]
    fn parses_method(#[case] method: &str, #[case] expected: Method) {
        let attr = format!(r#"method = {method}, version = "preview""#);
        assert_eq!(parsed(&attr, ITEM).method, expected);
    }

    const VALID_ATTR: &str = r#"method = GET, version = "preview""#;
    const INVALID_RESPONSE: &str = "expected #[response(Type)], #[response(paginated, Type)], #[response(gzip)] or #[response(empty)]";
    const INVALID_METHOD: &str = "method must be GET, POST, PUT, PATCH or DELETE";
    const UNMATCHED_CLOSE: &str = "unmatched `}` in url template";

    #[rstest]
    #[case::missing_url(VALID_ATTR, "#[response(T)] struct R {}", "missing #[url(\"...\")]")]
    #[case::missing_response(VALID_ATTR, r#"#[url("/x")] struct R {}"#, "missing #[response(...)]")]
    #[case::unknown_key(r#"method = GET, verb = "x""#, ITEM, "unknown operation attribute")]
    #[case::version_not_a_string("method = GET, version = 1", ITEM, "expected string literal")]
    #[case::missing_method(r#"version = "preview""#, ITEM, "missing method = ... in #[operation]")]
    #[case::missing_version("method = GET", ITEM, "missing version = \"...\" in #[operation]")]
    #[case::version_short(r#"method = GET, version = "2024-8""#, ITEM, INVALID_VERSION)]
    #[case::version_text(r#"method = GET, version = "nonsense""#, ITEM, INVALID_VERSION)]
    #[case::version_month(r#"method = GET, version = "2024-13-01""#, ITEM, INVALID_VERSION)]
    #[case::version_day(r#"method = GET, version = "2024-01-32""#, ITEM, INVALID_VERSION)]
    #[case::version_unpadded(r#"method = GET, version = "2024-1-5""#, ITEM, INVALID_VERSION)]
    #[case::version_case(r#"method = GET, version = "Preview""#, ITEM, INVALID_VERSION)]
    #[case::method_head(r#"method = HEAD, version = "preview""#, ITEM, INVALID_METHOD)]
    #[case::method_lowercase(r#"method = get, version = "preview""#, ITEM, INVALID_METHOD)]
    #[case::url_not_a_string(
        VALID_ATTR,
        "#[url(123)] #[response(T)] struct R {}",
        "expected string literal"
    )]
    #[case::url_empty_param(
        VALID_ATTR,
        r#"#[url("/x/{}")] #[response(T)] struct R {}"#,
        "`{}` is not a valid url parameter name"
    )]
    #[case::url_param_not_an_ident(
        VALID_ATTR,
        r#"#[url("/x/{group-id}")] #[response(T)] struct R {}"#,
        "`{group-id}` is not a valid url parameter name"
    )]
    #[case::url_unclosed(
        VALID_ATTR,
        r#"#[url("/x/{group_id")] #[response(T)] struct R {}"#,
        "unclosed `{` in url template"
    )]
    #[case::url_unopened(
        VALID_ATTR,
        r#"#[url("/x/group_id}")] #[response(T)] struct R {}"#,
        UNMATCHED_CLOSE
    )]
    #[case::response_without_args(
        VALID_ATTR,
        r#"#[url("/x")] #[response()] struct R {}"#,
        INVALID_RESPONSE
    )]
    #[case::response_paginated_without_type(
        VALID_ATTR,
        r#"#[url("/x")] #[response(paginated)] struct R {}"#,
        INVALID_RESPONSE
    )]
    #[case::response_gzip_with_type(
        VALID_ATTR,
        r#"#[url("/x")] #[response(gzip, T)] struct R {}"#,
        INVALID_RESPONSE
    )]
    #[case::response_two_types(
        VALID_ATTR,
        r#"#[url("/x")] #[response(T, U)] struct R {}"#,
        INVALID_RESPONSE
    )]
    fn rejects_invalid_input(#[case] attr: &str, #[case] item: &str, #[case] message: &str) {
        let error = parse_source(attr, item).expect_err("the input is invalid");
        assert_eq!(error.to_string(), message);
    }
}
