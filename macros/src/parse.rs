//! Parses `#[operation]`, `#[url]`, and `#[response]` attributes from a struct
//! into what the macro generates code from.

use quote::format_ident;
use syn::parse::Parser;
use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::{Attribute, Ident, ItemStruct, LitStr, Token, Type};

const INVALID_VERSION: &str = "version must be YYYY-MM-DD, YYYY-MM-DD.upcoming or preview";
const DOT_SEGMENT: &str = "url must not have a `.` or `..` segment";
const UNNAMED_REQUEST: &str = "the struct needs a name in front of `Request`";
const REWRITTEN_CHARACTER: &str = "url must not contain a `\\`, a tab or a line break";

/// The generated struct that holds the URL parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlParams {
    pub struct_name: Ident,
    pub names: Vec<Ident>,
}

/// An annotated struct and its attributes, parsed.
#[derive(Debug, Clone)]
pub struct ParsedInput {
    /// The name of the generated operation struct.
    pub operation_name: Ident,
    /// `None` when the URL template has no parameters.
    pub url_params: Option<UrlParams>,
    /// The annotated struct, when it is sent as the request body.
    pub body: Option<Ident>,
    pub method: Method,
    pub version: VersionKind,
    pub url_template: LitStr,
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
    fn has_body(self) -> bool {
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

/// The parameter names of the template, e.g. "/groups/{group_id}/x" ->
/// [group_id]. A name that is used twice is returned once.
fn url_param_names(template: &LitStr) -> syn::Result<Vec<Ident>> {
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
        // `format!` reads the template too: only a name that it takes as it
        // is written may pass, so no raw identifier and no whitespace.
        let is_name = !name.starts_with("r#")
            && syn::parse_str::<Ident>(name).is_ok_and(|ident| ident == name);
        if !is_name {
            return Err(error(format!(
                "`{{{name}}}` is not a valid url parameter name"
            )));
        }
        // Every parameter is a setter of the builder of the URL parameters.
        if name == "build" {
            return Err(error(
                "`{build}` cannot be a url parameter: the builder has its own `build` method"
                    .to_string(),
            ));
        }
        let ident = Ident::new(name, template.span());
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

/// Checks that the template is only a path that a URL keeps as it is written.
fn check_is_path(template: &LitStr) -> syn::Result<()> {
    let error = |message: &str| syn::Error::new(template.span(), message);
    let value = template.value();
    if !value.starts_with('/') {
        return Err(error("url must start with `/`"));
    }
    // The template is only the path: a `?` or `#` in it would be sent
    // percent-encoded, as a part of the path.
    if value.contains(['?', '#']) {
        return Err(error(
            "url must be a path, without a `?` query or a `#` fragment",
        ));
    }
    // `BaseUrl::endpoint` refuses a dot segment, so every call would fail. A
    // URL reads `%2e` as a dot.
    if value.split('/').any(|segment| {
        matches!(
            segment.to_ascii_lowercase().replace("%2e", ".").as_str(),
            "." | ".."
        )
    }) {
        return Err(error(DOT_SEGMENT));
    }
    // `BaseUrl::endpoint` refuses these too: a URL reads a `\` as a `/` and
    // drops a tab or a line break.
    if value.contains(['\\', '\t', '\n', '\r']) {
        return Err(error(REWRITTEN_CHARACTER));
    }
    Ok(())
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
        (Some("paginated"), None) | (_, Some(_)) => Err(error()),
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
            match method.replace(Method::parse(&meta.value()?.parse()?)?) {
                Some(_) => Err(meta.error("duplicate method")),
                None => Ok(()),
            }
        } else if meta.path.is_ident("version") {
            match version.replace(parse_version(&meta.value()?.parse()?)?) {
                Some(_) => Err(meta.error("duplicate version")),
                None => Ok(()),
            }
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

/// The `#[url]` and `#[response]` attributes of the struct.
fn parse_item_attrs(item: &ItemStruct) -> syn::Result<(LitStr, Response)> {
    let mut url_template = None;
    let mut response = None;
    // A second attribute would silently replace the first.
    for attr in &item.attrs {
        if attr.path().is_ident("operation") {
            return Err(syn::Error::new_spanned(
                attr,
                "duplicate #[operation] attribute",
            ));
        } else if attr.path().is_ident("url") {
            if url_template.replace(attr.parse_args::<LitStr>()?).is_some() {
                return Err(syn::Error::new_spanned(attr, "duplicate #[url] attribute"));
            }
        } else if attr.path().is_ident("response")
            && response.replace(parse_response_attr(attr)?).is_some()
        {
            return Err(syn::Error::new_spanned(
                attr,
                "duplicate #[response] attribute",
            ));
        }
    }

    let url_template = url_template
        .ok_or_else(|| syn::Error::new_spanned(&item.ident, "missing #[url(\"...\")]"))?;
    let response =
        response.ok_or_else(|| syn::Error::new_spanned(&item.ident, "missing #[response(...)]"))?;
    Ok((url_template, response))
}

/// Parse the operation attribute args (from the invoking attribute) and the item into `ParsedInput`.
pub fn parse(attr: proc_macro2::TokenStream, item: &ItemStruct) -> syn::Result<ParsedInput> {
    let (method, version) = parse_operation_args(attr)?;

    let (url_template, response) = parse_item_attrs(item)?;
    // The names first: `{r#type}` is a bad parameter name, not a `#` fragment.
    let url_param_names = url_param_names(&url_template)?;
    check_is_path(&url_template)?;

    let struct_name = item.ident.to_string();
    // Base name for generated types: strip "Request" suffix if present.
    let base = struct_name.strip_suffix("Request").unwrap_or(&struct_name);
    // Without a name the generated `Operation` would clash with the trait
    // where that is imported.
    if base.is_empty() {
        return Err(syn::Error::new_spanned(&item.ident, UNNAMED_REQUEST));
    }
    let url_params = (!url_param_names.is_empty()).then(|| UrlParams {
        struct_name: format_ident!("{base}OperationUrlParams"),
        names: url_param_names,
    });

    Ok(ParsedInput {
        operation_name: format_ident!("{base}Operation"),
        url_params,
        body: method.has_body().then(|| item.ident.clone()),
        method,
        version,
        url_template,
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
        parsed(VALID_ATTR, &item)
            .url_params
            .map(|url_params| url_params.names)
            .unwrap_or_default()
            .iter()
            .map(Ident::to_string)
            .collect()
    }

    fn with_method(method: &str, item: &str) -> ParsedInput {
        let attr = format!(r#"method = {method}, version = "2024-08-05""#);
        parsed(&attr, item)
    }

    #[rstest]
    #[case::strips_request_suffix("ListGroupClusterRequest", "ListGroupClusterOperation")]
    #[case::strips_it_once("AccessRequestRequest", "AccessRequestOperation")]
    #[case::keeps_other_names("ListClusters", "ListClustersOperation")]
    fn names_the_operation_after_the_struct(#[case] struct_name: &str, #[case] expected: &str) {
        let item = format!(r#"#[url("/api/clusters")] #[response(T)] struct {struct_name} {{}}"#);
        assert_eq!(parsed(VALID_ATTR, &item).operation_name, expected);
    }

    #[test]
    fn url_params_struct_is_named_after_the_struct() {
        let code = parsed(
            VALID_ATTR,
            r#"#[url("/groups/{group_id}")] #[response(T)] struct ListRequest {}"#,
        );
        let url_params = code.url_params.expect("the template has parameters");
        assert_eq!(url_params.struct_name, "ListOperationUrlParams");
    }

    #[test]
    fn no_url_params_struct_when_template_has_no_placeholders() {
        assert_eq!(parsed(VALID_ATTR, ITEM).url_params, None);
    }

    #[rstest]
    #[case::get("GET", false)]
    #[case::delete("DELETE", false)]
    #[case::post("POST", true)]
    #[case::put("PUT", true)]
    #[case::patch("PATCH", true)]
    fn only_writing_methods_send_the_struct_as_body(#[case] method: &str, #[case] has_body: bool) {
        assert_eq!(with_method(method, ITEM).body.is_some(), has_body);
    }

    #[rstest]
    #[case::none("/api/foo", &[])]
    #[case::single("/api/groups/{group_id}/clusters", &["group_id"])]
    #[case::multiple("/groups/{group_id}/clusters/{cluster_id}", &["group_id", "cluster_id"])]
    #[case::repeated("/groups/{id}/clusters/{id}", &["id"])]
    #[case::repeated_after_another("/{id}/{other}/{id}", &["id", "other"])]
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
    #[case::last_day_of_the_year(
        "2024-12-31",
        VersionKind::Date(Date { year: 2024, month: 12, day: 31 })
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
    #[case::generic("Vec<T>", Response::Json(syn::parse_quote!(Vec<T>)))]
    #[case::path("models::T", Response::Json(syn::parse_quote!(models::T)))]
    #[case::path_that_ends_in_a_modifier("models::gzip", Response::Json(syn::parse_quote!(models::gzip)))]
    fn parses_response(#[case] args: &str, #[case] expected: Response) {
        let item = format!(r#"#[url("/x")] #[response({args})] struct R {{}}"#);
        assert_eq!(parsed(VALID_ATTR, &item).response, expected);
    }

    #[rstest]
    #[case::get("GET", Method::Get)]
    #[case::post("POST", Method::Post)]
    #[case::put("PUT", Method::Put)]
    #[case::patch("PATCH", Method::Patch)]
    #[case::delete("DELETE", Method::Delete)]
    fn parses_method(#[case] method: &str, #[case] expected: Method) {
        let attr = format!(r#"method = {method}, version = "preview""#);
        let parsed = parsed(&attr, ITEM).method;

        assert_eq!(parsed, expected);
        // The spelling in the attribute is the name of the `http::Method` constant.
        assert_eq!(parsed.as_str(), method);
    }

    const VALID_ATTR: &str = r#"method = GET, version = "preview""#;
    const INVALID_RESPONSE: &str = "expected #[response(Type)], #[response(paginated, Type)], #[response(gzip)] or #[response(empty)]";
    const INVALID_METHOD: &str = "method must be GET, POST, PUT, PATCH or DELETE";
    const UNMATCHED_CLOSE: &str = "unmatched `}` in url template";

    #[rstest]
    #[case::missing_url(VALID_ATTR, "#[response(T)] struct R {}", "missing #[url(\"...\")]")]
    #[case::missing_response(VALID_ATTR, r#"#[url("/x")] struct R {}"#, "missing #[response(...)]")]
    #[case::unknown_key(r#"method = GET, verb = "x""#, ITEM, "unknown operation attribute")]
    #[case::missing_method(r#"version = "preview""#, ITEM, "missing method = ... in #[operation]")]
    #[case::missing_version("method = GET", ITEM, "missing version = \"...\" in #[operation]")]
    #[case::method_twice(
        r#"method = GET, method = DELETE, version = "preview""#,
        ITEM,
        "duplicate method"
    )]
    #[case::version_twice(
        r#"method = GET, version = "2024-08-05", version = "preview""#,
        ITEM,
        "duplicate version"
    )]
    #[case::version_short(r#"method = GET, version = "2024-8""#, ITEM, INVALID_VERSION)]
    #[case::version_text(r#"method = GET, version = "nonsense""#, ITEM, INVALID_VERSION)]
    #[case::version_month(r#"method = GET, version = "2024-13-01""#, ITEM, INVALID_VERSION)]
    #[case::version_day(r#"method = GET, version = "2024-01-32""#, ITEM, INVALID_VERSION)]
    #[case::version_month_zero(r#"method = GET, version = "2024-00-01""#, ITEM, INVALID_VERSION)]
    #[case::version_day_zero(r#"method = GET, version = "2024-01-00""#, ITEM, INVALID_VERSION)]
    #[case::version_unpadded(r#"method = GET, version = "2024-1-5""#, ITEM, INVALID_VERSION)]
    #[case::version_case(r#"method = GET, version = "Preview""#, ITEM, INVALID_VERSION)]
    #[case::version_extra_part(r#"method = GET, version = "2024-08-05-01""#, ITEM, INVALID_VERSION)]
    #[case::version_signed(r#"method = GET, version = "+024-08-05""#, ITEM, INVALID_VERSION)]
    #[case::method_head(r#"method = HEAD, version = "preview""#, ITEM, INVALID_METHOD)]
    #[case::method_lowercase(r#"method = get, version = "preview""#, ITEM, INVALID_METHOD)]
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
    #[case::url_close_before_open(
        VALID_ATTR,
        r#"#[url("/x}/{id}")] #[response(T)] struct R {}"#,
        UNMATCHED_CLOSE
    )]
    #[case::url_raw_param(
        VALID_ATTR,
        r#"#[url("/x/{r#type}")] #[response(T)] struct R {}"#,
        "`{r#type}` is not a valid url parameter name"
    )]
    #[case::url_param_named_as_the_build_method(
        VALID_ATTR,
        r#"#[url("/x/{build}")] #[response(T)] struct R {}"#,
        "`{build}` cannot be a url parameter: the builder has its own `build` method"
    )]
    #[case::url_param_with_spaces(
        VALID_ATTR,
        r#"#[url("/x/{ group_id }")] #[response(T)] struct R {}"#,
        "`{ group_id }` is not a valid url parameter name"
    )]
    #[case::url_without_leading_slash(
        VALID_ATTR,
        r#"#[url("api/x")] #[response(T)] struct R {}"#,
        "url must start with `/`"
    )]
    #[case::url_with_fragment(
        VALID_ATTR,
        r#"#[url("/x#y")] #[response(T)] struct R {}"#,
        "url must be a path, without a `?` query or a `#` fragment"
    )]
    #[case::url_with_query(
        VALID_ATTR,
        r#"#[url("/x?y=1")] #[response(T)] struct R {}"#,
        "url must be a path, without a `?` query or a `#` fragment"
    )]
    #[case::url_with_parent_segment(
        VALID_ATTR,
        r#"#[url("/api/../x")] #[response(T)] struct R {}"#,
        DOT_SEGMENT
    )]
    #[case::url_with_current_segment(
        VALID_ATTR,
        r#"#[url("/api/./x")] #[response(T)] struct R {}"#,
        DOT_SEGMENT
    )]
    #[case::url_with_encoded_parent_segment(
        VALID_ATTR,
        r#"#[url("/api/%2e%2e/x")] #[response(T)] struct R {}"#,
        DOT_SEGMENT
    )]
    #[case::url_with_half_encoded_parent_segment(
        VALID_ATTR,
        r#"#[url("/api/.%2E/x")] #[response(T)] struct R {}"#,
        DOT_SEGMENT
    )]
    #[case::url_with_encoded_current_segment(
        VALID_ATTR,
        r#"#[url("/api/%2e/x")] #[response(T)] struct R {}"#,
        DOT_SEGMENT
    )]
    #[case::url_with_backslash(
        VALID_ATTR,
        r#"#[url("/a\\b")] #[response(T)] struct R {}"#,
        REWRITTEN_CHARACTER
    )]
    #[case::url_with_tab(
        VALID_ATTR,
        r#"#[url("/a\tb")] #[response(T)] struct R {}"#,
        REWRITTEN_CHARACTER
    )]
    #[case::url_with_line_break(
        VALID_ATTR,
        r#"#[url("/a\nb")] #[response(T)] struct R {}"#,
        REWRITTEN_CHARACTER
    )]
    #[case::struct_named_request(
        VALID_ATTR,
        r#"#[url("/x")] #[response(T)] struct Request {}"#,
        UNNAMED_REQUEST
    )]
    #[case::operation_twice(
        VALID_ATTR,
        r#"#[operation(method = DELETE, version = "preview")] #[url("/x")] #[response(T)] struct R {}"#,
        "duplicate #[operation] attribute"
    )]
    #[case::url_twice(
        VALID_ATTR,
        r#"#[url("/x")] #[url("/y")] #[response(T)] struct R {}"#,
        "duplicate #[url] attribute"
    )]
    #[case::response_twice(
        VALID_ATTR,
        r#"#[url("/x")] #[response(T)] #[response(U)] struct R {}"#,
        "duplicate #[response] attribute"
    )]
    #[case::response_three_arguments(
        VALID_ATTR,
        r#"#[url("/x")] #[response(paginated, T, U)] struct R {}"#,
        INVALID_RESPONSE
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

    /// syn words these errors, so only that they are errors is checked.
    #[rstest]
    #[case::version_not_a_string("method = GET, version = 1", ITEM)]
    #[case::url_not_a_string(VALID_ATTR, "#[url(123)] #[response(T)] struct R {}")]
    fn rejects_a_value_that_is_not_a_string_literal(#[case] attr: &str, #[case] item: &str) {
        assert!(parse_source(attr, item).is_err());
    }
}
