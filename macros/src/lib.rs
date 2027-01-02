//! Procedural macros for `mongodb-atlas-cli`: `#[operation]` attribute to generate
//! `Operation` trait implementations from declarative request structs.

mod model;
mod parse;
mod render;

use proc_macro::TokenStream;
use syn::parse_macro_input;

/// Generates an `Operation` implementation and related types from a request struct.
///
/// Arguments, all required:
/// - `method = GET`: the HTTP method
/// - `version = "2024-08-05"`: the version of the API
/// - `url = "/path/{param}/..."`: URL template with optional `{param}` placeholders
/// - `response(...)`, one of:
///   - `response(type = Type)`: JSON response
///   - `response(paginated, type = Type)`: JSON response of a list endpoint
///   - `response(gzip)`: binary (gzip) download, always `bytes::Bytes`
///
/// A field with `#[header(name = "Header-Name")]` is a header parameter. Its type has to be
/// `Option<bool>`, and `None` is not sent. The field moves from the request struct to the
/// `header_parameters` of the operation, so it is not part of the request body.
///
/// The other fields are the request body. A GET or DELETE request has no body, so there every
/// field needs `#[header]`.
///
/// Put `#[derive(...)]` below `#[operation]` on a struct with header parameters. A derive above
/// it runs first, and then refers to fields that are no longer there.
///
/// Example:
///
/// ```ignore
/// #[operation(
///     method = GET,
///     version = "2024-08-05",
///     url = "/api/atlas/v2/groups/{group_id}/clusters",
///     response(paginated, type = ClusterSummary),
/// )]
/// struct ListGroupClusterRequest {
///     #[header(name = "Use-Effective-Instance-Fields")]
///     use_effective_instance_fields: Option<bool>,
/// }
/// ```
#[proc_macro_attribute]
pub fn operation(attr: TokenStream, item: TokenStream) -> TokenStream {
    let item = parse_macro_input!(item as syn::ItemStruct);
    let parsed = match parse::parse(attr.into(), &item) {
        Ok(p) => p,
        Err(e) => return e.write_errors().into(),
    };
    let code = model::GeneratedCode::from_parsed(parsed);
    render::render(&code, &item).into()
}
