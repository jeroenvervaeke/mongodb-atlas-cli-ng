//! Procedural macros for `mongodb-atlas-cli`: `#[operation]` attribute to generate
//! `Operation` trait implementations from declarative request structs.

mod parse;
mod render;

use proc_macro::TokenStream;
use syn::parse_macro_input;

/// Generates an `Operation` implementation and related types from a request struct.
///
/// Requires companion attributes:
/// - `#[url("/path/{param}/...")]` — template of the path, with optional `{param}`
///   placeholders; it has no query or fragment
/// - `#[response(Type)]` or `#[response(paginated, Type)]` — JSON response; `paginated` = list endpoint
/// - `#[response(gzip)]` — binary (gzip) download; response type is always `bytes::Bytes`
/// - `#[response(empty)]` — no response body (e.g. a `204 No Content`); response type is `()`
///
/// The arguments of the attribute itself:
/// - `method` — `GET`, `POST`, `PUT`, `PATCH` or `DELETE`
/// - `version` — `"YYYY-MM-DD"`, `"YYYY-MM-DD.upcoming"` or `"preview"`
///
/// For `struct FooRequest` it generates `FooOperation` (a `Request` suffix
/// is dropped), which implements `Operation` and is built with
/// `FooOperation::builder()`. The generated structs are as visible as
/// `FooRequest`. `FooOperation` has these fields, each only when it applies:
/// - `url_parameters: FooOperationUrlParams` — when the URL has a `{param}`
/// - `pagination: PaginationRequest` — for `#[response(paginated, Type)]`;
///   the builder defaults it
/// - `body: FooRequest` — for `POST`, `PUT` and `PATCH`
///
/// Every `{param}` is a field of type `PathParameter` in the generated
/// `...OperationUrlParams` struct: it is never empty, and it is percent-encoded
/// as one path segment.
///
/// For `POST`, `PUT` and `PATCH` the struct is the JSON request body: the
/// macro derives `serde::Serialize` for it, so do not derive it yourself. Its
/// `#[serde(...)]` attributes are kept.
///
/// The derives of the request struct are forwarded to the generated
/// operation struct, but only when they are placed below `#[operation]`: an
/// attribute macro does not see the attributes above it. Without any, the
/// operation struct derives `Debug`. A body is a field of the operation
/// struct, so a `POST`, `PUT` or `PATCH` struct has to implement those traits
/// itself: derive at least `Debug` below `#[operation]`.
///
/// Example:
///
/// ```ignore
/// #[operation(method = GET, version = "2024-08-05")]
/// #[derive(Debug, Clone)]
/// #[url("/api/atlas/v2/groups/{group_id}/clusters")]
/// #[response(paginated, ListGroupClusterResponse)]
/// struct ListGroupClusterRequest {}
/// ```
#[proc_macro_attribute]
pub fn operation(attr: TokenStream, item: TokenStream) -> TokenStream {
    let item = parse_macro_input!(item as syn::ItemStruct);
    match parse::parse(attr.into(), &item) {
        Ok(parsed) => render::render(&parsed, &item).into(),
        Err(e) => e.into_compile_error().into(),
    }
}
