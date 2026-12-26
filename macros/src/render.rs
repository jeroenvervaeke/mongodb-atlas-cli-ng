//! Renders the parsed input and the original struct into a `TokenStream`.

use proc_macro2::TokenStream;
use quote::{format_ident, quote, ToTokens};

use crate::parse::{Date, ParsedInput, Response, UrlParams, VersionKind};

/// The crates the generated code uses, re-exported by the main crate so a user
/// of the macro does not have to depend on them.
fn private() -> TokenStream {
    quote! { ::mongodb_atlas_cli::atlas::__private }
}

/// A constant, so an impossible date such as February 30 fails to compile.
fn version_to_tokens(v: &VersionKind) -> TokenStream {
    let private = private();
    let constant = |variant: TokenStream, Date { year, month, day }: &Date| {
        quote! {
            {
                const VERSION: ::mongodb_atlas_cli::atlas::Version =
                    ::mongodb_atlas_cli::atlas::Version::#variant(
                        #private::date(#year, #month, #day)
                    );
                VERSION
            }
        }
    };
    match v {
        VersionKind::Date(date) => constant(quote! { Date }, date),
        VersionKind::Preview => quote! { ::mongodb_atlas_cli::atlas::Version::Preview },
        VersionKind::Upcoming(date) => constant(quote! { Upcoming }, date),
    }
}

/// Extract `#[derive(...)]` attributes from the original struct to forward onto the generated
/// operation struct.
/// Falls back to `#[derive(Debug)]` when the original has no derives.
fn extract_derive_attrs(attrs: &[syn::Attribute]) -> TokenStream {
    let derives: Vec<_> = attrs
        .iter()
        .filter(|a| a.path().is_ident("derive"))
        .collect();
    if derives.is_empty() {
        quote! { #[derive(Debug)] }
    } else {
        quote! { #(#derives)* }
    }
}

/// The derive and attribute that give a generated struct its builder.
fn typed_builder_attrs() -> TokenStream {
    let private = private();
    quote! {
        #[derive(#private::typed_builder::TypedBuilder)]
        #[builder(crate_module_path = #private::typed_builder)]
    }
}

/// Emit the operation struct, forwarding the derive attributes from the original struct.
/// `TypedBuilder` is always added so callers get a builder for free.
///
/// It is as visible as the annotated struct `original`: a crate that keeps
/// its request types to itself must not export their operations.
fn emit_operation_struct(code: &ParsedInput, original: &syn::ItemStruct) -> TokenStream {
    let derive_attrs = extract_derive_attrs(&original.attrs);
    let vis = &original.vis;
    let name = &code.operation_name;
    let builder_attrs = typed_builder_attrs();
    let url_parameters = code.url_params.as_ref().map(|url_params| {
        let ty = &url_params.struct_name;
        quote! { pub url_parameters: #ty, }
    });
    let pagination = matches!(code.response, Response::Paginated(_)).then(|| {
        quote! {
            #[builder(default)]
            pub pagination: ::mongodb_atlas_cli::atlas::paginated::PaginationRequest,
        }
    });
    let body = code.body.as_ref().map(|ty| quote! { pub body: #ty, });
    quote! {
        #derive_attrs
        #builder_attrs
        #vis struct #name {
            #url_parameters
            #pagination
            #body
        }
    }
}

/// The struct of the URL parameters, as visible as the annotated struct.
fn emit_url_params_struct(url_params: &UrlParams, vis: &syn::Visibility) -> TokenStream {
    let name = &url_params.struct_name;
    let names = &url_params.names;
    let builder_attrs = typed_builder_attrs();
    quote! {
        #[derive(Debug, Clone, PartialEq, Eq, Hash)]
        #builder_attrs
        #vis struct #name {
            #(pub #names: ::mongodb_atlas_cli::atlas::PathParameter),*
        }
    }
}

/// The body of `path()`: the template with its parameters, which display
/// themselves as one encoded path segment.
fn emit_path_body(code: &ParsedInput) -> TokenStream {
    let template = &code.url_template;
    match &code.url_params {
        None => quote! { #template.to_string() },
        Some(UrlParams { names, .. }) => quote! {
            format!(
                #template,
                #(#names = self.url_parameters.#names),*
            )
        },
    }
}

/// `query()` is only overridden for a paginated operation.
fn emit_query_fn(response: &Response) -> TokenStream {
    match response {
        Response::Json(_) | Response::Gzip | Response::Empty => quote! {},
        Response::Paginated(_) => quote! {
            fn query(&self) -> ::std::vec::Vec<(&'static str, ::std::string::String)> {
                self.pagination.query()
            }
        },
    }
}

fn emit_response_type(response: &Response) -> TokenStream {
    let private = private();
    match response {
        Response::Json(ty) => quote! { #ty },
        Response::Paginated(ty) => {
            quote! { ::mongodb_atlas_cli::atlas::paginated::PaginatedResponse<#ty> }
        }
        Response::Gzip => quote! { #private::bytes::Bytes },
        Response::Empty => quote! { () },
    }
}

/// `response_type()` is only overridden for a response that is not JSON.
fn emit_response_type_fn(response: &Response) -> TokenStream {
    match response {
        Response::Json(_) | Response::Paginated(_) | Response::Empty => quote! {},
        Response::Gzip => quote! {
            fn response_type(&self) -> ::mongodb_atlas_cli::atlas::ResponseType {
                ::mongodb_atlas_cli::atlas::ResponseType::Gzip
            }
        },
    }
}

fn emit_parse_response_fn(response: &Response) -> TokenStream {
    let private = private();
    let (argument, result) = match response {
        Response::Json(_) | Response::Paginated(_) => (
            quote! { bytes },
            quote! {
                #private::serde_json::from_slice(&bytes)
            },
        ),
        Response::Gzip => (
            quote! { bytes },
            quote! { ::std::result::Result::Ok(bytes) },
        ),
        Response::Empty => (quote! { _bytes }, quote! { ::std::result::Result::Ok(()) }),
    };
    quote! {
        fn parse_response(
            #argument: #private::bytes::Bytes,
        ) -> ::std::result::Result<Self::Response, #private::serde_json::Error>
        {
            #result
        }
    }
}

/// `request_body()` is only overridden when the annotated struct is the body.
fn emit_request_body_fn(code: &ParsedInput) -> TokenStream {
    if code.body.is_none() {
        return quote! {};
    }
    let private = private();
    quote! {
        fn request_body(
            &self,
        ) -> ::std::result::Result<#private::bytes::Bytes, #private::serde_json::Error>
        {
            #private::serde_json::to_vec(&self.body)
                .map(#private::bytes::Bytes::from)
        }
    }
}

fn emit_operation_impl(code: &ParsedInput) -> TokenStream {
    let private = private();
    let struct_name = &code.operation_name;
    let method = format_ident!("{}", code.method.as_str());
    let response_ty = emit_response_type(&code.response);
    let path_body = emit_path_body(code);
    let query_fn = emit_query_fn(&code.response);
    let version = version_to_tokens(&code.version);
    let response_type_fn = emit_response_type_fn(&code.response);
    let parse_response_fn = emit_parse_response_fn(&code.response);
    let request_body_fn = emit_request_body_fn(code);

    quote! {
        impl ::mongodb_atlas_cli::atlas::Operation for #struct_name {
            type Response = #response_ty;

            fn method(&self) -> #private::http::Method {
                #private::http::Method::#method
            }

            fn path(&self) -> ::std::string::String {
                #path_body
            }

            #query_fn

            fn version(&self) -> ::mongodb_atlas_cli::atlas::Version {
                #version
            }

            #response_type_fn

            #parse_response_fn

            #request_body_fn
        }
    }
}

/// The original struct without the attributes the macro consumed.
fn emit_original_struct(code: &ParsedInput, original: &syn::ItemStruct) -> TokenStream {
    let mut item = original.clone();
    item.attrs.retain(|attr| {
        !["url", "response"]
            .iter()
            .any(|consumed| attr.path().is_ident(consumed))
    });

    if code.body.is_some() {
        // Body structs are serialized and sent as JSON; inject Serialize automatically
        // so users don't have to add it manually. The derive goes first: a
        // `#[serde(...)]` of the user is only valid after it.
        let private = private();
        item.attrs.insert(
            0,
            syn::parse_quote!(#[serde(crate = "::mongodb_atlas_cli::atlas::__private::serde")]),
        );
        item.attrs
            .insert(0, syn::parse_quote!(#[derive(#private::serde::Serialize)]));
    } else {
        // For GET and DELETE nothing uses the annotated struct: no body field
        // refers to it and it is never constructed. Without this the user gets
        // a dead_code warning on their own struct.
        let allow_dead_code: syn::Attribute = syn::parse_quote!(#[allow(dead_code)]);
        item.attrs.insert(0, allow_dead_code);
    }

    item.to_token_stream()
}

/// Produce the full token stream: the original struct (without the consumed
/// `#[operation]`, `#[url]` and `#[response]` attributes), the url params
/// struct (if any), the operation struct and its `Operation` impl.
pub fn render(code: &ParsedInput, original: &syn::ItemStruct) -> TokenStream {
    let original_struct = emit_original_struct(code, original);
    let url_params_struct = code
        .url_params
        .as_ref()
        .map(|url_params| emit_url_params_struct(url_params, &original.vis));
    let operation_struct = emit_operation_struct(code, original);
    let operation_impl = emit_operation_impl(code);

    quote! {
        #original_struct

        #url_params_struct

        #operation_struct

        #operation_impl
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;
    use crate::parse::parse_source;

    const DERIVES: &str = "#[derive(Debug, Clone, PartialEq, Eq)]";

    /// Expand `#[operation(<attr>)]` on `item` and format the generated code.
    fn expand(attr: &str, item: &str) -> String {
        let (parsed, item) = parse_source(attr, item).expect("the input is valid");
        let tokens = render(&parsed, &item);
        // Wrap in a mod so we have a single parseable item (File expects top-level items).
        let wrapped = quote! {
            mod __generated {
                #tokens
            }
        };
        let file = syn::parse2::<syn::File>(wrapped).expect("generated code should be valid Rust");
        prettyplease::unparse(&file)
    }

    #[rstest]
    #[case::get_group_cluster(
        "get_group_cluster",
        r#"method = GET, version = "2024-08-05""#,
        r#"#[url("/api/atlas/v2/groups/{group_id}/clusters/{cluster_name}")]
           #[response(ClusterDescription20240805)]
           pub struct GetGroupClusterRequest {}"#
    )]
    #[case::list_group_clusters(
        "list_group_clusters",
        r#"method = GET, version = "2024-08-05""#,
        r#"#[url("/api/atlas/v2/groups/{group_id}/clusters")]
           #[response(paginated, ClusterDescription20240805)]
           struct ListGroupClustersRequest {}"#
    )]
    #[case::delete_group_cluster(
        "delete_group_cluster",
        r#"method = DELETE, version = "2023-02-01""#,
        r#"#[url("/api/atlas/v2/groups/{group_id}/clusters/{cluster_name}")]
           #[response(empty)]
           struct DeleteGroupClusterRequest {}"#
    )]
    #[case::update_group_cluster(
        "update_group_cluster",
        r#"method = PATCH, version = "2024-10-23""#,
        r#"#[url("/api/atlas/v2/groups/{group_id}/clusters/{cluster_name}")]
           #[response(ClusterDescription20240805)]
           struct UpdateGroupClusterRequest {}"#
    )]
    #[case::create_group_cluster(
        "create_group_cluster",
        r#"method = POST, version = "2024-10-23""#,
        r#"#[url("/api/atlas/v2/groups/{group_id}/clusters")]
           #[response(ClusterDescription20240805)]
           pub(crate) struct CreateGroupClusterRequest {}"#
    )]
    #[case::download_group_cluster_log(
        "download_group_cluster_log",
        r#"method = GET, version = "2023-02-01""#,
        r#"#[url("/api/atlas/v2/groups/{group_id}/clusters/{host_name}/logs/{log_name}.gz")]
           #[response(gzip)]
           struct DownloadGroupClusterLogRequest {}"#
    )]
    #[case::get_upcoming_without_url_params(
        "get_upcoming_without_url_params",
        r#"method = GET, version = "2025-01-01.upcoming""#,
        r#"#[url("/api/atlas/v2/clusters")]
           #[response(ClusterDescription20240805)]
           struct GetClustersRequest {}"#
    )]
    fn snapshot(#[case] name: &str, #[case] attr: &str, #[case] item: &str) {
        insta::assert_snapshot!(name, expand(attr, &format!("{DERIVES} {item}")));
    }

    #[test]
    fn snapshot_without_derives() {
        insta::assert_snapshot!(
            "list_groups_preview_without_derives",
            expand(
                r#"method = GET, version = "preview""#,
                r#"#[url("/api/atlas/v2/groups")]
               #[response(paginated, Group)]
               struct ListGroupsRequest {}"#,
            )
        );
    }
}
