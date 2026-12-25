//! Renders `GeneratedCode` and the original struct into a `TokenStream`.

use proc_macro2::TokenStream;
use quote::{format_ident, quote, ToTokens};

use crate::model::{GeneratedCode, UrlParams};
use crate::parse::{Date, Response, VersionKind};

/// The crates the generated code uses, re-exported by the main crate so a user
/// of the macro does not have to depend on them.
fn private() -> TokenStream {
    quote! { ::mongodb_atlas_cli::atlas::__private }
}

fn strip_consumed_attrs(attrs: &[syn::Attribute]) -> Vec<syn::Attribute> {
    attrs
        .iter()
        .filter(|a| {
            !(a.path().is_ident("operation")
                || a.path().is_ident("url")
                || a.path().is_ident("response"))
        })
        .cloned()
        .collect()
}

/// A constant, so an impossible date such as February 30 fails to compile.
fn version_to_tokens(v: &VersionKind) -> TokenStream {
    let private = private();
    let constant = |constructor: TokenStream, Date { year, month, day }: &Date| {
        quote! {
            {
                const VERSION: ::mongodb_atlas_cli::atlas::Version =
                    #private::#constructor(#year, #month, #day);
                VERSION
            }
        }
    };
    match v {
        VersionKind::Date(date) => constant(quote! { date_version }, date),
        VersionKind::Preview => quote! { ::mongodb_atlas_cli::atlas::Version::Preview },
        VersionKind::Upcoming(date) => constant(quote! { upcoming_version }, date),
    }
}

/// Extract `#[derive(...)]` attributes from the original struct to forward onto generated types.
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
fn emit_operation_struct(code: &GeneratedCode, derive_attrs: TokenStream) -> TokenStream {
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
        pub struct #name {
            #url_parameters
            #pagination
            #body
        }
    }
}

fn emit_url_params_struct(url_params: &UrlParams) -> TokenStream {
    let name = &url_params.struct_name;
    let names = &url_params.names;
    let builder_attrs = typed_builder_attrs();
    quote! {
        #[derive(Debug, Default, Clone, PartialEq, Eq, Hash)]
        #builder_attrs
        pub struct #name {
            #(pub #names: String),*
        }
    }
}

/// The body of `url()`: the template with every parameter encoded as one path
/// segment, followed by the pagination query.
fn emit_url_body(code: &GeneratedCode) -> TokenStream {
    let private = private();
    let template = &code.url_template;
    let url = match &code.url_params {
        None => quote! { #template.to_string() },
        Some(UrlParams { names, .. }) => quote! {
            format!(
                #template,
                #(#names = #private::path_segment(&self.url_parameters.#names)),*
            )
        },
    };
    if matches!(code.response, Response::Paginated(_)) {
        quote! {
            let mut url = #url;
            self.pagination.append_to(&mut url);
            url
        }
    } else {
        url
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
                    .map_err(::mongodb_atlas_cli::atlas::OperationError::Deserialize)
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
        ) -> ::std::result::Result<Self::Response, ::mongodb_atlas_cli::atlas::OperationError>
        {
            #result
        }
    }
}

/// `request_body()` is only overridden when the annotated struct is the body.
fn emit_request_body_fn(code: &GeneratedCode) -> TokenStream {
    if code.body.is_none() {
        return quote! {};
    }
    let private = private();
    quote! {
        fn request_body(
            &self,
        ) -> ::std::result::Result<#private::bytes::Bytes, ::mongodb_atlas_cli::atlas::OperationError>
        {
            #private::serde_json::to_vec(&self.body)
                .map(#private::bytes::Bytes::from)
                .map_err(::mongodb_atlas_cli::atlas::OperationError::SerializeBody)
        }
    }
}

fn emit_operation_impl(code: &GeneratedCode) -> TokenStream {
    let private = private();
    let struct_name = &code.operation_name;
    let method = format_ident!("{}", code.method.as_str());
    let response_ty = emit_response_type(&code.response);
    let url_body = emit_url_body(code);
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

            fn url(&self) -> String {
                #url_body
            }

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
fn emit_original_struct(code: &GeneratedCode, original: &syn::ItemStruct) -> TokenStream {
    let mut item = original.clone();
    item.attrs = strip_consumed_attrs(&original.attrs);

    if code.body.is_some() {
        // Body structs are serialized and sent as JSON; inject Serialize automatically
        // so users don't have to add it manually.
        let private = private();
        item.attrs
            .push(syn::parse_quote!(#[derive(#private::serde::Serialize)]));
        item.attrs.push(
            syn::parse_quote!(#[serde(crate = "::mongodb_atlas_cli::atlas::__private::serde")]),
        );
    } else {
        // For GET/DELETE there is no body field referencing this struct, so inject
        // #[allow(dead_code)] into the generated output so the user can still
        // derive traits without seeing a dead_code warning in their own source.
        let allow_dead_code: syn::Attribute = syn::parse_quote!(#[allow(dead_code)]);
        item.attrs.insert(0, allow_dead_code);
    }

    item.to_token_stream()
}

/// Produce the full token stream: the original struct (without the consumed
/// `#[operation]`, `#[url]` and `#[response]` attributes), the url params
/// struct (if any), the operation struct and its `Operation` impl.
pub fn render(code: &GeneratedCode, original: &syn::ItemStruct) -> TokenStream {
    let original_struct = emit_original_struct(code, original);
    let url_params_struct = code.url_params.as_ref().map(emit_url_params_struct);
    let operation_struct = emit_operation_struct(code, extract_derive_attrs(&original.attrs));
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
        let tokens = render(&parsed.into(), &item);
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
           struct GetGroupClusterRequest {}"#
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
           struct CreateGroupClusterRequest {}"#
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
