//! Renders the parsed `#[operation]` and the original struct into a `TokenStream`.

use jiff::civil::Date;
use proc_macro2::{Literal, TokenStream};
use quote::{format_ident, quote, ToTokens};
use syn::{Attribute, Fields, Ident, ItemStruct};

use crate::parse::{is_header_param, HeaderParam, ParsedInput, Response, Version};

/// Produce the full token stream: the original struct (without header fields),
/// the url params struct and header params struct (if any), the operation struct and its impl.
pub fn render(operation: &ParsedInput, original: &ItemStruct) -> TokenStream {
    let names = Names::of(&operation.request);
    let request_struct = render_request_struct(operation, original);
    let url_params_struct = (!operation.url.params.is_empty())
        .then(|| render_url_params_struct(&names.url_params, &operation.url.params));
    let header_params_struct = (!operation.header_params.is_empty())
        .then(|| render_header_params_struct(&names.header_params, &operation.header_params));
    let operation_struct = render_operation_struct(operation, &names, &original.attrs);
    let operation_impl = render_operation_impl(operation, &names.operation);

    quote! {
        #request_struct

        #url_params_struct

        #header_params_struct

        #operation_struct

        #operation_impl
    }
}

/// The names of the generated types.
struct Names {
    operation: Ident,
    url_params: Ident,
    header_params: Ident,
}

impl Names {
    /// `GetClusterRequest` gives `GetClusterOperation`: a `Request` suffix is left out.
    fn of(request: &Ident) -> Self {
        let request = request.to_string();
        let base = request.strip_suffix("Request").unwrap_or(&request);
        Self {
            operation: format_ident!("{base}Operation"),
            url_params: format_ident!("{base}OperationUrlParams"),
            header_params: format_ident!("{base}OperationHeaderParams"),
        }
    }
}

/// The original struct. Header parameters move to their own struct, so it loses them.
fn render_request_struct(operation: &ParsedInput, original: &ItemStruct) -> TokenStream {
    let mut item = original.clone();
    if let Fields::Named(fields) = &mut item.fields {
        fields.named = std::mem::take(&mut fields.named)
            .into_iter()
            .filter(|field| !is_header_param(field))
            .collect();
    }

    if operation.has_body() {
        // Body structs are serialized and sent as JSON; inject Serialize automatically
        // so users don't have to add it manually.
        item.attrs
            .push(syn::parse_quote!(#[derive(::serde::Serialize)]));
    } else {
        // For GET/DELETE there is no body field referencing this struct, so inject
        // #[allow(dead_code)] into the generated output so the user can still
        // derive traits without seeing a dead_code warning in their own source.
        item.attrs.insert(0, syn::parse_quote!(#[allow(dead_code)]));
    }

    item.to_token_stream()
}

fn render_url_params_struct(name: &Ident, params: &[Ident]) -> TokenStream {
    quote! {
        #[derive(Debug, Default, Clone, PartialEq, Eq)]
        #[derive(::typed_builder::TypedBuilder)]
        pub struct #name {
            #(pub #params: String),*
        }
    }
}

/// Every field is optional, so the builder takes the bare value and defaults to `None`.
fn render_header_params_struct(name: &Ident, params: &[HeaderParam]) -> TokenStream {
    let fields = params.iter().map(|p| {
        let attrs = &p.attrs;
        let field = &p.field;
        quote! { #(#attrs)* #[builder(default, setter(strip_option))] pub #field: Option<bool> }
    });
    quote! {
        #[derive(Debug, Default, Clone, PartialEq, Eq)]
        #[derive(::typed_builder::TypedBuilder)]
        pub struct #name {
            #(#fields),*
        }
    }
}

/// The operation struct, with the derives of the original struct.
/// `TypedBuilder` is always added so callers get a builder for free.
fn render_operation_struct(
    operation: &ParsedInput,
    names: &Names,
    original_attrs: &[Attribute],
) -> TokenStream {
    let Names {
        operation: name,
        url_params,
        header_params,
    } = names;
    let request = &operation.request;
    let derive_attrs = extract_derive_attrs(original_attrs);

    let url_parameters =
        (!operation.url.params.is_empty()).then(|| quote! { pub url_parameters: #url_params, });
    let header_parameters = (!operation.header_params.is_empty()).then(|| {
        quote! { #[builder(default)] pub header_parameters: #header_params, }
    });
    let pagination = operation.response.is_paginated().then(|| {
        quote! {
            #[builder(default)]
            pub pagination: ::mongodb_atlas_cli::atlas::paginated::PaginationRequest,
        }
    });
    let body = operation.has_body().then(|| quote! { pub body: #request, });

    quote! {
        #derive_attrs
        #[derive(::typed_builder::TypedBuilder)]
        pub struct #name {
            #url_parameters
            #header_parameters
            #pagination
            #body
        }
    }
}

/// Extract `#[derive(...)]` attributes from the original struct to forward onto generated types.
/// Falls back to `#[derive(Debug)]` when the original has no derives.
fn extract_derive_attrs(attrs: &[Attribute]) -> TokenStream {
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

fn render_operation_impl(operation: &ParsedInput, struct_name: &Ident) -> TokenStream {
    let method = &operation.method;
    let version = version_to_tokens(&operation.version);
    let url_body = render_url_body(operation);

    let (response_ty, response_type_impl, parse_response) = match &operation.response {
        Response::Gzip => (
            quote! { bytes::Bytes },
            quote! {
                fn response_type(&self) -> ::mongodb_atlas_cli::atlas::ResponseType {
                    ::mongodb_atlas_cli::atlas::ResponseType::Gzip
                }
            },
            quote! { ::std::result::Result::Ok(bytes) },
        ),
        Response::Json { paginated, ty } => (
            if *paginated {
                quote! { ::mongodb_atlas_cli::atlas::paginated::PaginatedResponse<#ty> }
            } else {
                quote! { #ty }
            },
            quote! {},
            quote! {
                ::serde_json::from_slice(&bytes)
                    .map_err(::mongodb_atlas_cli::atlas::OperationError::Deserialize)
            },
        ),
    };

    let request_body_impl = operation.has_body().then(|| {
        quote! {
            fn request_body(&self) -> ::bytes::Bytes {
                ::serde_json::to_vec(&self.body)
                    .map(::bytes::Bytes::from)
                    .unwrap_or_default()
            }
        }
    });

    let headers_impl = (!operation.header_params.is_empty())
        .then(|| render_headers_impl(&operation.header_params));

    quote! {
        impl ::mongodb_atlas_cli::atlas::Operation for #struct_name {
            type Response = #response_ty;

            fn method(&self) -> ::http::Method {
                ::http::Method::#method
            }

            fn url(&self) -> String {
                #url_body
            }

            fn version(&self) -> ::mongodb_atlas_cli::atlas::Version {
                #version
            }

            #response_type_impl

            fn parse_response(
                bytes: ::bytes::Bytes,
            ) -> ::std::result::Result<Self::Response, ::mongodb_atlas_cli::atlas::OperationError>
            {
                #parse_response
            }

            #request_body_impl

            #headers_impl
        }
    }
}

fn version_to_tokens(version: &Version) -> TokenStream {
    // Without a suffix, so the literals take the types of the constructor.
    let arguments = |date: &Date| {
        let year = Literal::i16_unsuffixed(date.year());
        let month = Literal::i8_unsuffixed(date.month());
        let day = Literal::i8_unsuffixed(date.day());
        quote! { #year, #month, #day }
    };
    match version {
        Version::Date(date) => {
            let date = arguments(date);
            quote! { ::mongodb_atlas_cli::atlas::Version::date(#date) }
        }
        Version::Preview => quote! { ::mongodb_atlas_cli::atlas::Version::preview() },
        Version::Upcoming(date) => {
            let date = arguments(date);
            quote! { ::mongodb_atlas_cli::atlas::Version::upcoming(#date) }
        }
    }
}

fn render_url_body(operation: &ParsedInput) -> TokenStream {
    let params = &operation.url.params;
    let format_string = url_template_to_format_string(&operation.url.template);

    if params.is_empty() {
        if operation.response.is_paginated() {
            quote! {
                let mut url = #format_string.to_string();
                self.pagination.append_to(&mut url);
                url
            }
        } else {
            quote! {
                #format_string.to_string()
            }
        }
    } else if operation.response.is_paginated() {
        quote! {
            let mut url = format!(#format_string, #(self.url_parameters.#params),*);
            self.pagination.append_to(&mut url);
            url
        }
    } else {
        quote! {
            format!(#format_string, #(self.url_parameters.#params),*)
        }
    }
}

/// Convert a URL template with `{param}` placeholders to a format! string with `{}`.
fn url_template_to_format_string(template: &str) -> String {
    let mut result = String::new();
    let mut chars = template.chars();
    while let Some(c) = chars.next() {
        if c == '{' {
            result.push_str("{}");
            // Skip past the param name and the closing '}' (take_while consumes it when checking)
            let _: String = chars.by_ref().take_while(|&c| c != '}').collect();
        } else {
            result.push(c);
        }
    }
    result
}

/// The `headers` method of an operation with header parameters.
fn render_headers_impl(params: &[HeaderParam]) -> TokenStream {
    let inserts = params.iter().map(|p| {
        let field = &p.field;
        let header_name = &p.header_name;
        // `from_static` in a const rejects an invalid header name at compile time.
        quote! {
            if let ::std::option::Option::Some(value) = self.header_parameters.#field {
                const NAME: ::http::HeaderName = ::http::HeaderName::from_static(#header_name);
                let value = if value { "true" } else { "false" };
                headers.insert(NAME, ::http::HeaderValue::from_static(value));
            }
        }
    });
    quote! {
        #[allow(deprecated)]
        fn headers(&self) -> ::http::HeaderMap {
            let mut headers = ::http::HeaderMap::new();
            #(#inserts)*
            headers
        }
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;
    use crate::parse::parse;

    /// The generated code as formatted source, for snapshot testing.
    fn rendered(args: TokenStream, original: &ItemStruct) -> String {
        let operation = parse(args, original).unwrap();
        let tokens = render(&operation, original);
        // Wrap in a mod so we have a single parseable item (File expects top-level items).
        let file = syn::parse2(quote! { mod __generated { #tokens } })
            .expect("generated code should be valid Rust");
        prettyplease::unparse(&file)
    }

    fn minimal_struct(name: &str) -> ItemStruct {
        let name = format_ident!("{name}");
        syn::parse_quote! {
            #[derive(Debug, Clone, PartialEq, Eq)]
            struct #name {}
        }
    }

    #[rstest]
    #[case::with_the_suffix("ListGroupClusterRequest", "ListGroupClusterOperation")]
    #[case::without_the_suffix("ListClusters", "ListClustersOperation")]
    fn the_operation_is_named_after_the_request_without_its_suffix(
        #[case] request: &str,
        #[case] operation: &str,
    ) {
        assert_eq!(Names::of(&format_ident!("{request}")).operation, operation);
    }

    #[test]
    fn url_template_to_format_string_empty() {
        assert_eq!(url_template_to_format_string(""), "");
    }

    #[test]
    fn url_template_to_format_string_no_placeholders() {
        assert_eq!(
            url_template_to_format_string("/api/atlas/v2/clusters"),
            "/api/atlas/v2/clusters"
        );
    }

    #[test]
    fn url_template_to_format_string_single_placeholder() {
        assert_eq!(
            url_template_to_format_string("/api/atlas/v2/groups/{group_id}/clusters"),
            "/api/atlas/v2/groups/{}/clusters"
        );
    }

    #[test]
    fn url_template_to_format_string_multiple_placeholders() {
        assert_eq!(
            url_template_to_format_string("/groups/{group_id}/clusters/{cluster_name}"),
            "/groups/{}/clusters/{}"
        );
    }

    #[test]
    fn snapshot_get_group_cluster() {
        let args = quote! {
            method = GET,
            version = "2024-08-05",
            url = "/api/atlas/v2/groups/{group_id}/clusters/{cluster_name}",
            response(type = ClusterDescription20240805),
        };
        insta::assert_snapshot!(rendered(args, &minimal_struct("GetGroupClusterRequest")));
    }

    #[test]
    fn snapshot_list_group_clusters() {
        let args = quote! {
            method = GET,
            version = "2024-08-05",
            url = "/api/atlas/v2/groups/{group_id}/clusters",
            response(paginated, type = ClusterDescription20240805),
        };
        insta::assert_snapshot!(rendered(args, &minimal_struct("ListGroupClustersRequest")));
    }

    #[test]
    fn snapshot_list_clusters_without_url_parameters() {
        let args = quote! {
            method = GET,
            version = "2024-08-05",
            url = "/api/atlas/v2/clusters",
            response(paginated, type = ClusterDescription20240805),
        };
        insta::assert_snapshot!(rendered(args, &minimal_struct("ListClustersRequest")));
    }

    #[test]
    fn snapshot_delete_group_cluster() {
        let args = quote! {
            method = DELETE,
            version = "2023-02-01",
            url = "/api/atlas/v2/groups/{group_id}/clusters/{cluster_name}",
            response(type = ()),
        };
        insta::assert_snapshot!(rendered(args, &minimal_struct("DeleteGroupClusterRequest")));
    }

    #[test]
    fn snapshot_update_group_cluster() {
        let args = quote! {
            method = PATCH,
            version = "2024-10-23",
            url = "/api/atlas/v2/groups/{group_id}/clusters/{cluster_name}",
            response(type = ClusterDescription20240805),
        };
        insta::assert_snapshot!(rendered(args, &minimal_struct("UpdateGroupClusterRequest")));
    }

    #[test]
    fn snapshot_create_group_cluster() {
        let args = quote! {
            method = POST,
            version = "2024-10-23",
            url = "/api/atlas/v2/groups/{group_id}/clusters",
            response(type = ClusterDescription20240805),
        };
        insta::assert_snapshot!(rendered(args, &minimal_struct("CreateGroupClusterRequest")));
    }

    #[test]
    fn snapshot_download_group_cluster_log() {
        let args = quote! {
            method = GET,
            version = "2023-02-01",
            url = "/api/atlas/v2/groups/{group_id}/clusters/{host_name}/logs/{log_name}.gz",
            response(gzip),
        };
        insta::assert_snapshot!(rendered(
            args,
            &minimal_struct("DownloadGroupClusterLogRequest")
        ));
    }

    #[test]
    fn snapshot_get_group_cluster_with_headers() {
        let original: ItemStruct = syn::parse_quote! {
            #[derive(Debug)]
            struct GetGroupClusterRequest {
                /// Return the values the client specified.
                #[header(name = "Use-Effective-Instance-Fields")]
                use_effective_instance_fields: Option<bool>,
                #[header(name = "Use-Effective-Fields-Replication-Specs")]
                use_effective_fields_replication_specs: Option<bool>,
            }
        };
        let args = quote! {
            method = GET,
            version = "2024-08-05",
            url = "/api/atlas/v2/groups/{group_id}/clusters/{cluster_name}",
            response(type = ClusterDescription20240805),
        };
        insta::assert_snapshot!(rendered(args, &original));
    }
}
