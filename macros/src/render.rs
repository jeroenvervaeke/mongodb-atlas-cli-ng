//! Renders `GeneratedCode` and the original struct into a `TokenStream`.

use proc_macro2::TokenStream;
use quote::{quote, ToTokens};
use syn::parse_str;

use crate::model::{
    GeneratedCode, GeneratedHeaderParams, GeneratedOperationImpl, GeneratedStruct, ResponseFormat,
    VersionKind,
};
use crate::parse::header_attr;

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

/// Header parameters move to their own struct, so the request struct loses them.
fn strip_header_fields(fields: &mut syn::Fields) {
    if let syn::Fields::Named(fields) = fields {
        fields.named = std::mem::take(&mut fields.named)
            .into_iter()
            .filter(|field| header_attr(field).is_none())
            .collect();
    }
}

fn path_from_type_string(s: &str) -> syn::Type {
    if s == "PaginationRequest" {
        parse_str::<syn::Type>("::mongodb_atlas_cli::atlas::paginated::PaginationRequest")
            .expect("PaginationRequest path is valid")
    } else {
        parse_str::<syn::Type>(s).unwrap_or_else(|_| parse_str("()").unwrap())
    }
}

fn version_to_tokens(v: &VersionKind) -> TokenStream {
    match v {
        VersionKind::Date { year, month, day } => {
            quote! { ::mongodb_atlas_cli::atlas::Version::date(#year, #month, #day) }
        }
        VersionKind::Preview => quote! { ::mongodb_atlas_cli::atlas::Version::preview() },
        VersionKind::Upcoming { year, month, day } => {
            quote! { ::mongodb_atlas_cli::atlas::Version::upcoming(#year, #month, #day) }
        }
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

/// Emit the operation struct, forwarding the derive attributes from the original struct.
/// `TypedBuilder` is always added so callers get a builder for free.
fn emit_operation_struct(s: &GeneratedStruct, derive_attrs: TokenStream) -> TokenStream {
    let name = syn::Ident::new(&s.name, proc_macro2::Span::call_site());
    let fields = s.fields.iter().map(|f| {
        let fname = syn::Ident::new(&f.name, proc_macro2::Span::call_site());
        let fty = path_from_type_string(&f.ty);
        let vis = if f.is_public {
            quote! { pub }
        } else {
            quote! {}
        };
        let builder_attr = if f.builder_default {
            quote! { #[builder(default)] }
        } else {
            quote! {}
        };
        quote! { #builder_attr #vis #fname: #fty }
    });
    quote! {
        #derive_attrs
        #[derive(::typed_builder::TypedBuilder)]
        pub struct #name {
            #(#fields),*
        }
    }
}

fn emit_url_params_struct(s: &GeneratedStruct) -> TokenStream {
    let name = syn::Ident::new(&s.name, proc_macro2::Span::call_site());
    let fields = s.fields.iter().map(|f| {
        let fname = syn::Ident::new(&f.name, proc_macro2::Span::call_site());
        quote! { pub #fname: String }
    });
    quote! {
        #[derive(Debug, Default, Clone, PartialEq, Eq)]
        #[derive(::typed_builder::TypedBuilder)]
        pub struct #name {
            #(#fields),*
        }
    }
}

/// Every field is optional, so the builder takes the bare value and defaults to `None`.
fn emit_header_params_struct(s: &GeneratedHeaderParams) -> TokenStream {
    let name = syn::Ident::new(&s.name, proc_macro2::Span::call_site());
    let fields = s.params.iter().map(|p| {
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

/// The `headers` method of an operation with header parameters.
fn emit_headers_impl(s: &GeneratedHeaderParams) -> TokenStream {
    let inserts = s.params.iter().map(|p| {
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

fn emit_operation_impl(
    impl_: &GeneratedOperationImpl,
    has_body: bool,
    header_params: Option<&GeneratedHeaderParams>,
) -> TokenStream {
    let struct_name = syn::Ident::new(&impl_.struct_name, proc_macro2::Span::call_site());
    let method = syn::Ident::new(&impl_.method, proc_macro2::Span::call_site());
    let response_type = path_from_type_string(&impl_.response_type);
    let version = version_to_tokens(&impl_.version);

    let response_ty = if impl_.is_paginated {
        quote! { ::mongodb_atlas_cli::atlas::paginated::PaginatedResponse<#response_type> }
    } else {
        quote! { #response_type }
    };

    let format_args: Vec<_> = impl_
        .url_param_names
        .iter()
        .map(|n| {
            let id = syn::Ident::new(n, proc_macro2::Span::call_site());
            quote! { self.url_parameters.#id }
        })
        .collect();
    let url_format_lit = syn::LitStr::new(&impl_.url_format_string, proc_macro2::Span::call_site());

    let url_body = if impl_.url_param_names.is_empty() {
        if impl_.is_paginated {
            quote! {
                let mut url = #url_format_lit.to_string();
                self.pagination.append_to(&mut url);
                url
            }
        } else {
            quote! {
                #url_format_lit.to_string()
            }
        }
    } else if impl_.is_paginated {
        quote! {
            let mut url = format!(#url_format_lit, #(#format_args),*);
            self.pagination.append_to(&mut url);
            url
        }
    } else {
        quote! {
            format!(#url_format_lit, #(#format_args),*)
        }
    };

    let request_body_impl = if has_body {
        quote! {
            fn request_body(&self) -> ::bytes::Bytes {
                ::serde_json::to_vec(&self.body)
                    .map(::bytes::Bytes::from)
                    .unwrap_or_default()
            }
        }
    } else {
        quote! {}
    };

    let headers_impl = header_params.map(emit_headers_impl);

    let response_type_impl = match impl_.response_format {
        ResponseFormat::Json => quote! {},
        ResponseFormat::Gzip => quote! {
            fn response_type(&self) -> ::mongodb_atlas_cli::atlas::ResponseType {
                ::mongodb_atlas_cli::atlas::ResponseType::Gzip
            }
        },
    };

    let parse_response_impl = match impl_.response_format {
        ResponseFormat::Json => quote! {
            fn parse_response(
                bytes: ::bytes::Bytes,
            ) -> ::std::result::Result<Self::Response, ::mongodb_atlas_cli::atlas::OperationError>
            {
                ::serde_json::from_slice(&bytes)
                    .map_err(::mongodb_atlas_cli::atlas::OperationError::Deserialize)
            }
        },
        ResponseFormat::Gzip => quote! {
            fn parse_response(
                bytes: ::bytes::Bytes,
            ) -> ::std::result::Result<Self::Response, ::mongodb_atlas_cli::atlas::OperationError>
            {
                ::std::result::Result::Ok(bytes)
            }
        },
    };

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

            #parse_response_impl

            #request_body_impl

            #headers_impl
        }
    }
}

/// Format rendered token stream as a string for snapshot testing.
#[cfg(test)]
pub fn render_to_formatted_string(code: &GeneratedCode, original: &syn::ItemStruct) -> String {
    let tokens = render(code, original);
    // Wrap in a mod so we have a single parseable item (File expects top-level items).
    let wrapped = quote::quote! {
        mod __generated {
            #tokens
        }
    };
    let file = syn::parse2::<syn::File>(wrapped).expect("generated code should be valid Rust");
    prettyplease::unparse(&file)
}

/// Produce the full token stream: the original struct (without consumed attributes and header fields),
/// the url params struct and header params struct (if any), the operation struct and its impl.
pub fn render(code: &GeneratedCode, original: &syn::ItemStruct) -> TokenStream {
    let derive_attrs = extract_derive_attrs(&original.attrs);
    let url_params_blocks: Vec<_> = code
        .url_params_struct
        .as_ref()
        .map(emit_url_params_struct)
        .into_iter()
        .collect();
    let header_params_struct = code
        .header_params_struct
        .as_ref()
        .map(emit_header_params_struct);
    let operation_struct = emit_operation_struct(&code.operation_struct, derive_attrs);
    let operation_impl = emit_operation_impl(
        &code.operation_impl,
        code.has_body,
        code.header_params_struct.as_ref(),
    );

    let mut item = original.clone();
    item.attrs = strip_consumed_attrs(&original.attrs);
    strip_header_fields(&mut item.fields);

    if code.has_body {
        // Body structs are serialized and sent as JSON; inject Serialize automatically
        // so users don't have to add it manually.
        let serialize: syn::Attribute = syn::parse_quote!(#[derive(::serde::Serialize)]);
        item.attrs.push(serialize);
    } else {
        // For GET/DELETE there is no body field referencing this struct, so inject
        // #[allow(dead_code)] into the generated output so the user can still
        // derive traits without seeing a dead_code warning in their own source.
        let allow_dead_code: syn::Attribute = syn::parse_quote!(#[allow(dead_code)]);
        item.attrs.insert(0, allow_dead_code);
    }

    let original_struct = item.to_token_stream();

    quote! {
        #original_struct

        #( #url_params_blocks )*

        #header_params_struct

        #operation_struct

        #operation_impl
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::GeneratedCode;
    use crate::parse::ParsedInput;

    fn parsed(
        struct_name: &str,
        method: &str,
        version: &str,
        url_template: &str,
        is_paginated: bool,
        response_type: &str,
    ) -> ParsedInput {
        parsed_with_format(
            struct_name,
            method,
            version,
            url_template,
            is_paginated,
            response_type,
            "json",
        )
    }

    fn parsed_with_format(
        struct_name: &str,
        method: &str,
        version: &str,
        url_template: &str,
        is_paginated: bool,
        response_type: &str,
        response_format: &str,
    ) -> ParsedInput {
        ParsedInput {
            struct_name: struct_name.to_string(),
            method: method.to_string(),
            version_str: version.to_string(),
            url_template: url_template.to_string(),
            url_param_names: crate::parse::extract_url_param_names(url_template),
            is_paginated,
            response_type: response_type.to_string(),
            response_format: response_format.to_string(),
            header_params: Vec::new(),
        }
    }

    fn minimal_struct(name: &str) -> syn::ItemStruct {
        syn::parse_str(&format!(
            "#[derive(Debug, Clone, PartialEq, Eq)] struct {} {{}}",
            name
        ))
        .expect("valid struct")
    }

    #[test]
    fn snapshot_get_group_cluster() {
        let ir = parsed(
            "GetGroupClusterRequest",
            "GET",
            "2024-08-05",
            "/api/atlas/v2/groups/{group_id}/clusters/{cluster_name}",
            false,
            "ClusterDescription20240805",
        );
        let code = GeneratedCode::from_parsed(ir);
        let original = minimal_struct("GetGroupClusterRequest");
        let formatted = render_to_formatted_string(&code, &original);
        insta::assert_snapshot!(formatted);
    }

    #[test]
    fn snapshot_list_group_clusters() {
        let ir = parsed(
            "ListGroupClustersRequest",
            "GET",
            "2024-08-05",
            "/api/atlas/v2/groups/{group_id}/clusters",
            true,
            "ClusterDescription20240805",
        );
        let code = GeneratedCode::from_parsed(ir);
        let original = minimal_struct("ListGroupClustersRequest");
        let formatted = render_to_formatted_string(&code, &original);
        insta::assert_snapshot!(formatted);
    }

    #[test]
    fn snapshot_delete_group_cluster() {
        let ir = parsed(
            "DeleteGroupClusterRequest",
            "DELETE",
            "2023-02-01",
            "/api/atlas/v2/groups/{group_id}/clusters/{cluster_name}",
            false,
            "()",
        );
        let code = GeneratedCode::from_parsed(ir);
        let original = minimal_struct("DeleteGroupClusterRequest");
        let formatted = render_to_formatted_string(&code, &original);
        insta::assert_snapshot!(formatted);
    }

    #[test]
    fn snapshot_update_group_cluster() {
        let ir = parsed(
            "UpdateGroupClusterRequest",
            "PATCH",
            "2024-10-23",
            "/api/atlas/v2/groups/{group_id}/clusters/{cluster_name}",
            false,
            "ClusterDescription20240805",
        );
        let code = GeneratedCode::from_parsed(ir);
        let original = minimal_struct("UpdateGroupClusterRequest");
        let formatted = render_to_formatted_string(&code, &original);
        insta::assert_snapshot!(formatted);
    }

    #[test]
    fn snapshot_create_group_cluster() {
        let ir = parsed(
            "CreateGroupClusterRequest",
            "POST",
            "2024-10-23",
            "/api/atlas/v2/groups/{group_id}/clusters",
            false,
            "ClusterDescription20240805",
        );
        let code = GeneratedCode::from_parsed(ir);
        let original = minimal_struct("CreateGroupClusterRequest");
        let formatted = render_to_formatted_string(&code, &original);
        insta::assert_snapshot!(formatted);
    }

    #[test]
    fn snapshot_download_group_cluster_log() {
        let ir = parsed_with_format(
            "DownloadGroupClusterLogRequest",
            "GET",
            "2023-02-01",
            "/api/atlas/v2/groups/{group_id}/clusters/{host_name}/logs/{log_name}.gz",
            false,
            "bytes :: Bytes", // defaulted automatically when gzip is used
            "gzip",
        );
        let code = GeneratedCode::from_parsed(ir);
        let original = minimal_struct("DownloadGroupClusterLogRequest");
        let formatted = render_to_formatted_string(&code, &original);
        insta::assert_snapshot!(formatted);
    }

    #[test]
    fn snapshot_get_group_cluster_with_headers() {
        let original: syn::ItemStruct = syn::parse_quote! {
            #[derive(Debug)]
            #[url("/api/atlas/v2/groups/{group_id}/clusters/{cluster_name}")]
            #[response(ClusterDescription20240805)]
            struct GetGroupClusterRequest {
                /// Return the values the client specified.
                #[header(name = "Use-Effective-Instance-Fields")]
                use_effective_instance_fields: Option<bool>,
                #[header(name = "Use-Effective-Fields-Replication-Specs")]
                use_effective_fields_replication_specs: Option<bool>,
            }
        };
        let args = quote! { method = GET, version = "2024-08-05" };
        let ir = crate::parse::parse(args, original.clone()).unwrap();
        let code = GeneratedCode::from_parsed(ir);
        insta::assert_snapshot!(render_to_formatted_string(&code, &original));
    }
}
