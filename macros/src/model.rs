//! Transforms parsed IR into a `GeneratedCode` model: the names and parts of
//! the code to generate.

use quote::format_ident;
use syn::{Ident, LitStr};

use crate::parse::{Method, ParsedInput, Response, VersionKind};

/// The generated struct that holds the URL parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlParams {
    pub struct_name: Ident,
    pub names: Vec<Ident>,
}

/// Full generated output model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedCode {
    pub operation_name: Ident,
    /// `None` when the URL template has no parameters.
    pub url_params: Option<UrlParams>,
    /// The annotated struct, when it is sent as the request body.
    pub body: Option<Ident>,
    pub method: Method,
    pub url_template: LitStr,
    pub response: Response,
    pub version: VersionKind,
}

impl From<ParsedInput> for GeneratedCode {
    fn from(ir: ParsedInput) -> Self {
        let struct_name = ir.struct_name.to_string();
        // Base name for generated types: strip "Request" suffix if present.
        let base = struct_name.strip_suffix("Request").unwrap_or(&struct_name);

        let url_params = (!ir.url_param_names.is_empty()).then(|| UrlParams {
            struct_name: format_ident!("{base}OperationUrlParams"),
            names: ir.url_param_names,
        });

        GeneratedCode {
            operation_name: format_ident!("{base}Operation"),
            url_params,
            body: ir.method.has_body().then_some(ir.struct_name),
            method: ir.method,
            url_template: ir.url_template,
            response: ir.response,
            version: ir.version,
        }
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;
    use crate::parse::parse_source;

    fn generated(method: &str, item: &str) -> GeneratedCode {
        let attr = format!(r#"method = {method}, version = "2024-08-05""#);
        let (parsed, _) = parse_source(&attr, item).expect("the input is valid");
        parsed.into()
    }

    #[rstest]
    #[case::strips_request_suffix("ListGroupClusterRequest", "ListGroupClusterOperation")]
    #[case::keeps_other_names("ListClusters", "ListClustersOperation")]
    fn names_the_operation_after_the_struct(#[case] struct_name: &str, #[case] expected: &str) {
        let item = format!(r#"#[url("/api/clusters")] #[response(T)] struct {struct_name} {{}}"#);
        assert_eq!(generated("GET", &item).operation_name, expected);
    }

    #[test]
    fn url_params_struct_holds_the_template_parameters() {
        let code = generated(
            "GET",
            r#"#[url("/groups/{group_id}/clusters/{cluster_id}")] #[response(T)] struct ListRequest {}"#,
        );
        let url_params = code.url_params.expect("the template has parameters");
        assert_eq!(url_params.struct_name, "ListOperationUrlParams");
        assert_eq!(url_params.names, ["group_id", "cluster_id"]);
    }

    #[test]
    fn no_url_params_struct_when_template_has_no_placeholders() {
        let code = generated(
            "GET",
            r#"#[url("/api/clusters")] #[response(T)] struct ListRequest {}"#,
        );
        assert_eq!(code.url_params, None);
    }

    #[rstest]
    #[case::get("GET", false)]
    #[case::delete("DELETE", false)]
    #[case::post("POST", true)]
    #[case::put("PUT", true)]
    #[case::patch("PATCH", true)]
    fn only_writing_methods_send_the_struct_as_body(#[case] method: &str, #[case] has_body: bool) {
        let code = generated(
            method,
            r#"#[url("/x")] #[response(T)] struct SaveRequest {}"#,
        );
        assert_eq!(code.body.is_some(), has_body);
    }
}
