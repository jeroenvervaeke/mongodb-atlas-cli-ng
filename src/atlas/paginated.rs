use std::num::NonZeroU32;

use serde::Deserialize;

/// Query parameters for Atlas paginated list endpoints.
///
/// Maps to the server-side `pageNum`, `itemsPerPage`, and `includeCount`
/// query parameters. All fields are optional — omitted fields use the
/// server defaults (pageNum=1, itemsPerPage=100, includeCount=true). Pages
/// are counted from 1, and a page holds at least one item.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct PaginationRequest {
    pub page_num: Option<NonZeroU32>,
    pub items_per_page: Option<NonZeroU32>,
    pub include_count: Option<bool>,
}

impl PaginationRequest {
    /// Appends the pagination query parameters to a URL path string.
    pub fn append_to(&self, url: &mut String) {
        let mut first = !url.contains('?');
        let mut param = |key: &str, value: &str| {
            url.push(if first { '?' } else { '&' });
            first = false;
            url.push_str(key);
            url.push('=');
            url.push_str(value);
        };
        if let Some(n) = self.page_num {
            param("pageNum", &n.to_string());
        }
        if let Some(n) = self.items_per_page {
            param("itemsPerPage", &n.to_string());
        }
        if let Some(b) = self.include_count {
            param("includeCount", &b.to_string());
        }
    }
}

/// Generic paginated response envelope returned by Atlas list endpoints.
///
/// All Atlas Admin API list endpoints share the same structure:
/// `results` holds the page items, `total_count` the full collection size
/// (when `includeCount=true`), and `links` the HATEOAS navigation links
/// (`self`, `next`, `previous`).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PaginatedResponse<T> {
    pub results: Vec<T>,
    #[serde(default)]
    pub total_count: Option<u64>,
    #[serde(default)]
    pub links: Vec<Link>,
}

/// A navigation link of a [`PaginatedResponse`].
#[derive(Debug, Deserialize)]
pub struct Link {
    pub rel: LinkRelation,
    pub href: String,
}

/// What a [`Link`] points to, relative to the page it is on.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum LinkRelation {
    /// The page itself.
    #[serde(rename = "self")]
    Current,
    Next,
    Previous,
}

impl<T> PaginatedResponse<T> {
    /// The URL of the next page. `None` on the last page.
    pub fn next_link(&self) -> Option<&str> {
        self.link(LinkRelation::Next)
    }

    /// The URL of the previous page. `None` on the first page.
    pub fn previous_link(&self) -> Option<&str> {
        self.link(LinkRelation::Previous)
    }

    fn link(&self, relation: LinkRelation) -> Option<&str> {
        self.links
            .iter()
            .find(|link| link.rel == relation)
            .map(|link| link.href.as_str())
    }

    /// Whether there is a page after this one.
    pub fn has_next(&self) -> bool {
        self.next_link().is_some()
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    fn pagination(
        page_num: Option<u32>,
        items_per_page: Option<u32>,
        include_count: Option<bool>,
    ) -> PaginationRequest {
        PaginationRequest {
            page_num: page_num.map(|n| NonZeroU32::new(n).unwrap()),
            items_per_page: items_per_page.map(|n| NonZeroU32::new(n).unwrap()),
            include_count,
        }
    }

    #[rstest]
    #[case("/clusters", pagination(None, None, None), "/clusters")]
    #[case("/clusters", pagination(Some(3), None, None), "/clusters?pageNum=3")]
    #[case(
        "/clusters",
        pagination(None, Some(50), None),
        "/clusters?itemsPerPage=50"
    )]
    #[case(
        "/clusters",
        pagination(None, None, Some(false)),
        "/clusters?includeCount=false"
    )]
    #[case(
        "/clusters",
        pagination(Some(2), Some(25), Some(true)),
        "/clusters?pageNum=2&itemsPerPage=25&includeCount=true"
    )]
    #[case(
        "/clusters?envelope=false",
        pagination(Some(1), None, None),
        "/clusters?envelope=false&pageNum=1"
    )]
    fn append_to_adds_the_set_parameters_to_the_query_string(
        #[case] start: &str,
        #[case] pagination: PaginationRequest,
        #[case] expected: &str,
    ) {
        let mut url = start.to_string();

        pagination.append_to(&mut url);

        assert_eq!(url, expected);
    }

    fn response(body: &str) -> PaginatedResponse<String> {
        serde_json::from_str(body).unwrap()
    }

    #[test]
    fn reads_the_camel_case_envelope_of_the_api() {
        let response = response(
            r#"{"results":["a","b"],"totalCount":7,"links":[{"rel":"self","href":"https://example.com/page1"}]}"#,
        );

        assert_eq!(response.results, ["a", "b"]);
        assert_eq!(response.total_count, Some(7));
        assert_eq!(response.links[0].rel, LinkRelation::Current);
        assert_eq!(response.links[0].href, "https://example.com/page1");
    }

    #[test]
    fn total_count_and_links_are_optional() {
        let response = response(r#"{"results":[]}"#);

        assert_eq!(response.total_count, None);
        assert!(response.links.is_empty());
    }

    const MIDDLE_PAGE: &str = r#"{"results":[],"links":[
        {"rel":"previous","href":"https://example.com/page1"},
        {"rel":"self","href":"https://example.com/page2"},
        {"rel":"next","href":"https://example.com/page3"}]}"#;
    const LAST_PAGE: &str = r#"{"results":[],"links":[
        {"rel":"previous","href":"https://example.com/page1"},
        {"rel":"self","href":"https://example.com/page2"}]}"#;
    const FIRST_PAGE: &str = r#"{"results":[],"links":[
        {"rel":"self","href":"https://example.com/page2"},
        {"rel":"next","href":"https://example.com/page3"}]}"#;

    #[rstest]
    #[case(MIDDLE_PAGE, Some("https://example.com/page3"))]
    #[case(LAST_PAGE, None)]
    fn next_link_is_the_link_to_the_next_page(#[case] body: &str, #[case] expected: Option<&str>) {
        assert_eq!(response(body).next_link(), expected);
    }

    #[rstest]
    #[case(MIDDLE_PAGE, Some("https://example.com/page1"))]
    #[case(FIRST_PAGE, None)]
    fn previous_link_is_the_link_to_the_previous_page(
        #[case] body: &str,
        #[case] expected: Option<&str>,
    ) {
        assert_eq!(response(body).previous_link(), expected);
    }

    #[rstest]
    #[case(MIDDLE_PAGE, true)]
    #[case(LAST_PAGE, false)]
    fn has_next_says_whether_there_is_a_next_page(#[case] body: &str, #[case] expected: bool) {
        assert_eq!(response(body).has_next(), expected);
    }
}
