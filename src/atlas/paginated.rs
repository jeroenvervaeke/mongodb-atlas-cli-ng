use std::fmt;
use std::num::NonZeroU32;

use serde::Deserialize;
use url::Url;

/// Query parameters for Atlas paginated list endpoints.
///
/// Maps to the server-side `pageNum`, `itemsPerPage`, and `includeCount`
/// query parameters. All fields are optional — omitted fields use the
/// server defaults (pageNum=1, itemsPerPage=100, includeCount=true). Pages
/// are counted from 1.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct PaginationRequest {
    pub page_num: Option<NonZeroU32>,
    pub items_per_page: Option<ItemsPerPage>,
    pub include_count: Option<bool>,
}

/// How many items a page holds: 1 to 500, the range the Atlas Admin API
/// documents for nearly all of its list endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ItemsPerPage(u32);

/// A number that is not an [`ItemsPerPage`].
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("invalid number of items per page {0}: must be 1 to 500")]
pub struct InvalidItemsPerPage(u32);

impl ItemsPerPage {
    pub fn new(items: u32) -> Result<Self, InvalidItemsPerPage> {
        if (1..=500).contains(&items) {
            Ok(Self(items))
        } else {
            Err(InvalidItemsPerPage(items))
        }
    }
}

impl fmt::Display for ItemsPerPage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl PaginationRequest {
    /// The query parameters that are set, for
    /// [`Operation::query`](super::Operation::query).
    pub fn query(&self) -> Vec<(&'static str, String)> {
        [
            ("pageNum", self.page_num.map(|n| n.to_string())),
            ("itemsPerPage", self.items_per_page.map(|n| n.to_string())),
            ("includeCount", self.include_count.map(|b| b.to_string())),
        ]
        .into_iter()
        .filter_map(|(name, value)| Some((name, value?)))
        .collect()
    }
}

/// Generic paginated response envelope returned by Atlas list endpoints.
///
/// Nearly all paginated Atlas Admin API list endpoints share this structure:
/// `results` holds the page items, `total_count` the full collection size
/// (when `includeCount=true`), and `links` the HATEOAS navigation links
/// (`self`, `next`, `previous`).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PaginatedResponse<T> {
    pub results: Vec<T>,
    pub total_count: Option<u64>,
    #[serde(default)]
    pub links: Vec<Link>,
}

/// A navigation link of a [`PaginatedResponse`].
#[derive(Debug, Deserialize)]
pub struct Link {
    pub rel: LinkRelation,
    pub href: Url,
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
    /// A relation this crate does not know. The page can still be read.
    #[serde(other)]
    Other,
}

impl<T> PaginatedResponse<T> {
    /// The URL of the next page. `None` on the last page.
    pub fn next_link(&self) -> Option<&Url> {
        self.link(LinkRelation::Next)
    }

    /// The URL of the previous page. `None` on the first page.
    pub fn previous_link(&self) -> Option<&Url> {
        self.link(LinkRelation::Previous)
    }

    fn link(&self, relation: LinkRelation) -> Option<&Url> {
        self.links
            .iter()
            .find(|link| link.rel == relation)
            .map(|link| &link.href)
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
            items_per_page: items_per_page.map(|n| ItemsPerPage::new(n).unwrap()),
            include_count,
        }
    }

    #[rstest]
    #[case(pagination(None, None, None), &[])]
    #[case(pagination(Some(3), None, None), &[("pageNum", "3")])]
    #[case(pagination(None, Some(50), None), &[("itemsPerPage", "50")])]
    #[case(pagination(None, None, Some(false)), &[("includeCount", "false")])]
    #[case(
        pagination(Some(2), Some(25), Some(true)),
        &[("pageNum", "2"), ("itemsPerPage", "25"), ("includeCount", "true")]
    )]
    fn query_holds_the_parameters_that_are_set(
        #[case] pagination: PaginationRequest,
        #[case] expected: &[(&str, &str)],
    ) {
        let query = pagination.query();

        let query: Vec<_> = query
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
            .collect();
        assert_eq!(query, expected);
    }

    #[rstest]
    #[case(1)]
    #[case(500)]
    fn a_page_holds_1_to_500_items(#[case] items: u32) {
        assert_eq!(
            ItemsPerPage::new(items).unwrap().to_string(),
            items.to_string()
        );
    }

    #[rstest]
    #[case(0)]
    #[case(501)]
    fn rejects_any_other_number_of_items(#[case] items: u32) {
        assert_eq!(ItemsPerPage::new(items), Err(InvalidItemsPerPage(items)));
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
        assert_eq!(response.links[0].href.as_str(), "https://example.com/page1");
    }

    #[test]
    fn total_count_and_links_are_optional() {
        let response = response(r#"{"results":[]}"#);

        assert_eq!(response.total_count, None);
        assert!(response.links.is_empty());
    }

    #[test]
    fn a_page_with_a_link_of_an_unknown_relation_can_be_read() {
        let response = response(
            r#"{"results":["a"],"links":[
                {"rel":"last","href":"https://example.com/page9"},
                {"rel":"next","href":"https://example.com/page2"}]}"#,
        );

        assert_eq!(response.results, ["a"]);
        assert_eq!(response.links[0].rel, LinkRelation::Other);
        assert_eq!(
            response.next_link().map(Url::as_str),
            Some("https://example.com/page2")
        );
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
        assert_eq!(response(body).next_link().map(Url::as_str), expected);
    }

    #[rstest]
    #[case(MIDDLE_PAGE, Some("https://example.com/page1"))]
    #[case(FIRST_PAGE, None)]
    fn previous_link_is_the_link_to_the_previous_page(
        #[case] body: &str,
        #[case] expected: Option<&str>,
    ) {
        assert_eq!(response(body).previous_link().map(Url::as_str), expected);
    }

    #[rstest]
    #[case(MIDDLE_PAGE, true)]
    #[case(LAST_PAGE, false)]
    fn has_next_says_whether_there_is_a_next_page(#[case] body: &str, #[case] expected: bool) {
        assert_eq!(response(body).has_next(), expected);
    }
}
