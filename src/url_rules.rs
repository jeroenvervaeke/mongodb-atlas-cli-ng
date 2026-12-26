//! Rules the URL types share.

use url::Url;

/// How a rejected URL is shown in an error message. One with an `@` may hold
/// a password, which must stay out of messages and logs, so it is not shown.
pub(crate) fn shown(rejected: String) -> String {
    if rejected.contains('@') {
        return "<not shown: it may hold a password>".to_string();
    }
    rejected
}

/// Whether the URL has no username and no password.
pub(crate) fn has_no_credentials(url: &Url) -> bool {
    url.username().is_empty() && url.password().is_none()
}
