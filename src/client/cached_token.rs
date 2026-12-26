//! The access token the middleware keeps between requests.

use chrono::{DateTime, TimeDelta, Utc};

use super::oauth::OAuthTokenResponse;
use crate::secrets::{AccessToken, ClientId, ServiceAccountToken, UnixTimestamp};

/// How long before its expiry a token stops being used, to allow for clock
/// skew and for the time a request is on its way.
const TOKEN_EXPIRY_BUFFER: TimeDelta = TimeDelta::seconds(30);

/// An access token with the moment it expires, if that is known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CachedToken {
    /// Sent as the `Authorization: Bearer` header.
    pub(crate) access_token: AccessToken,

    /// When the token expires. `None` means the expiry is not known: the
    /// token is used until the server rejects it.
    pub(crate) expires_at: Option<DateTime<Utc>>,
}

impl CachedToken {
    /// A token whose expiry is not known.
    pub(crate) fn new(access_token: AccessToken) -> Self {
        CachedToken {
            access_token,
            expires_at: None,
        }
    }

    /// The token of a response that was received at `now`.
    pub(crate) fn from_response(response: &OAuthTokenResponse, now: DateTime<Utc>) -> Self {
        CachedToken {
            access_token: response.access_token.clone(),
            expires_at: response.expiry(now),
        }
    }

    /// Whether the token has to be replaced before a request sent at `now`.
    ///
    /// That is from `TOKEN_EXPIRY_BUFFER` (30 seconds) before its expiry. A token
    /// without a known expiry is never expired.
    pub(crate) fn is_expired(&self, now: DateTime<Utc>) -> bool {
        self.expires_at
            .is_some_and(|expiry| expiry.signed_duration_since(now) <= TOKEN_EXPIRY_BUFFER)
    }

    /// The form the token of the service account `issued_to` has in a
    /// secret store.
    ///
    /// `None` when its expiry is before the Unix epoch, which a secret store
    /// cannot hold: that token expired long ago, so there is nothing to keep.
    pub(crate) fn to_stored(&self, issued_to: &ClientId) -> Option<ServiceAccountToken> {
        let expires_at = self
            .expires_at
            .map(UnixTimestamp::try_from)
            .transpose()
            .ok()?;
        Some(ServiceAccountToken {
            issued_to: issued_to.clone(),
            token: self.access_token.clone(),
            expires_at,
        })
    }
}

impl From<ServiceAccountToken> for CachedToken {
    fn from(stored: ServiceAccountToken) -> Self {
        CachedToken {
            access_token: stored.token,
            expires_at: stored.expires_at.map(DateTime::from),
        }
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::*;

    fn at(time: &str) -> DateTime<Utc> {
        time.parse().unwrap()
    }

    fn client_id() -> ClientId {
        "client".parse().unwrap()
    }

    fn access_token() -> AccessToken {
        AccessToken::new("access").unwrap()
    }

    fn expiring(expiry: DateTime<Utc>) -> CachedToken {
        CachedToken {
            access_token: access_token(),
            expires_at: Some(expiry),
        }
    }

    #[test]
    fn a_token_without_expiry_is_never_expired() {
        let token = CachedToken::new(access_token());

        assert!(!token.is_expired(DateTime::<Utc>::MAX_UTC));
    }

    #[rstest]
    #[case::well_before("2026-11-18T10:59:29Z", false)]
    #[case::a_buffer_before("2026-11-18T10:59:30Z", true)]
    #[case::at_the_expiry("2026-11-18T11:00:00Z", true)]
    #[case::after("2026-11-18T12:00:00Z", true)]
    fn a_token_is_expired_from_a_buffer_before_its_expiry(
        #[case] now: &str,
        #[case] expired: bool,
    ) {
        let token = expiring(at("2026-11-18T11:00:00Z"));

        assert_eq!(token.is_expired(at(now)), expired);
    }

    #[rstest]
    #[case(Some(3600), Some("2026-11-18T11:00:00Z"))]
    #[case(None, None)]
    fn from_response_expires_expires_in_after_now(
        #[case] expires_in: Option<u64>,
        #[case] expected: Option<&str>,
    ) {
        let response = OAuthTokenResponse {
            access_token: access_token(),
            refresh_token: None,
            expires_in: expires_in.map(std::time::Duration::from_secs),
        };

        let token = CachedToken::from_response(&response, at("2026-11-18T10:00:00Z"));

        assert_eq!(token.expires_at, expected.map(at));
    }

    #[test]
    fn the_stored_form_keeps_the_expiry_to_the_second() {
        let token = expiring(at("2023-11-14T22:13:20.500Z"));

        let stored = token.to_stored(&client_id()).unwrap();

        assert_eq!(
            stored.expires_at,
            Some(UnixTimestamp::new(1_700_000_000).unwrap())
        );
        assert_eq!(
            CachedToken::from(stored),
            expiring(at("2023-11-14T22:13:20Z"))
        );
    }

    #[test]
    fn a_token_without_expiry_is_stored_without_one() {
        let stored = CachedToken::new(access_token()).to_stored(&client_id());

        assert_eq!(
            stored,
            Some(ServiceAccountToken {
                issued_to: client_id(),
                token: access_token(),
                expires_at: None
            })
        );
    }

    #[test]
    fn a_token_that_expired_before_the_unix_epoch_has_no_stored_form() {
        let token = expiring(at("1969-12-31T23:59:59Z"));

        assert_eq!(token.to_stored(&client_id()), None);
    }
}
