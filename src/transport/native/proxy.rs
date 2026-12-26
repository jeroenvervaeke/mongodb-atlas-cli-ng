//! The proxy of the environment, chosen as the Go Atlas CLI does
//! (`http.ProxyFromEnvironment`).

use std::env;

use http::Uri;
use http::header::HeaderValue;
use http::uri::Scheme;
use hyper_util::client::proxy::matcher::{Intercept, Matcher};
use url::{Host, Url};

/// A proxy variable that holds no usable proxy. It names the variable only:
/// the value can hold a password.
#[derive(Debug, thiserror::Error)]
#[error("{0} is not the URL of an http, https or socks5 proxy")]
pub(super) struct InvalidProxy(&'static str);

/// The proxy variables of the environment. No `Debug`: they can hold a
/// password.
#[derive(Default)]
pub(super) struct Proxies {
    http: String,
    https: String,
    no: String,
}

impl Proxies {
    pub(super) fn from_env() -> Self {
        Self::from_vars(|name| env::var(name).ok())
    }

    fn from_vars(var: impl Fn(&str) -> Option<String>) -> Self {
        let first_set = |names: [&str; 2]| {
            names
                .into_iter()
                .filter_map(&var)
                .find(|value| !value.is_empty())
                .unwrap_or_default()
        };
        // In a CGI program `HTTP_PROXY` is the `Proxy` header of the request,
        // so whoever sends that request would choose the proxy.
        let is_cgi = var("REQUEST_METHOD").is_some();
        Self {
            http: if is_cgi {
                String::new()
            } else {
                first_set(["HTTP_PROXY", "http_proxy"])
            },
            https: first_set(["HTTPS_PROXY", "https_proxy"]),
            // Go also accepts `*.example.com`, the matcher only `.example.com`.
            no: first_set(["NO_PROXY", "no_proxy"]).replace("*.", "."),
        }
    }

    /// The proxy for a request to `destination`. `None` connects directly.
    pub(super) fn proxy_for(&self, destination: &Uri) -> Result<Option<Intercept>, InvalidProxy> {
        let (name, value) = if is_https(destination) {
            ("HTTPS_PROXY", &self.https)
        } else {
            ("HTTP_PROXY", &self.http)
        };
        if value.is_empty() || is_loopback(destination) || self.is_excluded(destination) {
            return Ok(None);
        }

        let address = proxy_url(value).ok_or(InvalidProxy(name))?;
        let proxy = Matcher::builder().all(address.as_str()).build();
        proxy
            .intercept(destination)
            .filter(|proxy| is_http(proxy) || is_socks5(proxy))
            .map(Some)
            .ok_or(InvalidProxy(name))
    }

    fn is_excluded(&self, destination: &Uri) -> bool {
        self.no
            .split(',')
            .any(|entry| excludes(entry.trim(), destination))
    }

    /// The `Proxy-Authorization` header of a request to `destination`. Only
    /// for `http`: the request for a tunnel carries it for `https`.
    pub(super) fn authorization(&self, destination: &Uri) -> Option<HeaderValue> {
        if is_https(destination) {
            return None;
        }
        // The connector reports a proxy that is not valid.
        let proxy = self.proxy_for(destination).ok()??;
        proxy.basic_auth().cloned()
    }
}

/// The proxy of a variable. A value without a scheme is an `http` proxy.
fn proxy_url(value: &str) -> Option<Url> {
    // A URL reads a `\` as a `/`, which would end the login `DOMAIN\user`.
    let value = value.trim().replace('\\', "%5C");
    let mut url = if value.contains("://") {
        Url::parse(&value)
    } else {
        Url::parse(&format!("http://{value}"))
    }
    .ok()?;
    if url.scheme().starts_with("socks5") && url.port().is_none() {
        url.set_port(Some(1080)).ok()?;
    }
    Some(url)
}

/// Whether an entry of `NO_PROXY` is about `destination`. The matcher knows
/// addresses, networks and domains, but unlike Go no port, not `*` for an
/// address, and it takes `.example.com` for `example.com` as well.
fn excludes(entry: &str, destination: &Uri) -> bool {
    if entry == "*" {
        return true;
    }
    let (host, port) = match entry.rsplit_once(':') {
        // The colons of an IPv6 address without brackets are no port.
        Some((host, port)) if host.ends_with(']') || !host.contains(':') => (host, Some(port)),
        _ => (entry, None),
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');

    let default_port = if is_https(destination) { 443 } else { 80 };
    let destination_port = destination.port_u16().unwrap_or(default_port);
    let is_other_port = port.is_some_and(|port| port != destination_port.to_string());
    let is_parent_domain = host.strip_prefix('.').is_some_and(|domain| {
        destination
            .host()
            .is_some_and(|host| host.eq_ignore_ascii_case(domain))
    });
    if is_other_port || is_parent_domain {
        return false;
    }

    let any_proxy = Matcher::builder().all("http://proxy").no(host).build();
    any_proxy.intercept(destination).is_none()
}

pub(super) fn is_https(uri: &Uri) -> bool {
    uri.scheme() == Some(&Scheme::HTTPS)
}

fn is_http(proxy: &Intercept) -> bool {
    matches!(proxy.uri().scheme_str(), Some("http" | "https"))
}

pub(super) fn is_socks5(proxy: &Intercept) -> bool {
    matches!(proxy.uri().scheme_str(), Some("socks5" | "socks5h"))
}

fn is_loopback(uri: &Uri) -> bool {
    match uri.host().map(Host::parse) {
        Some(Ok(Host::Domain(domain))) => domain == "localhost",
        Some(Ok(Host::Ipv4(ip))) => ip.is_loopback(),
        Some(Ok(Host::Ipv6(ip))) => ip.is_loopback(),
        Some(Err(_)) | None => false,
    }
}

#[cfg(test)]
mod tests;
