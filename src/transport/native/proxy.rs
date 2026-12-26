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
#[derive(Clone, Debug, thiserror::Error)]
#[error("{0} is not the URL of an http, https or socks5 proxy")]
pub(super) struct InvalidProxy(&'static str);

/// A proxy that can be used, by the way to connect through it.
#[derive(Clone)]
pub(super) enum Proxy {
    /// Reached over `http` or `https`.
    Http(Intercept),
    Socks5(Intercept),
}

/// The proxy variables of the environment. One that holds no usable proxy is
/// only an error for a request that needs it.
#[derive(Default)]
pub(super) struct Proxies {
    http: Option<Result<Proxy, InvalidProxy>>,
    https: Option<Result<Proxy, InvalidProxy>>,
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
        };
        let proxy = |names: [&'static str; 2]| {
            first_set(names).map(|value| Proxy::parse(&value).ok_or(InvalidProxy(names[0])))
        };
        // In a CGI program `HTTP_PROXY` is the `Proxy` header of the request,
        // so whoever sends that request would choose the proxy.
        let is_cgi = var("REQUEST_METHOD").is_some();
        Self {
            http: if is_cgi {
                None
            } else {
                proxy(["HTTP_PROXY", "http_proxy"])
            },
            https: proxy(["HTTPS_PROXY", "https_proxy"]),
            // Go also accepts `*.example.com`, the matcher only `.example.com`.
            no: first_set(["NO_PROXY", "no_proxy"])
                .unwrap_or_default()
                .replace("*.", "."),
        }
    }

    /// The proxy for a request to `destination`. `None` connects directly.
    pub(super) fn proxy_for(&self, destination: &Uri) -> Result<Option<Proxy>, InvalidProxy> {
        if is_loopback(destination) || self.is_excluded(destination) {
            return Ok(None);
        }
        let proxy = if is_https(destination) {
            &self.https
        } else {
            &self.http
        };
        proxy.clone().transpose()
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
        match self.proxy_for(destination).ok()?? {
            Proxy::Http(proxy) => proxy.basic_auth().cloned(),
            Proxy::Socks5(_) => None,
        }
    }
}

impl Proxy {
    /// The proxy of a variable. A value without a scheme is an `http` proxy.
    fn parse(value: &str) -> Option<Self> {
        // A URL reads a `\` as a `/`, which would end the login `DOMAIN\user`.
        let value = value.trim().replace('\\', "%5C");
        let mut url = if value.contains("://") {
            Url::parse(&value)
        } else {
            Url::parse(&format!("http://{value}"))
        }
        .ok()?;
        let kind = match url.scheme() {
            "http" | "https" => Self::Http,
            "socks5" | "socks5h" => {
                if url.port().is_none() {
                    url.set_port(Some(1080)).ok()?;
                }
                Self::Socks5
            }
            _ => return None,
        };

        // The matcher splits the login from the address. The destination does
        // not matter: this one is for all of them.
        let matcher = Matcher::builder().all(url.as_str()).build();
        matcher
            .intercept(&Uri::from_static("http://any.invalid"))
            .map(kind)
    }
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
