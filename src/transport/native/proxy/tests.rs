use bytes::Bytes;
use http::{Request, StatusCode};
use http_body_util::Full;
use rstest::rstest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;

use super::super::http_client_with;
use super::*;
#[cfg(target_os = "linux")]
use crate::transport::DIAL_TIMEOUT;

const TLS_HANDSHAKE_RECORD: u8 = 0x16;
/// `user:pass`, as Basic authentication sends it.
const AUTHORIZATION: &str = "proxy-authorization: basic dxnlcjpwyxnz";

fn proxies(vars: &[(&str, &str)]) -> Proxies {
    Proxies::from_vars(|name| {
        let (_, value) = vars.iter().find(|(var, _)| *var == name)?;
        Some(value.to_string())
    })
}

fn proxy_for(vars: &[(&str, &str)], destination: &'static str) -> Option<String> {
    let proxy = proxies(vars).proxy_for(&Uri::from_static(destination));
    proxy.unwrap().map(|proxy| match proxy {
        Proxy::Http(proxy) | Proxy::Socks5(proxy) => proxy.uri().to_string(),
    })
}

#[rstest]
#[case::https(&[("HTTPS_PROXY", "http://p:1")], "https://a.example/", "http://p:1/")]
#[case::http(&[("HTTP_PROXY", "http://p:1")], "http://a.example/", "http://p:1/")]
#[case::lowercase(&[("https_proxy", "http://p:1")], "https://a.example/", "http://p:1/")]
#[case::uppercase_wins(
    &[("https_proxy", "http://p:1"), ("HTTPS_PROXY", "http://p:2")],
    "https://a.example/",
    "http://p:2/"
)]
#[case::empty_is_not_set(
    &[("HTTPS_PROXY", ""), ("https_proxy", "http://p:1")],
    "https://a.example/",
    "http://p:1/"
)]
#[case::without_a_scheme(&[("HTTPS_PROXY", "p:1")], "https://a.example/", "http://p:1/")]
#[case::with_spaces_around_it(&[("HTTPS_PROXY", " p:1 ")], "https://a.example/", "http://p:1/")]
#[case::another_host_is_excluded(
    &[("HTTPS_PROXY", "http://p:1"), ("NO_PROXY", "b.example")],
    "https://a.example/",
    "http://p:1/"
)]
#[case::another_port_is_excluded(
    &[("HTTPS_PROXY", "http://p:1"), ("NO_PROXY", "a.example:8443")],
    "https://a.example/",
    "http://p:1/"
)]
#[case::only_subdomains_are_excluded(
    &[("HTTPS_PROXY", "http://p:1"), ("NO_PROXY", ".a.example,*.a.example")],
    "https://a.example/",
    "http://p:1/"
)]
#[case::an_uppercase_scheme(&[("HTTPS_PROXY", "SOCKS5://p:1")], "https://a.example/", "socks5://p:1/")]
#[case::socks5_without_a_port(
    &[("HTTPS_PROXY", "socks5://p")],
    "https://a.example/",
    "socks5://p:1080/"
)]
#[case::socks5h_without_a_port(
    &[("HTTPS_PROXY", "socks5h://p")],
    "https://a.example/",
    "socks5h://p:1080/"
)]
#[case::https_in_a_cgi_program(
    &[("HTTPS_PROXY", "http://p:1"), ("REQUEST_METHOD", "GET")],
    "https://a.example/",
    "http://p:1/"
)]
fn a_request_goes_through_the_proxy_of_its_scheme(
    #[case] vars: &[(&str, &str)],
    #[case] destination: &'static str,
    #[case] expected: &str,
) {
    assert_eq!(proxy_for(vars, destination).as_deref(), Some(expected));
}

#[rstest]
#[case::nothing_set(&[], "https://a.example/")]
#[case::proxy_of_the_other_scheme(&[("HTTP_PROXY", "http://p:1")], "https://a.example/")]
#[case::excluded(&[("HTTPS_PROXY", "p:1"), ("NO_PROXY", "b.example,a.example")], "https://a.example/")]
#[case::excluded_in_lowercase(&[("HTTPS_PROXY", "p:1"), ("no_proxy", "a.example")], "https://a.example/")]
#[case::excluded_subdomain(&[("HTTPS_PROXY", "p:1"), ("NO_PROXY", ".example")], "https://a.example/")]
#[case::excluded_by_wildcard(&[("HTTPS_PROXY", "p:1"), ("NO_PROXY", "*.example")], "https://a.example/")]
#[case::excluded_network(&[("HTTPS_PROXY", "p:1"), ("NO_PROXY", "10.0.0.0/8")], "https://10.1.2.3/")]
#[case::all_excluded(&[("HTTPS_PROXY", "p:1"), ("NO_PROXY", "*")], "https://a.example/")]
#[case::all_excluded_for_an_address(
    &[("HTTPS_PROXY", "p:1"), ("NO_PROXY", "b.example, *")],
    "https://10.1.2.3/"
)]
#[case::excluded_with_the_default_port(
    &[("HTTPS_PROXY", "p:1"), ("NO_PROXY", "a.example:443")],
    "https://a.example/"
)]
#[case::excluded_http_with_the_default_port(
    &[("HTTP_PROXY", "p:1"), ("NO_PROXY", "a.example:80")],
    "http://a.example/"
)]
#[case::excluded_ipv6(
    &[("HTTPS_PROXY", "p:1"), ("NO_PROXY", "2001:db8::1")],
    "https://[2001:db8::1]/"
)]
#[case::excluded_ipv6_with_a_port(
    &[("HTTPS_PROXY", "p:1"), ("NO_PROXY", "[2001:db8::1]:8443")],
    "https://[2001:db8::1]:8443/"
)]
#[case::localhost(&[("HTTP_PROXY", "p:1")], "http://localhost:8080/")]
#[case::loopback_ipv4(&[("HTTP_PROXY", "p:1")], "http://127.0.0.2:8080/")]
#[case::loopback_ipv6(&[("HTTP_PROXY", "p:1")], "http://[::1]:8080/")]
#[case::http_in_a_cgi_program(&[("HTTP_PROXY", "p:1"), ("REQUEST_METHOD", "GET")], "http://a.example/")]
#[case::invalid_but_excluded(&[("HTTPS_PROXY", "ftp://p"), ("NO_PROXY", "*")], "https://a.example/")]
fn any_other_request_connects_directly(
    #[case] vars: &[(&str, &str)],
    #[case] destination: &'static str,
) {
    assert_eq!(proxy_for(vars, destination), None);
}

/// Connecting directly instead could go around a proxy that is mandatory.
#[rstest]
#[case::other_scheme("ftp://user:secret@p")]
#[case::socks4("socks4://user:secret@p")]
#[case::not_a_port("http://user:secret@p:port")]
#[case::not_a_url("http://user:secret@p q")]
#[tokio::test]
async fn a_proxy_that_cannot_be_used_is_an_error_that_does_not_show_it(#[case] proxy: &str) {
    let error = send(&[("HTTPS_PROXY", proxy)], "https://atlas.invalid/")
        .await
        .unwrap_err();

    let shown = format!("{error:?} {}", chain(&error));
    assert!(shown.contains("HTTPS_PROXY"), "{shown}");
    assert!(!shown.contains("secret"), "{shown}");
}

fn chain(error: &dyn std::error::Error) -> String {
    let source = error.source().map(chain).unwrap_or_default();
    format!("{error}: {source}")
}

/// `.invalid` never resolves, so a request that does not go through the proxy
/// fails.
async fn send(
    vars: &[(&str, &str)],
    destination: &str,
) -> Result<StatusCode, crate::transport::TransportError> {
    let request = Request::get(destination).body(Full::<Bytes>::default());
    let client = http_client_with(proxies(vars)).unwrap();
    let response = client.oneshot(request.unwrap()).await?;
    Ok(response.status())
}

async fn listen() -> (TcpListener, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    (listener, address)
}

/// The head of an HTTP request, in lowercase.
async fn read_head(connection: &mut TcpStream) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(connection.read_u8().await.unwrap());
    }
    String::from_utf8(head).unwrap().to_lowercase()
}

const EMPTY_OK: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n";

#[tokio::test]
async fn an_https_request_goes_through_a_tunnel_of_the_proxy() {
    let (listener, address) = listen().await;
    let proxy = async {
        let (mut connection, _) = listener.accept().await.unwrap();
        let head = read_head(&mut connection).await;
        let established = b"HTTP/1.1 200 Connection established\r\n\r\n";
        connection.write_all(established).await.unwrap();
        (head, connection.read_u8().await.unwrap())
    };

    let proxy_url = format!("http://user:pass@{address}");
    let vars = [("HTTPS_PROXY", proxy_url.as_str())];
    let (head, first_byte_in_the_tunnel) = tokio::select! {
        seen = proxy => seen,
        result = send(&vars, "https://atlas.invalid/x") => panic!("not through the proxy: {result:?}"),
    };

    assert!(
        head.starts_with("connect atlas.invalid:443 http/1.1\r\n"),
        "{head}"
    );
    assert!(head.contains(AUTHORIZATION), "{head}");
    assert_eq!(first_byte_in_the_tunnel, TLS_HANDSHAKE_RECORD);
}

/// `u:p@ss` in Basic authentication.
#[rstest]
#[case::as_it_is("http://u:p@ss@p")]
#[case::without_a_scheme("u:p@ss@p")]
#[case::percent_encoded("http://u:p%40ss@p")]
fn a_password_can_have_an_at_sign(#[case] proxy: &str) {
    let proxies = proxies(&[("HTTP_PROXY", proxy)]);

    let authorization = proxies.authorization(&Uri::from_static("http://a.example/"));

    assert_eq!(authorization.unwrap(), "Basic dTpwQHNz");
}

/// `DOMAIN\user:pass` in Basic authentication.
#[test]
fn a_user_can_have_a_windows_domain() {
    let proxies = proxies(&[("HTTP_PROXY", r"http://DOMAIN\user:pass@p")]);

    let authorization = proxies.authorization(&Uri::from_static("http://a.example/"));

    assert_eq!(authorization.unwrap(), "Basic RE9NQUlOXHVzZXI6cGFzcw==");
}

/// Its tunnel goes to the destination, which must not see the password.
#[test]
fn an_https_request_does_not_carry_the_password_of_the_proxy() {
    let proxies = proxies(&[("HTTPS_PROXY", "http://user:pass@p")]);

    let authorization = proxies.authorization(&Uri::from_static("https://a.example/"));

    assert_eq!(authorization, None);
}

/// It goes to the host itself, which must not see the password either.
#[rstest]
#[case::excluded("http://a.example/")]
#[case::loopback("http://127.0.0.1:8080/")]
fn a_request_that_skips_the_proxy_does_not_carry_its_password(#[case] destination: &'static str) {
    let proxies = proxies(&[
        ("HTTP_PROXY", "http://user:pass@p"),
        ("NO_PROXY", "a.example"),
    ]);

    let authorization = proxies.authorization(&Uri::from_static(destination));

    assert_eq!(authorization, None);
}

#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn a_proxy_that_does_not_accept_the_connection_is_an_error_after_the_dial_timeout() {
    let (address, _sockets) = super::super::tests::host_that_does_not_accept();
    let proxy_url = format!("http://{address}");
    let start = tokio::time::Instant::now();

    let result = send(&[("HTTPS_PROXY", &proxy_url)], "https://atlas.invalid/").await;

    assert!(result.is_err());
    assert!(start.elapsed() >= DIAL_TIMEOUT, "it gives up too early");
    assert!(start.elapsed() < DIAL_TIMEOUT * 2);
}

#[tokio::test]
async fn an_http_request_is_forwarded_by_the_proxy() {
    let (listener, address) = listen().await;
    let proxy = tokio::spawn(async move {
        let (mut connection, _) = listener.accept().await.unwrap();
        let head = read_head(&mut connection).await;
        connection.write_all(EMPTY_OK).await.unwrap();
        head
    });

    let proxy_url = format!("http://user:pass@{address}");
    let status = send(&[("HTTP_PROXY", &proxy_url)], "http://atlas.invalid/x").await;

    assert_eq!(status.unwrap(), StatusCode::OK);
    let head = proxy.await.unwrap();
    assert!(
        head.starts_with("get http://atlas.invalid/x http/1.1\r\n"),
        "{head}"
    );
    assert!(head.contains(AUTHORIZATION), "{head}");
}

/// Plays a socks5 proxy that asks for a login, up to the point where the
/// client has its connection to the destination. Returns what it asked for.
async fn accept_socks5(connection: &mut TcpStream) -> Socks5Request {
    // The client offers one way to log in: with a user and password.
    let mut greeting = [0; 3];
    connection.read_exact(&mut greeting).await.unwrap();
    connection.write_all(&[5, 2]).await.unwrap();
    // Version, and the user and password with their lengths.
    let mut login = [0; 1 + 1 + "user".len() + 1 + "pass".len()];
    connection.read_exact(&mut login).await.unwrap();
    connection.write_all(&[1, 0]).await.unwrap();
    // Version, command, reserved, address type, length, host and port.
    let mut target = [0; 5 + "atlas.invalid".len() + 2];
    connection.read_exact(&mut target).await.unwrap();
    connection
        .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    Socks5Request {
        login: login.to_vec(),
        host_and_port: target[5..].to_vec(),
    }
}

#[derive(Debug, PartialEq)]
struct Socks5Request {
    login: Vec<u8>,
    host_and_port: Vec<u8>,
}

#[tokio::test]
async fn an_http_request_goes_through_a_socks5_proxy() {
    let (listener, address) = listen().await;
    let proxy = tokio::spawn(async move {
        let (mut connection, _) = listener.accept().await.unwrap();
        let request = accept_socks5(&mut connection).await;
        let head = read_head(&mut connection).await;
        connection.write_all(EMPTY_OK).await.unwrap();
        (request, head)
    });

    let proxy_url = format!("socks5://user:pass@{address}");
    let status = send(&[("HTTP_PROXY", &proxy_url)], "http://atlas.invalid/x").await;

    assert_eq!(status.unwrap(), StatusCode::OK);
    let (request, head) = proxy.await.unwrap();
    assert_eq!(
        request,
        Socks5Request {
            login: b"\x01\x04user\x04pass".to_vec(),
            host_and_port: b"atlas.invalid\x00\x50".to_vec(),
        }
    );
    assert!(head.starts_with("get /x http/1.1\r\n"), "{head}");
}

#[tokio::test]
async fn an_https_request_goes_through_a_socks5_proxy() {
    let (listener, address) = listen().await;
    let proxy = async {
        let (mut connection, _) = listener.accept().await.unwrap();
        let request = accept_socks5(&mut connection).await;
        (request, connection.read_u8().await.unwrap())
    };

    let proxy_url = format!("socks5://user:pass@{address}");
    let vars = [("HTTPS_PROXY", proxy_url.as_str())];
    let (request, first_byte_to_the_destination) = tokio::select! {
        seen = proxy => seen,
        result = send(&vars, "https://atlas.invalid/") => panic!("not through the proxy: {result:?}"),
    };

    assert_eq!(
        request,
        Socks5Request {
            login: b"\x01\x04user\x04pass".to_vec(),
            host_and_port: b"atlas.invalid\x01\xbb".to_vec(),
        }
    );
    assert_eq!(first_byte_to_the_destination, TLS_HANDSHAKE_RECORD);
}

#[rstest]
#[case::tunnel("HTTPS_PROXY", "https://atlas.invalid/")]
#[case::forwarded("HTTP_PROXY", "http://atlas.invalid/")]
#[tokio::test]
async fn the_connection_to_an_https_proxy_uses_tls(
    #[case] variable: &str,
    #[case] destination: &'static str,
) {
    let (listener, address) = listen().await;
    let proxy = async {
        let (mut connection, _) = listener.accept().await.unwrap();
        connection.read_u8().await.unwrap()
    };

    let proxy_url = format!("https://{address}");
    let vars = [(variable, proxy_url.as_str())];
    let first_byte = tokio::select! {
        first_byte = proxy => first_byte,
        result = send(&vars, destination) => panic!("not through the proxy: {result:?}"),
    };

    assert_eq!(first_byte, TLS_HANDSHAKE_RECORD);
}
