//! What the end-to-end tests of every target share to play the Atlas API:
//! reading a request and writing an answer, without the sockets.

use http::header::{CONTENT_LENGTH, TRANSFER_ENCODING};
use http::{Request, StatusCode};

/// `{"name":"cluster0"}`, compressed with gzip.
pub const GZIPPED_CLUSTER: &[u8] = &[
    0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xff, 0xab, 0x56, 0xca, 0x4b, 0xcc, 0x4d,
    0x55, 0xb2, 0x52, 0x4a, 0xce, 0x29, 0x2d, 0x2e, 0x49, 0x2d, 0x32, 0x50, 0xaa, 0x05, 0x00, 0x63,
    0xba, 0x44, 0xa4, 0x13, 0x00, 0x00, 0x00,
];

/// One response of the stub.
pub struct Answer {
    pub status: StatusCode,
    pub content_encoding: &'static str,
    /// The challenge of a 401, if any.
    pub www_authenticate: Option<&'static str>,
    pub body: &'static [u8],
}

impl Answer {
    pub fn json(status: StatusCode, body: &'static str) -> Self {
        Self {
            status,
            content_encoding: "identity",
            www_authenticate: None,
            body: body.as_bytes(),
        }
    }

    /// The answer as an HTTP/1.1 response that closes the connection.
    pub fn into_response(self) -> Vec<u8> {
        let challenge = self
            .www_authenticate
            .map(|challenge| format!("www-authenticate: {challenge}\r\n"))
            .unwrap_or_default();
        let mut response = format!(
            "HTTP/1.1 {}\r\ncontent-type: application/json\r\ncontent-encoding: {}\r\n{challenge}content-length: {}\r\nconnection: close\r\n\r\n",
            self.status,
            self.content_encoding,
            self.body.len()
        )
        .into_bytes();
        response.extend(self.body);
        response
    }
}

/// `None` until the head and the whole body have been received.
pub fn parse_request(received: &[u8]) -> Option<Request<String>> {
    let mut header_buffer = [httparse::EMPTY_HEADER; 32];
    let mut head = httparse::Request::new(&mut header_buffer);
    let httparse::Status::Complete(head_length) = head.parse(received).unwrap() else {
        return None;
    };
    let mut request = Request::builder()
        .method(head.method.unwrap())
        .uri(head.path.unwrap());
    for header in head.headers {
        request = request.header(header.name, header.value);
    }

    let headers = request.headers_ref().unwrap();
    assert!(
        !headers.contains_key(TRANSFER_ENCODING),
        "the stub only reads a body that has a content-length"
    );
    let content_length = headers
        .get(CONTENT_LENGTH)
        .map_or(0, |length| length.to_str().unwrap().parse().unwrap());
    let body = &received[head_length..];
    (body.len() >= content_length).then(|| {
        request
            .body(String::from_utf8(body.to_vec()).unwrap())
            .unwrap()
    })
}
