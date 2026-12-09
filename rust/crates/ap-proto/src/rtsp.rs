//! RTSP/1.0 and HTTP/1.1 request parsing (Content-Length bodies only) and response encoding.
//!
//! AirPlay senders speak RTSP/1.0 for almost everything, but `GET /info`, `POST /pair-setup` and
//! friends sometimes arrive as HTTP/1.1. Both share one grammar: a request line, header lines,
//! an empty line, then exactly `Content-Length` body bytes.
//!
//! Everything here is total: no input can panic. Sizes are capped (`MAX_HEAD_BYTES`,
//! `MAX_BODY_BYTES`, `MAX_HEADERS`) so a peer cannot make us buffer without bound. A body larger
//! than `MAX_BODY_BYTES` (up to `MAX_SKIP_BYTES`) is not an error: its head is parsed and the
//! caller skips the body (`Parse::TooLarge`), so a sender's cover art never ends its connection.

use std::fmt::Write as _;

/// The most bytes the request line plus headers (including the blank line) may take.
pub const MAX_HEAD_BYTES: usize = 16 * 1024;
/// The largest body accepted (Content-Length).
pub const MAX_BODY_BYTES: usize = 1024 * 1024;
/// The largest body skipped unread ([`Parse::TooLarge`]); past it the request is an error.
pub const MAX_SKIP_BYTES: usize = 64 * 1024 * 1024;
/// The most header lines accepted in one request.
pub const MAX_HEADERS: usize = 100;
/// The `Server` header shairport-sync sends in AirPlay 2 mode: `AirTunes/<srcvers>`
/// (shairport-sync rtsp.c:4274, srcvers "366.0" from shairport.c:630).
pub const SERVER: &str = "AirTunes/366.0";

/// A parsed request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    pub path: String,
    /// e.g. "RTSP/1.0" or "HTTP/1.1", as sent.
    pub protocol: String,
    /// Headers in order as received; names as sent (compare case-insensitively).
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    /// The first header of that name, case-insensitive.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn cseq(&self) -> Option<&str> {
        self.header("CSeq")
    }

    pub fn content_type(&self) -> Option<&str> {
        self.header("Content-Type")
    }

    /// True if the request was HTTP rather than RTSP.
    pub fn is_http(&self) -> bool {
        self.protocol.starts_with("HTTP/")
    }
}

/// The outcome of [`parse_request`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parse {
    /// More bytes are needed; nothing consumed.
    Incomplete,
    /// A request and how many bytes of the buffer it used (drain them; more may follow).
    Done(Request, usize),
    /// The input is not a request we accept; the connection should be closed (after a 400).
    Error(String),
    /// A whole head whose body (`body_len` bytes, more than [`MAX_BODY_BYTES`]) is too large to be
    /// kept: the request without its body, the head's length (drain it), and the body's length (the
    /// bytes after the head to skip before the next request).
    TooLarge { request: Request, head_len: usize, body_len: usize },
}

/// Finds the end of the head: returns (index of the first byte of the terminating blank line
/// sequence, index just past it). Accepts CRLF CRLF and, leniently, LF LF.
fn find_head_end(buf: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0;
    while let Some(&b) = buf.get(i) {
        if b == b'\n' {
            // "\n\n" or "\n\r\n"
            match (buf.get(i + 1), buf.get(i + 2)) {
                (Some(b'\n'), _) => return Some((i, i + 2)),
                (Some(b'\r'), Some(b'\n')) => return Some((i, i + 3)),
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn is_token_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c)
}

fn bad(msg: &str) -> Parse {
    Parse::Error(msg.to_string())
}

/// Parses one request from the start of `buf`.
///
/// RTSP/1.x and HTTP/1.x requests; a body only via `Content-Length` (`Transfer-Encoding` is
/// refused). Lines may end in CRLF or LF. The head is capped at [`MAX_HEAD_BYTES`], the body at
/// [`MAX_BODY_BYTES`].
pub fn parse_request(buf: &[u8]) -> Parse {
    // Skip nothing: leading empty lines are an error rather than silently eaten, except that a
    // lone CRLF between pipelined requests is tolerated by RFC 7230; senders don't do it.
    let (head_end, body_start) = match find_head_end(buf) {
        Some(x) => x,
        None => {
            if buf.len() > MAX_HEAD_BYTES {
                return bad("request head too long");
            }
            return Parse::Incomplete;
        }
    };
    if body_start > MAX_HEAD_BYTES {
        return bad("request head too long");
    }
    let head = match buf.get(..head_end) {
        Some(h) => h,
        None => return bad("internal"),
    };

    let mut lines = head.split(|&b| b == b'\n').map(|l| l.strip_suffix(b"\r").unwrap_or(l));

    // Request line.
    let req_line = match lines.next() {
        Some(l) if !l.is_empty() => l,
        _ => return bad("empty request line"),
    };
    let req_line = match std::str::from_utf8(req_line) {
        Ok(s) => s,
        Err(_) => return bad("request line not UTF-8"),
    };
    let mut parts = req_line.split(' ').filter(|p| !p.is_empty());
    let (method, path, protocol) = match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(m), Some(p), Some(v), None) => (m, p, v),
        _ => return bad("malformed request line"),
    };
    if !method.bytes().all(is_token_char) {
        return bad("bad method");
    }
    if path.bytes().any(|c| c.is_ascii_control()) {
        return bad("bad path");
    }
    let proto_ok = |pfx: &str| {
        protocol
            .strip_prefix(pfx)
            .map(|v| {
                let mut it = v.split('.');
                matches!((it.next(), it.next(), it.next()),
                    (Some(a), Some(b), None) if a == "1" && !b.is_empty() && b.bytes().all(|c| c.is_ascii_digit()))
            })
            .unwrap_or(false)
    };
    if !(proto_ok("RTSP/") || proto_ok("HTTP/")) {
        return bad("unsupported protocol");
    }

    // Headers.
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut content_length: Option<usize> = None;
    for line in lines {
        if line.is_empty() {
            // Can't happen (the head ends at the first blank line), but be total.
            break;
        }
        if line.first().is_some_and(|c| *c == b' ' || *c == b'\t') {
            return bad("folded header lines are not supported");
        }
        if headers.len() >= MAX_HEADERS {
            return bad("too many headers");
        }
        let colon = match line.iter().position(|&c| c == b':') {
            Some(c) => c,
            None => return bad("header line without ':'"),
        };
        let (name, rest) = line.split_at(colon);
        let value = rest.get(1..).unwrap_or(&[]);
        if name.is_empty() || !name.iter().all(|&c| is_token_char(c)) {
            return bad("bad header name");
        }
        if value.iter().any(|&c| c == 0 || c == b'\r') {
            return bad("bad header value");
        }
        // Names are token chars, so ASCII.
        let name = String::from_utf8_lossy(name).into_owned();
        let value = String::from_utf8_lossy(value).trim_matches(|c| c == ' ' || c == '\t').to_string();

        if name.eq_ignore_ascii_case("Transfer-Encoding") {
            return bad("Transfer-Encoding is not supported");
        }
        if name.eq_ignore_ascii_case("Content-Length") {
            if value.is_empty() || !value.bytes().all(|c| c.is_ascii_digit()) {
                return bad("bad Content-Length");
            }
            // Digits only; a huge number fails to parse or exceeds the cap.
            let n = match value.parse::<usize>() {
                Ok(n) if n <= MAX_SKIP_BYTES => n,
                _ => return bad("body too large"),
            };
            match content_length {
                Some(prev) if prev != n => return bad("conflicting Content-Length"),
                _ => content_length = Some(n),
            }
        }
        headers.push((name, value));
    }

    let body_len = content_length.unwrap_or(0);
    if body_len > MAX_BODY_BYTES {
        return Parse::TooLarge {
            request: Request {
                method: method.to_string(),
                path: path.to_string(),
                protocol: protocol.to_string(),
                headers,
                body: Vec::new(),
            },
            head_len: body_start,
            body_len,
        };
    }
    let total = match body_start.checked_add(body_len) {
        Some(t) => t,
        None => return bad("length overflow"),
    };
    let body = match buf.get(body_start..total) {
        Some(b) => b.to_vec(),
        None => return Parse::Incomplete,
    };
    Parse::Done(
        Request {
            method: method.to_string(),
            path: path.to_string(),
            protocol: protocol.to_string(),
            headers,
            body,
        },
        total,
    )
}

/// The reason phrase for a status code. The RTSP set is shairport-sync's (rtsp.c:860-868);
/// others are the HTTP standard ones.
pub fn reason_phrase(status: u16) -> &'static str {
    match status {
        100 => "Continue",
        101 => "Switching Protocols",
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Unauthorized", // sic, as shairport-sync sends it
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Request Entity Too Large",
        451 => "Unavailable",
        453 => "Not Enough Bandwidth",
        454 => "Session Not Found",
        455 => "Method Not Valid in This State",
        456 => "Header Field Not Valid for Resource",
        457 => "Invalid Range",
        459 => "Aggregate Operation Not Allowed",
        460 => "Only Aggregate Operation Allowed",
        461 => "Unsupported Transport",
        470 => "Connection Authorization Required",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        505 => "Version Not Supported",
        _ => "Unknown",
    }
}

/// The MIME type of binary plist bodies.
pub const CT_BPLIST: &str = "application/x-apple-binary-plist";
/// The MIME type of pairing (TLV8) bodies.
pub const CT_PAIRING: &str = "application/pairing+tlv8";
/// Generic bytes.
pub const CT_OCTET: &str = "application/octet-stream";

/// A response to encode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn new(status: u16) -> Self {
        Response { status, headers: Vec::new(), body: Vec::new() }
    }

    /// Adds a header (kept in order). `Content-Length` is always computed by `encode` and a
    /// caller-supplied one is ignored.
    pub fn header(mut self, k: &str, v: &str) -> Self {
        self.headers.push((k.to_string(), v.to_string()));
        self
    }

    /// Sets the body and its `Content-Type` (replacing an earlier one).
    pub fn body(mut self, content_type: &str, b: Vec<u8>) -> Self {
        self.headers.retain(|(k, _)| !k.eq_ignore_ascii_case("Content-Type"));
        self.headers.push(("Content-Type".to_string(), content_type.to_string()));
        self.body = b;
        self
    }

    /// Sets a binary plist body (`application/x-apple-binary-plist`).
    pub fn bplist(self, v: &plist::Value) -> Self {
        let b = crate::plist_util::to_bplist(v);
        self.body(CT_BPLIST, b)
    }

    /// Encodes the response: `<protocol> <status> <reason>`, `CSeq` (if given) first, then
    /// `Server: AirTunes/366.0` unless the caller set a `Server`, then the caller's headers, then
    /// `Content-Length` (always, as shairport-sync does, rtsp.c:907), the blank line and the body.
    ///
    /// Header names that are not tokens are dropped and CR/LF in values become spaces, so no
    /// header can be injected. An unknown/garbage `protocol` falls back to "RTSP/1.0".
    pub fn encode(&self, protocol: &str, cseq: Option<&str>) -> Vec<u8> {
        let protocol = if !protocol.is_empty()
            && protocol.len() <= 16
            && (protocol.starts_with("RTSP/") || protocol.starts_with("HTTP/"))
            && !protocol.bytes().any(|c| c.is_ascii_whitespace() || c.is_ascii_control())
        {
            protocol
        } else {
            "RTSP/1.0"
        };
        let clean = |v: &str| -> String {
            v.chars().map(|c| if c == '\r' || c == '\n' || c == '\0' { ' ' } else { c }).collect()
        };
        let mut s = String::with_capacity(128);
        let _ = write!(s, "{} {} {}\r\n", protocol, self.status, reason_phrase(self.status));
        let caller_cseq = self.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("CSeq"));
        if let (Some(c), false) = (cseq, caller_cseq) {
            let _ = write!(s, "CSeq: {}\r\n", clean(c));
        }
        if !self.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("Server")) {
            let _ = write!(s, "Server: {}\r\n", SERVER);
        }
        for (k, v) in &self.headers {
            if k.is_empty()
                || !k.bytes().all(is_token_char)
                || k.eq_ignore_ascii_case("Content-Length")
                || k.eq_ignore_ascii_case("Transfer-Encoding")
            {
                continue;
            }
            let _ = write!(s, "{}: {}\r\n", k, clean(v));
        }
        let _ = write!(s, "Content-Length: {}\r\n\r\n", self.body.len());
        let mut out = s.into_bytes();
        out.extend_from_slice(&self.body);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn done(p: Parse) -> (Request, usize) {
        match p {
            Parse::Done(r, n) => (r, n),
            other => panic!("expected Done, got {:?}", other),
        }
    }

    #[test]
    fn simple_rtsp() {
        let raw = b"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: AirPlay/745.83\r\n\r\n";
        let (r, n) = done(parse_request(raw));
        assert_eq!(n, raw.len());
        assert_eq!(r.method, "OPTIONS");
        assert_eq!(r.path, "*");
        assert_eq!(r.protocol, "RTSP/1.0");
        assert_eq!(r.cseq(), Some("1"));
        assert_eq!(r.header("user-agent"), Some("AirPlay/745.83"));
        assert!(r.body.is_empty());
        assert!(!r.is_http());
    }

    #[test]
    fn http_with_body_and_lf_only() {
        let raw = b"POST /pair-setup HTTP/1.1\nContent-Length: 3\nContent-Type: application/octet-stream\n\nabcEXTRA";
        let (r, n) = done(parse_request(raw));
        assert_eq!(r.body, b"abc");
        assert_eq!(n, raw.len() - 5);
        assert!(r.is_http());
        assert_eq!(r.content_type(), Some("application/octet-stream"));
    }

    #[test]
    fn pipelined() {
        let mut raw = Vec::new();
        raw.extend_from_slice(b"SETUP rtsp://1.2.3.4/123 RTSP/1.0\r\nCSeq: 2\r\nContent-Length: 4\r\n\r\nWXYZ");
        raw.extend_from_slice(b"GET_PARAMETER rtsp://1.2.3.4/123 RTSP/1.0\r\nCSeq: 3\r\n\r\n");
        raw.extend_from_slice(b"RECORD rtsp://x RTSP/1.0\r\nCSeq: 4\r\nContent-Le");
        let (r1, n1) = done(parse_request(&raw));
        assert_eq!(r1.method, "SETUP");
        assert_eq!(r1.body, b"WXYZ");
        let rest = &raw[n1..];
        let (r2, n2) = done(parse_request(rest));
        assert_eq!(r2.method, "GET_PARAMETER");
        assert_eq!(r2.cseq(), Some("3"));
        let rest = &rest[n2..];
        assert_eq!(parse_request(rest), Parse::Incomplete);
    }

    #[test]
    fn partial_input_every_prefix() {
        let raw = b"POST /fp-setup RTSP/1.0\r\nCSeq: 9\r\nContent-Length: 16\r\n\r\n0123456789abcdef";
        for i in 0..raw.len() {
            assert_eq!(parse_request(&raw[..i]), Parse::Incomplete, "prefix {}", i);
        }
        let (r, n) = done(parse_request(raw));
        assert_eq!(n, raw.len());
        assert_eq!(r.body, b"0123456789abcdef");
    }

    #[test]
    fn bad_inputs() {
        let cases: &[&[u8]] = &[
            b"\r\n\r\n",
            b"GARBAGE\r\n\r\n",
            b"GET /info\r\n\r\n",
            b"GET /info FTP/1.0\r\n\r\n",
            b"GET /info RTSP/2.0\r\n\r\n",
            b"GET /info RTSP/1.0 extra\r\n\r\n",
            b"G(T /info RTSP/1.0\r\n\r\n",
            b"GET /info RTSP/1.0\r\nNoColon\r\n\r\n",
            b"GET /info RTSP/1.0\r\nBad Name: x\r\n\r\n",
            b"GET /info RTSP/1.0\r\n folded\r\n\r\n",
            b"GET /info RTSP/1.0\r\nContent-Length: -1\r\n\r\n",
            b"GET /info RTSP/1.0\r\nContent-Length: 1x\r\n\r\n",
            b"GET /info RTSP/1.0\r\nContent-Length: 99999999999999999999999999\r\n\r\n",
            b"GET /info RTSP/1.0\r\nContent-Length: 67108865\r\n\r\n",
            b"GET /info RTSP/1.0\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
            b"GET /info RTSP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"GET /info RTSP/1.0\r\nX: a\0b\r\n\r\n",
            b"GET /in\x01fo RTSP/1.0\r\n\r\n",
            b"\xff\xfe /info RTSP/1.0\r\n\r\n",
        ];
        for c in cases {
            assert!(matches!(parse_request(c), Parse::Error(_)), "{:?}", String::from_utf8_lossy(c));
        }
    }

    #[test]
    fn same_content_length_twice_ok_and_max_body() {
        let raw = b"POST /x RTSP/1.0\r\nContent-Length: 1\r\ncontent-length: 1\r\n\r\nZ";
        let (r, _) = done(parse_request(raw));
        assert_eq!(r.body, b"Z");
        let head = format!("POST /x RTSP/1.0\r\nContent-Length: {}\r\n\r\n", MAX_BODY_BYTES);
        let mut big = head.into_bytes();
        assert_eq!(parse_request(&big), Parse::Incomplete);
        big.resize(big.len() + MAX_BODY_BYTES, 7);
        let (r, n) = done(parse_request(&big));
        assert_eq!(r.body.len(), MAX_BODY_BYTES);
        assert_eq!(n, big.len());
    }

    #[test]
    fn a_body_over_the_cap_is_skipped_not_refused() {
        let head = format!("POST /command RTSP/1.0\r\nCSeq: 7\r\nContent-Length: {}\r\n\r\n", MAX_BODY_BYTES + 1);
        let mut raw = head.clone().into_bytes();
        raw.extend_from_slice(b"artwork...");
        match parse_request(&raw) {
            Parse::TooLarge { request, head_len, body_len } => {
                assert_eq!((request.method.as_str(), request.path.as_str(), request.cseq()), ("POST", "/command", Some("7")));
                assert!(request.body.is_empty());
                assert_eq!(head_len, head.len());
                assert_eq!(body_len, MAX_BODY_BYTES + 1);
            }
            other => panic!("{other:?}"),
        }
        // the head alone is enough to say so; a head not yet complete is not
        assert!(matches!(parse_request(head.as_bytes()), Parse::TooLarge { .. }));
        assert_eq!(parse_request(&head.as_bytes()[..head.len() - 1]), Parse::Incomplete);
        let at_cap = format!("POST /command RTSP/1.0\r\nContent-Length: {MAX_SKIP_BYTES}\r\n\r\n");
        assert!(matches!(parse_request(at_cap.as_bytes()), Parse::TooLarge { body_len: MAX_SKIP_BYTES, .. }));
        let past = format!("POST /command RTSP/1.0\r\nContent-Length: {}\r\n\r\n", MAX_SKIP_BYTES + 1);
        assert!(matches!(parse_request(past.as_bytes()), Parse::Error(_)));
    }

    #[test]
    fn head_cap() {
        // No terminator yet, but already over the cap: error rather than buffering forever.
        let mut raw = b"GET /info RTSP/1.0\r\nX: ".to_vec();
        raw.resize(MAX_HEAD_BYTES + 1, b'a');
        assert!(matches!(parse_request(&raw), Parse::Error(_)));
        // Just under the cap: incomplete.
        raw.truncate(MAX_HEAD_BYTES - 10);
        assert_eq!(parse_request(&raw), Parse::Incomplete);
        // Complete head over the cap.
        raw.resize(MAX_HEAD_BYTES + 100, b'a');
        raw.extend_from_slice(b"\r\n\r\n");
        assert!(matches!(parse_request(&raw), Parse::Error(_)));
        // Too many headers.
        let mut many = b"GET /info RTSP/1.0\r\n".to_vec();
        for i in 0..=MAX_HEADERS {
            many.extend_from_slice(format!("H{}: v\r\n", i).as_bytes());
        }
        many.extend_from_slice(b"\r\n");
        assert!(matches!(parse_request(&many), Parse::Error(_)));
    }

    #[test]
    fn header_values_trimmed_and_non_utf8_tolerated() {
        let raw = b"GET /info RTSP/1.0\r\nX-A:   spaced \t\r\nX-B: caf\xe9\r\nX-C:\r\n\r\n";
        let (r, _) = done(parse_request(raw));
        assert_eq!(r.header("x-a"), Some("spaced"));
        assert!(r.header("X-B").is_some());
        assert_eq!(r.header("X-C"), Some(""));
        assert_eq!(r.header("missing"), None);
    }

    #[test]
    fn never_panics_on_noise() {
        // Cheap deterministic fuzz: xorshift bytes biased towards the interesting characters.
        let alphabet = b"GETPOSRT /:\r\n0123456789Content-Length: RTSP/1.0HTTP/1.1\x00\xff";
        let mut x: u64 = 0x1234_5678_9abc_def0;
        for _ in 0..20_000 {
            let mut buf = Vec::new();
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let len = (x % 200) as usize;
            for _ in 0..len {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                buf.push(alphabet[(x % alphabet.len() as u64) as usize]);
            }
            if let Parse::Done(_, n) = parse_request(&buf) {
                assert!(n <= buf.len());
            }
        }
    }

    #[test]
    fn encode_response() {
        let r = Response::new(200)
            .header("Audio-Jack-Status", "connected; type=analog")
            .header("Content-Length", "999")
            .header("Evil\r\nX", "y")
            .header("X-Inject", "a\r\nb")
            .body(CT_BPLIST, vec![1, 2, 3]);
        let out = r.encode("RTSP/1.0", Some("7"));
        let expect = b"RTSP/1.0 200 OK\r\nCSeq: 7\r\nServer: AirTunes/366.0\r\nAudio-Jack-Status: connected; type=analog\r\nX-Inject: a  b\r\nContent-Type: application/x-apple-binary-plist\r\nContent-Length: 3\r\n\r\n\x01\x02\x03";
        assert_eq!(out, expect.to_vec());

        let out = Response::new(404).header("Server", "Me").encode("HTTP/1.1", None);
        assert_eq!(out, b"HTTP/1.1 404 Not Found\r\nServer: Me\r\nContent-Length: 0\r\n\r\n".to_vec());

        let out = Response::new(470).encode("bad proto\r\n", Some("1\r\nX: y"));
        assert_eq!(
            out,
            b"RTSP/1.0 470 Connection Authorization Required\r\nCSeq: 1  X: y\r\nServer: AirTunes/366.0\r\nContent-Length: 0\r\n\r\n".to_vec()
        );
    }

    #[test]
    fn encoded_response_round_trips_through_request_grammar_headers() {
        // body() replaces an earlier Content-Type.
        let r = Response::new(200).body("text/plain", b"a".to_vec()).body(CT_PAIRING, b"bb".to_vec());
        assert_eq!(r.headers.iter().filter(|(k, _)| k == "Content-Type").count(), 1);
        assert_eq!(r.headers[0].1, CT_PAIRING);
        assert_eq!(r.body, b"bb");
    }
}
