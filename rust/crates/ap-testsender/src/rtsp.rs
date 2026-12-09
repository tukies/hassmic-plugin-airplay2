//! A minimal RTSP/1.0 client connection, plain or HAP-encrypted, as an Apple sender uses it.

use crate::hap::HapChannel;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

pub const MAX_HEAD: usize = 64 * 1024;
pub const MAX_BODY: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct Response {
    pub protocol: String,
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

/// A parsed request (used by the event connection, where the receiver is the client).
#[derive(Clone, Debug)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

fn find_head_end(b: &[u8]) -> Option<usize> {
    b.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Parse one message head + Content-Length body. Ok(None) = need more bytes.
/// Returns (start line, headers, body, bytes used).
#[allow(clippy::type_complexity)]
pub fn parse_message(b: &[u8]) -> Result<Option<(String, Vec<(String, String)>, Vec<u8>, usize)>, String> {
    let Some(end) = find_head_end(b) else {
        if b.len() > MAX_HEAD {
            return Err("RTSP head too long".into());
        }
        return Ok(None);
    };
    let head = std::str::from_utf8(b.get(..end).unwrap_or(&[])).map_err(|_| "RTSP head is not UTF-8")?;
    let mut lines = head.split("\r\n");
    let start = lines.next().unwrap_or("").to_string();
    let mut headers = Vec::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let len = match headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("Content-Length")) {
        Some((_, v)) => v.parse::<usize>().map_err(|_| format!("bad Content-Length {v:?}"))?,
        None => 0,
    };
    if len > MAX_BODY {
        return Err(format!("Content-Length {len} too large"));
    }
    let body_start = end + 4;
    let Some(body) = b.get(body_start..body_start + len) else { return Ok(None) };
    Ok(Some((start, headers, body.to_vec(), body_start + len)))
}

pub fn parse_response(b: &[u8]) -> Result<Option<(Response, usize)>, String> {
    let Some((start, headers, body, used)) = parse_message(b)? else { return Ok(None) };
    let mut parts = start.splitn(3, ' ');
    let protocol = parts.next().unwrap_or("").to_string();
    if !(protocol.starts_with("RTSP/") || protocol.starts_with("HTTP/")) {
        return Err(format!("not an RTSP response: {start:?}"));
    }
    let status = parts.next().and_then(|s| s.parse::<u16>().ok()).ok_or_else(|| format!("bad status line {start:?}"))?;
    let reason = parts.next().unwrap_or("").to_string();
    Ok(Some((Response { protocol, status, reason, headers, body }, used)))
}

pub fn parse_request(b: &[u8]) -> Result<Option<(Request, usize)>, String> {
    let Some((start, headers, body, used)) = parse_message(b)? else { return Ok(None) };
    let mut parts = start.split(' ');
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();
    if method.is_empty() || path.is_empty() {
        return Err(format!("bad request line {start:?}"));
    }
    Ok(Some((Request { method, path, headers, body }, used)))
}

/// One RTSP connection to the receiver.
pub struct RtspClient {
    stream: TcpStream,
    cipher: Option<HapChannel>,
    raw: Vec<u8>,
    plain: Vec<u8>,
    cseq: u32,
    /// Headers added to every request (User-Agent, DACP-ID, Active-Remote, ...).
    pub common_headers: Vec<(String, String)>,
    pub timeout: Duration,
    /// Every request's method, path and the status it got, in order.
    pub log: Vec<(String, String, u16)>,
}

impl RtspClient {
    pub fn new(stream: TcpStream, timeout: Duration) -> std::io::Result<Self> {
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(Duration::from_millis(100)))?;
        stream.set_write_timeout(Some(timeout))?;
        Ok(RtspClient {
            stream,
            cipher: None,
            raw: Vec::new(),
            plain: Vec::new(),
            cseq: 0,
            common_headers: Vec::new(),
            timeout,
            log: Vec::new(),
        })
    }

    pub fn enable_encryption(&mut self, cipher: HapChannel) {
        self.cipher = Some(cipher);
    }

    pub fn encrypted(&self) -> bool {
        self.cipher.is_some()
    }

    pub fn request(
        &mut self,
        method: &str,
        uri: &str,
        extra_headers: &[(&str, &str)],
        content_type: Option<&str>,
        body: &[u8],
    ) -> Result<Response, String> {
        self.cseq = self.cseq.wrapping_add(1);
        let mut msg = format!("{method} {uri} RTSP/1.0\r\nCSeq: {}\r\n", self.cseq);
        for (k, v) in &self.common_headers {
            msg.push_str(&format!("{k}: {v}\r\n"));
        }
        for (k, v) in extra_headers {
            msg.push_str(&format!("{k}: {v}\r\n"));
        }
        if let Some(ct) = content_type {
            msg.push_str(&format!("Content-Type: {ct}\r\n"));
        }
        msg.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
        let mut bytes = msg.into_bytes();
        bytes.extend_from_slice(body);
        let wire = match &mut self.cipher {
            Some(c) => c.encrypt(&bytes)?,
            None => bytes,
        };
        self.stream.write_all(&wire).map_err(|e| format!("{method} {uri}: write: {e}"))?;
        let resp = self.read_response().map_err(|e| format!("{method} {uri}: {e}"))?;
        if let Some(cs) = resp.header("CSeq") {
            if cs.trim() != self.cseq.to_string() {
                return Err(format!("{method} {uri}: CSeq {cs} in reply to {}", self.cseq));
            }
        }
        self.log.push((method.to_string(), uri.to_string(), resp.status));
        Ok(resp)
    }

    /// Like `request` but an error unless the status is 200.
    pub fn request_ok(
        &mut self,
        method: &str,
        uri: &str,
        extra_headers: &[(&str, &str)],
        content_type: Option<&str>,
        body: &[u8],
    ) -> Result<Response, String> {
        let r = self.request(method, uri, extra_headers, content_type, body)?;
        if r.status != 200 {
            return Err(format!("{method} {uri}: status {} {}", r.status, r.reason));
        }
        Ok(r)
    }

    fn read_response(&mut self) -> Result<Response, String> {
        let deadline = Instant::now() + self.timeout;
        let mut buf = [0u8; 16 * 1024];
        loop {
            if let Some((r, used)) = parse_response(&self.plain)? {
                self.plain.drain(..used);
                return Ok(r);
            }
            if Instant::now() >= deadline {
                return Err("timed out waiting for the response".into());
            }
            match self.stream.read(&mut buf) {
                Ok(0) => return Err("connection closed by the receiver".into()),
                Ok(n) => {
                    let got = buf.get(..n).unwrap_or(&[]);
                    match &mut self.cipher {
                        Some(c) => {
                            self.raw.extend_from_slice(got);
                            let p = c.decrypt(&mut self.raw)?;
                            self.plain.extend_from_slice(&p);
                        }
                        None => self.plain.extend_from_slice(got),
                    }
                }
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(format!("read: {e}")),
            }
        }
    }

    pub fn shutdown(&self) {
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_responses() {
        let r = b"RTSP/1.0 200 OK\r\nCSeq: 3\r\nContent-Length: 4\r\nServer: AirTunes/377.40.00\r\n\r\nabcdRTSP/1.0";
        let (resp, used) = parse_response(r).unwrap().unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.header("cseq"), Some("3"));
        assert_eq!(resp.body, b"abcd");
        assert_eq!(used, r.len() - 8);
        assert!(parse_response(b"RTSP/1.0 200 OK\r\nContent-Length: 10\r\n\r\nabc").unwrap().is_none());
        assert!(parse_response(b"RTSP/1.0 200 OK\r\n").unwrap().is_none());
        assert!(parse_response(b"FOO 200 OK\r\n\r\n").is_err());
        assert!(parse_response(b"RTSP/1.0 2x0 OK\r\n\r\n").is_err());
        assert!(parse_response(b"RTSP/1.0 200 OK\r\nContent-Length: 99999999999\r\n\r\n").is_err());
        let (h, _) = parse_response(b"HTTP/1.1 470 Connection Authorization Required\r\n\r\n").unwrap().unwrap();
        assert_eq!(h.status, 470);
    }

    #[test]
    fn parse_requests() {
        let r = b"POST /command RTSP/1.0\r\nContent-Length: 2\r\n\r\nhi";
        let (req, used) = parse_request(r).unwrap().unwrap();
        assert_eq!((req.method.as_str(), req.path.as_str(), req.body.as_slice(), used), ("POST", "/command", &b"hi"[..], r.len()));
    }
}
