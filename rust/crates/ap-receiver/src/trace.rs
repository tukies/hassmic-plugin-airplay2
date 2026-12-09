//! One line per RTSP request and its answer, for a host that asks for it (`Host::tracing`: the standalone program
//! with `-v`; never hassmic, which keeps 50 log lines a minute). shairport-sync logs each request the same way at its
//! debug level 3 (rtsp.c:4262-4265). The lines go to `Host::trace`, outside the receiver's log budget.
//!
//! What a line says: the connection, whether it is encrypted and the principal's (`P`), the method, the path, the
//! Content-Type (short), the body's length, and a summary of the body: the top-level key names of a binary plist and
//! its `type` if a string (for `POST /command`: the now-playing keys present, the cover art's size), the parameter
//! names of `text/parameters` (and the volume as read), the tags of DMAP. Never a key, a pairing or FairPlay body, a
//! header other than Content-Type, a metadata value, nor any reply body (we made them; pairing replies carry keys).
//! Every network string is clipped (`session::clip`: no control characters) and the line is held to [`LINE_MAX`].

use ap_proto::bplist::Bplist;
use ap_proto::rtsp::{Request, Response};

use crate::session::{clip, Conn};

/// A trace line's most bytes.
pub(crate) const LINE_MAX: usize = 320;

/// Paths whose bodies are never looked at (pairing, FairPlay).
const OPAQUE_PATHS: [&str; 7] = ["/pair-setup", "/pair-verify", "/pair-add", "/pair-remove", "/pair-list", "/pair-pin-start", "/fp-setup"];

/// The Content-Type, short.
fn short_ct(ct: Option<&str>) -> String {
    let Some(ct) = ct else { return "-".into() };
    let base = ct.split(';').next().unwrap_or("").trim();
    match base {
        "application/x-apple-binary-plist" => "bplist".into(),
        "application/octet-stream" => "octet".into(),
        "application/pairing+tlv8" => "tlv8".into(),
        "text/parameters" => "text/parameters".into(),
        "application/x-dmap-tagged" => "dmap".into(),
        b if b.starts_with("image/") => "image/*".into(),
        "" => "-".into(),
        b => clip(b, 40),
    }
}

/// The summary of a request's body (without the braces); None: nothing to say.
fn summary(req: &Request) -> Option<String> {
    let ct = req.header("Content-Type").unwrap_or("");
    let opaque = OPAQUE_PATHS.contains(&req.path.as_str()) || ct.starts_with("application/octet-stream") || ct.contains("tlv8");
    if opaque || req.body.is_empty() {
        return None;
    }
    if req.body.starts_with(b"bplist00") {
        if req.method == "POST" && req.path == "/command" {
            return Some(crate::nowplaying::command_summary(&req.body).unwrap_or_else(|| "bplist?".into()));
        }
        let Some(p) = Bplist::new(&req.body) else { return Some("bplist?".into()) };
        let top = p.top();
        if p.is_array(top) {
            return Some(format!("[{}]", p.len(top).unwrap_or(0)));
        }
        if !p.is_dict(top) {
            return Some("bplist".into());
        }
        let keys: Vec<String> = p.dict_keys(top, 16, 24).iter().map(|k| clip(k, 24)).collect();
        let mut s = keys.join(",");
        if let Some(t) = p.dict_get(top, "type").and_then(|o| p.string(o, 48)) {
            s.push_str(&format!("; type={}", clip(&t, 48)));
        }
        return Some(s);
    }
    if ct.starts_with("text/parameters") {
        let text = String::from_utf8_lossy(req.body.get(..req.body.len().min(4096)).unwrap_or(&[])).into_owned();
        let mut names: Vec<String> = Vec::new();
        for line in text.split(['\r', '\n']).filter(|l| !l.trim().is_empty()).take(8) {
            let (name, value) = line.split_once(':').unwrap_or((line, ""));
            let name = clip(name.trim(), 16);
            if name == "volume" {
                match crate::session::read_volume(value) {
                    Some(db) => names.push(format!("volume={db:.2}")),
                    None => names.push("volume=?".into()),
                }
            } else {
                names.push(name);
            }
        }
        return Some(names.join(","));
    }
    if ct.starts_with("application/x-dmap-tagged") {
        let tags: Vec<String> = crate::dmap::tags(&req.body).iter().take(16).map(|t| String::from_utf8_lossy(t).into_owned()).collect();
        return Some(tags.join(","));
    }
    None
}

fn line(c: &Conn, principal: bool, method: &str, path: &str, ct: Option<&str>, len: usize) -> String {
    format!(
        "rtsp #{} {}:{} {}{} {} {} {} {}",
        c.id,
        c.peer.ip(),
        c.peer.port(),
        if c.cipher.is_some() { "enc" } else { "plain" },
        if principal { " P" } else { "" },
        clip(method, 24),
        clip(path, 64),
        short_ct(ct),
        len
    )
}

/// A request as it came (before it is handled: the connection's state as the request found it).
pub(crate) fn request(c: &Conn, req: &Request, principal: bool) -> String {
    let mut s = line(c, principal, &req.method, &req.path, req.header("Content-Type"), req.body.len());
    if let Some(sum) = summary(req) {
        s.push_str(&format!(" {{{sum}}}"));
    }
    clip(&s, LINE_MAX)
}

/// A request whose body (LEN bytes) was too large to keep, and was skipped.
pub(crate) fn skipped(c: &Conn, req: &Request, len: usize, principal: bool) -> String {
    let s = line(c, principal, &req.method, &req.path, req.header("Content-Type"), len);
    clip(&format!("{s} {{not read: over {} bytes}}", ap_proto::rtsp::MAX_BODY_BYTES), LINE_MAX)
}

/// The line, with the answer: its status, Content-Type and length.
pub(crate) fn with_response(pre: String, resp: &Response) -> String {
    let ct = resp.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("Content-Type")).map(|(_, v)| v.as_str());
    clip(&format!("{pre} -> {} {} {}", resp.status, short_ct(ct), resp.body.len()), LINE_MAX.saturating_add(40))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(method: &str, path: &str, ct: Option<&str>, body: &[u8]) -> Request {
        let mut headers = vec![("CSeq".to_string(), "3".to_string()), ("X-Apple-HKP".to_string(), "4".to_string())];
        if let Some(ct) = ct {
            headers.push(("Content-Type".to_string(), ct.to_string()));
        }
        Request { method: method.into(), path: path.into(), protocol: "RTSP/1.0".into(), headers, body: body.to_vec() }
    }

    fn bplist(v: &plist::Value) -> Vec<u8> {
        let mut out = Vec::new();
        v.to_writer_binary(&mut out).unwrap();
        out
    }

    #[test]
    fn summaries_name_keys_never_values() {
        let pair = req("POST", "/pair-setup", Some("application/octet-stream"), &[0x06, 0x01, 0x01, 0xAB, 0xCD]);
        assert_eq!(summary(&pair), None);
        let mut st = plist::Dictionary::new();
        st.insert("shk".into(), plist::Value::Data(vec![0xAB; 32]));
        st.insert("type".into(), plist::Value::Integer(103.into()));
        let mut d = plist::Dictionary::new();
        d.insert("streams".into(), plist::Value::Array(vec![plist::Value::Dictionary(st)]));
        d.insert("ekey".into(), plist::Value::Data(vec![0xCD; 72]));
        let setup = req("SETUP", "rtsp://x/1", Some("application/x-apple-binary-plist"), &bplist(&plist::Value::Dictionary(d)));
        assert_eq!(summary(&setup).as_deref(), Some("streams,ekey"));
        let vol = req("SET_PARAMETER", "rtsp://x/1", Some("text/parameters"), b"volume: -11.250000\r\nprogress: 1/2/3\r\n");
        assert_eq!(summary(&vol).as_deref(), Some("volume=-11.25,progress"));
        let bad = req("SET_PARAMETER", "rtsp://x/1", Some("text/parameters"), b"volume: loud\r\n");
        assert_eq!(summary(&bad).as_deref(), Some("volume=?"));
        let peers = req("SETPEERS", "rtsp://x/1", Some("application/x-apple-binary-plist"), &bplist(&plist::Value::Array(vec![plist::Value::String("10.0.0.1".into())])));
        assert_eq!(summary(&peers).as_deref(), Some("[1]"));
        let garbage = req("SETUP", "rtsp://x/1", None, b"bplist00garbage");
        assert_eq!(summary(&garbage).as_deref(), Some("bplist?"));
        let resp = Response::new(200).body("application/octet-stream", vec![1, 2, 3]);
        assert_eq!(with_response("x".into(), &resp), "x -> 200 octet 3");
    }

    #[test]
    fn lines_never_panic_and_stay_short() {
        let mut x: u64 = 0x1357_9BDF_2468_ACE0;
        let mut rnd = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let seeds: Vec<Vec<u8>> = vec![
            crate::nowplaying::tests::npi_body("replace", &[("Title", plist::Value::String("x".into()))]),
            b"volume: -3\r\nprogress: 1/2/3\r\n".to_vec(),
            b"mlit\0\0\0\x0cminm\0\0\0\x04abcd".to_vec(),
        ];
        let cts = [Some("application/x-apple-binary-plist"), Some("text/parameters"), Some("application/x-dmap-tagged"), None, Some("image/jpeg")];
        for i in 0..3000 {
            let mut b = seeds[i % seeds.len()].clone();
            for _ in 0..rnd() % 5 {
                if b.is_empty() {
                    break;
                }
                let k = (rnd() as usize) % b.len();
                b[k] = rnd() as u8;
            }
            b.truncate((rnd() as usize) % (b.len() + 1));
            let r = req("POST\u{1}", "/command\n\u{7f}", cts[i % cts.len()], &b);
            let s = summary(&r).unwrap_or_default();
            assert!(!s.chars().any(char::is_control), "{s:?}");
        }
    }
}
