//! Small helpers over `plist::Value` for reading AirPlay request bodies (SETUP, SETPEERS,
//! SETRATEANCHORTIME, FLUSHBUFFERED, ...) and building SETUP responses.
//!
//! Keys and shapes follow shairport-sync's AirPlay 2 SETUP handler (rtsp.c `handle_setup_2`,
//! around lines 2463-3075).

use plist::{Dictionary, Value};

/// The largest plist body we try to parse.
pub const MAX_PLIST_BYTES: usize = 1024 * 1024;
/// The deepest nesting of arrays and dictionaries we parse. AirPlay's plists are a few levels deep; a deeply
/// nested one parses (the plist crate reads iteratively) but the `Value` it makes is dropped recursively, which a
/// few hundred thousand levels turn into a stack overflow: an abort as fatal as a panic.
pub const MAX_PLIST_DEPTH: usize = 32;
/// The most objects visited when checking a binary plist's nesting (a plist may share objects: bounded work).
const MAX_PLIST_VISITS: usize = 100_000;
/// What a binary plist may grow to once parsed, at most (bytes, estimated: every string and data object's bytes, a
/// UTF-16 string's at 3 bytes a unit as UTF-8, plus [`PLIST_OBJECT_COST`] for each object). A binary plist may
/// refer to one object from many places, and the parser makes a copy for each reference: without this, one large
/// string referred to 100 000 times is a 1 MiB body that asks for tens of GB.
pub const MAX_PLIST_EXPANDED: usize = 2 * 1024 * 1024;
/// What one parsed object costs in that estimate (a `plist::Value` and its share of the container holding it).
const PLIST_OBJECT_COST: usize = 48;

fn be_uint(b: &[u8], at: usize, len: usize) -> Option<u64> {
    if len == 0 || len > 8 {
        return None;
    }
    let bytes = b.get(at..at.checked_add(len)?)?;
    Some(bytes.iter().fold(0u64, |acc, &x| (acc << 8) | u64::from(x)))
}

/// An object's length as the plist crate reads it (binary_reader.rs `read_object_len`): the marker's low nibble, or
/// 0xF and an integer of 2^(n & 3) bytes after the marker (its type nibble is not looked at). Returns the length and
/// where what follows starts.
fn object_len(b: &[u8], at: usize, marker: u8) -> Option<(u64, usize)> {
    let after = at.checked_add(1)?;
    if marker & 0x0F != 0x0F {
        return Some((u64::from(marker & 0x0F), after));
    }
    let int_marker = *b.get(after)?;
    let len = 1usize << (int_marker & 0x03);
    let n = be_uint(b, after.checked_add(1)?, len)?;
    Some((n, after.checked_add(1)?.checked_add(len)?))
}

/// Whether a binary plist nests no deeper than [`MAX_PLIST_DEPTH`] and grows to no more than
/// [`MAX_PLIST_EXPANDED`] once parsed (walked iteratively from its top object over the offset table, every
/// reference followed as the parser follows it; anything that does not read is left to the parser to refuse).
fn bplist_bounded(b: &[u8]) -> bool {
    let Some(trailer_at) = b.len().checked_sub(32) else { return true };
    let (Some(&off_size), Some(&ref_size)) = (b.get(trailer_at + 6), b.get(trailer_at + 7)) else { return true };
    let (off_size, ref_size) = (usize::from(off_size), usize::from(ref_size));
    let (Some(num), Some(top), Some(table)) =
        (be_uint(b, trailer_at + 8, 8), be_uint(b, trailer_at + 16, 8), be_uint(b, trailer_at + 24, 8))
    else {
        return true;
    };
    let offset_of = |obj: u64| -> Option<usize> {
        if obj >= num {
            return None;
        }
        let at = usize::try_from(table).ok()?.checked_add(usize::try_from(obj).ok()?.checked_mul(off_size)?)?;
        usize::try_from(be_uint(b, at, off_size)?).ok()
    };
    let mut stack: Vec<(u64, usize)> = vec![(top, 0)];
    let mut visits = 0usize;
    let mut expanded = 0usize;
    while let Some((obj, depth)) = stack.pop() {
        visits += 1;
        expanded = expanded.saturating_add(PLIST_OBJECT_COST);
        if depth > MAX_PLIST_DEPTH || visits > MAX_PLIST_VISITS || expanded > MAX_PLIST_EXPANDED {
            return false;
        }
        let Some(at) = offset_of(obj) else { continue };
        let Some(&marker) = b.get(at) else { continue };
        let kind = marker >> 4;
        match kind {
            // data, an ASCII string, a UTF-16 string (as UTF-8: up to 3 bytes a unit)
            0x4..=0x6 => {
                let Some((len, _)) = object_len(b, at, marker) else { continue };
                let per = if kind == 0x6 { 3 } else { 1 };
                let bytes = usize::try_from(len).unwrap_or(usize::MAX).saturating_mul(per);
                expanded = expanded.saturating_add(bytes);
                if expanded > MAX_PLIST_EXPANDED {
                    return false;
                }
                continue;
            }
            0xA | 0xC | 0xD => {}
            _ => continue,
        }
        let Some((count, refs_at)) = object_len(b, at, marker) else { continue };
        let refs = if kind == 0xD { count.saturating_mul(2) } else { count };
        for i in 0..refs.min(MAX_PLIST_VISITS as u64) {
            let Some(r) = usize::try_from(i).ok().and_then(|i| i.checked_mul(ref_size)).and_then(|o| o.checked_add(refs_at)) else { break };
            let Some(child) = be_uint(b, r, ref_size) else { break };
            stack.push((child, depth + 1));
            if stack.len() > MAX_PLIST_VISITS {
                return false;
            }
        }
    }
    true
}

/// Whether an XML plist nests no deeper than [`MAX_PLIST_DEPTH`] (its `<array>` and `<dict>` tags counted).
fn xml_depth_ok(b: &[u8]) -> bool {
    let mut depth = 0usize;
    let mut i = 0usize;
    while let Some(rel) = b.get(i..).and_then(|r| r.iter().position(|&c| c == b'<')) {
        let at = i + rel;
        let tag = b.get(at + 1..).unwrap_or(&[]);
        let opens = tag.starts_with(b"array") || tag.starts_with(b"dict");
        let closes = tag.starts_with(b"/array") || tag.starts_with(b"/dict");
        let end = tag.iter().position(|&c| c == b'>').unwrap_or(tag.len());
        let empty = end > 0 && tag.get(end - 1) == Some(&b'/');
        if opens && !empty {
            depth += 1;
            if depth > MAX_PLIST_DEPTH {
                return false;
            }
        } else if closes {
            depth = depth.saturating_sub(1);
        }
        i = at + 1;
    }
    true
}

/// Parses a binary (or XML) plist body. `None` if it is too large, nests deeper than [`MAX_PLIST_DEPTH`], would
/// grow past [`MAX_PLIST_EXPANDED`] once parsed (binary plists, whose objects may be shared), or is not a plist.
pub fn parse_plist(b: &[u8]) -> Option<Value> {
    if b.is_empty() || b.len() > MAX_PLIST_BYTES {
        return None;
    }
    let shallow = if b.starts_with(b"bplist") { bplist_bounded(b) } else { xml_depth_ok(b) };
    if !shallow {
        return None;
    }
    Value::from_reader(std::io::Cursor::new(b)).ok()
}

/// Serialises a value as a binary plist. Never fails for values built in memory (an I/O error
/// writing to a `Vec` cannot happen); returns an empty vector if it somehow does.
pub fn to_bplist(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    if v.to_writer_binary(&mut out).is_err() {
        out.clear();
    }
    out
}

/// `v[key]` if `v` is a dictionary containing it.
pub fn dict_get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.as_dictionary()?.get(key)
}

/// A 64-bit unsigned protocol field read bit for bit, as shairport-sync's `plist_get_uint_val` reads it: the plist
/// crate reads an 8-byte binary integer (marker 0x13) as signed, so a value of 2^63 or more that a sender wrote that
/// way (Apple's senders do, for `networkTimeFrac`, `networkTimeTimelineID`: airplay-esp32 docs/rtsp-spec.md
/// SETRATEANCHORTIME) comes back negative; its bits are the value. A 16-byte unsigned integer reads as itself.
pub fn dict_get_u64_bits(v: &Value, key: &str) -> Option<u64> {
    let x = dict_get(v, key)?;
    x.as_unsigned_integer().or_else(|| x.as_signed_integer().map(|i| i as u64))
}

/// An unsigned integer (a non-negative signed integer is accepted too).
pub fn dict_get_u64(v: &Value, key: &str) -> Option<u64> {
    let i = dict_get(v, key)?.as_signed_integer().map(|s| u64::try_from(s).ok());
    match i {
        Some(Some(u)) => Some(u),
        _ => dict_get(v, key)?.as_unsigned_integer(),
    }
}

/// A signed integer (an unsigned one that fits is accepted too).
pub fn dict_get_i64(v: &Value, key: &str) -> Option<i64> {
    let x = dict_get(v, key)?;
    x.as_signed_integer().or_else(|| x.as_unsigned_integer().and_then(|u| i64::try_from(u).ok()))
}

/// A real, or an integer as a real.
pub fn dict_get_f64(v: &Value, key: &str) -> Option<f64> {
    let x = dict_get(v, key)?;
    x.as_real()
        .or_else(|| x.as_signed_integer().map(|i| i as f64))
        .or_else(|| x.as_unsigned_integer().map(|u| u as f64))
}

/// A boolean (an integer 0/1 is accepted too, as some senders use it).
pub fn dict_get_bool(v: &Value, key: &str) -> Option<bool> {
    let x = dict_get(v, key)?;
    x.as_boolean().or_else(|| match x.as_unsigned_integer() {
        Some(0) => Some(false),
        Some(1) => Some(true),
        _ => None,
    })
}

pub fn dict_get_str<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    dict_get(v, key)?.as_string()
}

pub fn dict_get_bytes<'a>(v: &'a Value, key: &str) -> Option<&'a [u8]> {
    dict_get(v, key)?.as_data()
}

pub fn dict_get_array<'a>(v: &'a Value, key: &str) -> Option<&'a [Value]> {
    dict_get(v, key)?.as_array().map(|a| a.as_slice())
}

pub fn dict_get_dict<'a>(v: &'a Value, key: &str) -> Option<&'a Dictionary> {
    dict_get(v, key)?.as_dictionary()
}

/// The strings of an array of strings (non-strings skipped).
pub fn dict_get_strings(v: &Value, key: &str) -> Vec<String> {
    dict_get_array(v, key)
        .map(|a| a.iter().filter_map(|x| x.as_string().map(str::to_string)).collect())
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------------------------
// SETUP requests

/// What a SETUP without `streams` sets up (rtsp.c:2489-2550).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimingProtocol {
    Ptp,
    Ntp,
    /// `timingProtocol` "None" (with `isRemoteControlOnly` for remote-control sessions).
    None,
    Other(String),
}

/// One entry of a SETUP request's `streams` array (rtsp.c:2755-2960).
#[derive(Debug, Clone, PartialEq)]
pub struct SetupStreamRequest {
    /// 96 realtime, 103 buffered, 130 remote control.
    pub stream_type: Option<u64>,
    /// Compression type `ct`.
    pub ct: Option<u64>,
    /// `audioFormat` bit.
    pub audio_format: Option<u64>,
    /// Samples (frames) per packet `spf`.
    pub spf: Option<u64>,
    /// Sample rate `sr`.
    pub sr: Option<u64>,
    /// The stream's session key `shk`, only if exactly 32 bytes (shairport-sync rtsp.c:2766).
    pub shk: Option<[u8; 32]>,
    /// The sender's realtime control port `controlPort`, if given.
    pub control_port: Option<u16>,
    /// `streamConnectionID`, if given.
    pub stream_connection_id: Option<u64>,
    /// `latencyMin` / `latencyMax` (frames), if given.
    pub latency_min: Option<u64>,
    pub latency_max: Option<u64>,
    /// `seed` (remote-control data channel salt, type 130).
    pub seed: Option<u64>,
    /// `clientID` (type 130).
    pub client_id: Option<String>,
}

/// The fields of an AirPlay 2 SETUP body that the receiver uses.
#[derive(Debug, Clone, PartialEq)]
pub struct SetupRequest {
    /// Present (possibly empty) when the body had a `streams` array: the second (stream) SETUP.
    pub streams: Option<Vec<SetupStreamRequest>>,
    pub timing_protocol: Option<TimingProtocol>,
    pub is_remote_control_only: bool,
    /// `groupUUID`: becomes the `gid` TXT value.
    pub group_uuid: Option<String>,
    /// `groupContainsGroupLeader`: becomes the `gcgl` TXT value.
    pub group_contains_group_leader: Option<bool>,
    /// `timingPeerInfo.Addresses` (the sender's own addresses).
    pub timing_peer_addresses: Vec<String>,
    /// True if `timingPeerInfo` was present (shairport-sync then answers with its own).
    pub has_timing_peer_info: bool,
    /// Sender's `name`, `deviceID`, `model`, `macAddress` (informational).
    pub name: Option<String>,
    pub device_id: Option<String>,
    pub model: Option<String>,
    pub mac_address: Option<String>,
    /// The phase-1 `ekey`/`eiv` (AirPlay 1-style FairPlay key), if present.
    pub ekey: Option<Vec<u8>>,
    pub eiv: Option<Vec<u8>>,
}

fn u16_of(v: &Value, k: &str) -> Option<u16> {
    dict_get_u64(v, k).and_then(|p| u16::try_from(p).ok())
}

impl SetupStreamRequest {
    pub fn from_plist(s: &Value) -> Self {
        SetupStreamRequest {
            stream_type: dict_get_u64(s, "type"),
            ct: dict_get_u64(s, "ct"),
            audio_format: dict_get_u64(s, "audioFormat"),
            spf: dict_get_u64(s, "spf"),
            sr: dict_get_u64(s, "sr"),
            shk: dict_get_bytes(s, "shk").and_then(|b| <[u8; 32]>::try_from(b).ok()),
            control_port: u16_of(s, "controlPort"),
            stream_connection_id: dict_get_u64_bits(s, "streamConnectionID"),
            latency_min: dict_get_u64(s, "latencyMin"),
            latency_max: dict_get_u64(s, "latencyMax"),
            seed: dict_get_u64_bits(s, "seed"),
            client_id: dict_get_str(s, "clientID").map(str::to_string),
        }
    }
}

impl SetupRequest {
    /// Reads a SETUP body. `None` if it is not a plist dictionary.
    pub fn parse(body: &[u8]) -> Option<Self> {
        let v = parse_plist(body)?;
        Self::from_plist(&v)
    }

    pub fn from_plist(v: &Value) -> Option<Self> {
        v.as_dictionary()?;
        let streams = dict_get_array(v, "streams")
            .map(|a| a.iter().take(16).map(SetupStreamRequest::from_plist).collect());
        let timing_protocol = dict_get_str(v, "timingProtocol").map(|t| match t {
            "PTP" => TimingProtocol::Ptp,
            "NTP" => TimingProtocol::Ntp,
            "None" => TimingProtocol::None,
            other => TimingProtocol::Other(other.to_string()),
        });
        let tpi = dict_get(v, "timingPeerInfo");
        let timing_peer_addresses = tpi.map(|t| dict_get_strings(t, "Addresses")).unwrap_or_default();
        Some(SetupRequest {
            streams,
            timing_protocol,
            is_remote_control_only: dict_get_bool(v, "isRemoteControlOnly").unwrap_or(false),
            group_uuid: dict_get_str(v, "groupUUID").map(str::to_string),
            group_contains_group_leader: dict_get_bool(v, "groupContainsGroupLeader"),
            timing_peer_addresses,
            has_timing_peer_info: tpi.is_some(),
            name: dict_get_str(v, "name").map(str::to_string),
            device_id: dict_get_str(v, "deviceID").map(str::to_string),
            model: dict_get_str(v, "model").map(str::to_string),
            mac_address: dict_get_str(v, "macAddress").map(str::to_string),
            ekey: dict_get_bytes(v, "ekey").map(<[u8]>::to_vec),
            eiv: dict_get_bytes(v, "eiv").map(<[u8]>::to_vec),
        })
    }
}

// ---------------------------------------------------------------------------------------------
// SETUP responses

/// shairport-sync's buffered-audio buffer size, advertised as `audioBufferSize` (rtsp.c:4236).
pub const DEFAULT_AUDIO_BUFFER_SIZE: u64 = 8 * 1024 * 1024;

/// One entry of a SETUP response's `streams` array.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupStreamResponse {
    /// 96, 103 or 130.
    pub stream_type: u64,
    /// Our data port (UDP for 96, TCP for 103 and 130).
    pub data_port: Option<u16>,
    /// Our realtime control port (UDP). shairport-sync always includes it for 96/103.
    pub control_port: Option<u16>,
    /// `audioBufferSize` (type 103 only).
    pub audio_buffer_size: Option<u64>,
    /// `streamID` (type 130 uses 1).
    pub stream_id: Option<u64>,
}

impl SetupStreamResponse {
    /// Realtime (type 96) stream: `type`, `dataPort`, `controlPort` (rtsp.c:2910-2911, 2980).
    pub fn realtime(data_port: u16, control_port: u16) -> Self {
        SetupStreamResponse {
            stream_type: 96,
            data_port: Some(data_port),
            control_port: Some(control_port),
            audio_buffer_size: None,
            stream_id: None,
        }
    }
    /// Buffered (type 103) stream: `type`, `dataPort`, `audioBufferSize`, `controlPort`
    /// (rtsp.c:2958-2961, 2980).
    pub fn buffered(data_port: u16, control_port: u16, audio_buffer_size: u64) -> Self {
        SetupStreamResponse {
            stream_type: 103,
            data_port: Some(data_port),
            control_port: Some(control_port),
            audio_buffer_size: Some(audio_buffer_size),
            stream_id: None,
        }
    }
    /// Remote control (type 130): `streamID` 1, `type`, `dataPort` if a data channel was opened
    /// (rtsp.c:3058-3063).
    pub fn remote_control(data_port: Option<u16>) -> Self {
        SetupStreamResponse {
            stream_type: 130,
            data_port,
            control_port: None,
            audio_buffer_size: None,
            stream_id: Some(1),
        }
    }

    fn to_value(&self) -> Value {
        let mut d = Dictionary::new();
        if let Some(id) = self.stream_id {
            d.insert("streamID".into(), Value::from(id));
        }
        d.insert("type".into(), Value::from(self.stream_type));
        if let Some(p) = self.data_port {
            d.insert("dataPort".into(), Value::from(u64::from(p)));
        }
        if let Some(s) = self.audio_buffer_size {
            d.insert("audioBufferSize".into(), Value::from(s));
        }
        if let Some(p) = self.control_port {
            d.insert("controlPort".into(), Value::from(u64::from(p)));
        }
        Value::Dictionary(d)
    }
}

/// Builds a SETUP response body.
///
/// Phase 1 (PTP, no `streams`): `eventPort`, `timingPort` 0, and `timingPeerInfo`
/// {`Addresses`: [ours...], `ID`: our address} if the request had one (rtsp.c:2611-2651).
/// Remote-control-only phase 1: `eventPort` only (rtsp.c:2692).
/// Phase 2: `streams` [..] (rtsp.c:2983, 3066).
#[derive(Debug, Clone, Default)]
pub struct SetupResponse {
    dict: Dictionary,
}

impl SetupResponse {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn event_port(mut self, port: u16) -> Self {
        self.dict.insert("eventPort".into(), Value::from(u64::from(port)));
        self
    }

    /// shairport-sync sends `timingPort` 0 ("dummy") for PTP.
    pub fn timing_port(mut self, port: u16) -> Self {
        self.dict.insert("timingPort".into(), Value::from(u64::from(port)));
        self
    }

    /// `timingPeerInfo`: `Addresses` (our first, the address the sender connected to, then the
    /// others) and `ID` (the first address).
    pub fn timing_peer_info(mut self, addresses: &[String]) -> Self {
        let mut t = Dictionary::new();
        t.insert(
            "Addresses".into(),
            Value::Array(addresses.iter().map(|a| Value::String(a.clone())).collect()),
        );
        t.insert("ID".into(), Value::String(addresses.first().cloned().unwrap_or_default()));
        self.dict.insert("timingPeerInfo".into(), Value::Dictionary(t));
        self
    }

    /// Appends a stream to `streams`.
    pub fn stream(mut self, s: SetupStreamResponse) -> Self {
        let v = s.to_value();
        match self.dict.get_mut("streams").and_then(Value::as_array_mut) {
            Some(a) => a.push(v),
            None => {
                self.dict.insert("streams".into(), Value::Array(vec![v]));
            }
        }
        self
    }

    /// Any other key.
    pub fn set(mut self, key: &str, v: Value) -> Self {
        self.dict.insert(key.into(), v);
        self
    }

    pub fn to_value(&self) -> Value {
        Value::Dictionary(self.dict.clone())
    }

    pub fn to_bplist(&self) -> Vec<u8> {
        to_bplist(&self.to_value())
    }
}

#[cfg(test)]
mod tests {
    /// A binary plist of DEPTH nested one-element arrays.
    fn deep_bplist(depth: usize) -> Vec<u8> {
        let n = depth + 1;
        let ref_size = if n < 256 { 1 } else if n < 65536 { 2 } else { 4 };
        let mut out = b"bplist00".to_vec();
        let mut offsets = Vec::with_capacity(n);
        for i in 0..n {
            offsets.push(out.len());
            if i < depth {
                out.push(0xA1);
                out.extend_from_slice(&((i + 1) as u64).to_be_bytes()[8 - ref_size..]);
            } else {
                out.push(0xA0);
            }
        }
        let table = out.len();
        let off_size = if table < 256 { 1 } else if table < 65536 { 2 } else { 4 };
        for o in &offsets {
            out.extend_from_slice(&(*o as u64).to_be_bytes()[8 - off_size..]);
        }
        let mut trailer = [0u8; 32];
        trailer[6] = off_size as u8;
        trailer[7] = ref_size as u8;
        trailer[8..16].copy_from_slice(&(n as u64).to_be_bytes());
        trailer[24..32].copy_from_slice(&(table as u64).to_be_bytes());
        out.extend_from_slice(&trailer);
        out
    }

    #[test]
    fn deep_nesting_is_refused_before_it_is_built() {
        // what the plist crate itself makes reads back
        let mut v = Value::Array(vec![]);
        for _ in 0..MAX_PLIST_DEPTH {
            v = Value::Array(vec![v]);
        }
        assert!(parse_plist(&to_bplist(&v)).is_some());
        // our own encoder agrees with it at a shallow depth
        assert!(parse_plist(&deep_bplist(3)).is_some());
        assert!(parse_plist(&deep_bplist(MAX_PLIST_DEPTH)).is_some());
        assert!(parse_plist(&deep_bplist(MAX_PLIST_DEPTH + 1)).is_none());
        // 100k levels: would overflow the stack when dropped; refused at once (in a small stack, to be sure)
        let b = deep_bplist(100_000);
        let t = std::thread::Builder::new().stack_size(256 * 1024).spawn(move || parse_plist(&b).is_none()).unwrap();
        assert!(t.join().unwrap());
        // a shared child referenced twice per level: exponential paths, bounded work
        let mut out = b"bplist00".to_vec();
        let n = 64usize;
        let mut offs = Vec::new();
        for i in 0..n {
            offs.push(out.len());
            if i + 1 < n {
                out.extend_from_slice(&[0xA2, (i + 1) as u8, (i + 1) as u8]);
            } else {
                out.push(0xA0);
            }
        }
        let table = out.len();
        for o in &offs {
            out.extend_from_slice(&(*o as u16).to_be_bytes());
        }
        let mut trailer = [0u8; 32];
        trailer[6] = 2;
        trailer[7] = 1;
        trailer[8..16].copy_from_slice(&(n as u64).to_be_bytes());
        trailer[24..32].copy_from_slice(&(table as u64).to_be_bytes());
        out.extend_from_slice(&trailer);
        assert!(parse_plist(&out).is_none());
        // XML
        let deep_xml = format!(
            "<?xml version=\"1.0\"?><plist version=\"1.0\">{}<array/>{}</plist>",
            "<array>".repeat(MAX_PLIST_DEPTH + 1),
            "</array>".repeat(MAX_PLIST_DEPTH + 1)
        );
        assert!(parse_plist(deep_xml.as_bytes()).is_none());
        let ok_xml = "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>a</key><array><integer>1</integer></array></dict></plist>";
        assert!(parse_plist(ok_xml.as_bytes()).is_some());
    }

    use super::*;

    /// A binary plist dictionary of KEYS (ASCII) to 8-byte integers written as Apple's senders write them: marker
    /// 0x13 with the value's 64 bits, whatever its sign.
    pub(crate) fn bplist_u64_dict(items: &[(&str, u64)]) -> Vec<u8> {
        let n = items.len();
        let mut out = b"bplist00".to_vec();
        let mut offsets = Vec::new();
        // object 0: the dictionary; 1..=n the keys; n+1..=2n the values
        offsets.push(out.len());
        out.push(0xD0 | n as u8);
        for i in 0..n {
            out.push((1 + i) as u8);
        }
        for i in 0..n {
            out.push((1 + n + i) as u8);
        }
        for (k, _) in items {
            offsets.push(out.len());
            if k.len() < 15 {
                out.push(0x50 | k.len() as u8);
            } else {
                out.extend_from_slice(&[0x5F, 0x10, k.len() as u8]);
            }
            out.extend_from_slice(k.as_bytes());
        }
        for (_, v) in items {
            offsets.push(out.len());
            out.push(0x13);
            out.extend_from_slice(&v.to_be_bytes());
        }
        let table = out.len();
        for o in &offsets {
            out.push(*o as u8);
        }
        let mut trailer = [0u8; 32];
        trailer[6] = 1;
        trailer[7] = 1;
        trailer[8..16].copy_from_slice(&(offsets.len() as u64).to_be_bytes());
        trailer[24..32].copy_from_slice(&(table as u64).to_be_bytes());
        out.extend_from_slice(&trailer);
        out
    }

    #[test]
    fn eight_byte_integers_above_2_63_read_bit_for_bit() {
        // the 190-byte SETRATEANCHORTIME airplay-esp32 logged: timeline c4168fb7ecf90008, values above 2^63 as
        // marker 0x13 (the plist crate itself would write them as 16-byte integers, marker 0x14)
        let b = bplist_u64_dict(&[
            ("networkTimeTimelineID", 0xC416_8FB7_ECF9_0008),
            ("networkTimeFrac", 0xC000_0000_0000_0000),
            ("networkTimeSecs", 1234),
            ("rate", 1),
        ]);
        assert!(b.windows(9).any(|w| w == [0x13, 0xC4, 0x16, 0x8F, 0xB7, 0xEC, 0xF9, 0x00, 0x08]));
        let v = parse_plist(&b).expect("parses");
        assert_eq!(dict_get_u64_bits(&v, "networkTimeTimelineID"), Some(0xC416_8FB7_ECF9_0008));
        assert_eq!(dict_get_u64_bits(&v, "networkTimeFrac"), Some(0xC000_0000_0000_0000));
        assert_eq!(dict_get_u64_bits(&v, "networkTimeSecs"), Some(1234));
        assert_eq!(dict_get_u64_bits(&v, "missing"), None);
        // what the value-checked getter makes of it (why the bit-for-bit one exists)
        assert_eq!(dict_get_u64(&v, "networkTimeFrac"), None);
        // the 16-byte form reads the same
        let mut d = Dictionary::new();
        d.insert("x".into(), Value::from(0xC000_0000_0000_0000u64));
        let v = parse_plist(&to_bplist(&Value::Dictionary(d))).unwrap();
        assert_eq!(dict_get_u64_bits(&v, "x"), Some(0xC000_0000_0000_0000));
    }

    /// A binary plist: one string of LEN bytes, and an array referring to it REFS times.
    fn shared_string_bplist(len: usize, refs: usize) -> Vec<u8> {
        let mut out = b"bplist00".to_vec();
        let s_at = out.len();
        out.push(0x5F);
        out.push(0x12);
        out.extend_from_slice(&(len as u32).to_be_bytes());
        out.extend(std::iter::repeat_n(b'x', len));
        let a_at = out.len();
        out.push(0xAF);
        out.push(0x12);
        out.extend_from_slice(&(refs as u32).to_be_bytes());
        out.extend(std::iter::repeat_n(0u8, refs)); // every element: object 0, the string
        let table = out.len();
        out.extend_from_slice(&(s_at as u32).to_be_bytes());
        out.extend_from_slice(&(a_at as u32).to_be_bytes());
        let mut trailer = [0u8; 32];
        trailer[6] = 4;
        trailer[7] = 1;
        trailer[8..16].copy_from_slice(&2u64.to_be_bytes());
        trailer[16..24].copy_from_slice(&1u64.to_be_bytes());
        trailer[24..32].copy_from_slice(&(table as u64).to_be_bytes());
        out.extend_from_slice(&trailer);
        out
    }

    #[test]
    fn a_shared_object_cannot_multiply_the_memory_a_plist_takes() {
        // fits: a few copies of a small string
        let ok = shared_string_bplist(100, 10);
        let v = parse_plist(&ok).expect("a small shared string parses");
        assert_eq!(v.as_array().map(Vec::len), Some(10));
        // 100 KB that would parse to 20 MB of strings (200 copies of 100 000 bytes): refused unparsed
        let bomb = shared_string_bplist(100_000, 200);
        assert!(bomb.len() < 101_000);
        assert!(parse_plist(&bomb).is_none());
        // ~1 MiB of one string 900 KB long referred to 99 000 times (under the visit cap): ~90 GB, refused
        let bomb = shared_string_bplist(900_000, 99_000);
        assert!(bomb.len() <= MAX_PLIST_BYTES);
        assert!(parse_plist(&bomb).is_none());
        // an array count whose integer marker is not an integer's: the plist crate reads it anyway, and so do we
        let mut sneaky = shared_string_bplist(100_000, 200);
        let at = sneaky.iter().position(|&b| b == 0xAF).unwrap();
        sneaky[at + 1] = 0x02;
        assert!(parse_plist(&sneaky).is_none());
        // UTF-16 strings count as up to 3 bytes a unit
        let narrow = shared_string_bplist(2_000, 800);
        assert!(parse_plist(&narrow).is_some(), "800 x 2000 bytes fit");
        let mut wide = narrow.clone();
        let at = wide.iter().position(|&b| b == 0x5F).unwrap();
        wide[at] = 0x6F;
        wide[at + 2..at + 6].copy_from_slice(&1000u32.to_be_bytes());
        assert!(parse_plist(&wide).is_none(), "800 x 3000 bytes do not");
    }

    fn bp(v: Value) -> Vec<u8> {
        to_bplist(&v)
    }

    #[test]
    fn getters() {
        let mut d = Dictionary::new();
        d.insert("u".into(), Value::from(7u64));
        d.insert("neg".into(), Value::from(-3i64));
        d.insert("big".into(), Value::from(u64::MAX));
        d.insert("r".into(), Value::Real(1.5));
        d.insert("s".into(), Value::String("PTP".into()));
        d.insert("b".into(), Value::Boolean(true));
        d.insert("bi".into(), Value::from(0u64));
        d.insert("d".into(), Value::Data(vec![1, 2]));
        d.insert("a".into(), Value::Array(vec![Value::String("x".into()), Value::from(1u64)]));
        let v = parse_plist(&bp(Value::Dictionary(d))).unwrap();
        assert_eq!(dict_get_u64(&v, "u"), Some(7));
        assert_eq!(dict_get_u64(&v, "neg"), None);
        assert_eq!(dict_get_i64(&v, "neg"), Some(-3));
        assert_eq!(dict_get_u64(&v, "big"), Some(u64::MAX));
        assert_eq!(dict_get_i64(&v, "big"), None);
        assert_eq!(dict_get_f64(&v, "r"), Some(1.5));
        assert_eq!(dict_get_f64(&v, "u"), Some(7.0));
        assert_eq!(dict_get_str(&v, "s"), Some("PTP"));
        assert_eq!(dict_get_str(&v, "u"), None);
        assert_eq!(dict_get_bool(&v, "b"), Some(true));
        assert_eq!(dict_get_bool(&v, "bi"), Some(false));
        assert_eq!(dict_get_bytes(&v, "d"), Some(&[1u8, 2][..]));
        assert_eq!(dict_get_array(&v, "a").map(|a| a.len()), Some(2));
        assert_eq!(dict_get_strings(&v, "a"), vec!["x".to_string()]);
        assert!(dict_get_dict(&v, "a").is_none());
        assert_eq!(dict_get_u64(&Value::from(1u64), "u"), None);
    }

    #[test]
    fn bad_plists() {
        assert!(parse_plist(b"").is_none());
        assert!(parse_plist(b"bplist00").is_none());
        assert!(parse_plist(b"bplist00\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff").is_none());
        assert!(SetupRequest::parse(b"not a plist").is_none());
        // A plist that is not a dictionary.
        assert!(SetupRequest::parse(&bp(Value::Array(vec![]))).is_none());
        // Truncations of a valid plist never panic.
        let mut d = Dictionary::new();
        d.insert("timingProtocol".into(), Value::String("PTP".into()));
        d.insert("streams".into(), Value::Array(vec![Value::Dictionary(Dictionary::new())]));
        let full = bp(Value::Dictionary(d));
        for i in 0..full.len() {
            let _ = SetupRequest::parse(&full[..i]);
        }
        // Bit flips never panic.
        for i in 0..full.len() {
            for bit in 0..8 {
                let mut m = full.clone();
                m[i] ^= 1 << bit;
                let _ = SetupRequest::parse(&m);
            }
        }
    }

    #[test]
    fn setup_phase1_request() {
        let mut tpi = Dictionary::new();
        tpi.insert(
            "Addresses".into(),
            Value::Array(vec![Value::String("192.168.1.5".into()), Value::String("fe80::1".into())]),
        );
        tpi.insert("ID".into(), Value::String("192.168.1.5".into()));
        let mut d = Dictionary::new();
        d.insert("timingProtocol".into(), Value::String("PTP".into()));
        d.insert("groupUUID".into(), Value::String("67EAD1FA-7EAF-4B6C-B2D0-0B3D2C9A5A6E".into()));
        d.insert("groupContainsGroupLeader".into(), Value::Boolean(false));
        d.insert("timingPeerInfo".into(), Value::Dictionary(tpi));
        d.insert("name".into(), Value::String("iPhone".into()));
        let s = SetupRequest::parse(&bp(Value::Dictionary(d))).unwrap();
        assert_eq!(s.streams, None);
        assert_eq!(s.timing_protocol, Some(TimingProtocol::Ptp));
        assert_eq!(s.group_uuid.as_deref(), Some("67EAD1FA-7EAF-4B6C-B2D0-0B3D2C9A5A6E"));
        assert_eq!(s.group_contains_group_leader, Some(false));
        assert!(s.has_timing_peer_info);
        assert_eq!(s.timing_peer_addresses, vec!["192.168.1.5", "fe80::1"]);
        assert_eq!(s.name.as_deref(), Some("iPhone"));
        assert!(!s.is_remote_control_only);
    }

    #[test]
    fn setup_phase2_request() {
        let mut st = Dictionary::new();
        st.insert("type".into(), Value::from(103u64));
        st.insert("ct".into(), Value::from(8u64));
        st.insert("audioFormat".into(), Value::from(0x400000u64));
        st.insert("spf".into(), Value::from(1024u64));
        st.insert("sr".into(), Value::from(44100u64));
        st.insert("shk".into(), Value::Data((0u8..32).collect()));
        st.insert("controlPort".into(), Value::from(70000u64)); // out of range: dropped
        let mut st2 = Dictionary::new();
        st2.insert("type".into(), Value::from(96u64));
        st2.insert("shk".into(), Value::Data(vec![1; 16])); // wrong length: dropped
        st2.insert("controlPort".into(), Value::from(6001u64));
        let mut d = Dictionary::new();
        d.insert("streams".into(), Value::Array(vec![Value::Dictionary(st), Value::Dictionary(st2)]));
        let s = SetupRequest::parse(&bp(Value::Dictionary(d))).unwrap();
        let streams = s.streams.unwrap();
        assert_eq!(streams.len(), 2);
        assert_eq!(streams[0].stream_type, Some(103));
        assert_eq!(streams[0].ct, Some(8));
        assert_eq!(streams[0].audio_format, Some(0x400000));
        assert_eq!(streams[0].spf, Some(1024));
        assert_eq!(streams[0].sr, Some(44100));
        let mut k = [0u8; 32];
        for (i, b) in k.iter_mut().enumerate() {
            *b = i as u8;
        }
        assert_eq!(streams[0].shk, Some(k));
        assert_eq!(streams[0].control_port, None);
        assert_eq!(streams[1].stream_type, Some(96));
        assert_eq!(streams[1].shk, None);
        assert_eq!(streams[1].control_port, Some(6001));
    }

    #[test]
    fn setup_responses() {
        let r = SetupResponse::new()
            .event_port(28941)
            .timing_port(0)
            .timing_peer_info(&["192.168.1.20".to_string()]);
        let v = parse_plist(&r.to_bplist()).unwrap();
        assert_eq!(dict_get_u64(&v, "eventPort"), Some(28941));
        assert_eq!(dict_get_u64(&v, "timingPort"), Some(0));
        let t = dict_get(&v, "timingPeerInfo").unwrap();
        assert_eq!(dict_get_strings(t, "Addresses"), vec!["192.168.1.20"]);
        assert_eq!(dict_get_str(t, "ID"), Some("192.168.1.20"));

        let r = SetupResponse::new()
            .stream(SetupStreamResponse::buffered(28942, 28943, DEFAULT_AUDIO_BUFFER_SIZE))
            .stream(SetupStreamResponse::realtime(28944, 28945))
            .stream(SetupStreamResponse::remote_control(None));
        let v = parse_plist(&r.to_bplist()).unwrap();
        let a = dict_get_array(&v, "streams").unwrap();
        assert_eq!(a.len(), 3);
        assert_eq!(dict_get_u64(&a[0], "type"), Some(103));
        assert_eq!(dict_get_u64(&a[0], "dataPort"), Some(28942));
        assert_eq!(dict_get_u64(&a[0], "controlPort"), Some(28943));
        assert_eq!(dict_get_u64(&a[0], "audioBufferSize"), Some(8388608));
        assert_eq!(dict_get_u64(&a[1], "type"), Some(96));
        assert_eq!(dict_get_u64(&a[1], "audioBufferSize"), None);
        assert_eq!(dict_get_u64(&a[2], "type"), Some(130));
        assert_eq!(dict_get_u64(&a[2], "streamID"), Some(1));
        assert_eq!(dict_get_u64(&a[2], "dataPort"), None);
    }
}
