//! hassmic's plugin protocol on the wire, written from sdk/PROTOCOL.md alone: the framing ("Framing"), the messages
//! this plugin reads and writes ("Messages"), the scopes it speaks ("Versions").  Pure: no descriptor, no system call,
//! so it builds and its tests (every message held to sdk/vectors/*.vec, byte for byte) run on any host, the Mac
//! included.  The loop over the control socket is `client` (Linux only).
//!
//! The template's client (0BSD), extended with net.listen, net.announce, net.ptp, net.udp, NET and audio.volume.
//! Every reader takes a packet's body (after the 8-byte header) and refuses anything that is not exactly its layout
//! (a field cut short, a byte after the last field, a string over its bound or with a NUL, a list over its bound, an
//! enum value no version-1 scope has): None.  Every writer refuses a value that breaks its field's rule: None.
use std::fmt;

pub const MAX_PACKET: usize = 32768;
/// the client's version, for hassmic's log (HELLO's `sdk`)
pub const CLIENT_VERSION: u32 = 13; // (13: net.listen, net.announce, net.ptp, net.udp, audio.volume, NET; 12: the template's)

/// the scopes this client implements, each at the version it speaks (PROTOCOL.md "Versions"): what HELLO offers.  A
/// manifest here may require these, at these versions or lower, and nothing else
pub const SCOPES: [(&str, u16); 14] = [
    ("core", 1), ("storage", 1), ("log.read", 1), ("log.read.full", 1), ("net.server", 1), ("net.lan", 1),
    ("net.internet", 1), ("net.udp", 1), ("audio.music", 1), ("audio.volume", 1), ("button", 1),
    ("net.listen", 1), ("net.announce", 1), ("net.ptp", 1),
];

/// the scopes a type this client reads is part of (any one of them spoken will do); none: a type it does not read
pub fn scopes_of(kind: u16) -> &'static [&'static str] {
    match kind {
        CONFIG | PING | STOP | TIME | OK | ERR | WELCOME | REFUSED => &["core"],
        STORE_VALUE => &["storage"],
        LOG => &["log.read", "log.read.full"],
        MUSIC_POS | MUSIC_CMD => &["audio.music"],
        BUTTON => &["button"],
        VOLUME => &["audio.volume"],
        NET => &["net.server", "net.lan", "net.internet", "net.udp", "net.discover", "net.listen"],
        UDP_OPENED => &["net.udp", "net.discover"],
        LISTENING | ACCEPTED => &["net.listen"],
        PTP_OPENED => &["net.ptp"],
        _ => &[],
    }
}

/// the scopes a type this client writes is part of (any one of them spoken will do); none: a type it does not write
pub fn scopes_out(kind: u16) -> &'static [&'static str] {
    match kind {
        HELLO | READY | PONG | OK | ERR => &["core"],
        STORE_GET | STORE_PUT => &["storage"],
        LOG_FOLLOW => &["log.read", "log.read.full"],
        CONNECT => &["net.server", "net.lan", "net.internet"],
        MUSIC_OPEN | MUSIC_STATE | MUSIC_CLOSE => &["audio.music"],
        VOLUME_SET => &["audio.volume"],
        UDP_OPEN => &["net.udp", "net.discover"],
        UDP_PEER | SENDTO => &["net.udp"],
        LISTEN => &["net.listen"],
        ANNOUNCE | WITHDRAW => &["net.announce"],
        PTP_OPEN | PTP_SEND => &["net.ptp"],
        _ => &[],
    }
}

// message types (PROTOCOL.md "Messages")
pub const HELLO: u16 = 1;
pub const WELCOME: u16 = 2;
pub const REFUSED: u16 = 3;
pub const CONFIG: u16 = 4;
pub const READY: u16 = 5;
pub const PING: u16 = 6;
pub const PONG: u16 = 7;
pub const STOP: u16 = 8;
pub const TIME: u16 = 9;
pub const OK: u16 = 10;
pub const ERR: u16 = 11;
pub const STORE_GET: u16 = 40;
pub const STORE_VALUE: u16 = 41;
pub const STORE_PUT: u16 = 42;
pub const LOG_FOLLOW: u16 = 50;
pub const LOG: u16 = 51;
pub const CONNECT: u16 = 60;
pub const UDP_OPEN: u16 = 61;
pub const UDP_OPENED: u16 = 62;
pub const UDP_PEER: u16 = 63;
pub const SENDTO: u16 = 64;
pub const NET: u16 = 67;
pub const MUSIC_OPEN: u16 = 70;
pub const MUSIC_STATE: u16 = 71;
pub const MUSIC_CLOSE: u16 = 72;
pub const MUSIC_POS: u16 = 73;
pub const MUSIC_CMD: u16 = 74;
pub const VOLUME_SET: u16 = 75;
pub const VOLUME: u16 = 76;
pub const BUTTON: u16 = 120;
pub const LISTEN: u16 = 130;
pub const LISTENING: u16 = 131;
pub const ACCEPTED: u16 = 132;
pub const ANNOUNCE: u16 = 140;
pub const WITHDRAW: u16 = 141;
pub const PTP_OPEN: u16 = 150;
pub const PTP_OPENED: u16 = 151;
pub const PTP_SEND: u16 = 152;

// a player's state (MUSIC_STATE), what it is told to do (MUSIC_CMD) and why
pub const MUSIC_PLAYING: u8 = 1;
pub const MUSIC_PAUSED: u8 = 2;
pub const MUSIC_STOPPED: u8 = 3;
pub const MCMD_PAUSE: u8 = 1;
pub const MCMD_RESUME: u8 = 2;
pub const MCMD_STOP: u8 = 3;
pub const MCMD_NEXT: u8 = 4;
pub const MCMD_PREVIOUS: u8 = 5;
// button: which button (BUTTON's key) and how
pub const BUTTON_ACTION: u8 = 1;
pub const BUTTON_VOLUME_UP: u8 = 2;
pub const BUTTON_VOLUME_DOWN: u8 = 3;
pub const BUTTON_PRESS: u8 = 1;
pub const BUTTON_HOLD: u8 = 2;

pub const ERR_UNKNOWN: u16 = 1;
pub const ERR_DENIED: u16 = 2;
pub const ERR_BAD: u16 = 3;
pub const ERR_BUSY: u16 = 4;
pub const ERR_LIMIT: u16 = 5;
pub const ERR_NOT_FOUND: u16 = 6;
pub const ERR_FAILED: u16 = 7;
pub const ERR_UNSET: u16 = 8;
/// the client's own, never hassmic's (65535, which messages.def keeps out of ERR_*): the request was not sent, as its
/// message is of a scope not spoken with hassmic (WELCOME's scopes: its manifest's requires).  Never for a value: a
/// writer refuses one of no version (ERR_BAD)
pub const ERR_NOT_SPOKEN: u16 = 0xffff;

pub const CAP_STORAGE: u8 = 0;
pub const CAP_LOG_READ_FULL: u8 = 4;
pub const CAP_NET_SERVER: u8 = 5;
pub const CAP_NET_LAN: u8 = 6;
pub const CAP_NET_INTERNET: u8 = 7;
pub const CAP_NET_UDP: u8 = 8;
pub const CAP_NET_DISCOVER: u8 = 9;
pub const CAP_AUDIO_MUSIC: u8 = 10;
pub const CAP_AUDIO_VOLUME: u8 = 11;
pub const CAP_BUTTON: u8 = 18;
pub const CAP_NET_LISTEN: u8 = 19;
pub const CAP_NET_ANNOUNCE: u8 = 20;
pub const CAP_NET_PTP: u8 = 21;

/// net.announce: the bytes of a TXT record at most, each item with a byte for its length
pub const ANNOUNCE_TXT_MAX: usize = 1300;
/// net.announce: TXT items at most (ANNOUNCE's list)
pub const ANNOUNCE_TXT_ITEMS: usize = 32;
/// net.announce: an instance name's bytes at most
pub const ANNOUNCE_NAME_MAX: usize = 63;
/// net.announce: a TXT item's bytes at most
pub const ANNOUNCE_ITEM_MAX: usize = 255;
pub const PTP_EVENT_PORT: u16 = 319;
pub const PTP_GENERAL_PORT: u16 = 320;
/// SENDTO's and PTP_SEND's data at most
pub const DATAGRAM_MAX: usize = 1472;

// an enum's values as this client speaks them, every scope at version 1 (PROTOCOL.md "Values, constants and keys"):
// a field that holds one of these enums holds one of these values, else the packet is malformed (a reader's None),
// and a writer refuses another (None, never sent)
pub fn err_ok(v: u16) -> bool { (ERR_UNKNOWN..=ERR_UNSET).contains(&v) }
pub fn music_ok(v: u8) -> bool { (MUSIC_PLAYING..=MUSIC_STOPPED).contains(&v) }
pub fn mcmd_ok(v: u8) -> bool { (MCMD_PAUSE..=MCMD_PREVIOUS).contains(&v) }
pub fn mwhy_ok(v: u8) -> bool { (1..=4).contains(&v) } // BUTTON, STOP_WORD, OTHER_SOURCE, HOME_ASSISTANT
pub fn button_key_ok(v: u8) -> bool { (BUTTON_ACTION..=BUTTON_VOLUME_DOWN).contains(&v) }
pub fn button_how_ok(v: u8) -> bool { (BUTTON_PRESS..=BUTTON_HOLD).contains(&v) }
/// a capability's number (CONNECT's and UDP_OPEN's kind): one of the protocol's, storage (0) to net.ptp (21)
pub fn cap_ok(v: u8) -> bool { v <= CAP_NET_PTP }

/// MUSIC_STATE as it goes to hassmic, which speaks INFO's version of audio.music: a value of a later version than
/// that as its fallback (LATER: MUSIC_LATER); None: a value no version has (refused)
pub fn music_state_packet(info: &Info, later: &[(u16, u16, u16)], state: u8, title: &str, artist: &str) -> Option<Vec<u8>> {
    let v = fit(u16::from(state), info.scope("audio.music"), later);
    let v = u8::try_from(v).ok()?;
    write_music_state(0, v, title, artist)
}

// The value a peer that speaks an earlier version gets in place of one a later version of its scope brought
// (PROTOCOL.md "Values, constants and keys"; the vectors' `fit` lines hold it).  Per enum this client writes, every
// value of a later version as (value, the version that brought it, its fallback): none yet, every scope is at 1.
pub const ERR_LATER: &[(u16, u16, u16)] = &[];
pub const MUSIC_LATER: &[(u16, u16, u16)] = &[];
/// V as a peer speaking version SPOKEN of its enum's scope gets it: V where that version has it, else its fallback,
/// and that one's, down to a value it has (LATER: the enum's table above).  Bounded: a table with a cycle ends
pub fn fit(v: u16, spoken: u16, later: &[(u16, u16, u16)]) -> u16 {
    let mut v = v;
    for _ in 0..=later.len() {
        match later.iter().find(|x| x.0 == v) {
            Some(&(_, since, fallback)) if spoken < since => v = fallback,
            _ => break,
        }
    }
    v
}

// ---- the wire: little-endian, a string or bytes a u16 length and that many bytes

/// a message being written: the header, then fields
pub struct W(pub Vec<u8>);
impl W {
    pub fn new(kind: u16, id: u32) -> W {
        let mut w = W(Vec::with_capacity(64));
        w.u16(kind).u16(0).u32(id);
        w
    }
    pub fn u8(&mut self, v: u8) -> &mut W { self.0.push(v); self }
    pub fn u16(&mut self, v: u16) -> &mut W { self.0.extend_from_slice(&v.to_le_bytes()); self }
    pub fn u32(&mut self, v: u32) -> &mut W { self.0.extend_from_slice(&v.to_le_bytes()); self }
    pub fn u64(&mut self, v: u64) -> &mut W { self.0.extend_from_slice(&v.to_le_bytes()); self }
    /// a bytes field (at most MAX bytes): a length and the bytes; None when it does not fit, and the message is not
    /// to be sent then (a cut message is never sent)
    pub fn bytes(&mut self, b: &[u8], max: usize) -> Option<&mut W> {
        if b.len() > max { return None; }
        let n = u16::try_from(b.len()).ok()?;
        self.u16(n);
        self.0.extend_from_slice(b);
        Some(self)
    }
    /// a str field: no NUL, at most MAX bytes
    pub fn str(&mut self, s: &str, max: usize) -> Option<&mut W> {
        if s.as_bytes().contains(&0) { return None; }
        self.bytes(s.as_bytes(), max)
    }
    /// the packet
    pub fn take(&mut self) -> Vec<u8> { std::mem::take(&mut self.0) }
}

/// a message being read: None at the first field that is not there or breaks its rule
pub struct R<'a> { b: &'a [u8], p: usize }
impl<'a> R<'a> {
    pub fn new(b: &'a [u8]) -> R<'a> { R { b, p: 0 } }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.p.checked_add(n)?;
        let s = self.b.get(self.p..end)?;
        self.p = end;
        Some(s)
    }
    fn arr<const N: usize>(&mut self) -> Option<[u8; N]> { self.take(N)?.try_into().ok() }
    pub fn u8(&mut self) -> Option<u8> { self.take(1)?.first().copied() }
    pub fn u16(&mut self) -> Option<u16> { Some(u16::from_le_bytes(self.arr()?)) }
    pub fn u32(&mut self) -> Option<u32> { Some(u32::from_le_bytes(self.arr()?)) }
    pub fn u64(&mut self) -> Option<u64> { Some(u64::from_le_bytes(self.arr()?)) }
    pub fn bytes(&mut self, max: usize) -> Option<&'a [u8]> {
        let n = usize::from(self.u16()?);
        if n > max { return None; }
        self.take(n)
    }
    pub fn str(&mut self, max: usize) -> Option<String> {
        let b = self.bytes(max)?;
        if b.contains(&0) { return None; }
        Some(String::from_utf8_lossy(b).into_owned())
    }
    /// the end of the packet: nothing after the last field (a packet is exactly its layout at the version spoken)
    pub fn end(&self) -> Option<()> { if self.p == self.b.len() { Some(()) } else { None } }
}

/// the header: type, id, the fields
pub fn head(p: &[u8]) -> Option<(u16, u32, &[u8])> {
    let mut r = R::new(p);
    let (kind, _flags, id) = (r.u16()?, r.u16()?, r.u32()?);
    Some((kind, id, p.get(8..)?))
}

#[derive(Debug, PartialEq)]
pub struct Welcome { pub clock_set: u32, pub model: String, pub node: String, pub name: String, pub zone: String, pub scopes: Vec<(String, u16)> }
/// the greeting's lists of scopes at their bound, for good: every scope there will ever be (PROTOCOL.md "Versions")
pub const SCOPES_MAX: usize = 255;

/// WELCOME: where it runs, and the scopes spoken from here on (its list's elements after the last field)
pub fn read_welcome(b: &[u8]) -> Option<Welcome> {
    let mut r = R::new(b);
    let (clock_set, model, node, name, zone) = (r.u32()?, r.str(48)?, r.str(64)?, r.str(64)?, r.str(64)?);
    let n = usize::from(r.u16()?);
    if n > SCOPES_MAX { return None; }
    let scopes = (0..n).map(|_| Some((r.str(24)?, r.u16()?))).collect::<Option<Vec<_>>>()?;
    r.end()?;
    Some(Welcome { clock_set, model, node, name, zone, scopes })
}

/// CONFIG: the settings, (name, value)
pub fn read_config(b: &[u8]) -> Option<Vec<(String, String)>> {
    let mut r = R::new(b);
    let n = usize::from(r.u16()?);
    if n > 32 { return None; }
    let s = (0..n).map(|_| Some((r.str(32)?, r.str(512)?))).collect::<Option<Vec<_>>>()?;
    r.end()?;
    Some(s)
}

/// LOG: cursor, gap, lines
pub fn read_log(b: &[u8]) -> Option<(String, u8, Vec<String>)> {
    let mut r = R::new(b);
    let cursor = r.str(40)?;
    let gap = r.u8()?;
    let n = usize::from(r.u16()?);
    if n > 64 { return None; }
    let lines = (0..n).map(|_| r.str(1024)).collect::<Option<Vec<_>>>()?;
    r.end()?;
    Some((cursor, gap, lines))
}

// the messages this client sends, each from all its fields (None: a field that breaks its rule, never sent)
/// HELLO: the client's version, and every scope it speaks at the version it has (each once; SCOPES_MAX at most)
pub fn write_hello(id: u32, sdk: u32, scopes: &[(&str, u16)]) -> Option<Vec<u8>> {
    if scopes.len() > SCOPES_MAX { return None; }
    let mut w = W::new(HELLO, id);
    w.u32(sdk).u16(u16::try_from(scopes.len()).ok()?);
    for (name, v) in scopes { w.str(name, 24)?.u16(*v); }
    Some(w.0)
}
pub fn write_connect(id: u32, kind: u8, entry: u8, host: &str, port: u16) -> Option<Vec<u8>> {
    if !cap_ok(kind) { return None; }
    let mut w = W::new(CONNECT, id);
    w.u8(kind).u8(entry).str(host, 253)?.u16(port);
    Some(w.0)
}
pub fn write_store_get(id: u32, key: &str) -> Option<Vec<u8>> { Some(W::new(STORE_GET, id).str(key, 48)?.take()) }
pub fn write_store_put(id: u32, key: &str, value: &[u8]) -> Option<Vec<u8>> { Some(W::new(STORE_PUT, id).str(key, 48)?.bytes(value, 16384)?.take()) }
pub fn write_log_follow(id: u32, from: &str) -> Option<Vec<u8>> { Some(W::new(LOG_FOLLOW, id).str(from, 40)?.take()) }
pub fn write_err(id: u32, code: u16) -> Option<Vec<u8>> { if err_ok(code) { Some(W::new(ERR, id).u16(code).take()) } else { None } }
/// READY, PONG, OK (a LOG handled), MUSIC_CLOSE: no fields
pub fn write_empty(kind: u16, id: u32) -> Vec<u8> { W::new(kind, id).0 }

/// TIME: clock_set, zone
pub fn read_time(b: &[u8]) -> Option<(u32, String)> { let mut r = R::new(b); let t = (r.u32()?, r.str(64)?); r.end()?; Some(t) }
/// ERR: its code
pub fn read_err(b: &[u8]) -> Option<u16> { let mut r = R::new(b); let c = r.u16()?; r.end()?; if err_ok(c) { Some(c) } else { None } }
/// STORE_VALUE: the value
pub fn read_store_value(b: &[u8]) -> Option<Vec<u8>> { let mut r = R::new(b); let v = r.bytes(16384)?.to_vec(); r.end()?; Some(v) }
// music: a stream asked for, the player's state, the stream's end; where it is, what to do
pub fn write_music_open(id: u32, rate: u32, channels: u8) -> Vec<u8> { W::new(MUSIC_OPEN, id).u32(rate).u8(channels).take() }
pub fn write_music_state(id: u32, state: u8, title: &str, artist: &str) -> Option<Vec<u8>> {
    if !music_ok(state) { return None; }
    Some(W::new(MUSIC_STATE, id).u8(state).str(title, 128)?.str(artist, 128)?.take())
}
/// MUSIC_POS: frames, at (µs, CLOCK_MONOTONIC), queued (µs)
pub fn read_music_pos(b: &[u8]) -> Option<(u64, u64, u32)> { let mut r = R::new(b); let p = (r.u64()?, r.u64()?, r.u32()?); r.end()?; Some(p) }
/// MUSIC_CMD: cmd, why
pub fn read_music_cmd(b: &[u8]) -> Option<(u8, u8)> { let mut r = R::new(b); let c = (r.u8()?, r.u8()?); r.end()?; if mcmd_ok(c.0) && mwhy_ok(c.1) { Some(c) } else { None } }
/// BUTTON: key, how
pub fn read_button(b: &[u8]) -> Option<(u8, u8)> { let mut r = R::new(b); let k = (r.u8()?, r.u8()?); r.end()?; if button_key_ok(k.0) && button_how_ok(k.1) { Some(k) } else { None } }
/// a packet of no fields (OK, PING, STOP): nothing in its body
pub fn read_empty(b: &[u8]) -> Option<()> { R::new(b).end() }

// ---- audio.volume
/// VOLUME_SET: percent (0..100; the wire takes any u8)
pub fn write_volume_set(id: u32, percent: u8) -> Vec<u8> { W::new(VOLUME_SET, id).u8(percent).take() }
/// VOLUME: percent
pub fn read_volume(b: &[u8]) -> Option<u8> { let mut r = R::new(b); let v = r.u8()?; r.end()?; Some(v) }

// ---- NET
/// NET: address (a.b.c.d as a << 24 | ...), mask, up
pub fn read_net(b: &[u8]) -> Option<(u32, u32, u8)> { let mut r = R::new(b); let n = (r.u32()?, r.u32()?, r.u8()?); r.end()?; Some(n) }

// ---- net.udp
/// UDP_OPEN: kind (CAP_NET_UDP or CAP_NET_DISCOVER; any CAP_* on the wire), entry
pub fn write_udp_open(id: u32, kind: u8, entry: u8) -> Option<Vec<u8>> {
    if !cap_ok(kind) { return None; }
    Some(W::new(UDP_OPEN, id).u8(kind).u8(entry).take())
}
/// UDP_OPENED: handle, port
pub fn read_udp_opened(b: &[u8]) -> Option<(u8, u16)> { let mut r = R::new(b); let o = (r.u8()?, r.u16()?); r.end()?; Some(o) }
/// UDP_PEER: handle, address, port
pub fn write_udp_peer(id: u32, handle: u8, address: u32, port: u16) -> Vec<u8> { W::new(UDP_PEER, id).u8(handle).u32(address).u16(port).take() }
/// SENDTO: handle, address, port, data (DATAGRAM_MAX at most)
pub fn write_sendto(id: u32, handle: u8, address: u32, port: u16, data: &[u8]) -> Option<Vec<u8>> {
    Some(W::new(SENDTO, id).u8(handle).u32(address).u16(port).bytes(data, DATAGRAM_MAX)?.take())
}

// ---- net.listen
/// LISTEN: entry
pub fn write_listen(id: u32, entry: u8) -> Vec<u8> { W::new(LISTEN, id).u8(entry).take() }
/// LISTENING: entry, port
pub fn read_listening(b: &[u8]) -> Option<(u8, u16)> { let mut r = R::new(b); let l = (r.u8()?, r.u16()?); r.end()?; Some(l) }
/// ACCEPTED: entry, address, port
pub fn read_accepted(b: &[u8]) -> Option<(u8, u32, u16)> { let mut r = R::new(b); let a = (r.u8()?, r.u32()?, r.u16()?); r.end()?; Some(a) }

// ---- net.announce
/// ANNOUNCE: entry, name (63 bytes at most), txt (32 items of 255 bytes at most; the list's elements after the name,
/// its last field).  The writer holds the fields to their bounds; what hassmic asks of their content (a name of 1
/// byte or more, no control characters, ANNOUNCE_TXT_MAX for all) is `announce_ok`'s
pub fn write_announce<S: AsRef<str>>(id: u32, entry: u8, name: &str, txt: &[S]) -> Option<Vec<u8>> {
    if txt.len() > ANNOUNCE_TXT_ITEMS { return None; }
    let mut w = W::new(ANNOUNCE, id);
    w.u8(entry).str(name, ANNOUNCE_NAME_MAX)?.u16(u16::try_from(txt.len()).ok()?);
    for t in txt { w.str(t.as_ref(), ANNOUNCE_ITEM_MAX)?; }
    Some(w.0)
}
/// what hassmic takes in an ANNOUNCE (PROTOCOL.md ANNOUNCE): a name of 1 to 63 bytes without control characters,
/// each TXT item 1 to 255 bytes, its key (before '=') 1 to 32 printable ASCII characters, the value without control
/// characters, ANNOUNCE_TXT_MAX bytes for all (each with a byte for its length)
pub fn announce_ok<S: AsRef<str>>(name: &str, txt: &[S]) -> bool {
    let no_ctl = |s: &str| !s.chars().any(char::is_control);
    if name.is_empty() || name.len() > ANNOUNCE_NAME_MAX || !no_ctl(name) || txt.len() > ANNOUNCE_TXT_ITEMS { return false; }
    let mut total = 0usize;
    for t in txt {
        let t = t.as_ref();
        if t.is_empty() || t.len() > ANNOUNCE_ITEM_MAX || !no_ctl(t) { return false; }
        let key = t.split('=').next().unwrap_or("");
        if key.is_empty() || key.len() > 32 || !key.bytes().all(|b| (0x20..0x7f).contains(&b)) { return false; }
        total = total.saturating_add(t.len().saturating_add(1));
    }
    total <= ANNOUNCE_TXT_MAX
}
/// WITHDRAW: entry
pub fn write_withdraw(id: u32, entry: u8) -> Vec<u8> { W::new(WITHDRAW, id).u8(entry).take() }

// ---- net.ptp
/// PTP_OPEN: port (319 or 320; any u16 on the wire)
pub fn write_ptp_open(id: u32, port: u16) -> Vec<u8> { W::new(PTP_OPEN, id).u16(port).take() }
/// PTP_OPENED: port
pub fn read_ptp_opened(b: &[u8]) -> Option<u16> { let mut r = R::new(b); let p = r.u16()?; r.end()?; Some(p) }
/// PTP_SEND: from (the socket's port), address, port, data (DATAGRAM_MAX at most)
pub fn write_ptp_send(id: u32, from: u16, address: u32, port: u16, data: &[u8]) -> Option<Vec<u8>> {
    Some(W::new(PTP_SEND, id).u16(from).u32(address).u16(port).bytes(data, DATAGRAM_MAX)?.take())
}

// ---- what WELCOME says

/// what WELCOME says: where it runs, and the scopes spoken
pub struct Info { pub clock_set: bool, pub model: String, pub node: String, pub name: String, pub zone: String,
                  /// the scopes spoken with hassmic and their versions (WELCOME's: the manifest's requires)
                  pub scopes: Vec<(String, u16)> }
impl Info {
    pub fn empty() -> Info { Info { clock_set: false, model: String::new(), node: String::new(), name: String::new(), zone: String::new(), scopes: Vec::new() } }
    /// the version of scope NAME spoken with hassmic, 0 none
    pub fn scope(&self, name: &str) -> u16 { self.scopes.iter().find(|(n, _)| n == name).map_or(0, |s| s.1) }
    /// whether a type this client reads is of a scope spoken
    pub fn speaks(&self, kind: u16) -> bool { scopes_of(kind).iter().any(|s| self.scope(s) >= 1) }
    /// whether a type this client writes is of a scope spoken (else the request is refused here, ERR_NOT_SPOKEN)
    pub fn sends(&self, kind: u16) -> bool { scopes_out(kind).iter().any(|s| self.scope(s) >= 1) }
    /// whether the owner accepted capability CAP (its manifest's name, "net.server"): its scope is spoken
    pub fn granted(&self, cap: &str) -> bool { cap != "core" && self.scope(cap) >= 1 }
}
impl fmt::Debug for Info {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Info").field("model", &self.model).field("name", &self.name).field("scopes", &self.scopes).finish()
    }
}

/// WELCOME's scopes, as this client takes them: each one it has (SCOPES), at its version or lower, each once, core
/// among them.  None: a WELCOME no hassmic that read this client's HELLO sends
pub fn welcome_scopes(w: &Welcome) -> Option<Vec<(String, u16)>> {
    let mut seen: Vec<(String, u16)> = Vec::new();
    for (name, v) in &w.scopes {
        let have = SCOPES.iter().find(|(n, _)| n == name)?.1;
        if *v == 0 || *v > have || seen.iter().any(|(n, _)| n == name) { return None; }
        seen.push((name.clone(), *v));
    }
    if !seen.iter().any(|(n, _)| n == "core") { return None; }
    Some(seen)
}

#[cfg(test)]
mod tests {
    //! The wire format against hassmic's test vectors (sdk/vectors/*.vec, PROTOCOL.md "Test vectors"): every message
    //! this client writes made from each case's fields (the sample, `empty`, `long`, `full`) and held to its packet,
    //! every message it reads read from each case's packet and held to the fields; every `refuse` packet of a message
    //! it reads refused, and for one it writes, a value over the field's bound or with a NUL refused by its writer;
    //! and a few cases written down by hand.
    use super::*;
    use std::collections::HashMap;

    struct Vector { name: String, case: String, number: u16, id: u32, version: Option<(String, u16)>, fields: Vec<(String, String, String)>, packet: Vec<u8> }
    struct Refusal { name: String, number: u16, what: String, packet: Vec<u8> }

    fn unhex(h: &str) -> Vec<u8> {
        if h == "-" { return Vec::new(); }
        (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap()).collect()
    }

    const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../sdk/vectors");
    /// DIR, read at run time (its path is compiled in); None, with a note, when it is not there: a test binary copied
    /// to another machine (a Raspberry Pi) has no source tree, and the tests of the vectors skip. Any other error fails.
    fn vectors_dir() -> Option<&'static str> {
        match std::fs::metadata(DIR) {
            Ok(_) => Some(DIR),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                eprintln!("skipped: the vectors {DIR} are not here (a test binary away from its source tree)");
                None
            }
            Err(e) => panic!("{DIR}: {e}"),
        }
    }
    fn vectors() -> Option<(Vec<Vector>, Vec<Refusal>)> { Some(vectors_in(vectors_dir()?, true)) }
    /// the vectors of DIR (WHOLE: hassmic's, every message's with its edges and refusals)
    fn vectors_in(dir: &str, whole: bool) -> (Vec<Vector>, Vec<Refusal>) {
        let (mut out, mut refused, mut files) = (Vec::new(), Vec::new(), 0);
        for e in std::fs::read_dir(dir).expect("sdk/vectors/ (tools/sync.sh takes it from hassmic's tree)") {
            let p = e.unwrap().path();
            if p.extension().and_then(|x| x.to_str()) != Some("vec") { continue; }
            files += 1;
            let (mut name, mut number) = (String::new(), 0u16);
            let mut v: Option<Vector> = None;
            for line in std::fs::read_to_string(&p).unwrap().lines() {
                let line = line.split('#').next().unwrap().trim();
                let w: Vec<&str> = line.split_whitespace().collect();
                match w.as_slice() {
                    [] => {}
                    ["message", n, k] => {
                        name = n.to_string(); number = k.parse().unwrap();
                        v = Some(Vector { name: name.clone(), case: "sample".into(), number, id: 0, version: None, fields: Vec::new(), packet: Vec::new() });
                    }
                    ["case", c] => {
                        out.extend(v.take());
                        v = Some(Vector { name: name.clone(), case: c.to_string(), number, id: 0, version: None, fields: Vec::new(), packet: Vec::new() });
                    }
                    ["refuse", what, h] => { out.extend(v.take()); refused.push(Refusal { name: name.clone(), number, what: what.to_string(), packet: unhex(h) }); }
                    ["fit", _, _, _] | ["unsent", _, _] => { out.extend(v.take()); }
                    ["id", i] => v.as_mut().unwrap().id = i.parse().unwrap(),
                    ["version", sc, n] => v.as_mut().unwrap().version = Some((sc.to_string(), n.parse().unwrap())),
                    ["packet", h] => v.as_mut().unwrap().packet = unhex(h),
                    [path, ty, val] => v.as_mut().unwrap().fields.push((path.to_string(), ty.to_string(), val.to_string())),
                    _ => panic!("{}: a line this test does not read: {line}", p.display()),
                }
            }
            out.extend(v.take());
        }
        assert!(!whole || files >= 30, "every message has its vector");
        assert!(!whole || (out.iter().any(|v| v.case == "full") && !refused.is_empty()), "the vectors have their edges and refusals");
        // (every version this client has is 1: a case of another version is not its to write or read)
        let out: Vec<Vector> = out.into_iter().filter(|v| v.version.as_ref().is_none_or(|(_, n)| *n == 1)).collect();
        (out, refused)
    }

    /// a `fit` or `unsent` line: (message, "path:scope:version", the packet with a value of a later version, the
    /// packet a sender sends a peer of that version; None for an `unsent` line)
    type Fit = (String, String, Vec<u8>, Option<Vec<u8>>);

    /// every `fit` and `unsent` line on file
    fn fits() -> Option<Vec<Fit>> { Some(fits_in(vectors_dir()?)) }
    fn fits_in(dir: &str) -> Vec<Fit> {
        let mut out = Vec::new();
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.extension().and_then(|x| x.to_str()) != Some("vec") { continue; }
            let name = p.file_stem().unwrap().to_str().unwrap().to_string();
            for line in std::fs::read_to_string(&p).unwrap().lines() {
                match line.split_whitespace().collect::<Vec<_>>().as_slice() {
                    ["fit", what, a, b] => out.push((name.clone(), what.to_string(), unhex(a), Some(unhex(b)))),
                    ["unsent", what, a] => out.push((name.clone(), what.to_string(), unhex(a), None)),
                    _ => {}
                }
            }
        }
        out
    }

    impl Vector {
        fn f(&self) -> HashMap<&str, &str> { self.fields.iter().map(|(p, _, v)| (p.as_str(), v.as_str())).collect() }
        fn num<T: std::str::FromStr>(&self, k: &str) -> T where T::Err: std::fmt::Debug { self.f()[k].parse().unwrap() }
        fn bytes(&self, k: &str) -> Vec<u8> { unhex(self.f()[k]) }
        fn text(&self, k: &str) -> String { String::from_utf8(self.bytes(k)).unwrap() }
    }

    const WRITES: [&str; 20] = ["HELLO", "CONNECT", "STORE_GET", "STORE_PUT", "LOG_FOLLOW", "ERR", "READY", "PONG", "MUSIC_OPEN", "MUSIC_STATE", "MUSIC_CLOSE",
                                "VOLUME_SET", "UDP_OPEN", "UDP_PEER", "SENDTO", "LISTEN", "ANNOUNCE", "WITHDRAW", "PTP_OPEN", "PTP_SEND"];
    const READS: [&str; 18] = ["WELCOME", "CONFIG", "LOG", "TIME", "ERR", "STORE_VALUE", "OK", "PING", "STOP", "MUSIC_POS", "MUSIC_CMD", "BUTTON",
                               "VOLUME", "NET", "UDP_OPENED", "LISTENING", "ACCEPTED", "PTP_OPENED"];

    #[test]
    fn vectors_written() {
        let Some((cases, _)) = vectors() else { return };
        let (mut n, mut want) = (0, 0);
        let mut names = std::collections::HashSet::new();
        for v in cases {
            if !WRITES.contains(&v.name.as_str()) { continue; }
            want += 1;
            let made = match v.name.as_str() {
                "HELLO" => {
                    let k: usize = v.num("scopes");
                    let sc: Vec<(String, u16)> = (0..k).map(|i| (v.text(&format!("scopes[{i}].name")), v.num(&format!("scopes[{i}].version")))).collect();
                    write_hello(v.id, v.num("sdk"), &sc.iter().map(|(n, x)| (n.as_str(), *x)).collect::<Vec<_>>()).unwrap()
                }
                "CONNECT" => write_connect(v.id, v.num("kind"), v.num("entry"), &v.text("host"), v.num("port")).unwrap(),
                "STORE_GET" => write_store_get(v.id, &v.text("key")).unwrap(),
                "STORE_PUT" => write_store_put(v.id, &v.text("key"), &v.bytes("value")).unwrap(),
                "LOG_FOLLOW" => write_log_follow(v.id, &v.text("from")).unwrap(),
                "ERR" => write_err(v.id, v.num("code")).unwrap(),
                "MUSIC_OPEN" => write_music_open(v.id, v.num("rate"), v.num("channels")),
                "MUSIC_STATE" => write_music_state(v.id, v.num("state"), &v.text("title"), &v.text("artist")).unwrap(),
                "VOLUME_SET" => write_volume_set(v.id, v.num("percent")),
                "UDP_OPEN" => write_udp_open(v.id, v.num("kind"), v.num("entry")).unwrap(),
                "UDP_PEER" => write_udp_peer(v.id, v.num("handle"), v.num("address"), v.num("port")),
                "SENDTO" => write_sendto(v.id, v.num("handle"), v.num("address"), v.num("port"), &v.bytes("data")).unwrap(),
                "LISTEN" => write_listen(v.id, v.num("entry")),
                "ANNOUNCE" => {
                    let k: usize = v.num("txt");
                    let txt: Vec<String> = (0..k).map(|i| v.text(&format!("txt[{i}].item"))).collect();
                    write_announce(v.id, v.num("entry"), &v.text("name"), &txt).unwrap()
                }
                "WITHDRAW" => write_withdraw(v.id, v.num("entry")),
                "PTP_OPEN" => write_ptp_open(v.id, v.num("port")),
                "PTP_SEND" => write_ptp_send(v.id, v.num("from"), v.num("address"), v.num("port"), &v.bytes("data")).unwrap(),
                _ => write_empty(v.number, v.id), // READY, PONG, MUSIC_CLOSE
            };
            assert_eq!(made, v.packet, "{} ({}): what this client writes", v.name, v.case);
            names.insert(v.name.clone());
            n += 1;
        }
        assert_eq!(names.len(), WRITES.len(), "a vector for every message this client writes: {names:?}");
        // (17 with fields: the sample and three edges each; READY, PONG and MUSIC_CLOSE have no fields: the sample alone)
        assert_eq!((n, want), (71, 71), "every message this client writes, each case of it");
    }

    #[test]
    fn vectors_read() {
        let Some((cases, _)) = vectors() else { return };
        let mut n = 0;
        for v in cases {
            let (kind, id, body) = head(&v.packet).unwrap();
            assert_eq!((kind, id), (v.number, v.id), "{} ({}): the header", v.name, v.case);
            let what = format!("{} ({})", v.name, v.case);
            match v.name.as_str() {
                "WELCOME" => {
                    let w = read_welcome(body).unwrap();
                    let k: usize = v.num("scopes");
                    let scopes = (0..k).map(|i| (v.text(&format!("scopes[{i}].name")), v.num(&format!("scopes[{i}].version")))).collect();
                    assert_eq!(w, Welcome { clock_set: v.num("clock_set"), model: v.text("model"), node: v.text("node"),
                                            name: v.text("name"), zone: v.text("zone"), scopes }, "{what}");
                }
                "CONFIG" => {
                    let c = read_config(body).unwrap();
                    let k: usize = v.num("settings");
                    assert_eq!(c.len(), k, "{what}");
                    for (i, (name, value)) in c.iter().enumerate() {
                        assert_eq!((name.clone(), value.clone()), (v.text(&format!("settings[{i}].name")), v.text(&format!("settings[{i}].value"))), "{what}");
                    }
                }
                "LOG" => {
                    let (cur, gap, lines) = read_log(body).unwrap();
                    assert_eq!((cur, gap), (v.text("cursor"), v.num("gap")), "{what}");
                    let k: usize = v.num("lines");
                    assert_eq!(lines, (0..k).map(|i| v.text(&format!("lines[{i}].line"))).collect::<Vec<_>>(), "{what}");
                }
                "TIME" => assert_eq!(read_time(body).unwrap(), (v.num("clock_set"), v.text("zone")), "{what}"),
                "ERR" => assert_eq!(read_err(body).unwrap(), v.num::<u16>("code"), "{what}"),
                "STORE_VALUE" => assert_eq!(read_store_value(body).unwrap(), v.bytes("value"), "{what}"),
                "OK" | "PING" | "STOP" => assert!(read_empty(body).is_some(), "{what}"),
                "MUSIC_POS" => assert_eq!(read_music_pos(body).unwrap(), (v.num("frames"), v.num("at"), v.num("queued")), "{what}"),
                "MUSIC_CMD" => assert_eq!(read_music_cmd(body).unwrap(), (v.num("cmd"), v.num("why")), "{what}"),
                "BUTTON" => assert_eq!(read_button(body).unwrap(), (v.num("key"), v.num("how")), "{what}"),
                "VOLUME" => assert_eq!(read_volume(body).unwrap(), v.num::<u8>("percent"), "{what}"),
                "NET" => assert_eq!(read_net(body).unwrap(), (v.num("address"), v.num("mask"), v.num("up")), "{what}"),
                "UDP_OPENED" => assert_eq!(read_udp_opened(body).unwrap(), (v.num("handle"), v.num("port")), "{what}"),
                "LISTENING" => assert_eq!(read_listening(body).unwrap(), (v.num("entry"), v.num("port")), "{what}"),
                "ACCEPTED" => assert_eq!(read_accepted(body).unwrap(), (v.num("entry"), v.num("address"), v.num("port")), "{what}"),
                "PTP_OPENED" => assert_eq!(read_ptp_opened(body).unwrap(), v.num::<u16>("port"), "{what}"),
                _ => continue,
            }
            n += 1;
        }
        // (12 of the template's: 39 cases; 6 more with fields, four cases each)
        assert_eq!(n, 63, "every message this client reads, each case of it");
    }

    /// what this client's reader makes of a packet: Some when it takes it
    fn read_any(p: &[u8]) -> Option<()> {
        let (kind, _, body) = head(p)?;
        match kind {
            WELCOME => read_welcome(body).map(|_| ()),
            CONFIG => read_config(body).map(|_| ()),
            LOG => read_log(body).map(|_| ()),
            TIME => read_time(body).map(|_| ()),
            ERR => read_err(body).map(|_| ()),
            STORE_VALUE => read_store_value(body).map(|_| ()),
            MUSIC_POS => read_music_pos(body).map(|_| ()),
            MUSIC_CMD => read_music_cmd(body).map(|_| ()),
            BUTTON => read_button(body).map(|_| ()),
            VOLUME => read_volume(body).map(|_| ()),
            NET => read_net(body).map(|_| ()),
            UDP_OPENED => read_udp_opened(body).map(|_| ()),
            LISTENING => read_listening(body).map(|_| ()),
            ACCEPTED => read_accepted(body).map(|_| ()),
            PTP_OPENED => read_ptp_opened(body).map(|_| ()),
            OK | PING | STOP => read_empty(body),
            _ => Some(()),
        }
    }

    #[test]
    fn vectors_fit() {
        // Every value of a later version of a message this client writes goes to a peer of an earlier version as the
        // vectors' `fit` line has it: its table here names the same, and an `unsent` line of such a message fails.
        let Some(f) = fits() else { return };
        held_to_fits(f, ERR_LATER, MUSIC_LATER);
    }

    #[test]
    fn vectors_fit_and_unsent_read() {
        // The same reader and check on vectors of its own as a later hassmic's SDK would have them
        let dir = std::env::temp_dir().join(format!("hmvec-{}-{:?}", std::process::id(), std::thread::current().id()));
        std::fs::create_dir_all(&dir).unwrap();
        let pkt = |v: u8| { let mut p = vec![MUSIC_STATE as u8, 0, 0, 0, 0x47, 0, 1, 0, v]; p.extend([1, 0, b't', 1, 0, b'a']); p };
        let bpkt = |k: u8| vec![BUTTON as u8, 0, 0, 0, 0x78, 0, 1, 0, k, BUTTON_PRESS];
        let hx = |p: Vec<u8>| p.iter().map(|b| format!("{b:02x}")).collect::<String>();
        std::fs::write(dir.join("MUSIC_STATE.vec"), format!("message MUSIC_STATE 71\nid 65607\nstate u8 1\ntitle str 74\nartist str 61\npacket {}\nfit state:audio.music:1 {} {}\n",
                                                            hx(pkt(1)), hx(pkt(5)), hx(pkt(MUSIC_PAUSED)))).unwrap();
        std::fs::write(dir.join("BUTTON.vec"), format!("message BUTTON 120\nid 65656\nkey u8 1\nhow u8 1\npacket {}\nunsent key:button:1 {}\n", hx(bpkt(1)), hx(bpkt(4)))).unwrap();
        let (cases, _) = vectors_in(dir.to_str().unwrap(), false);
        let f = fits_in(dir.to_str().unwrap());
        std::fs::write(dir.join("MUSIC_STATE.vec"), format!("message MUSIC_STATE 71\nid 65607\nstate u8 1\ntitle str 74\nartist str 61\npacket {}\nunsent state:audio.music:1 {}\n", hx(pkt(1)), hx(pkt(4)))).unwrap();
        let g = fits_in(dir.to_str().unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(cases.len() == 2 && f.len() == 2 && f.iter().any(|x| x.0 == "MUSIC_STATE" && x.3.is_some()) && f.iter().any(|x| x.0 == "BUTTON" && x.3.is_none()), "a fit line and an unsent line read");
        let t: &[(u16, u16, u16)] = &[(5, 2, MUSIC_PAUSED as u16)];
        assert_eq!(held_to_fits(f.clone(), ERR_LATER, t), 1, "MUSIC_STATE's fit held; BUTTON's unsent line not this client's");
        let wrong: &[(u16, u16, u16)] = &[(5, 2, MUSIC_PLAYING as u16)];
        assert!(std::panic::catch_unwind(|| held_to_fits(f.clone(), ERR_LATER, wrong)).is_err(), "a table that says otherwise than the vectors: caught");
        assert!(std::panic::catch_unwind(|| held_to_fits(g.clone(), ERR_LATER, t)).is_err(), "an unsent line of a message this client writes: caught");
    }

    /// every fit and unsent line of a message this client writes held to its tables: how many
    fn held_to_fits(fits: Vec<Fit>, err_later: &[(u16, u16, u16)], music_later: &[(u16, u16, u16)]) -> usize {
        let mut n = 0;
        for (name, what, a, b) in fits {
            let parts: Vec<&str> = what.split(':').collect();
            let (path, low): (&str, u16) = (parts[0], parts[2].parse().unwrap());
            let (at, size, later) = match (name.as_str(), path) {
                ("ERR", "code") => (8, 2, err_later),
                ("MUSIC_STATE", "state") => (8, 1, music_later),
                ("UDP_OPEN", "kind") => panic!("UDP_OPEN kind: a CAP_* of a later version, which this client has no table for"),
                _ => continue,
            };
            let val = |p: &[u8]| if size == 2 { u16::from_le_bytes([p[at], p[at + 1]]) } else { p[at] as u16 };
            match b {
                Some(b) => {
                    assert_eq!(fit(val(&a), low, later), val(&b), "{name} {what}: the fallback its table here names");
                    assert_eq!(a[..at], b[..at], "{name} {what}: only the value differs");
                }
                None => panic!("{name} {what}: an `unsent` line of a message this client writes (only a message marked drop is ever left unsent)"),
            }
            n += 1;
        }
        n
    }

    #[test]
    fn fit_by_version() {
        let t: &[(u16, u16, u16)] = &[(9, 3, 7), (7, 2, 3)];
        assert_eq!((fit(9, 3, t), fit(9, 2, t), fit(9, 1, t), fit(7, 1, t), fit(3, 1, t), fit(42, 1, t)), (9, 7, 3, 3, 3, 42));
        let cycle: &[(u16, u16, u16)] = &[(1, 2, 2), (2, 2, 1)];
        let _ = fit(1, 1, cycle); // (a table with a cycle ends)
        assert_eq!((fit(ERR_UNKNOWN, 1, ERR_LATER), fit(MUSIC_PAUSED as u16, 1, MUSIC_LATER)), (ERR_UNKNOWN, MUSIC_PAUSED as u16));
        let at = |v: u16| Info { scopes: vec![("core".into(), 1), ("audio.music".into(), v)], ..Info::empty() };
        let t: &[(u16, u16, u16)] = &[(4, 2, MUSIC_PAUSED as u16)];
        let state = |r: Option<Vec<u8>>| r.map(|p| p[8]);
        assert_eq!(state(music_state_packet(&at(1), t, 4, "t", "a")), Some(MUSIC_PAUSED));
        assert_eq!(state(music_state_packet(&at(2), t, 4, "t", "a")), None, "(4 is no value this client writes: refused)");
        assert_eq!(state(music_state_packet(&at(1), t, MUSIC_PLAYING, "t", "a")), Some(MUSIC_PLAYING));
        assert!(at(1).sends(MUSIC_STATE) && !at(0).sends(MUSIC_STATE) && at(1).sends(READY) && !at(1).sends(STORE_GET) && !at(1).sends(BUTTON), "what it writes, by the scopes spoken");
        assert!(ERR_NOT_SPOKEN > ERR_UNSET && !err_ok(ERR_NOT_SPOKEN), "(the client's own code, apart from every ERR_* of the wire)");
    }

    #[test]
    fn vectors_refused() {
        let Some((cases, refused)) = vectors() else { return };
        let (mut read, mut written) = (0, 0);
        for r in &refused {
            if READS.contains(&r.name.as_str()) {
                assert!(read_any(&r.packet).is_none(), "{} {}: taken by this client's reader", r.name, r.what);
                read += 1;
            }
            if !WRITES.contains(&r.name.as_str()) || ["short", "truncated", "trailing"].contains(&r.what.as_str()) { continue; }
            let (how, field) = r.what.split_once(':').unwrap();
            if how == "enum" {
                let made = match (r.name.as_str(), field) {
                    ("CONNECT", "kind") => write_connect(1, CAP_NET_PTP + 1, 0, "", 0),
                    ("UDP_OPEN", "kind") => write_udp_open(1, CAP_NET_PTP + 1, 0),
                    ("ERR", "code") => write_err(1, 0).or(write_err(1, ERR_UNSET + 1)),
                    ("MUSIC_STATE", "state") => write_music_state(1, 0, "", "").or(write_music_state(1, MUSIC_STOPPED + 1, "", "")),
                    _ => panic!("{} {}: no writer's rule for it here", r.name, r.what),
                };
                assert!(made.is_none(), "{} {}: written by this client", r.name, r.what);
                written += 1;
                continue;
            }
            if how == "later" {
                let path = field.split(':').next().unwrap();
                let made = match (r.name.as_str(), path) {
                    ("ERR", "code") => write_err(1, u16::from_le_bytes([r.packet[8], r.packet[9]])),
                    ("MUSIC_STATE", "state") => write_music_state(1, r.packet[8], "", ""),
                    _ => panic!("{} {}: no writer's rule for it here", r.name, r.what),
                };
                assert!(made.is_none(), "{} {}: written by this client", r.name, r.what);
                written += 1;
                continue;
            }
            if how == "count" {
                // a list over its bound: the `full` case's count + 1
                let full = cases.iter().find(|v| v.name == r.name && v.case == "full").unwrap();
                let over = full.num::<usize>(field) + 1;
                let made = match (r.name.as_str(), field) {
                    ("HELLO", "scopes") => write_hello(1, 1, &vec![("s", 1u16); over]),
                    ("ANNOUNCE", "txt") => write_announce(1, 0, "n", &vec![""; over]),
                    _ => panic!("{} {}: no writer's rule for it here", r.name, r.what),
                };
                assert!(made.is_none(), "{} {}: written by this client", r.name, r.what);
                written += 1;
                continue;
            }
            let long = cases.iter().find(|v| v.name == r.name && v.case == "long").unwrap();
            let bad = if how == "nul" { b"a\0b".to_vec() } else { vec![b'a'; long.bytes(field).len() + 1] };
            let text = String::from_utf8(bad.clone()).unwrap();
            let made = match (r.name.as_str(), field) {
                ("CONNECT", "host") => write_connect(1, CAP_NET_SERVER, 0, &text, 0),
                ("STORE_GET", "key") => write_store_get(1, &text),
                ("STORE_PUT", "key") => write_store_put(1, &text, b"v"),
                ("STORE_PUT", "value") => write_store_put(1, "k", &bad),
                ("LOG_FOLLOW", "from") => write_log_follow(1, &text),
                ("MUSIC_STATE", "title") => write_music_state(1, MUSIC_PLAYING, &text, ""),
                ("MUSIC_STATE", "artist") => write_music_state(1, MUSIC_PLAYING, "", &text),
                ("HELLO", "scopes[0].name") => write_hello(1, 1, &[(&text, 1)]),
                ("ANNOUNCE", "name") => write_announce(1, 0, &text, &["a=b"]),
                ("ANNOUNCE", "txt[0].item") => write_announce(1, 0, "n", &[text.as_str()]),
                ("PTP_SEND", "data") => write_ptp_send(1, PTP_EVENT_PORT, 1, PTP_EVENT_PORT, &bad),
                ("SENDTO", "data") => write_sendto(1, 0, 1, 1, &bad),
                _ => panic!("{} {}: no writer's rule for it here", r.name, r.what),
            };
            assert!(made.is_none(), "{} {}: written by this client", r.name, r.what);
            written += 1;
        }
        let numbers = refused.iter().map(|r| r.number).collect::<std::collections::HashSet<_>>().len();
        assert_eq!(refused.iter().filter(|r| r.what == "short").count(), numbers, "a short packet for every message");
        assert_eq!(refused.iter().filter(|r| r.what == "trailing").count(), numbers, "bytes after the last field refused, for every message");
        assert!(read > 30 && written >= 17, "refusals: {read} read, {written} written");
    }

    #[test]
    fn by_hand() {
        // a str has no NUL; bytes may
        assert!(write_store_get(1, "a\0b").is_none());
        assert_eq!(write_store_put(2, "k", b"a\0b").unwrap(), [42, 0, 0, 0, 2, 0, 0, 0, 1, 0, b'k', 3, 0, b'a', 0, b'b']);
        // WELCOME: clock_set, model, node, name, zone, scopes [("core", 1)]; a field cut short; a byte after the last field
        let mut b = vec![1, 0, 0, 0, 2, 0, b'D', b'3', 4, 0, b'e', b'c', b'h', b'o', 0, 0, 1, 0, b'Z', 1, 0, 4, 0, b'c', b'o', b'r', b'e', 1, 0];
        let w = read_welcome(&b).unwrap();
        assert_eq!((w.node.as_str(), w.scopes.clone()), ("echo", vec![("core".to_string(), 1)]));
        assert_eq!(welcome_scopes(&w), Some(vec![("core".to_string(), 1)]));
        assert!(read_welcome(&b[..b.len() - 1]).is_none());
        b.push(0xff);
        assert!(read_welcome(&b).is_none(), "a byte after the last field");
        let wl = |sc: &[(&str, u16)]| Welcome { clock_set: 0, model: String::new(), node: String::new(), name: String::new(), zone: String::new(),
                                                 scopes: sc.iter().map(|(n, v)| (n.to_string(), *v)).collect() };
        assert!(welcome_scopes(&wl(&[("core", 1), ("storage", 1), ("button", 1)])).is_some());
        assert!(welcome_scopes(&wl(&[("core", 1), ("net.listen", 1), ("net.announce", 1), ("net.ptp", 1), ("net.udp", 1), ("audio.music", 1), ("audio.volume", 1)])).is_some(), "the AirPlay plugin's scopes");
        assert!(welcome_scopes(&wl(&[("core", 2)])).is_none(), "a version over the client's");
        assert!(welcome_scopes(&wl(&[("core", 0)])).is_none(), "version 0");
        assert!(welcome_scopes(&wl(&[("core", 1), ("wake", 1)])).is_none(), "a scope this client does not have");
        assert!(welcome_scopes(&wl(&[("core", 1), ("storage", 1), ("storage", 1)])).is_none(), "a scope twice");
        assert!(welcome_scopes(&wl(&[("storage", 1)])).is_none(), "no core");
        let mut names: Vec<&str> = SCOPES.iter().map(|s| s.0).collect();
        names.sort(); names.dedup();
        assert_eq!(names.len(), SCOPES.len());
        assert!(SCOPES.iter().all(|s| s.1 == 1));
        let info = Info { scopes: vec![("core".into(), 1), ("log.read.full".into(), 1)], ..Info::empty() };
        assert!(info.speaks(PING) && info.speaks(LOG) && !info.speaks(BUTTON) && !info.speaks(STORE_VALUE) && !info.speaks(MUSIC_CMD));
        assert!(info.granted("log.read.full") && !info.granted("button") && !info.granted("core"));
        // the new scopes: what each speaks and writes
        let air = Info { scopes: vec![("core".into(), 1), ("net.listen".into(), 1), ("net.ptp".into(), 1), ("audio.volume".into(), 1)], ..Info::empty() };
        assert!(air.speaks(NET) && air.speaks(ACCEPTED) && air.speaks(LISTENING) && air.speaks(PTP_OPENED) && air.speaks(VOLUME) && !air.speaks(UDP_OPENED));
        assert!(air.sends(LISTEN) && air.sends(PTP_SEND) && air.sends(VOLUME_SET) && !air.sends(ANNOUNCE) && !air.sends(SENDTO) && !air.sends(UDP_OPEN));
        assert!(SCOPES.iter().all(|(s, _)| *s == "core" || (0..200u16).any(|k| scopes_of(k).contains(s) || scopes_out(k).contains(s))), "every scope offered has a message here");
        // an enum's value this client does not speak: the packet malformed, never written
        assert_eq!(read_music_cmd(&[MCMD_STOP, 1]), Some((MCMD_STOP, 1)));
        assert!(read_music_cmd(&[MCMD_PREVIOUS + 1, 1]).is_none() && read_music_cmd(&[MCMD_STOP, 5]).is_none() && read_button(&[BUTTON_ACTION, 3]).is_none() && read_err(&[9, 0]).is_none());
        assert!(write_music_state(1, 4, "", "").is_none() && write_err(1, 0).is_none() && write_connect(1, CAP_NET_PTP + 1, 0, "", 0).is_none() && write_connect(1, CAP_NET_LAN, 0, "1.2.3.4", 80).is_some());
        let mut long = vec![0, 0, 0, 65, 0];
        long.extend(std::iter::repeat_n([0u8, 0], 65).flatten());
        assert!(read_log(&long).is_none());
        assert_eq!(head(&[51, 0, 0]), None);
        assert_eq!(head(&[51, 0, 0, 0, 1, 0, 0, 0]), Some((51, 1, &[][..])));
        // ACCEPTED by hand: entry 2 from 192.168.1.20:54321
        let a = W::new(ACCEPTED, 0).u8(2).u32(u32::from(std::net::Ipv4Addr::new(192, 168, 1, 20))).u16(54321).take();
        let (k, _, body) = head(&a).unwrap();
        assert_eq!((k, read_accepted(body)), (ACCEPTED, Some((2, 0xc0a8_0114, 54321))));
        // ANNOUNCE: what hassmic takes in it
        assert!(announce_ok("Kitchen", &["a=b", "flag"]));
        assert!(!announce_ok("", &["a=b"]) && !announce_ok("a\nb", &["a=b"]) && !announce_ok("n", &[""]) && !announce_ok("n", &["=v"]));
        assert!(!announce_ok("n", &[format!("{}=v", "k".repeat(33))]) && announce_ok("n", &[format!("{}=v", "k".repeat(32))]));
        assert!(!announce_ok(&"x".repeat(64), &["a"]) && announce_ok(&"x".repeat(63), &["a"]));
        let item = format!("k={}", "v".repeat(250)); // 252 bytes + 1: five fit in 1300, six do not
        assert!(announce_ok("n", &[item.as_str(); 5]) && !announce_ok("n", &[item.as_str(); 6]));
        assert!(write_announce(1, 0, "n", &[item.as_str(); 6]).is_some(), "(the writer holds the fields to their bounds only)");
    }

    #[test]
    fn readers_never_panic() {
        // every reader over every prefix and a few corruptions of every vector packet: Some or None, never a panic
        let Some((cases, refused)) = vectors() else { return };
        let mut packets: Vec<Vec<u8>> = cases.into_iter().map(|v| v.packet).collect();
        packets.extend(refused.into_iter().map(|r| r.packet));
        let mut seed = 0x1234_5678u32;
        for p in packets.iter().filter(|p| p.len() < 2000) {
            for n in 0..=p.len() { let _ = read_any(&p[..n]); }
            for _ in 0..32 {
                let mut q = p.clone();
                if q.is_empty() { continue; }
                seed ^= seed << 13; seed ^= seed >> 17; seed ^= seed << 5;
                let i = (seed as usize) % q.len();
                q[i] ^= (seed >> 8) as u8 | 1;
                let _ = read_any(&q);
            }
        }
    }
}
