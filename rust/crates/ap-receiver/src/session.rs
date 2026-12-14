//! One RTSP connection from a sender and its requests, answered as shairport-sync answers them in AirPlay 2 mode
//! (rtsp.c; each handler cites its function there).
//!
//! The connection reads requests as they come (several may arrive in one read: pipelining), answers each with
//! `RTSP/1.0` (shairport-sync always does, rtsp.c:883), the `CSeq` echoed and `Server: AirTunes/366.0`. After a
//! transient pair-setup's M4 (or a pair-verify's M4) the answer still goes out in plain text; everything after it is
//! framed with the HAP channel keys (rtsp.c:1862-1885 prepares the cipher, :559-592 switches reading to it).
//!
//! The first SETUP (no `streams`) sets the session up: PTP timing, the event port, and `timingPeerInfo` with our
//! address. The second (with `streams`) takes the play lock (the session playing before ends), points PTP at the
//! sender and opens the stream: type 103 (buffered, our data port) or 96 (realtime, our UDP ports).
//!
//! What plays comes as `POST /command` now-playing plists (feature bit 50; `crate::nowplaying`), kept for each
//! connection and shown for the principal's; AirPlay 1's DMAP `SET_PARAMETER` is read the same way. A body larger
//! than `rtsp::MAX_BODY_BYTES` (cover art can be) is skipped unread rather than refused: `POST` and `SET_PARAMETER`
//! are answered 200 as shairport-sync answers them whatever their body (rtsp.c:2162, :3446), anything else 413, and
//! the connection goes on (a 400 would end the principal's session and its playback).
//!
//! A host that asks for it (`Host::tracing`) gets one line per request and its answer (`crate::trace`).

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::os::fd::{AsRawFd, RawFd};

use ap_audio::{format_from_setup, Anchor};
use ap_hap::{PairOutcome, PairSetup, PairVerify, SecureChannel};
use ap_host::Host;
use ap_proto::info;
use ap_proto::plist_util::{
    dict_get, dict_get_bool, dict_get_f64, dict_get_u64, dict_get_u64_bits, parse_plist, to_bplist, SetupRequest,
    SetupResponse, SetupStreamRequest, SetupStreamResponse, TimingProtocol, DEFAULT_AUDIO_BUFFER_SIZE,
};
use ap_proto::rtsp::{parse_request, Parse, Request, Response, CT_BPLIST, CT_OCTET};
use plist::{Dictionary, Value};

use crate::io::{read_available, write_pending};
use crate::nowplaying::{NowPlaying, Update};
use crate::receiver::Receiver;
use crate::stream::{Kind, Stream};
use crate::{dmap, fairplay, nowplaying, trace};

// What one connection may hold (the receiver keeps all of them together under `receiver::CONN_BUDGET` too: the
// plugin's memory is the manifest's 48 MiB of address space, and a failed allocation aborts it).
/// Bytes read per readable event.
const READ_PER_EVENT: usize = 64 * 1024;
/// Encrypted bytes kept waiting for the rest of a frame, at most (what one event reads, behind a partial frame of
/// at most 64 KiB + 18).
const RAW_MAX: usize = READ_PER_EVENT + 64 * 1024 + 1024;
/// Plain bytes kept waiting for the rest of a request (parse_request caps a request at 16 KiB + 1 MiB).
const PLAIN_MAX: usize = ap_proto::rtsp::MAX_HEAD_BYTES + ap_proto::rtsp::MAX_BODY_BYTES + 1024;
/// ... before the connection is encrypted: GET /info, pair-setup, pair-verify and fp-setup bodies are a few hundred
/// bytes; nothing that large comes before pairing.
const PLAIN_MAX_PLAINTEXT: usize = 64 * 1024;
/// Replies waiting for the socket: past OUT_PAUSE no further request is answered and the socket is not read (the
/// sender's own TCP stream waits: back-pressure) until they went down to OUT_RESUME; past OUT_MAX the connection
/// closes.
const OUT_PAUSE: usize = 64 * 1024;
const OUT_RESUME: usize = 16 * 1024;
const OUT_MAX: usize = 256 * 1024;
/// A buffer this large is let go of once empty (Vec keeps its capacity).
const KEEP_CAPACITY: usize = 16 * 1024;
/// SETPEERS addresses kept.
const PEERS_MAX: usize = 16;
/// Sender names kept to this many bytes.
const NAME_MAX: usize = 64;
/// shairport-sync's OPTIONS in AirPlay 2 mode (rtsp.c:2313-2321).
const PUBLIC: &str = "ANNOUNCE, SETUP, RECORD, PAUSE, FLUSH, FLUSHBUFFERED, TEARDOWN, OPTIONS, POST, GET, PUT";

/// What a connection was set up as by its first SETUP (rtsp.c `airplay_stream_category`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Category {
    Unspecified,
    Ptp,
    RemoteControl,
}

pub(crate) struct Conn {
    pub id: u64,
    pub sock: TcpStream,
    pub fd: RawFd,
    pub peer: SocketAddrV4,
    /// our address on this connection (getsockname), for timingPeerInfo
    pub local: Option<Ipv4Addr>,
    /// bytes read, not yet deciphered (or not yet moved to `plain`)
    pub raw: Vec<u8>,
    /// plain bytes not yet parsed into a request
    pub plain: Vec<u8>,
    /// reply bytes the socket did not take yet
    pub out: Vec<u8>,
    pub cipher: Option<SecureChannel>,
    pub pair_setup: Option<PairSetup>,
    pub pair_verify: Option<PairVerify>,
    /// the pairing's shared secret (the event channel's keys come from it)
    pub secret: Option<Vec<u8>>,
    pub category: Category,
    pub gid: Option<String>,
    pub gcgl: bool,
    /// SETPEERS
    pub peers: Vec<Ipv4Addr>,
    /// the sender's name (SETUP `name`, X-Apple-Client-Name)
    pub name: String,
    /// the volume this sender set (dB)
    pub volume: Option<f64>,
    /// close once the reply went out (TEARDOWN of the session, a bad request)
    pub closing: bool,
    /// the host polls it (not while its replies wait: back-pressure)
    pub watched: bool,
    /// a remote-control stream SETUP was given a `dataPort`: its data connection is expected (once)
    pub rc_data_wanted: bool,
    pub rc_data_given: bool,
    /// what this sender said plays (POST /command, DMAP): the principal's is shown
    pub now_playing: NowPlaying,
    /// when `now_playing` last took an update, in the receiver's count of them (0: never): the newest of a sender's
    /// connections is what a connection of it that becomes the principal starts with (`acquire_principal`)
    pub now_playing_seq: u64,
    /// a request whose body is too large to keep, its body being skipped
    pub discard: Option<Discard>,
}

/// A request whose body is skipped unread (larger than `rtsp::MAX_BODY_BYTES`): answered once it all went by, so
/// the answers stay in the order of the requests.
pub(crate) struct Discard {
    /// the request, without its body
    pub req: Request,
    /// the body's length
    pub len: usize,
    /// bytes of it still to come
    pub left: usize,
}

/// What to do once a reply went out.
enum After {
    Nothing,
    /// the pairing finished: everything after this reply is encrypted with these keys
    Encrypt(Vec<u8>),
    Close,
}

struct Reply {
    resp: Response,
    after: After,
}

impl Reply {
    fn ok() -> Self {
        Reply { resp: Response::new(200), after: After::Nothing }
    }
    fn status(code: u16) -> Self {
        Reply { resp: Response::new(code), after: After::Nothing }
    }
    fn resp(resp: Response) -> Self {
        Reply { resp, after: After::Nothing }
    }
    fn bplist(v: &Value) -> Self {
        Reply { resp: Response::new(200).body(CT_BPLIST, to_bplist(v)), after: After::Nothing }
    }
}

/// `s` without control characters, cut to `max` bytes at a character boundary.
pub(crate) fn clip(s: &str, max: usize) -> String {
    let mut out = String::new();
    for ch in s.chars().filter(|c| !c.is_control()) {
        if out.len() + ch.len_utf8() > max {
            break;
        }
        out.push(ch);
    }
    out
}

/// A volume as `SET_PARAMETER`'s `volume: <dB>` has it: a finite number. shairport-sync takes what does not read as
/// a number as 0 dB (atof, rtsp.c:3247), full volume; we leave the volume as it was instead (iOS always sends a
/// number; a garbled one should never be the loudest).
pub(crate) fn read_volume(v: &str) -> Option<f64> {
    v.trim().parse::<f64>().ok().filter(|d| d.is_finite())
}

/// The body as a plist, if it is a binary one (shairport-sync's `plist_from_rtsp_content` takes only bodies that
/// begin with "bplist00", utilities/rtsp_message_utilities.c:224-238).
fn bplist_body(req: &Request) -> Option<Value> {
    if req.body.starts_with(b"bplist00") {
        parse_plist(&req.body)
    } else {
        None
    }
}

fn v4(a: SocketAddr) -> Option<Ipv4Addr> {
    match a {
        SocketAddr::V4(a) => Some(*a.ip()),
        SocketAddr::V6(a) => a.ip().to_ipv4_mapped(),
    }
}

/// The IPv4 addresses of a SETPEERS / SETPEERSX body: an array of address strings, or of dictionaries with an
/// `Addresses` array.
fn peer_addresses(v: &Value) -> Vec<Ipv4Addr> {
    let mut out: Vec<Ipv4Addr> = Vec::new();
    let mut add = |s: &str| {
        if let Ok(a) = s.trim().parse::<Ipv4Addr>() {
            if !out.contains(&a) && out.len() < PEERS_MAX {
                out.push(a);
            }
        }
    };
    if let Some(items) = v.as_array() {
        for it in items.iter().take(64) {
            if let Some(s) = it.as_string() {
                add(s);
            } else if let Some(addrs) = dict_get(it, "Addresses").and_then(Value::as_array) {
                for a in addrs.iter().take(16) {
                    if let Some(s) = a.as_string() {
                        add(s);
                    }
                }
            }
        }
    }
    out
}

impl Conn {
    pub fn new(id: u64, sock: TcpStream, peer: SocketAddrV4) -> Self {
        let fd = sock.as_raw_fd();
        let local = sock.local_addr().ok().and_then(v4);
        Conn {
            id,
            sock,
            fd,
            peer,
            local,
            raw: Vec::new(),
            plain: Vec::new(),
            out: Vec::new(),
            cipher: None,
            pair_setup: None,
            pair_verify: None,
            secret: None,
            category: Category::Unspecified,
            gid: None,
            gcgl: false,
            peers: Vec::new(),
            name: String::new(),
            volume: None,
            closing: false,
            watched: true,
            rc_data_wanted: false,
            rc_data_given: false,
            now_playing: NowPlaying::default(),
            now_playing_seq: 0,
            discard: None,
        }
    }

    /// What its buffers take (their capacity: what the allocator holds for them).
    pub fn footprint(&self) -> usize {
        self.raw.capacity().saturating_add(self.plain.capacity()).saturating_add(self.out.capacity())
    }

    /// Not read while its replies waited, and they went: to be read (and answered) again.
    pub fn may_resume(&self) -> bool {
        !self.watched && self.out.len() <= OUT_RESUME && !self.closing
    }

    fn shrink(&mut self) {
        for b in [&mut self.raw, &mut self.plain, &mut self.out] {
            if b.is_empty() && b.capacity() > KEEP_CAPACITY {
                b.shrink_to(KEEP_CAPACITY);
            }
        }
    }

    /// Write what waits; false when the connection broke.
    pub fn flush_out(&mut self) -> bool {
        write_pending(&mut self.sock, &mut self.out).is_ok()
    }

    fn send(&mut self, bytes: &[u8]) {
        match self.cipher.as_mut() {
            Some(c) => {
                let e = c.encrypt(bytes);
                self.out.extend_from_slice(&e);
            }
            None => self.out.extend_from_slice(bytes),
        }
    }

    /// Move what was read into `plain` (deciphering it once the channel is encrypted); false on a forged frame.
    fn take_in(&mut self) -> bool {
        match self.cipher.as_mut() {
            Some(c) => match c.decrypt(&mut self.raw) {
                Ok(p) => {
                    self.plain.extend_from_slice(&p);
                    true
                }
                Err(_) => false,
            },
            None => {
                self.plain.append(&mut self.raw);
                true
            }
        }
    }
}

/// rtsp.c:4370-4385 answers a bad packet with 400; we cannot find the next request after it: the connection closes.
fn bad_request(h: &mut dyn Host, c: &mut Conn, why: &str) {
    if h.tracing() {
        h.trace(&format!("rtsp #{} {}:{} bad request ({}) -> 400", c.id, c.peer.ip(), c.peer.port(), clip(why, 80)));
    }
    c.send(&Response::new(400).encode("RTSP/1.0", None));
    c.closing = true;
}

impl Receiver {
    /// Read from an RTSP connection and answer every complete request. False: close it.
    ///
    /// While more than OUT_PAUSE of replies wait (a sender that pipelines and does not read), requests already in
    /// are left for later and the socket is not read: the host stops polling it until the replies went (the
    /// receiver's tick), so the sender's own TCP stream holds the rest.
    pub(crate) fn conn_io(&mut self, h: &mut dyn Host, c: &mut Conn) -> bool {
        let mut closed = false;
        let plain_max = |c: &Conn| if c.cipher.is_some() { PLAIN_MAX } else { PLAIN_MAX_PLAINTEXT };
        if c.out.len() <= OUT_PAUSE {
            // no more than the requests waiting may grow to (what is read deciphers to as much or less)
            let room = RAW_MAX
                .saturating_sub(c.raw.len())
                .min(READ_PER_EVENT)
                .min(plain_max(c).saturating_sub(c.plain.len()));
            closed = read_available(&mut c.sock, &mut c.raw, room).1;
            if !c.take_in() {
                h.log(&format!("airplay: {}: a frame that does not decipher; closing", c.peer.ip()));
                return false;
            }
        }
        let mut incomplete = false;
        while !c.closing && c.out.len() <= OUT_PAUSE {
            if let Some(mut d) = c.discard.take() {
                // a body too large to keep goes by unread; its request is answered once it all went
                let n = d.left.min(c.plain.len());
                c.plain.drain(..n);
                d.left -= n;
                if d.left > 0 {
                    c.discard = Some(d);
                    break;
                }
                let pre = h.tracing().then(|| trace::skipped(c, &d.req, d.len, self.principal == Some(c.id)));
                let reply = self.oversized(h, c, &d.req, d.len);
                if let Some(p) = pre {
                    h.trace(&trace::with_response(p, &reply.resp));
                }
                c.send(&reply.resp.encode("RTSP/1.0", d.req.cseq()));
                continue;
            }
            match parse_request(&c.plain) {
                Parse::Incomplete => {
                    incomplete = true;
                    break;
                }
                Parse::TooLarge { request, head_len, body_len } if c.cipher.is_some() => {
                    c.plain.drain(..head_len.min(c.plain.len()));
                    c.discard = Some(Discard { req: request, len: body_len, left: body_len });
                }
                // (nothing that large comes before the connection is encrypted)
                Parse::TooLarge { .. } => bad_request(h, c, "a large body before pairing"),
                Parse::Error(e) => bad_request(h, c, &e),
                Parse::Done(req, used) => {
                    c.plain.drain(..used.min(c.plain.len()));
                    // (as the request found the connection: before pairing switches it to encrypted)
                    let pre = h.tracing().then(|| trace::request(c, &req, self.principal == Some(c.id)));
                    let reply = self.handle(h, c, &req);
                    if let Some(p) = pre {
                        h.trace(&trace::with_response(p, &reply.resp));
                    }
                    c.send(&reply.resp.encode("RTSP/1.0", req.cseq()));
                    match reply.after {
                        After::Nothing => {}
                        After::Close => c.closing = true,
                        After::Encrypt(secret) => {
                            let was_plain = c.cipher.is_none();
                            c.cipher = Some(SecureChannel::new(&secret));
                            c.secret = Some(secret);
                            if was_plain {
                                // anything after the request was already encrypted by the sender
                                let mut early = std::mem::take(&mut c.plain);
                                early.append(&mut c.raw);
                                c.raw = early;
                                if !c.take_in() {
                                    let _ = c.flush_out();
                                    return false;
                                }
                            } else if !c.raw.is_empty() {
                                // pairing again inside an encrypted session: `plain` was deciphered with the old
                                // keys and stays as it is; a partial frame under the old keys cannot be read with
                                // either (pair_ap and shairport-sync switch keys for later reads only)
                                let _ = c.flush_out();
                                return false;
                            }
                        }
                    }
                    if c.out.len() > OUT_MAX {
                        return false;
                    }
                }
            }
        }
        if !c.flush_out() {
            return false;
        }
        if c.closing && c.out.is_empty() {
            return false;
        }
        if closed {
            // the sender closed (what could be answered was): the replies still waiting are lost with it
            return false;
        }
        // replies wait: not read until they went (receiver.rs tick: `may_resume`)
        if c.out.len() > OUT_PAUSE && c.watched {
            c.watched = false;
            h.unwatch(c.fd);
        }
        c.shrink();
        // a request that does not fit what a connection may hold (or garbage that never ends one); a body skipped
        // goes by as it comes, and never fills it
        let full = c.plain.len() >= plain_max(c) || c.raw.len() >= RAW_MAX;
        !(incomplete && full) && c.plain.len() <= plain_max(c)
    }

    fn handle(&mut self, h: &mut dyn Host, c: &mut Conn, req: &Request) -> Reply {
        match req.method.as_str() {
            "OPTIONS" => Reply::resp(Response::new(200).header("Public", PUBLIC)),
            "GET" => self.handle_get(c, req),
            "POST" => self.handle_post(h, c, req),
            "SETUP" => self.handle_setup(h, c, req),
            // rtsp.c:973-980 handle_record_2
            "RECORD" => Reply::resp(Response::new(200).header("Audio-Latency", "0")),
            "SETPEERS" | "SETPEERSX" => self.handle_setpeers(h, c, req),
            // shairport-sync reads the method into 16 bytes: "SETRATEANCHORTI" (utilities/rtsp_message_utilities.c:177)
            "SETRATEANCHORTIME" | "SETRATEANCHORTI" => self.handle_setrateanchortime(h, c, req),
            "FLUSHBUFFERED" => self.handle_flushbuffered(h, c, req),
            "FLUSH" => self.handle_flush(c, req),
            "TEARDOWN" => self.handle_teardown(h, c, req),
            "GET_PARAMETER" => self.handle_get_parameter(c, req),
            "SET_PARAMETER" => self.handle_set_parameter(h, c, req),
            // SETRATE (rtsp.c:1484) and everything else, AirPlay 1's ANNOUNCE included: not implemented
            _ => Reply::status(501),
        }
    }

    /// rtsp.c:1593-1604 handle_get, :1254-1376 handle_get_info.
    fn handle_get(&mut self, c: &Conn, req: &Request) -> Reply {
        if req.path != "/info" {
            return Reply::status(501);
        }
        // stage 1 has a plist with a `qualifier` array of strings, else 400; stage 2 has no plist
        if req.body.starts_with(b"bplist00") && !info::info_request_ok(&req.body) {
            return Reply::status(400);
        }
        let Some(mut d) = self.current_device() else { return Reply::status(500) };
        d.initial_volume = self.suggested_volume(c.volume);
        let body = info::info_plist_for(&d, &format!("{}:{}", c.peer.ip(), c.peer.port()));
        Reply::resp(Response::new(200).body(CT_BPLIST, body))
    }

    /// rtsp.c:2171-2232 handle_post: 200 unless a handler says otherwise.
    fn handle_post(&mut self, h: &mut dyn Host, c: &mut Conn, req: &Request) -> Reply {
        if let Some(n) = req.header("X-Apple-Client-Name") {
            c.name = clip(n, NAME_MAX);
        }
        match req.path.as_str() {
            "/pair-setup" => self.pair_setup(h, c, req),
            "/pair-verify" => self.pair_verify(h, c, req),
            // rtsp.c:1817-1830: an empty 200
            "/pair-pin-start" => Reply::ok(),
            // rtsp.c:1699-1755 (pair_ap's add/remove/list with callbacks that keep nothing): M2, no pairings
            "/pair-add" | "/pair-remove" | "/pair-list" => {
                let body = ap_hap::tlv8::encode(&[(ap_hap::tlv8::types::STATE, &[2u8][..])]);
                Reply::resp(Response::new(200).body(CT_OCTET, body))
            }
            "/fp-setup" => Reply::resp(Response::new(200).body(CT_OCTET, fairplay::reply(&req.body))),
            "/configure" => self.configure(h, req),
            "/feedback" => self.feedback(c),
            "/command" => self.command(h, c, req),
            // rtsp.c:2163-2169 handle_audio_mode: only logged; rtsp.c:2228-2231: any other path is 200
            _ => Reply::ok(),
        }
    }

    /// rtsp.c:2128-2163 handle_command: now-playing info (`crate::nowplaying`), kept for the connection and shown
    /// if it is the principal's or comes from the principal's sender; 200 whatever the body (shairport-sync takes it
    /// from any connection of an AirPlay 2 session into one store; we take it from the connections of the sender
    /// that plays, and a sender that becomes the principal later brings what it said).
    fn command(&mut self, h: &mut dyn Host, c: &mut Conn, req: &Request) -> Reply {
        if let Some(u) = nowplaying::parse_command(&req.body) {
            self.now_playing_update(h, c, u);
        }
        Reply::ok()
    }

    /// What connection C's sender says plays changed by U: kept for C, and shown at once if C is the principal.
    ///
    /// A connection that is not the principal but comes from the principal's sender (its address: a
    /// remote-control connection beside its PTP one, rtsp.c:2509-2527) updates what is shown as well: U goes into
    /// the principal's store too, as shairport-sync keeps a single store whichever connection the plist came on
    /// (metadata/metadata_hub_handle_command_plist.c:74-125). Another sender's connection never changes it.
    fn now_playing_update(&mut self, h: &mut dyn Host, c: &mut Conn, u: Update) {
        self.now_playing_seq = self.now_playing_seq.saturating_add(1);
        let seq = self.now_playing_seq;
        c.now_playing_seq = seq;
        if self.principal == Some(c.id) {
            if c.now_playing.apply(u) {
                self.title = c.now_playing.title.clone();
                self.artist = c.now_playing.artist.clone();
                self.sync_music_state(h);
            }
            return;
        }
        c.now_playing.apply(u.clone());
        if self.principal_client != Some(*c.peer.ip()) {
            return;
        }
        // (C is out of `conns` while it is handled; the principal, another connection, is in it)
        let Some(id) = self.principal else { return };
        let Some(p) = self.conns.iter_mut().find(|x| x.id == id) else { return };
        p.now_playing_seq = seq;
        let changed = p.now_playing.apply(u);
        // one store for the sender: C holds the merged one too, so whichever of the two a later principal carries
        // over (both have SEQ) is what was shown
        c.now_playing = p.now_playing.clone();
        if changed {
            self.title = p.now_playing.title.clone();
            self.artist = p.now_playing.artist.clone();
            self.sync_music_state(h);
        }
    }

    /// A request whose body (LEN bytes) was too large to keep and went by unread: POST and SET_PARAMETER 200, as
    /// shairport-sync answers them whatever the body (rtsp.c:2172, :3446), anything else 413 (airplay-esp32 does
    /// so past its 2 MiB, docs/rtsp-spec.md:106-108). The connection goes on either way.
    ///
    /// A `POST /command` that large is most likely a new track's now-playing info with its cover art (a "replace",
    /// which makes shairport-sync start over, metadata_hub_handle_command_plist.c:106-108): what was said before is
    /// dropped as an empty "replace" would drop it, so the previous track's title is never shown for the new one
    /// (MUSIC_STATE falls back to "AirPlay" and the sender's name).
    fn oversized(&mut self, h: &mut dyn Host, c: &mut Conn, req: &Request, len: usize) -> Reply {
        let command = req.method == "POST" && req.path == "/command";
        h.log(&format!(
            "airplay: {}: {} {} of {len} bytes not read (more than {}){}",
            c.peer.ip(),
            clip(&req.method, 24),
            clip(&req.path, 48),
            ap_proto::rtsp::MAX_BODY_BYTES,
            if command { ": what plays is not shown for it (nor what played before)" } else { "" }
        ));
        match req.method.as_str() {
            "POST" => {
                if let Some(n) = req.header("X-Apple-Client-Name") {
                    c.name = clip(n, NAME_MAX);
                }
                if command {
                    self.now_playing_update(h, c, Update { replace: true, ..Update::default() });
                }
                Reply::ok()
            }
            "SET_PARAMETER" => Reply::ok(),
            _ => Reply::status(413),
        }
    }

    /// rtsp.c:1832-1893 handle_pair_setup. A malformed or out-of-order message is 470.
    fn pair_setup(&mut self, h: &mut dyn Host, c: &mut Conn, req: &Request) -> Reply {
        let Some(id) = self.identity.as_ref() else { return Reply::status(500) };
        let setup = c.pair_setup.get_or_insert_with(PairSetup::new);
        match setup.handle(id, &req.body) {
            Ok((body, outcome)) => {
                let resp = Response::new(200).body(CT_OCTET, body);
                match outcome {
                    PairOutcome::Continue => Reply::resp(resp),
                    PairOutcome::Done { shared_secret, .. } => {
                        c.pair_setup = None;
                        Reply { resp, after: After::Encrypt(shared_secret) }
                    }
                    PairOutcome::Paired(ctrl) => {
                        c.pair_setup = None;
                        h.log(&format!("airplay: paired with {} (PIN)", clip(&ctrl.id, NAME_MAX)));
                        Reply::resp(resp)
                    }
                    PairOutcome::AuthFailed => {
                        c.pair_setup = None;
                        h.log(&format!("airplay: {}: pairing refused (wrong PIN)", c.peer.ip()));
                        Reply::resp(resp)
                    }
                }
            }
            Err(_) => {
                c.pair_setup = None;
                Reply::status(470)
            }
        }
    }

    /// rtsp.c:1757-1815 handle_pair_verify. shairport-sync leaves the channel in plain text after it (its cipher
    /// setup there is commented out); HAP and pair_ap's server switch to the control channel's keys, as we do.
    fn pair_verify(&mut self, _h: &mut dyn Host, c: &mut Conn, req: &Request) -> Reply {
        let Some(id) = self.identity.as_ref() else { return Reply::status(500) };
        let verify = c.pair_verify.get_or_insert_with(PairVerify::new);
        match verify.handle(id, &req.body) {
            Ok((body, outcome)) => {
                let resp = Response::new(200).body(CT_OCTET, body);
                match outcome {
                    PairOutcome::Done { shared_secret, .. } => {
                        c.pair_verify = None;
                        Reply { resp, after: After::Encrypt(shared_secret) }
                    }
                    PairOutcome::AuthFailed | PairOutcome::Paired(_) => {
                        c.pair_verify = None;
                        Reply::resp(resp)
                    }
                    PairOutcome::Continue => Reply::resp(resp),
                }
            }
            Err(_) => {
                c.pair_verify = None;
                Reply::status(470)
            }
        }
    }

    /// rtsp.c:2014-2076 handle_configure: HomeKit access control on or off (status flag bit 10).
    fn configure(&mut self, h: &mut dyn Host, req: &Request) -> Reply {
        let mut resp = Dictionary::new();
        let enable = bplist_body(req)
            .and_then(|v| dict_get(&v, "ConfigurationDictionary").and_then(|d| dict_get_bool(d, "Enable_HK_Access_Control")));
        let before = self.hk_access;
        if let Some(on) = enable {
            self.hk_access = on;
            if on {
                if let Some(id) = self.identity.as_ref() {
                    resp.insert("Identifier".into(), Value::String(id.pi.clone()));
                    resp.insert("Enable_HK_Access_Control".into(), Value::Boolean(true));
                    resp.insert("PublicKey".into(), Value::Data(id.public_key().to_vec()));
                    resp.insert("Device_Name".into(), Value::String(self.cfg.name.clone()));
                    resp.insert("Access_Control_Level".into(), Value::from(0u64));
                }
            }
        }
        if before != self.hk_access {
            self.update_announcements();
        }
        let _ = h;
        Reply::bplist(&Value::Dictionary(resp))
    }

    /// rtsp.c:2078-2126 handle_feedback: while the principal plays (whichever connection asks),
    /// `{streams: [{type, sr}]}`.
    fn feedback(&mut self, _c: &Conn) -> Reply {
        let Some(s) = self.stream.as_ref().filter(|_| self.principal.is_some()) else { return Reply::ok() };
        let ty: u64 = if s.kind == Kind::Realtime { 96 } else { 103 };
        let mut st = Dictionary::new();
        st.insert("type".into(), Value::from(ty));
        st.insert("sr".into(), Value::Real(f64::from(s.player.sample_rate())));
        let mut d = Dictionary::new();
        d.insert("streams".into(), Value::Array(vec![Value::Dictionary(st)]));
        Reply::bplist(&Value::Dictionary(d))
    }

    /// rtsp.c:2454-3082 handle_setup_2.
    fn handle_setup(&mut self, h: &mut dyn Host, c: &mut Conn, req: &Request) -> Reply {
        let Some(s) = bplist_body(req).as_ref().and_then(SetupRequest::from_plist) else {
            // no plist: no streams and no timingProtocol, "unrecognised SETUP", rtsp.c:2721-2728
            return Reply::status(501);
        };
        if let Some(n) = s.name.as_deref() {
            c.name = clip(n, NAME_MAX);
        }
        match &s.streams {
            None => self.setup_session(c, &s, h.now_us()),
            Some(streams) => self.setup_streams(h, c, streams),
        }
    }

    /// Our addresses for `timingPeerInfo`: the one this connection reached, then hassmic's NET address.
    fn our_addresses(&self, c: &Conn) -> Vec<String> {
        let mut v: Vec<String> = Vec::new();
        for a in [c.local, self.net_addr].into_iter().flatten() {
            let s = a.to_string();
            if !a.is_unspecified() && !v.contains(&s) {
                v.push(s);
            }
        }
        v
    }

    /// The sender connects to the event port right after this reply.
    fn expect_event(&mut self, c: &Conn, now_us: u64, remote_control: bool) {
        self.awaiting_events.retain(|(id, _, _, _)| *id != c.id);
        if self.awaiting_events.len() >= crate::receiver::MAX_AWAITING_EVENTS {
            self.awaiting_events.pop_front();
        }
        self.awaiting_events.push_back((c.id, *c.peer.ip(), now_us, remote_control));
    }

    /// The first SETUP (rtsp.c:2479-2720).
    fn setup_session(&mut self, c: &mut Conn, s: &SetupRequest, now_us: u64) -> Reply {
        match &s.timing_protocol {
            Some(TimingProtocol::Ptp) => {
                c.category = Category::Ptp;
                if let Some(g) = s.group_uuid.as_deref() {
                    c.gid = Some(clip(g, 64));
                }
                if let Some(b) = s.group_contains_group_leader {
                    c.gcgl = b;
                }
                let Some(ev) = self.event_port else { return Reply::status(500) };
                let mut r = SetupResponse::new().event_port(ev).timing_port(0);
                if s.has_timing_peer_info {
                    r = r.timing_peer_info(&self.our_addresses(c));
                }
                self.expect_event(c, now_us, false);
                Reply::bplist(&r.to_value())
            }
            Some(TimingProtocol::None) if s.is_remote_control_only => {
                c.category = Category::RemoteControl;
                // its own port when the manifest has one (shairport-sync binds one for each session, rtsp.c:2671-2692):
                // a sender's remote-control and PTP sessions then never get each other's event connection
                let Some(ev) = self.rc_port.or(self.event_port) else { return Reply::status(500) };
                self.expect_event(c, now_us, true);
                Reply::bplist(&SetupResponse::new().event_port(ev).to_value())
            }
            // NTP: "Shairport Sync can not handle NTP streams" (rtsp.c:2662-2665); others: unrecognised
            _ => Reply::status(501),
        }
    }

    /// The second SETUP, with `streams` (rtsp.c:2729-3075).
    fn setup_streams(&mut self, h: &mut dyn Host, c: &mut Conn, streams: &[SetupStreamRequest]) -> Reply {
        match c.category {
            Category::Ptp => {}
            Category::RemoteControl => {
                // rtsp.c:3001-3063: streamID 1, type 130; with a `seed` the first time, a data port too (shairport-
                // sync binds and listens on one and reads nothing from it: we hold its connection the same way,
                // receiver.rs `rc_data_accepted`); without, or after the first, none
                let seed = streams.first().and_then(|st| st.seed);
                let port = match (seed, self.rc_port) {
                    (Some(_), Some(p)) if !c.rc_data_given => {
                        c.rc_data_given = true;
                        c.rc_data_wanted = true;
                        Some(p)
                    }
                    _ => None,
                };
                let r = SetupResponse::new().stream(SetupStreamResponse::remote_control(port));
                return Reply::bplist(&r.to_value());
            }
            // "Stream received but no airplay category set. Nothing done." (rtsp.c:3070)
            Category::Unspecified => return Reply::status(501),
        }
        self.acquire_principal(h, c);
        // a volume it set before it played applies now (player.c:3823-3830)
        let own_volume = c.volume;
        let client = *c.peer.ip();
        let peers = c.peers.clone();
        self.set_timing_peers(h, client, &peers);
        let control_port = self.rt_control.as_ref().map(|u| u.port);
        let st0 = streams.first();
        let ty = st0.and_then(|s| s.stream_type);
        let latency = self.latency_us();
        let gain = self.gain();
        let entry = match (ty, st0) {
            (Some(96), Some(st)) => {
                let (Some(data), Some(control)) = (self.rt_data.as_ref().map(|u| u.port), control_port) else {
                    return Reply::status(500);
                };
                let f = format_from_setup(st.ct.unwrap_or(ap_audio::decoder::CT_ALAC), st.audio_format, st.spf, st.sr);
                let sender_control = st.control_port.map(|p| SocketAddrV4::new(client, p));
                if st.shk.is_none() {
                    h.log("airplay: SETUP without a 32-byte shk: the stream cannot be deciphered");
                }
                h.log(&format!("airplay: a realtime stream (type 96) from {client}"));
                let mut s = Stream::realtime(f, st.shk, sender_control, latency, gain);
                // it plays from its SETUP (sync packets on the control port anchor it)
                s.sender_plays(h.now_us());
                self.start_stream(h, s);
                SetupStreamResponse::realtime(data, control)
            }
            (Some(103), Some(st)) => {
                let Some(data) = self.data_port else { return Reply::status(500) };
                let f = format_from_setup(st.ct.unwrap_or(ap_audio::decoder::CT_AAC_LC), st.audio_format, st.spf, st.sr);
                if st.shk.is_none() {
                    h.log("airplay: SETUP without a 32-byte shk: the stream cannot be deciphered");
                }
                h.log(&format!("airplay: a buffered stream (type 103) from {client}"));
                self.start_stream(h, Stream::buffered(f, st.shk, latency, gain));
                SetupStreamResponse::buffered(data, control_port.unwrap_or(0), DEFAULT_AUDIO_BUFFER_SIZE)
            }
            // 130 on a PTP connection, or an unknown type: only the control port (rtsp.c:2965-2981)
            _ => SetupStreamResponse {
                stream_type: ty.unwrap_or(0),
                data_port: None,
                control_port,
                audio_buffer_size: None,
                stream_id: None,
            },
        };
        let mut v = SetupResponse::new().stream(entry).to_value();
        if !matches!(ty, Some(96) | Some(103)) {
            // shairport-sync's reply then holds only {controlPort}
            if let Some(arr) = v.as_dictionary_mut().and_then(|d| d.get_mut("streams")).and_then(Value::as_array_mut) {
                for s in arr.iter_mut() {
                    if let Some(d) = s.as_dictionary_mut() {
                        d.remove("type");
                    }
                }
            }
        }
        if let Some(db) = own_volume {
            self.apply_volume(h, db);
        }
        // the group the sender named is ours now (build_bonjour_strings + mdns_update, rtsp.c:2985-2989)
        self.gid = c.gid.clone();
        self.gcgl = c.gcgl;
        self.update_announcements();
        Reply::bplist(&v)
    }

    /// rtsp.c:2235-2279 handle_setpeers / handle_setpeersx: 200. shairport-sync's nqptp follows only the sender; the
    /// list goes to our PTP follower after it (a device of the list that is the grandmaster is followed directly).
    fn handle_setpeers(&mut self, h: &mut dyn Host, c: &mut Conn, req: &Request) -> Reply {
        if let Some(v) = bplist_body(req) {
            c.peers = peer_addresses(&v);
            if self.principal == Some(c.id) {
                let peers = c.peers.clone();
                self.set_timing_peers(h, *c.peer.ip(), &peers);
            }
        }
        Reply::ok()
    }

    /// rtsp.c:1497-1591 handle_setrateanchori.
    fn handle_setrateanchortime(&mut self, h: &mut dyn Host, c: &mut Conn, req: &Request) -> Reply {
        let Some(v) = bplist_body(req) else { return Reply::ok() };
        if self.principal != Some(c.id) {
            return Reply::ok();
        }
        let ptp_master = self.ptp.as_ref().and_then(|p| p.master());
        let now = h.now_us();
        let Some(s) = self.stream.as_mut() else { return Reply::ok() };
        let mut anchor = s.anchor;
        // 64-bit fields read bit for bit (rtsp.c:1507-1520 plist_get_uint_val): Apple's senders write the fraction
        // and the timeline id as 8-byte integers, often at 2^63 or more
        if let Some(secs) = dict_get_u64_bits(&v, "networkTimeSecs") {
            let frac = dict_get_u64_bits(&v, "networkTimeFrac").unwrap_or(0);
            // rtsp.c:1524-1532: the fraction's top 32 bits as a binary fraction of a second
            let frac_ns = ((frac >> 32).saturating_mul(1_000_000_000)) >> 32;
            let network_ns = secs.saturating_mul(1_000_000_000).saturating_add(frac_ns);
            let rtp = dict_get_u64_bits(&v, "rtpTime").unwrap_or(0) as u32;
            let clock_id = dict_get_u64_bits(&v, "networkTimeTimelineID").or(anchor.map(|a| a.clock_id)).unwrap_or(0);
            anchor = Some(Anchor { rtp, network_ns, clock_id });
        }
        let rate = dict_get_u64(&v, "rate").or_else(|| dict_get_f64(&v, "rate").map(|r| u64::from(r >= 1.0)));
        let mut started = false;
        match rate {
            Some(r) if r & 1 == 1 => {
                let was = s.play_enabled;
                if s.paused_by_sender || !was {
                    s.sender_plays(now);
                }
                s.set_anchor(anchor, true);
                if !was {
                    started = true;
                    let a = anchor.map_or_else(
                        || "no anchor".to_string(),
                        |a| format!("rtp {} at {}.{:09} on {:016x}", a.rtp, a.network_ns / 1_000_000_000, a.network_ns % 1_000_000_000, a.clock_id),
                    );
                    let m = ptp_master.map_or_else(|| "none yet".to_string(), |m| format!("{:016x}", m.clock_id));
                    h.log(&format!("airplay: play ({a}; PTP master {m})"));
                }
            }
            Some(_) => {
                // rtsp.c:1563-1576: pause; the anchor is forgotten until the next one
                if s.play_enabled || !s.paused_by_sender {
                    h.log("airplay: paused by the sender");
                }
                s.sender_paused(now);
            }
            None => {
                let playing = s.play_enabled;
                s.set_anchor(anchor, playing);
            }
        }
        if started && self.user_paused {
            // the sender plays again after hassmic's pause (or after another source took the speaker): its play is
            // the owner's, and lifts the pause here as shairport-sync has no pause but the sender's (rtsp.c:1550-1561)
            self.user_paused = false;
            h.log("airplay: the sender plays again: no longer paused here");
        }
        self.update_output(h);
        Reply::ok()
    }

    /// rtsp.c:1378-1482 handle_flushbuffered.
    fn handle_flushbuffered(&mut self, h: &mut dyn Host, c: &mut Conn, req: &Request) -> Reply {
        let Some(v) = bplist_body(req) else { return Reply::ok() };
        if self.principal != Some(c.id) {
            return Reply::ok();
        }
        let Some(s) = self.stream.as_mut() else { return Reply::ok() };
        let from_seq = dict_get_u64(&v, "flushFromSeq");
        let from_ts = dict_get_u64(&v, "flushFromTS");
        let until_seq = dict_get_u64(&v, "flushUntilSeq").unwrap_or(0) as u32;
        let until_ts = dict_get_u64(&v, "flushUntilTS").map(|t| t as u32);
        let from = match (from_seq, from_ts) {
            (Some(fs), Some(ft)) => Some(((fs as u32) & 0x7F_FFFF, ft as u32)),
            _ => None,
        };
        s.flush_buffered(from, until_seq, until_ts);
        if s.paused_by_sender {
            s.sender_paused(h.now_us());
        }
        self.update_output(h);
        Reply::ok()
    }

    /// rtsp.c:2376-2402 handle_flush (`RTP-Info: rtptime=N`): 451 unless this connection plays.
    fn handle_flush(&mut self, c: &mut Conn, req: &Request) -> Reply {
        if self.principal != Some(c.id) {
            return Reply::status(451);
        }
        let rtptime = req
            .header("RTP-Info")
            .and_then(|h| h.split(';').find_map(|p| p.trim().strip_prefix("rtptime=")))
            .and_then(|t| t.trim().parse::<u32>().ok());
        if let Some(s) = self.stream.as_mut() {
            s.player.flush(rtptime);
        }
        Reply::ok()
    }

    /// rtsp.c:2324-2374 handle_teardown_2: with `streams` only the stream ends; with a plist without them the
    /// session ends and the connection closes; without a plist nothing happens.
    fn handle_teardown(&mut self, h: &mut dyn Host, c: &mut Conn, req: &Request) -> Reply {
        match bplist_body(req) {
            Some(v) if dict_get(&v, "streams").is_some() => {
                if self.principal == Some(c.id) {
                    self.teardown_stream(h);
                }
                Reply::ok()
            }
            Some(_) => Reply { resp: Response::new(200).header("Connection", "close"), after: After::Close },
            None => Reply::ok(),
        }
    }

    /// rtsp.c:3334-3354 handle_get_parameter: `volume` gets `\r\nvolume: <dB>\r\n`.
    fn handle_get_parameter(&mut self, c: &Conn, req: &Request) -> Reply {
        let mut r = Response::new(200);
        if req.body.len() == "volume\r\n".len() && req.body.starts_with(b"volume") {
            r.body = format!("\r\nvolume: {:.6}\r\n", self.suggested_volume(c.volume)).into_bytes();
        }
        Reply::resp(r)
    }

    /// rtsp.c:3356-3447 handle_set_parameter: `text/parameters` (volume, progress) and DMAP metadata.
    fn handle_set_parameter(&mut self, h: &mut dyn Host, c: &mut Conn, req: &Request) -> Reply {
        let ct = req.header("Content-Type").unwrap_or("");
        if ct.starts_with("text/parameters") {
            let text = String::from_utf8_lossy(&req.body);
            for line in text.split(['\r', '\n']) {
                if let Some(v) = line.strip_prefix("volume: ") {
                    // what does not read as a number leaves the volume as it was (read_volume)
                    let Some(db) = read_volume(v) else { continue };
                    c.volume = Some(db);
                    if self.principal == Some(c.id) {
                        self.apply_volume(h, db);
                    }
                }
                // "progress: start/now/end" is metadata only (rtsp.c:3277-3287)
            }
        } else if ct.starts_with("application/x-dmap-tagged") {
            // AirPlay 1's metadata (feature bits 15-17, not advertised: with bit 50 senders use POST /command,
            // shairport.c:2019-2023): one listing item names the whole track
            let t = dmap::parse(&req.body);
            if t.title.is_some() || t.artist.is_some() {
                let u = Update { replace: true, title: t.title, artist: t.artist, album: t.album, id: None };
                self.now_playing_update(h, c, u);
            }
        }
        Reply::ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peers_from_either_body() {
        let v = Value::Array(vec![
            Value::String("192.168.1.10".into()),
            Value::String("fe80::1".into()),
            Value::String("192.168.1.10".into()),
            Value::Integer(5.into()),
        ]);
        assert_eq!(peer_addresses(&v), vec![Ipv4Addr::new(192, 168, 1, 10)]);
        let mut d = Dictionary::new();
        d.insert(
            "Addresses".into(),
            Value::Array(vec![Value::String("10.0.0.2".into()), Value::String("10.0.0.3".into())]),
        );
        d.insert("ID".into(), Value::String("x".into()));
        let v = Value::Array(vec![Value::Dictionary(d)]);
        assert_eq!(peer_addresses(&v), vec![Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 3)]);
        assert!(peer_addresses(&Value::Boolean(true)).is_empty());
        let many = Value::Array((0..100).map(|i| Value::String(format!("10.0.{i}.1"))).collect());
        assert_eq!(peer_addresses(&many).len(), PEERS_MAX);
    }

    #[test]
    fn names_clipped() {
        assert_eq!(clip("Living\nRoom", 64), "LivingRoom");
        assert_eq!(clip("ééé", 5), "éé");
        assert_eq!(clip(&"x".repeat(100), NAME_MAX).len(), NAME_MAX);
    }
}
