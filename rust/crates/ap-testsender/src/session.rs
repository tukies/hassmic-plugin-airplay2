//! One whole sender session against a receiver, in the order an iPhone uses (buffered AAC):
//!
//! GET /info → POST /pair-setup (transient M1..M4) → [encrypted from here] GET /info →
//! SETUP (session: PTP timing, timingPeerInfo/List) → connect eventPort → SETPEERS →
//! POST /command (supported commands, now-playing info with its artwork) →
//! SETUP (stream type 103, AAC-LC) → RECORD → SET_PARAMETER volume [→ SET_PARAMETER DMAP] →
//! connect dataPort, send encrypted packets → SETRATEANCHORTIME rate 1 → POST /command (a merge
//! with the elapsed time only) → keep sending + POST /feedback every 2 s →
//! SETRATEANCHORTIME rate 0 → FLUSHBUFFERED → TEARDOWN (stream) → TEARDOWN (session).
//!
//! The now-playing info is what a sender sends a receiver that advertises feature bit 50 (as
//! shairport-sync 5.6.3 built with metadata does): binary plists in `POST /command` on the RTSP
//! connection (shairport-sync shairport.c:2019-2026, metadata/metadata_hub_handle_command_plist.c;
//! airplay-esp32 docs/rtsp-spec.md:179-181 saw `POST /command` before the stream SETUP). The AirPlay 1
//! way, DMAP in `SET_PARAMETER` (rtsp.c:3298-3331), is sent too with `now_playing_dmap`.
//!
//! Plist keys are what shairport-sync's handlers read (rtsp.c handle_setup_2 :2454-2990,
//! handle_setrateanchori :1497-1590, handle_flushbuffered :1378-1495, handle_teardown_2 :2324,
//! handle_get_info :1254-1370) plus the other keys iOS is known to send.

use crate::aac::{split_adts, FIXTURE_ADTS};
use crate::hap::{ChannelKind, HapChannel};
use crate::pairing::{pair_setup_transient, TRANSIENT_PIN};
use crate::ptp::{MasterClock, PtpMaster, PtpMasterConfig};
use crate::rtp::{encrypt_buffered, frame_for_tcp, BufferedHeader, SEQ_MASK, SSRC_AAC_44100_F24_2};
use crate::rtsp::{parse_request, RtspClient};
use plist::{Dictionary, Value};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// `audioFormat` bit 22: AAC-LC, 44100 Hz, 2 channels (airplay-esp32 docs/rtsp-spec.md table,
/// "22 | 0x400000 | 103 | AAC, 44100, 2, 24, 1024"; shairport-sync reads it at rtsp.c:2925).
pub const AUDIO_FORMAT_AAC_LC_44100_2: u64 = 0x40_0000;
/// `ct` compression type for AAC-LC as iOS sends it (1 PCM, 2 ALAC, 4 AAC-LC, 8 AAC-ELD).
/// shairport-sync stores it (rtsp.c:2791) but never uses it.
pub const CT_AAC_LC: u64 = 4;
pub const STREAM_TYPE_BUFFERED: u64 = 103;
pub const FRAMES_PER_PACKET: u32 = 1024;
pub const SAMPLE_RATE: u32 = 44100;

#[derive(Clone, Debug)]
pub struct SenderOptions {
    /// The receiver's RTSP address (`standalone --port`, default 7000).
    pub target: SocketAddr,
    pub pin: String,
    /// The sender address listed in timingPeerInfo / SETPEERS (None = the RTSP socket's local IP).
    pub sender_ip: Option<Ipv4Addr>,
    /// Run the fake PTP master.
    pub ptp: bool,
    /// Where the receiver listens for PTP (319/320 normally; `standalone --ptp-event-port/--ptp-general-port`).
    pub ptp_event_port: u16,
    pub ptp_general_port: u16,
    /// Master clock = CLOCK_MONOTONIC + this.
    pub clock_offset_ns: i64,
    /// PTP clockIdentity = networkTimeTimelineID (None = random).
    pub clock_id: Option<u64>,
    pub sync_hz: u32,
    /// Seconds of audio to send (the fixture loops).
    pub audio_secs: f64,
    /// ADTS AAC-LC 44100/2 to send instead of the built-in 1 kHz fixture.
    pub aac_adts: Option<Vec<u8>>,
    /// The first frame plays this long after SETRATEANCHORTIME is decided.
    pub anchor_delay_ms: u64,
    /// Send audio up to this far ahead of its play time.
    pub lead_ms: u64,
    /// Minimum time between SETPEERS and the anchor (lets the receiver lock onto the master).
    pub ptp_warmup_ms: u64,
    /// After the last frame's play time, wait this long before pausing/flushing.
    pub tail_ms: u64,
    /// SET_PARAMETER volume (AirPlay dB, -30..0, -144 mute) after RECORD; None = skip.
    pub volume_db: Option<f32>,
    /// POST /feedback every 2 s while streaming, as iOS does.
    pub feedback: bool,
    /// What plays, sent as POST /command now-playing plists (feature bit 50); None = skip.
    pub now_playing: Option<NowPlayingInfo>,
    /// Also send it as AirPlay 1's DMAP SET_PARAMETER after RECORD.
    pub now_playing_dmap: bool,
    pub user_agent: String,
    pub io_timeout_ms: u64,
    pub verbose: bool,
}

impl Default for SenderOptions {
    fn default() -> Self {
        SenderOptions {
            target: SocketAddr::from((Ipv4Addr::LOCALHOST, 7000)),
            pin: TRANSIENT_PIN.to_string(),
            sender_ip: None,
            ptp: true,
            ptp_event_port: 319,
            ptp_general_port: 320,
            clock_offset_ns: 1_000_000_000_000_000, // ~11.6 days ahead of CLOCK_MONOTONIC
            clock_id: None,
            sync_hz: 8,
            audio_secs: 3.0,
            aac_adts: None,
            anchor_delay_ms: 1000,
            lead_ms: 1500,
            ptp_warmup_ms: 1500,
            tail_ms: 500,
            volume_db: Some(-15.0),
            feedback: true,
            now_playing: Some(NowPlayingInfo::default()),
            now_playing_dmap: false,
            user_agent: "AirPlay/690.7.1".to_string(),
            io_timeout_ms: 5000,
            verbose: false,
        }
    }
}

impl SenderOptions {
    pub fn new(target: SocketAddr) -> Self {
        SenderOptions { target, ..Default::default() }
    }
}

/// What plays, as the sender describes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NowPlayingInfo {
    pub title: String,
    pub artist: String,
    pub album: String,
    /// kMRMediaRemoteNowPlayingInfoUniqueIdentifier (DMAP `mper`)
    pub id: u64,
    /// the cover art's size (bytes of a fake JPEG); 0 = none
    pub artwork_bytes: usize,
}

impl Default for NowPlayingInfo {
    fn default() -> Self {
        NowPlayingInfo {
            title: "1 kHz Test Tone".into(),
            artist: "ap-testsender".into(),
            album: "Loopback".into(),
            id: 0x0102_0304_0506_0708,
            artwork_bytes: 48 * 1024,
        }
    }
}

const NPI: &str = "kMRMediaRemoteNowPlayingInfo";

/// `POST /command` updateMRNowPlayingInfo: with `full`, everything (title, artist, album, id, duration, the cover
/// art) and mergePolicy "replace"; else a merge with only the position (what a sender sends on play, pause, seek).
pub fn now_playing_plist(np: &NowPlayingInfo, full: bool, elapsed_s: f64) -> Value {
    let mut inner: Vec<(String, Value)> = Vec::new();
    if full {
        inner.push((format!("{NPI}Title"), Value::String(np.title.clone())));
        inner.push((format!("{NPI}Artist"), Value::String(np.artist.clone())));
        inner.push((format!("{NPI}Album"), Value::String(np.album.clone())));
        inner.push((format!("{NPI}UniqueIdentifier"), uint(np.id)));
        inner.push((format!("{NPI}Duration"), Value::Real(180.0)));
        if np.artwork_bytes > 0 {
            // a JPEG's start, then filler
            let mut art = vec![0xFF, 0xD8, 0xFF, 0xE0];
            art.resize(np.artwork_bytes.max(4), 0x5A);
            inner.push((format!("{NPI}ArtworkData"), Value::Data(art)));
            inner.push((format!("{NPI}ArtworkMIMEType"), Value::String("image/jpeg".into())));
        }
    }
    inner.push((format!("{NPI}ElapsedTime"), Value::Real(elapsed_s)));
    inner.push((format!("{NPI}PlaybackRate"), Value::Real(1.0)));
    inner.push((format!("{NPI}Timestamp"), Value::Date(std::time::SystemTime::now().into())));
    let mut d = Dictionary::new();
    for (k, v) in inner {
        d.insert(k, v);
    }
    dict(vec![
        ("type", Value::String("updateMRNowPlayingInfo".into())),
        (
            "params",
            dict(vec![
                ("type", Value::String("npi-text".into())),
                ("mergePolicy", Value::String(if full { "replace" } else { "merge" }.into())),
                ("params", Value::Dictionary(d)),
            ]),
        ),
    ])
}

/// `POST /command` updateMRSupportedCommands: the commands the sender takes, each a nested binary plist
/// (metadata_hub_handle_command_plist.c:409-512).
pub fn supported_commands_plist() -> Result<Value, String> {
    let cmd = |n: u64| -> Result<Value, String> {
        Ok(Value::Data(to_bplist(&dict(vec![("kCommandInfoCommandKey", uint(n)), ("kCommandInfoEnabledKey", Value::Boolean(true))]))?))
    };
    Ok(dict(vec![
        ("type", Value::String("updateMRSupportedCommands".into())),
        ("params", dict(vec![("mrSupportedCommandsFromSender", Value::Array(vec![cmd(0)?, cmd(1)?, cmd(4)?, cmd(5)?]))])),
    ]))
}

/// AirPlay 1's DMAP listing item (`mlit`) naming the track: SET_PARAMETER application/x-dmap-tagged.
pub fn dmap_listing(np: &NowPlayingInfo) -> Vec<u8> {
    let item = |tag: &[u8; 4], v: &[u8]| {
        let mut o = tag.to_vec();
        o.extend_from_slice(&(v.len() as u32).to_be_bytes());
        o.extend_from_slice(v);
        o
    };
    let mut inner = item(b"mper", &np.id.to_be_bytes());
    inner.extend(item(b"asal", np.album.as_bytes()));
    inner.extend(item(b"asar", np.artist.as_bytes()));
    inner.extend(item(b"minm", np.title.as_bytes()));
    item(b"mlit", &inner)
}

/// What the receiver told us and what we sent.
#[derive(Clone, Debug, Default)]
pub struct SessionReport {
    // GET /info
    pub info_device_id: Option<String>,
    pub info_name: Option<String>,
    pub info_model: Option<String>,
    pub info_features: Option<u64>,
    pub info_pk: Option<Vec<u8>>,
    pub info_pi: Option<String>,
    pub info_keys: Vec<String>,
    // pairing
    pub shared_secret_len: usize,
    // SETUP 1
    pub event_port: Option<u16>,
    pub timing_port: Option<u64>,
    pub setup1_keys: Vec<String>,
    pub event_connected: bool,
    /// Requests the receiver sent us on the event connection ("POST /command updateInfo", ...).
    pub event_requests: Vec<String>,
    // SETUP 2
    pub data_port: u16,
    pub control_port: Option<u64>,
    pub audio_buffer_size: Option<u64>,
    pub our_control_port: u16,
    // audio
    pub shk: Vec<u8>,
    pub first_seq: u32,
    pub first_rtp: u32,
    pub packets_sent: u64,
    pub frames_sent: u64,
    pub payload_bytes_sent: u64,
    pub next_seq: u32,
    pub next_rtp: u32,
    // timing
    pub clock_id: u64,
    pub clock_offset_ns: i64,
    pub anchor_rtp: u32,
    pub anchor_network_ns: u64,
    /// The anchor converted back to CLOCK_MONOTONIC: when the first frame should be heard on this host.
    pub anchor_local_ns: u64,
    pub ptp_syncs_sent: u64,
    pub ptp_announces_sent: u64,
    pub ptp_send_errors: u64,
    pub ptp_packets_received: u64,
    /// (method, uri, status) of every RTSP request, in order.
    pub requests: Vec<(String, String, u16)>,
    /// now-playing messages sent (POST /command updateMRNowPlayingInfo, DMAP)
    pub now_playing_sent: u32,
    pub elapsed_ms: u64,
}

fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).map_err(|e| format!("getrandom: {e}"))?;
    Ok(b)
}

fn uuid() -> Result<String, String> {
    let mut b: [u8; 16] = random_bytes()?;
    b[6] = (b[6] & 0x0F) | 0x40;
    b[8] = (b[8] & 0x3F) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02X}")).collect();
    Ok(format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32]))
}

fn mac_string(b: [u8; 6]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect::<Vec<_>>().join(":")
}

pub fn to_bplist(v: &Value) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    plist::to_writer_binary(&mut out, v).map_err(|e| format!("bplist encode: {e}"))?;
    Ok(out)
}

pub fn from_plist(b: &[u8]) -> Result<Value, String> {
    plist::from_bytes::<Value>(b).map_err(|e| format!("plist decode: {e}"))
}

fn dict(items: Vec<(&str, Value)>) -> Value {
    let mut d = Dictionary::new();
    for (k, v) in items {
        d.insert(k.to_string(), v);
    }
    Value::Dictionary(d)
}

fn uint(v: u64) -> Value {
    Value::Integer(v.into())
}

fn get_uint(d: &Dictionary, k: &str) -> Option<u64> {
    let v = d.get(k)?;
    v.as_unsigned_integer().or_else(|| v.as_signed_integer().and_then(|i| u64::try_from(i).ok()))
}

/// networkTimeSecs / networkTimeFrac from nanoseconds (rtsp.c :1524-1532 decodes them as
/// `secs * 1e9 + ((frac >> 32) * 1e9 >> 32)`: frac is a binary fraction of a second, MSB = 1/2).
pub fn ns_to_secs_frac(ns: u64) -> (u64, u64) {
    let secs = ns / 1_000_000_000;
    let rem = (ns % 1_000_000_000) as u128;
    let frac = ((rem << 64) / 1_000_000_000) as u64;
    (secs, frac)
}

/// shairport-sync's decoding of the pair above (for tests and reports).
pub fn secs_frac_to_ns(secs: u64, frac: u64) -> u64 {
    let f = ((frac >> 32) * 1_000_000_000) >> 32;
    secs.saturating_mul(1_000_000_000).saturating_add(f)
}

/// SETUP #1 (no `streams`): what an iPhone sends to start a PTP session.
pub fn setup1_plist(ids: &SessionIds, sender_ip: Ipv4Addr) -> Value {
    let peer = |addr: &str| {
        dict(vec![
            ("Addresses", Value::Array(vec![Value::String(addr.to_string())])),
            ("ID", Value::String(ids.timing_peer_id.clone())),
            ("SupportsClockPortMatchingOverride", Value::Boolean(true)),
        ])
    };
    let me = sender_ip.to_string();
    dict(vec![
        ("deviceID", Value::String(ids.device_id.clone())),
        ("groupContainsGroupLeader", Value::Boolean(false)),
        ("groupUUID", Value::String(ids.group_uuid.clone())),
        ("isMultiSelectAirPlay", Value::Boolean(true)),
        ("macAddress", Value::String(ids.mac_address.clone())),
        ("model", Value::String("iPhone14,5".into())),
        ("name", Value::String("ap-testsender".into())),
        ("osBuildVersion", Value::String("21A350".into())),
        ("osName", Value::String("iPhone OS".into())),
        ("osVersion", Value::String("17.0".into())),
        ("senderSupportsRelay", Value::Boolean(true)),
        ("sessionUUID", Value::String(ids.session_uuid.clone())),
        ("sourceVersion", Value::String("690.7.1".into())),
        ("statsCollectionEnabled", Value::Boolean(false)),
        ("timingPeerInfo", peer(&me)),
        ("timingPeerList", Value::Array(vec![peer(&me)])),
        ("timingProtocol", Value::String("PTP".into())),
    ])
}

/// SETUP #2: one buffered AAC-LC 44100/2 stream.
pub fn setup2_plist(shk: &[u8; 32], our_control_port: u16, stream_connection_id: u64) -> Value {
    let stream = dict(vec![
        ("audioFormat", uint(AUDIO_FORMAT_AAC_LC_44100_2)),
        ("audioMode", Value::String("default".into())),
        ("controlPort", uint(our_control_port as u64)),
        ("ct", uint(CT_AAC_LC)),
        ("isMedia", Value::Boolean(true)),
        ("latencyMax", uint(88200)),
        ("latencyMin", uint(11025)),
        ("shk", Value::Data(shk.to_vec())),
        ("spf", uint(FRAMES_PER_PACKET as u64)),
        ("sr", uint(SAMPLE_RATE as u64)),
        ("streamConnectionID", uint(stream_connection_id)),
        ("supportsDynamicStreamID", Value::Boolean(false)),
        ("type", uint(STREAM_TYPE_BUFFERED)),
    ]);
    dict(vec![("streams", Value::Array(vec![stream]))])
}

/// SETRATEANCHORTIME, playing: the frame `rtp_time` plays at master time `network_ns`.
pub fn anchor_plist(clock_id: u64, network_ns: u64, rtp_time: u32) -> Value {
    let (secs, frac) = ns_to_secs_frac(network_ns);
    dict(vec![
        ("networkTimeFlags", uint(0)),
        ("networkTimeFrac", uint(frac)),
        ("networkTimeSecs", uint(secs)),
        ("networkTimeTimelineID", uint(clock_id)),
        ("rate", uint(1)),
        ("rtpTime", uint(rtp_time as u64)),
    ])
}

pub struct SessionIds {
    pub device_id: String,
    pub mac_address: String,
    pub group_uuid: String,
    pub session_uuid: String,
    pub timing_peer_id: String,
    pub dacp_id: String,
    pub active_remote: String,
    pub session_id: u64,
}

impl SessionIds {
    pub fn random() -> Result<Self, String> {
        let mut mac: [u8; 6] = random_bytes()?;
        mac[0] = (mac[0] & 0xFC) | 0x02; // locally administered unicast
        let mut mac2 = mac;
        mac2[5] = mac2[5].wrapping_add(1);
        let dacp: [u8; 8] = random_bytes()?;
        let ar: [u8; 4] = random_bytes()?;
        let sid: [u8; 8] = random_bytes()?;
        Ok(SessionIds {
            device_id: mac_string(mac),
            mac_address: mac_string(mac2),
            group_uuid: uuid()?,
            session_uuid: uuid()?,
            timing_peer_id: uuid()?,
            dacp_id: dacp.iter().map(|x| format!("{x:02X}")).collect(),
            active_remote: u32::from_be_bytes(ar).to_string(),
            session_id: u64::from_be_bytes(sid) >> 1,
        })
    }
}

/// The event connection: we connect, the receiver may send requests (POST /command updateInfo);
/// we answer each with `RTSP/1.0 200 OK` (ap2_event_receiver.c checks for a 2xx status line).
struct EventLink {
    stop: Arc<AtomicBool>,
    seen: Arc<Mutex<Vec<String>>>,
    thread: Option<JoinHandle<()>>,
}

impl EventLink {
    fn start(stream: TcpStream, shared: &[u8], verbose: bool) -> std::io::Result<Self> {
        stream.set_read_timeout(Some(Duration::from_millis(100)))?;
        stream.set_nodelay(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let mut cipher = HapChannel::client(shared, ChannelKind::Events);
        let (sp, sn) = (stop.clone(), seen.clone());
        let thread = std::thread::Builder::new().name("event-link".into()).spawn(move || {
            let mut s = stream;
            let mut raw = Vec::new();
            let mut plain = Vec::new();
            let mut buf = [0u8; 8192];
            while !sp.load(Ordering::SeqCst) {
                match s.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => raw.extend_from_slice(buf.get(..n).unwrap_or(&[])),
                    Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut | std::io::ErrorKind::Interrupted) => continue,
                    Err(_) => break,
                }
                match cipher.decrypt(&mut raw) {
                    Ok(p) => plain.extend_from_slice(&p),
                    Err(e) => {
                        if let Ok(mut v) = sn.lock() {
                            v.push(format!("<decrypt error: {e}>"));
                        }
                        break;
                    }
                }
                loop {
                    match parse_request(&plain) {
                        Ok(Some((req, used))) => {
                            plain.drain(..used);
                            let mut what = format!("{} {}", req.method, req.path);
                            if let Ok(Value::Dictionary(d)) = from_plist(&req.body) {
                                if let Some(t) = d.get("type").and_then(|t| t.as_string()) {
                                    what.push(' ');
                                    what.push_str(t);
                                }
                            }
                            if verbose {
                                eprintln!("testsender: event port <- {what}");
                            }
                            if let Ok(mut v) = sn.lock() {
                                v.push(what);
                            }
                            let mut resp = String::from("RTSP/1.0 200 OK\r\n");
                            if let Some(cs) = req.header("CSeq") {
                                resp.push_str(&format!("CSeq: {cs}\r\n"));
                            }
                            resp.push_str("Content-Length: 0\r\n\r\n");
                            match cipher.encrypt(resp.as_bytes()) {
                                Ok(w) => {
                                    if s.write_all(&w).is_err() {
                                        return;
                                    }
                                }
                                Err(_) => return,
                            }
                        }
                        Ok(None) => break,
                        Err(e) => {
                            if let Ok(mut v) = sn.lock() {
                                v.push(format!("<bad request: {e}>"));
                            }
                            return;
                        }
                    }
                }
            }
        })?;
        Ok(EventLink { stop, seen, thread: Some(thread) })
    }

    fn finish(mut self) -> Vec<String> {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        self.seen.lock().map(|v| v.clone()).unwrap_or_default()
    }
}

fn log(opts: &SenderOptions, msg: &str) {
    if opts.verbose {
        eprintln!("testsender: {msg}");
    }
}

fn sleep_until_local(t_ns: u64) {
    loop {
        let now = crate::ptp::monotonic_ns();
        if now >= t_ns {
            return;
        }
        std::thread::sleep(Duration::from_nanos((t_ns - now).min(50_000_000)));
    }
}

/// Run one whole session. Blocks for about `ptp_warmup_ms + anchor_delay_ms + audio_secs + tail_ms`.
pub fn run_session(opts: &SenderOptions) -> Result<SessionReport, String> {
    let started = Instant::now();
    let mut rep = SessionReport::default();
    let receiver_ip = match opts.target.ip() {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(_) => return Err("the receiver address must be IPv4".into()),
    };
    let timeout = Duration::from_millis(opts.io_timeout_ms.max(100));

    // Audio to send.
    let (info, aus) = split_adts(opts.aac_adts.as_deref().unwrap_or(FIXTURE_ADTS))?;
    if info.object_type != 2 || info.sample_rate != SAMPLE_RATE || info.channels != 2 {
        return Err(format!("the AAC input must be AAC-LC 44100 Hz stereo, not {info:?}"));
    }
    let total_packets = ((opts.audio_secs.max(0.0) * SAMPLE_RATE as f64) / FRAMES_PER_PACKET as f64).ceil() as u64;

    // Identities, keys, clock.
    let ids = SessionIds::random()?;
    let clock_id = match opts.clock_id {
        Some(c) => c,
        None => u64::from_be_bytes(random_bytes()?),
    };
    rep.clock_id = clock_id;
    rep.clock_offset_ns = opts.clock_offset_ns;
    let clock = MasterClock { offset_ns: opts.clock_offset_ns };
    let shk: [u8; 32] = random_bytes()?;
    rep.shk = shk.to_vec();

    let mut ptp = if opts.ptp {
        let mut cfg = PtpMasterConfig::new(receiver_ip, opts.ptp_event_port, opts.ptp_general_port, clock_id, opts.clock_offset_ns);
        cfg.sync_hz = opts.sync_hz;
        cfg.announce_every = opts.sync_hz.max(1);
        Some(PtpMaster::start(cfg).map_err(|e| format!("PTP master: {e}"))?)
    } else {
        None
    };

    // RTSP connection.
    let tcp = TcpStream::connect_timeout(&opts.target, timeout).map_err(|e| format!("connect {}: {e}", opts.target))?;
    let sender_ip = match (opts.sender_ip, tcp.local_addr()) {
        (Some(ip), _) => ip,
        (None, Ok(SocketAddr::V4(a))) => *a.ip(),
        _ => Ipv4Addr::LOCALHOST,
    };
    let mut rtsp = RtspClient::new(tcp, timeout).map_err(|e| format!("socket options: {e}"))?;
    rtsp.common_headers = vec![
        ("User-Agent".into(), opts.user_agent.clone()),
        ("DACP-ID".into(), ids.dacp_id.clone()),
        ("Active-Remote".into(), ids.active_remote.clone()),
    ];
    let session_uri = format!("rtsp://{sender_ip}/{}", ids.session_id);
    const BPLIST: Option<&str> = Some("application/x-apple-binary-plist");

    let result = (|| -> Result<(), String> {
        // 1. GET /info (stage 1, with a qualifier: rtsp.c :1310-1330).
        let q = to_bplist(&dict(vec![("qualifier", Value::Array(vec![Value::String("txtAirPlay".into())]))]))?;
        let r = rtsp.request_ok("GET", "/info", &[], BPLIST, &q)?;
        let info = from_plist(&r.body)?;
        let d = info.as_dictionary().ok_or("GET /info: not a dictionary")?;
        rep.info_keys = d.keys().cloned().collect();
        rep.info_device_id = d.get("deviceID").and_then(|v| v.as_string()).map(str::to_string);
        rep.info_name = d.get("name").and_then(|v| v.as_string()).map(str::to_string);
        rep.info_model = d.get("model").and_then(|v| v.as_string()).map(str::to_string);
        rep.info_pi = d.get("pi").and_then(|v| v.as_string()).map(str::to_string);
        rep.info_features = get_uint(d, "features");
        rep.info_pk = d.get("pk").and_then(|v| v.as_data()).map(<[u8]>::to_vec);
        log(opts, &format!("GET /info: name {:?} deviceID {:?} features {:?}", rep.info_name, rep.info_device_id, rep.info_features));

        // 2. Transient pair-setup, then encryption.
        let shared = pair_setup_transient(&mut rtsp, &opts.pin)?;
        rep.shared_secret_len = shared.len();
        rtsp.enable_encryption(HapChannel::client(&shared, ChannelKind::Control));
        log(opts, "paired (transient); channel encrypted");

        // 3. GET /info again, encrypted (stage 2: no body).
        rtsp.request_ok("GET", "/info", &[], None, &[])?;

        // 4. SETUP #1.
        let r = rtsp.request_ok("SETUP", &session_uri, &[], BPLIST, &to_bplist(&setup1_plist(&ids, sender_ip))?)?;
        let s1 = from_plist(&r.body)?;
        let d = s1.as_dictionary().ok_or("SETUP 1: reply is not a dictionary")?;
        rep.setup1_keys = d.keys().cloned().collect();
        rep.event_port = get_uint(d, "eventPort").and_then(|p| u16::try_from(p).ok()).filter(|&p| p != 0);
        rep.timing_port = get_uint(d, "timingPort");
        log(opts, &format!("SETUP 1: eventPort {:?}", rep.event_port));

        // 5. The event connection, as an iPhone opens it right after SETUP 1.
        let mut event = None;
        if let Some(p) = rep.event_port {
            let s = TcpStream::connect_timeout(&SocketAddr::from((receiver_ip, p)), timeout).map_err(|e| format!("connect eventPort {p}: {e}"))?;
            event = Some(EventLink::start(s, &shared, opts.verbose).map_err(|e| format!("event link: {e}"))?);
            rep.event_connected = true;
        }

        // 6. SETPEERS: the addresses of everyone in the timing group (rtsp.c :2235 reads an array of strings).
        let peers = Value::Array(vec![Value::String(receiver_ip.to_string()), Value::String(sender_ip.to_string())]);
        rtsp.request_ok("SETPEERS", &session_uri, &[], BPLIST, &to_bplist(&peers)?)?;
        let peers_at = crate::ptp::monotonic_ns();

        // 6b. What the sender can be asked, and what plays (with its cover art), before the stream's SETUP.
        if let Some(np) = &opts.now_playing {
            rtsp.request_ok("POST", "/command", &[], BPLIST, &to_bplist(&supported_commands_plist()?)?)?;
            rtsp.request_ok("POST", "/command", &[], BPLIST, &to_bplist(&now_playing_plist(np, true, 0.0))?)?;
            rep.now_playing_sent += 1;
        }

        // 7. SETUP #2: one buffered stream.
        let control = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).map_err(|e| format!("control socket: {e}"))?;
        rep.our_control_port = control.local_addr().map(|a| a.port()).unwrap_or(0);
        let scid = u64::from_be_bytes(random_bytes()?) >> 1;
        let r = rtsp.request_ok("SETUP", &session_uri, &[], BPLIST, &to_bplist(&setup2_plist(&shk, rep.our_control_port, scid))?)?;
        let s2 = from_plist(&r.body)?;
        let st = s2
            .as_dictionary()
            .and_then(|d| d.get("streams"))
            .and_then(|s| s.as_array())
            .and_then(|a| a.first())
            .and_then(|s| s.as_dictionary())
            .ok_or("SETUP 2: no streams[0] in the reply")?;
        rep.data_port = get_uint(st, "dataPort").and_then(|p| u16::try_from(p).ok()).filter(|&p| p != 0).ok_or("SETUP 2: no dataPort")?;
        rep.control_port = get_uint(st, "controlPort");
        rep.audio_buffer_size = get_uint(st, "audioBufferSize");
        if let Some(t) = get_uint(st, "type") {
            if t != STREAM_TYPE_BUFFERED {
                return Err(format!("SETUP 2: reply stream type {t}"));
            }
        }
        log(opts, &format!("SETUP 2: dataPort {} controlPort {:?} audioBufferSize {:?}", rep.data_port, rep.control_port, rep.audio_buffer_size));

        // 8. RECORD, volume.
        rtsp.request_ok("RECORD", &session_uri, &[], None, &[])?;
        if let Some(db) = opts.volume_db {
            let body = format!("volume: {db:.6}\r\n");
            rtsp.request_ok("SET_PARAMETER", &session_uri, &[], Some("text/parameters"), body.as_bytes())?;
        }
        if let (Some(np), true) = (&opts.now_playing, opts.now_playing_dmap) {
            rtsp.request_ok("SET_PARAMETER", &session_uri, &[], Some("application/x-dmap-tagged"), &dmap_listing(np))?;
            rep.now_playing_sent += 1;
        }

        // 9. Data connection.
        let mut data = TcpStream::connect_timeout(&SocketAddr::from((receiver_ip, rep.data_port)), timeout)
            .map_err(|e| format!("connect dataPort {}: {e}", rep.data_port))?;
        data.set_nodelay(true).map_err(|e| e.to_string())?;
        data.set_write_timeout(Some(timeout)).map_err(|e| e.to_string())?;

        // Let the receiver see some Syncs from the master before the anchor.
        sleep_until_local(peers_at.saturating_add(opts.ptp_warmup_ms.saturating_mul(1_000_000)));

        let seq0 = u32::from_be_bytes(random_bytes()?) & SEQ_MASK;
        let rtp0 = u32::from_be_bytes(random_bytes()?);
        rep.first_seq = seq0;
        rep.first_rtp = rtp0;
        rep.anchor_rtp = rtp0;
        rep.anchor_network_ns = clock.now_ns().saturating_add(opts.anchor_delay_ms.saturating_mul(1_000_000));
        rep.anchor_local_ns = (rep.anchor_network_ns as i128 - opts.clock_offset_ns as i128).clamp(0, u64::MAX as i128) as u64;
        let play_ns = |i: u64| rep.anchor_network_ns.saturating_add(i.saturating_mul(FRAMES_PER_PACKET as u64).saturating_mul(1_000_000_000) / SAMPLE_RATE as u64);
        let lead_ns = opts.lead_ms.saturating_mul(1_000_000);

        let mut sent: u64 = 0;
        let mut anchored = false;
        let mut last_feedback = Instant::now();
        let mut nonce_counter: u64 = 0;
        while sent < total_packets {
            // send everything due within the lead window
            while sent < total_packets && play_ns(sent) <= clock.now_ns().saturating_add(lead_ns) {
                let au = aus.get((sent % aus.len() as u64) as usize).ok_or("no access units")?;
                let hdr = BufferedHeader {
                    seq: seq0.wrapping_add(sent as u32) & SEQ_MASK,
                    timestamp: rtp0.wrapping_add((sent as u32).wrapping_mul(FRAMES_PER_PACKET)),
                    ssrc: SSRC_AAC_44100_F24_2,
                };
                let pkt = encrypt_buffered(&shk, hdr, nonce_counter.to_le_bytes(), au)?;
                nonce_counter = nonce_counter.wrapping_add(1);
                data.write_all(&frame_for_tcp(&pkt)?).map_err(|e| format!("data write: {e}"))?;
                sent += 1;
                rep.payload_bytes_sent += au.len() as u64;
            }
            if !anchored {
                // 10. SETRATEANCHORTIME rate 1 once the first burst is in the receiver's buffer.
                rtsp.request_ok("SETRATEANCHORTIME", &session_uri, &[], BPLIST, &to_bplist(&anchor_plist(clock_id, rep.anchor_network_ns, rtp0))?)?;
                anchored = true;
                log(opts, &format!("SETRATEANCHORTIME rtp {rtp0} at master {} ns", rep.anchor_network_ns));
                // playing: the position, merged into what was said (the title stays)
                if let Some(np) = &opts.now_playing {
                    rtsp.request_ok("POST", "/command", &[], BPLIST, &to_bplist(&now_playing_plist(np, false, 0.0))?)?;
                    rep.now_playing_sent += 1;
                }
            }
            if opts.feedback && last_feedback.elapsed() >= Duration::from_secs(2) {
                rtsp.request_ok("POST", "/feedback", &[], None, &[])?;
                last_feedback = Instant::now();
            }
            if sent < total_packets {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        rep.packets_sent = sent;
        rep.frames_sent = sent * FRAMES_PER_PACKET as u64;
        rep.next_seq = seq0.wrapping_add(sent as u32) & SEQ_MASK;
        rep.next_rtp = rtp0.wrapping_add((sent as u32).wrapping_mul(FRAMES_PER_PACKET));
        if !anchored {
            rtsp.request_ok("SETRATEANCHORTIME", &session_uri, &[], BPLIST, &to_bplist(&anchor_plist(clock_id, rep.anchor_network_ns, rtp0))?)?;
        }

        // Wait until the last frame has played (on the master clock), sending feedback.
        let end_master = play_ns(sent).saturating_add(opts.tail_ms.saturating_mul(1_000_000));
        while clock.now_ns() < end_master {
            if opts.feedback && last_feedback.elapsed() >= Duration::from_secs(2) {
                rtsp.request_ok("POST", "/feedback", &[], None, &[])?;
                last_feedback = Instant::now();
            }
            std::thread::sleep(Duration::from_millis(50));
        }

        // 11. Pause, flush, teardown.
        rtsp.request_ok("SETRATEANCHORTIME", &session_uri, &[], BPLIST, &to_bplist(&dict(vec![("rate", uint(0))]))?)?;
        let flush = dict(vec![("flushUntilSeq", uint(rep.next_seq as u64)), ("flushUntilTS", uint(rep.next_rtp as u64))]);
        rtsp.request_ok("FLUSHBUFFERED", &session_uri, &[], BPLIST, &to_bplist(&flush)?)?;
        let td = dict(vec![("streams", Value::Array(vec![dict(vec![("type", uint(STREAM_TYPE_BUFFERED))])]))]);
        rtsp.request_ok("TEARDOWN", &session_uri, &[], BPLIST, &to_bplist(&td)?)?;
        let _ = data.shutdown(std::net::Shutdown::Both);
        rtsp.request_ok("TEARDOWN", &session_uri, &[], None, &[])?;
        drop(control);
        if let Some(e) = event.take() {
            rep.event_requests = e.finish();
        }
        Ok(())
    })();

    rtsp.shutdown();
    rep.requests = rtsp.log.clone();
    if let Some(m) = ptp.as_mut() {
        m.stop();
        rep.ptp_syncs_sent = m.stats.syncs.load(Ordering::Relaxed);
        rep.ptp_announces_sent = m.stats.announces.load(Ordering::Relaxed);
        rep.ptp_send_errors = m.stats.send_errors.load(Ordering::Relaxed);
        rep.ptp_packets_received = m.stats.received.load(Ordering::Relaxed);
    }
    rep.elapsed_ms = started.elapsed().as_millis() as u64;
    result.map(|_| rep)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_time_encoding_matches_shairport_decoding() {
        for ns in [0u64, 1, 999_999_999, 1_000_000_000, 1_234_567_890_123_456_789, 86_400_000_000_123] {
            let (s, f) = ns_to_secs_frac(ns);
            assert_eq!(s, ns / 1_000_000_000);
            let back = secs_frac_to_ns(s, f);
            assert!(ns.abs_diff(back) <= 1, "{ns} -> {back}");
        }
        // half a second is the MSB
        assert_eq!(ns_to_secs_frac(500_000_000).1, 1u64 << 63);
    }

    #[test]
    fn plists_have_the_keys_shairport_reads() {
        let ids = SessionIds::random().unwrap();
        let p = from_plist(&to_bplist(&setup1_plist(&ids, Ipv4Addr::LOCALHOST)).unwrap()).unwrap();
        let d = p.as_dictionary().unwrap();
        assert_eq!(d.get("timingProtocol").and_then(|v| v.as_string()), Some("PTP"));
        assert!(d.get("streams").is_none());
        let tpi = d.get("timingPeerInfo").and_then(|v| v.as_dictionary()).unwrap();
        assert_eq!(tpi.get("Addresses").and_then(|a| a.as_array()).map(|a| a.len()), Some(1));

        let p = from_plist(&to_bplist(&setup2_plist(&[3; 32], 5000, u64::MAX >> 1)).unwrap()).unwrap();
        let s = &p.as_dictionary().unwrap().get("streams").unwrap().as_array().unwrap()[0];
        let s = s.as_dictionary().unwrap();
        assert_eq!(get_uint(s, "type"), Some(103));
        assert_eq!(get_uint(s, "audioFormat"), Some(0x400000));
        assert_eq!(get_uint(s, "spf"), Some(1024));
        assert_eq!(s.get("shk").and_then(|v| v.as_data()).map(|d| d.len()), Some(32));

        // a clock id with the top bit set survives (bplist stores it as a 128-bit int)
        let a = from_plist(&to_bplist(&anchor_plist(0xF000_0000_0000_0001, 5_500_000_000, 77)).unwrap()).unwrap();
        let d = a.as_dictionary().unwrap();
        assert_eq!(get_uint(d, "networkTimeTimelineID"), Some(0xF000_0000_0000_0001));
        assert_eq!(get_uint(d, "networkTimeSecs"), Some(5));
        assert_eq!(get_uint(d, "networkTimeFrac"), Some(1u64 << 63));
        assert_eq!(get_uint(d, "rate"), Some(1));
        assert_eq!(get_uint(d, "rtpTime"), Some(77));

        // now playing: shairport-sync's keys (metadata_hub_handle_command_plist.c:82-126, 163-291)
        let np = NowPlayingInfo::default();
        let v = from_plist(&to_bplist(&now_playing_plist(&np, true, 1.5)).unwrap()).unwrap();
        let d = v.as_dictionary().unwrap();
        assert_eq!(d.get("type").and_then(|v| v.as_string()), Some("updateMRNowPlayingInfo"));
        let params = d.get("params").and_then(|v| v.as_dictionary()).unwrap();
        assert_eq!(params.get("type").and_then(|v| v.as_string()), Some("npi-text"));
        assert_eq!(params.get("mergePolicy").and_then(|v| v.as_string()), Some("replace"));
        let inner = params.get("params").and_then(|v| v.as_dictionary()).unwrap();
        assert_eq!(inner.get("kMRMediaRemoteNowPlayingInfoTitle").and_then(|v| v.as_string()), Some(np.title.as_str()));
        assert_eq!(inner.get("kMRMediaRemoteNowPlayingInfoArtworkData").and_then(|v| v.as_data()).map(<[u8]>::len), Some(np.artwork_bytes));
        let v = from_plist(&to_bplist(&now_playing_plist(&np, false, 1.5)).unwrap()).unwrap();
        let inner = v.as_dictionary().unwrap().get("params").and_then(|v| v.as_dictionary()).unwrap().get("params").and_then(|v| v.as_dictionary()).unwrap();
        assert!(inner.get("kMRMediaRemoteNowPlayingInfoTitle").is_none(), "a merge without the title");
        assert!(dmap_listing(&np).starts_with(b"mlit"));
        assert!(from_plist(&to_bplist(&supported_commands_plist().unwrap()).unwrap()).is_ok());
    }
}
