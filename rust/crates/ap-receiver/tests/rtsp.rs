//! The receiver's RTSP handling against a mock host: real loopback sockets, the test calls the event methods as the
//! host's loop would. The sender side is ap-testsender's own TLV8/SRP/HAP code (written independently of ap-hap),
//! so pairing and the encrypted channel are cross-checked.

use std::cell::Cell;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use ap_host::{Host, HostError, HostResult, MusicCmd, MusicState, UdpSock};
use ap_receiver::{Config, Receiver, VolumeMode};
use ap_testsender::hap::{ChannelKind, HapChannel};
use ap_testsender::pairing::TransientSetup;
use ap_testsender::rtsp::{parse_request, parse_response, Response};
use plist::{Dictionary, Value};

const LISTEN_BASE: u16 = 28940;

#[derive(Default)]
struct Mock {
    start: Option<Instant>,
    skew_us: Cell<u64>,
    logs: Vec<String>,
    announces: Vec<(u8, String, Vec<String>)>,
    withdrawn: Vec<u8>,
    /// port asked for -> (fd handed out, its local port)
    ptp: Vec<(u16, RawFd, u16)>,
    busy_ptp_port: Option<u16>,
    busy_listener: Option<u8>,
    busy_udp: Option<u8>,
    ptp_sent: Vec<(u16, Ipv4Addr, u16, Vec<u8>)>,
    /// entry -> (fd, port, handle)
    udp: Vec<(u8, RawFd, u16, u32)>,
    udp_sent: Vec<(u32, Ipv4Addr, u16, Vec<u8>)>,
    music: Option<UnixStream>,
    music_fd: Option<RawFd>,
    music_opens: Vec<(u32, u8)>,
    music_states: Vec<(MusicState, String, String)>,
    music_closes: usize,
    /// the next this many MUSIC_OPENs answer BUSY (hassmic still ends the stream before)
    music_busy: u32,
    /// MUSIC_OPEN answers LIMIT (ten a minute used)
    music_limit: bool,
    /// MUSIC_OPENs asked for, whatever the answer
    music_open_tries: u32,
    volumes: Vec<u8>,
    volume_busy: bool,
    /// when each of `volumes` was set
    volume_at: Vec<u64>,
    /// answer VOLUME_SET as hassmic does (plugin.c: a bucket of ten refilled five a second, one of twenty refilled
    /// twenty a minute, BUSY over either), counting the BUSYs
    hassmic_rates: bool,
    vol_sec: Option<(f64, u64)>,
    vol_min: Option<(f64, u64)>,
    volume_busies: u32,
    store: HashMap<String, Vec<u8>>,
    watched: Vec<RawFd>,
    /// the host asks for the per-request trace
    tracing: bool,
    traces: Vec<String>,
}

impl Host for Mock {
    fn now_us(&self) -> u64 {
        let e = self.start.map_or(0, |s| s.elapsed().as_micros() as u64);
        1_000_000_000 + e + self.skew_us.get()
    }
    fn log(&mut self, line: &str) {
        eprintln!("[rx] {line}");
        self.logs.push(line.to_string());
    }
    fn tracing(&self) -> bool {
        self.tracing
    }
    fn trace(&mut self, line: &str) {
        eprintln!("[trace] {line}");
        self.traces.push(line.to_string());
    }
    fn listen(&mut self, entry: u8) -> HostResult<u16> {
        if self.busy_listener == Some(entry) { return Err(HostError::Busy); }
        Ok(LISTEN_BASE + u16::from(entry))
    }
    fn announce(&mut self, entry: u8, name: &str, txt: &[String]) -> HostResult<()> {
        self.announces.push((entry, name.to_string(), txt.to_vec()));
        Ok(())
    }
    fn withdraw(&mut self, entry: u8) {
        self.withdrawn.push(entry);
    }
    fn ptp_open(&mut self, port: u16) -> HostResult<RawFd> {
        if self.busy_ptp_port == Some(port) { return Err(HostError::Busy); }
        let s = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|_| HostError::Failed)?;
        s.set_nonblocking(true).map_err(|_| HostError::Failed)?;
        let local = s.local_addr().map_err(|_| HostError::Failed)?.port();
        let fd = s.into_raw_fd();
        self.ptp.push((port, fd, local));
        Ok(fd)
    }
    fn ptp_send(&mut self, from: u16, to: Ipv4Addr, port: u16, data: &[u8]) -> HostResult<()> {
        self.ptp_sent.push((from, to, port, data.to_vec()));
        Ok(())
    }
    fn udp_open(&mut self, entry: u8) -> HostResult<UdpSock> {
        if self.busy_udp == Some(entry) { return Err(HostError::Busy); }
        let s = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|_| HostError::Failed)?;
        s.set_nonblocking(true).map_err(|_| HostError::Failed)?;
        let port = s.local_addr().map_err(|_| HostError::Failed)?.port();
        let fd = s.into_raw_fd();
        let handle = u32::from(entry) + 1;
        self.udp.push((entry, fd, port, handle));
        Ok(UdpSock { fd, port, handle })
    }
    fn udp_peer(&mut self, _handle: u32, _to: Ipv4Addr, _port: u16) -> HostResult<()> {
        Ok(())
    }
    fn udp_sendto(&mut self, handle: u32, to: Ipv4Addr, port: u16, data: &[u8]) -> HostResult<()> {
        self.udp_sent.push((handle, to, port, data.to_vec()));
        Ok(())
    }
    fn music_open(&mut self, rate: u32, channels: u8) -> HostResult<RawFd> {
        self.music_open_tries += 1;
        if self.music.is_some() {
            return Err(HostError::Busy);
        }
        if self.music_busy > 0 {
            self.music_busy -= 1;
            return Err(HostError::Busy);
        }
        if self.music_limit {
            return Err(HostError::Limit);
        }
        let (ours, theirs) = UnixStream::pair().map_err(|_| HostError::Failed)?;
        ours.set_nonblocking(true).map_err(|_| HostError::Failed)?;
        theirs.set_nonblocking(true).map_err(|_| HostError::Failed)?;
        self.music = Some(ours);
        let fd = theirs.into_raw_fd();
        self.music_fd = Some(fd);
        self.music_opens.push((rate, channels));
        Ok(fd)
    }
    fn music_state(&mut self, state: MusicState, title: &str, artist: &str) {
        self.music_states.push((state, title.to_string(), artist.to_string()));
    }
    fn music_close(&mut self) {
        self.music = None;
        self.music_fd = None;
        self.music_closes += 1;
    }
    fn volume_set(&mut self, percent: u8) -> HostResult<()> {
        if self.volume_busy {
            return Err(HostError::Busy);
        }
        let now = self.now_us();
        if self.hassmic_rates {
            // plugin.c bucket_take / bucket_rate, in milliseconds as there
            let ms = now / 1000;
            let take = |b: &mut Option<(f64, u64)>, per_sec: f64, cap: f64| {
                let (mut t, at) = b.unwrap_or((cap, ms));
                t = (t + (ms - at) as f64 * per_sec / 1000.0).min(cap);
                let ok = t >= 1.0;
                *b = Some((if ok { t - 1.0 } else { t }, ms));
                ok
            };
            if !take(&mut self.vol_sec, 5.0, 10.0) || !take(&mut self.vol_min, 20.0 / 60.0, 20.0) {
                self.volume_busies += 1;
                return Err(HostError::Busy);
            }
        }
        self.volumes.push(percent);
        self.volume_at.push(now);
        Ok(())
    }
    fn store_get(&mut self, key: &str) -> HostResult<Option<Vec<u8>>> {
        Ok(self.store.get(key).cloned())
    }
    fn store_put(&mut self, key: &str, value: &[u8]) -> HostResult<()> {
        self.store.insert(key.to_string(), value.to_vec());
        Ok(())
    }
    fn watch(&mut self, fd: RawFd) {
        if !self.watched.contains(&fd) {
            self.watched.push(fd);
        }
    }
    fn unwatch(&mut self, fd: RawFd) {
        self.watched.retain(|&w| w != fd);
    }
}

struct Rig {
    rx: Receiver,
    h: Mock,
    listener: TcpListener,
}

struct Client {
    sock: TcpStream,
    server_fd: RawFd,
    cseq: u32,
    cipher: Option<HapChannel>,
    raw: Vec<u8>,
    plain: Vec<u8>,
    shared: Vec<u8>,
}

fn cfg(volume_mode: VolumeMode) -> Config {
    Config {
        name: "Kitchen".into(),
        volume_mode,
        latency_offset_ms: 0,
        rtsp_entry: 0,
        event_entry: 1,
        data_entry: 2,
        rc_entry: Some(3),
        rt_data_udp: 0,
        rt_control_udp: 1,
    }
}

fn dict(items: Vec<(&str, Value)>) -> Value {
    let mut d = Dictionary::new();
    for (k, v) in items {
        d.insert(k.to_string(), v);
    }
    Value::Dictionary(d)
}

fn bplist(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    plist::to_writer_binary(&mut out, v).unwrap();
    out
}

fn uint(v: u64) -> Value {
    Value::Integer(v.into())
}

fn get_u64(v: &Value, k: &str) -> Option<u64> {
    v.as_dictionary()?.get(k)?.as_unsigned_integer()
}

impl Rig {
    fn new(mode: VolumeMode) -> Rig {
        let mut h = Mock { start: Some(Instant::now()), ..Mock::default() };
        let mut rx = Receiver::new(cfg(mode));
        rx.start(&mut h);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        Rig { rx, h, listener }
    }

    /// A sender's connection to listen entry ENTRY, accepted by "the host".
    fn connect(&mut self, entry: u8) -> (TcpStream, RawFd) {
        self.connect_as(entry, None)
    }

    /// As [`Rig::connect`], the host saying it came from FROM (another sender's address: every test socket is
    /// 127.0.0.1's, and macOS has no other loopback address) when there is one.
    fn connect_as(&mut self, entry: u8, from: Option<Ipv4Addr>) -> (TcpStream, RawFd) {
        let client = TcpStream::connect(self.listener.local_addr().unwrap()).unwrap();
        let (server, peer) = self.listener.accept().unwrap();
        server.set_nonblocking(true).unwrap();
        client.set_nonblocking(true).unwrap();
        let fd = server.as_raw_fd();
        let SocketAddr::V4(mut peer) = peer else { panic!("v4") };
        if let Some(ip) = from {
            peer.set_ip(ip);
        }
        self.rx.accepted(&mut self.h, entry, OwnedFd::from(server), peer);
        (client, fd)
    }

    fn client(&mut self) -> Client {
        self.client_from(None)
    }

    /// A connection from another sender, at address IP (see [`Rig::connect_as`]).
    fn client_at(&mut self, ip: Ipv4Addr) -> Client {
        self.client_from(Some(ip))
    }

    fn client_from(&mut self, from: Option<Ipv4Addr>) -> Client {
        let (sock, server_fd) = self.connect_as(0, from);
        assert!(self.h.watched.contains(&server_fd), "the RTSP connection is watched");
        Client { sock, server_fd, cseq: 0, cipher: None, raw: Vec::new(), plain: Vec::new(), shared: Vec::new() }
    }

    fn pump(&mut self, fd: RawFd) {
        self.rx.readable(&mut self.h, fd);
    }

    /// Time moves only by `advance` from now on (so what the receiver and the Mock see never drifts apart).
    fn freeze_clock(&mut self) {
        let e = self.h.start.take().map_or(0, |s| s.elapsed().as_micros() as u64);
        self.h.skew_us.set(self.h.skew_us.get() + e);
    }

    fn advance(&mut self, us: u64) {
        self.h.skew_us.set(self.h.skew_us.get() + us);
        self.rx.tick(&mut self.h);
    }

    fn fd_of_udp(&self, entry: u8) -> (RawFd, u16) {
        let u = self.h.udp.iter().find(|u| u.0 == entry).unwrap();
        (u.1, u.2)
    }
}

impl Client {
    fn send_bytes(&mut self, bytes: &[u8]) {
        let wire = match self.cipher.as_mut() {
            Some(c) => c.encrypt(bytes).unwrap(),
            None => bytes.to_vec(),
        };
        self.sock.set_nonblocking(false).unwrap();
        self.sock.write_all(&wire).unwrap();
        self.sock.set_nonblocking(true).unwrap();
    }

    fn request_bytes(&mut self, method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
        self.cseq += 1;
        let mut s = format!("{method} {path} RTSP/1.0\r\nCSeq: {}\r\n", self.cseq);
        for (k, v) in headers {
            s.push_str(&format!("{k}: {v}\r\n"));
        }
        s.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
        let mut b = s.into_bytes();
        b.extend_from_slice(body);
        b
    }

    /// Bytes from the receiver, deciphered; None once it closed (what came before the end is kept).
    fn read_some(&mut self) -> Option<()> {
        let mut buf = [0u8; 65536];
        let mut open = true;
        loop {
            match self.sock.read(&mut buf) {
                Ok(0) => {
                    open = false;
                    break;
                }
                Ok(n) => self.raw.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => {
                    open = false;
                    break;
                }
            }
        }
        match self.cipher.as_mut() {
            Some(c) => {
                let p = c.decrypt(&mut self.raw).unwrap();
                self.plain.extend_from_slice(&p);
            }
            None => self.plain.append(&mut self.raw),
        }
        open.then_some(())
    }

    fn response(&mut self, rig: &mut Rig) -> Response {
        for _ in 0..200 {
            rig.pump(self.server_fd);
            let alive = self.read_some();
            if let Some((r, n)) = parse_response(&self.plain).unwrap() {
                self.plain.drain(..n);
                return r;
            }
            assert!(alive.is_some(), "the receiver closed the connection without a reply");
            std::thread::sleep(Duration::from_millis(2));
        }
        panic!("no reply");
    }

    fn request(&mut self, rig: &mut Rig, method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> Response {
        let b = self.request_bytes(method, path, headers, body);
        self.send_bytes(&b);
        let r = self.response(rig);
        assert_eq!(r.header("CSeq"), Some(self.cseq.to_string().as_str()), "{method} {path}: CSeq echoed");
        assert_eq!(r.header("Server"), Some("AirTunes/366.0"));
        r
    }

    fn plist_request(&mut self, rig: &mut Rig, method: &str, path: &str, v: &Value) -> Response {
        let body = bplist(v);
        self.request(rig, method, path, &[("Content-Type", "application/x-apple-binary-plist")], &body)
    }

    /// Whether the receiver closed the connection (after it had the chance to).
    fn closed(&mut self, rig: &mut Rig) -> bool {
        for _ in 0..50 {
            rig.pump(self.server_fd);
            if self.read_some().is_none() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        false
    }

    /// Transient pair-setup (PIN 3939), then the encrypted channel.
    fn pair(&mut self, rig: &mut Rig) {
        let mut t = TransientSetup::new("3939");
        let hdr = [("Content-Type", "application/octet-stream"), ("X-Apple-HKP", "4")];
        let r = self.request(rig, "POST", "/pair-setup", &hdr, &t.m1());
        assert_eq!(r.status, 200);
        let m3 = t.m3(&r.body).unwrap();
        let r = self.request(rig, "POST", "/pair-setup", &hdr, &m3);
        assert_eq!(r.status, 200);
        let k = t.finish(&r.body).unwrap();
        self.cipher = Some(HapChannel::client(&k, ChannelKind::Control));
        self.shared = k;
    }

    fn setup_session(&mut self, rig: &mut Rig, group: &str) -> Value {
        let tpi = dict(vec![("Addresses", Value::Array(vec![Value::String("127.0.0.1".into())])), ("ID", Value::String("x".into()))]);
        let v = dict(vec![
            ("timingProtocol", Value::String("PTP".into())),
            ("groupUUID", Value::String(group.into())),
            ("groupContainsGroupLeader", Value::Boolean(false)),
            ("name", Value::String("Test iPhone".into())),
            ("timingPeerInfo", tpi),
        ]);
        let r = self.plist_request(rig, "SETUP", "rtsp://127.0.0.1/1", &v);
        assert_eq!(r.status, 200);
        assert_eq!(r.header("Content-Type"), Some("application/x-apple-binary-plist"));
        plist::from_bytes::<Value>(&r.body).unwrap()
    }

    fn setup_stream(&mut self, rig: &mut Rig, stream: Value) -> Value {
        let v = dict(vec![("streams", Value::Array(vec![stream]))]);
        let r = self.plist_request(rig, "SETUP", "rtsp://127.0.0.1/1", &v);
        assert_eq!(r.status, 200);
        plist::from_bytes::<Value>(&r.body).unwrap()
    }
}

fn buffered_stream() -> Value {
    dict(vec![
        ("type", uint(103)),
        ("audioFormat", uint(0x40_0000)),
        ("ct", uint(4)),
        ("spf", uint(1024)),
        ("sr", uint(44100)),
        ("shk", Value::Data(vec![7; 32])),
        ("controlPort", uint(6001)),
    ])
}

fn txt_value(txt: &[String], key: &str) -> Option<String> {
    txt.iter().find_map(|t| t.strip_prefix(&format!("{key}=")).map(str::to_string))
}

#[test]
fn started_announces_and_keeps_its_identity() {
    let rig = Rig::new(VolumeMode::Ignore);
    let a: Vec<_> = rig.h.announces.iter().map(|(e, n, _)| (*e, n.clone())).collect();
    assert_eq!(a.len(), 2, "{a:?}");
    assert_eq!(a[0], (0, "Kitchen".to_string()));
    assert_eq!(a[1].0, 1);
    assert!(a[1].1.ends_with("@Kitchen") && a[1].1.len() == 12 + 1 + 7, "{}", a[1].1);
    let txt = &rig.h.announces[0].2;
    assert_eq!(txt_value(txt, "flags").as_deref(), Some("0x4"));
    assert_eq!(txt_value(txt, "features").as_deref(), Some("0x401C4A00,0x5C340"));
    let id = rig.rx.device_id().unwrap().to_string();
    assert_eq!(txt_value(txt, "deviceid"), Some(id.clone()));
    assert!(rig.h.store.contains_key("identity"));
    // a second start from the same storage is the same device
    let mut h2 = Mock { start: Some(Instant::now()), store: rig.h.store.clone(), ..Mock::default() };
    let mut rx2 = Receiver::new(cfg(VolumeMode::Ignore));
    rx2.start(&mut h2);
    assert_eq!(rx2.device_id(), Some(id.as_str()));
    assert_eq!(h2.announces[0].2, rig.h.announces[0].2);
    // the PTP ports and the realtime UDP ports are watched
    assert_eq!(rig.h.ptp.len(), 2);
    for (_, fd, _) in &rig.h.ptp {
        assert!(rig.h.watched.contains(fd));
    }
    for (_, fd, _, _) in &rig.h.udp {
        assert!(rig.h.watched.contains(fd));
    }
    assert!(rig.rx.next_wakeup_us().is_some());
}

#[test]
fn answers_like_shairport_sync() {
    let mut rig = Rig::new(VolumeMode::Ignore);
    let mut c = rig.client();
    let r = c.request(&mut rig, "OPTIONS", "*", &[], &[]);
    assert_eq!(r.status, 200);
    assert_eq!(r.header("Public"), Some("ANNOUNCE, SETUP, RECORD, PAUSE, FLUSH, FLUSHBUFFERED, TEARDOWN, OPTIONS, POST, GET, PUT"));

    // GET /info: stage 2 (no body), stage 1 (a qualifier), and a plist without one (400)
    let r = c.request(&mut rig, "GET", "/info", &[], &[]);
    assert_eq!(r.status, 200);
    let info = plist::from_bytes::<Value>(&r.body).unwrap();
    assert_eq!(info.as_dictionary().unwrap().get("name").and_then(Value::as_string), Some("Kitchen"));
    assert_eq!(get_u64(&info, "features"), Some(0x5_C340_401C_4A00), "shairport-sync 5.6.3 with metadata: bit 50");
    assert_eq!(get_u64(&info, "statusFlags"), Some(4));
    let sender = info.as_dictionary().unwrap().get("senderAddress").and_then(Value::as_string).unwrap();
    assert!(sender.starts_with("127.0.0.1:"), "{sender}");
    assert_eq!(info.as_dictionary().unwrap().get("initialVolume").and_then(Value::as_real), Some(-24.0));
    let q = dict(vec![("qualifier", Value::Array(vec![Value::String("txtAirPlay".into())]))]);
    assert_eq!(c.plist_request(&mut rig, "GET", "/info", &q).status, 200);
    assert_eq!(c.plist_request(&mut rig, "GET", "/info", &dict(vec![])).status, 400);
    assert_eq!(c.request(&mut rig, "GET", "/other", &[], &[]).status, 501);
    assert_eq!(c.request(&mut rig, "ANNOUNCE", "rtsp://x/1", &[], &[]).status, 501);
    assert_eq!(c.request(&mut rig, "SETRATE", "rtsp://x/1", &[], &[]).status, 501);
    // SETUP without a plist, or streams before a session SETUP
    assert_eq!(c.request(&mut rig, "SETUP", "rtsp://x/1", &[], &[]).status, 501);
    let streams = dict(vec![("streams", Value::Array(vec![buffered_stream()]))]);
    assert_eq!(c.plist_request(&mut rig, "SETUP", "rtsp://x/1", &streams).status, 501);
    let ntp = dict(vec![("timingProtocol", Value::String("NTP".into()))]);
    assert_eq!(c.plist_request(&mut rig, "SETUP", "rtsp://x/1", &ntp).status, 501);
    // FLUSH from a connection that does not play: 451
    assert_eq!(c.request(&mut rig, "FLUSH", "rtsp://x/1", &[("RTP-Info", "seq=1;rtptime=5")], &[]).status, 451);
    let r = c.request(&mut rig, "RECORD", "rtsp://x/1", &[], &[]);
    assert_eq!((r.status, r.header("Audio-Latency")), (200, Some("0")));
    // the volume a sender is offered
    let r = c.request(&mut rig, "GET_PARAMETER", "rtsp://x/1", &[("Content-Type", "text/parameters")], b"volume\r\n");
    assert_eq!(r.body, b"\r\nvolume: -24.000000\r\n");
    // POSTs shairport-sync answers 200
    for p in ["/feedback", "/command", "/audioMode", "/pair-pin-start", "/unknown"] {
        let r = c.request(&mut rig, "POST", p, &[], &[]);
        assert_eq!((r.status, r.body.len()), (200, 0), "{p}");
    }
    let mut fp = vec![0x46, 0x50, 0x4c, 0x59, 3, 1, 1, 0, 0, 0, 0, 4, 2, 0, 2, 0xbb];
    let r = c.request(&mut rig, "POST", "/fp-setup", &[("Content-Type", "application/octet-stream")], &fp);
    assert_eq!((r.status, r.body.len(), r.body.get(13).copied()), (200, 142, Some(2)));
    fp[6] = 3;
    fp.extend_from_slice(&[0x55; 20]);
    let r = c.request(&mut rig, "POST", "/fp-setup", &[], &fp);
    assert_eq!(&r.body[12..], &[0x55; 20]);
    // a pair-verify that is not one: 470
    assert_eq!(c.request(&mut rig, "POST", "/pair-verify", &[], &[1, 2, 3]).status, 470);

    // two requests in one write: two replies, in order
    let mut two = c.request_bytes("OPTIONS", "*", &[], &[]);
    two.extend(c.request_bytes("GET_PARAMETER", "rtsp://x/1", &[], b"volume\r\n"));
    c.send_bytes(&two);
    let r1 = c.response(&mut rig);
    let r2 = c.response(&mut rig);
    assert_eq!(r1.header("CSeq"), Some((c.cseq - 1).to_string().as_str()));
    assert_eq!(r2.header("CSeq"), Some(c.cseq.to_string().as_str()));
    assert!(r2.body.starts_with(b"\r\nvolume:"));

    // something that is not RTSP: 400, then the connection closes
    c.send_bytes(b"\x00\x01garbage\r\n\r\n");
    let r = c.response(&mut rig);
    assert_eq!(r.status, 400);
    assert!(c.closed(&mut rig));
}

#[test]
fn pairing_then_encryption_then_a_forged_frame_closes() {
    let mut rig = Rig::new(VolumeMode::Ignore);
    let mut c = rig.client();
    // the M1 of a pair-setup that has been started: out of order is 470
    let r = c.request(&mut rig, "POST", "/pair-setup", &[], &[6, 1, 3]);
    assert_eq!(r.status, 470);
    c.pair(&mut rig);
    assert_eq!(c.shared.len(), 64);
    // encrypted both ways now
    let r = c.request(&mut rig, "OPTIONS", "*", &[], &[]);
    assert_eq!(r.status, 200);
    let r = c.request(&mut rig, "GET", "/info", &[], &[]);
    assert_eq!(r.status, 200);
    // a frame that does not decipher: closed
    c.sock.set_nonblocking(false).unwrap();
    c.sock.write_all(&[10, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).unwrap();
    c.sock.set_nonblocking(true).unwrap();
    assert!(c.closed(&mut rig));
}

#[test]
fn a_stream_setup_takes_over_and_the_txt_follows() {
    let mut rig = Rig::new(VolumeMode::Ignore);
    let (ctl_port, data_port) = (rig.fd_of_udp(1).1, LISTEN_BASE + 2);
    let mut a = rig.client();
    a.pair(&mut rig);
    let s1 = a.setup_session(&mut rig, "11111111-2222-3333-4444-555555555555");
    assert_eq!(get_u64(&s1, "eventPort"), Some(u64::from(LISTEN_BASE + 1)));
    assert_eq!(get_u64(&s1, "timingPort"), Some(0));
    let tpi = s1.as_dictionary().unwrap().get("timingPeerInfo").and_then(Value::as_dictionary).unwrap();
    assert_eq!(tpi.get("ID").and_then(Value::as_string), Some("127.0.0.1"));
    assert!(!rig.rx.session_active(), "the first SETUP does not take the play lock");
    let s2 = a.setup_stream(&mut rig, buffered_stream());
    let st = &s2.as_dictionary().unwrap().get("streams").and_then(Value::as_array).unwrap()[0];
    assert_eq!(get_u64(st, "type"), Some(103));
    assert_eq!(get_u64(st, "dataPort"), Some(u64::from(data_port)));
    assert_eq!(get_u64(st, "audioBufferSize"), Some(8 * 1024 * 1024));
    assert_eq!(get_u64(st, "controlPort"), Some(u64::from(ctl_port)));
    assert!(rig.rx.session_active());
    assert_eq!(rig.h.music_opens, vec![(44100, 2)]);
    assert_eq!(rig.h.music_states.last().map(|s| s.0), Some(MusicState::Playing));
    assert_eq!(rig.h.music_states.last().map(|s| s.2.as_str()), Some("Test iPhone"));
    // the TXT now says a session is active, in the sender's group
    let last = rig.h.announces.iter().rev().find(|a| a.0 == 0).unwrap();
    assert_eq!(txt_value(&last.2, "flags").as_deref(), Some("0x20004"));
    assert_eq!(txt_value(&last.2, "gid").as_deref(), Some("11111111-2222-3333-4444-555555555555"));
    let raop = rig.h.announces.iter().rev().find(|a| a.0 == 1).unwrap();
    assert_eq!(txt_value(&raop.2, "sf").as_deref(), Some("0x20004"));
    // the output takes silence until there is something to play
    let fd = rig.h.music_fd.unwrap();
    rig.rx.music_writable(&mut rig.h, fd);
    let mut got = vec![0u8; 1 << 20];
    let n = rig.h.music.as_mut().unwrap().read(&mut got).unwrap();
    assert!(n >= 3528 && n.is_multiple_of(4), "{n} bytes");
    assert!(got[..n].iter().all(|&b| b == 0));

    // a second sender takes over: the first one's connection closes
    let mut b = rig.client();
    b.pair(&mut rig);
    b.setup_session(&mut rig, "66666666-2222-3333-4444-555555555555");
    b.setup_stream(&mut rig, buffered_stream());
    assert!(a.closed(&mut rig), "the first sender's connection was closed");
    assert_eq!(rig.h.music_opens.len(), 2);
    assert!(rig.h.logs.iter().any(|l| l.contains("taken over")));

    // a stream TEARDOWN keeps the session; the output plays silence a little longer (for a next stream of the same
    // format to go on in it), then closes; the session TEARDOWN closes the connection
    let td = dict(vec![("streams", Value::Array(vec![dict(vec![("type", uint(103))])]))]);
    assert_eq!(b.plist_request(&mut rig, "TEARDOWN", "rtsp://x/1", &td).status, 200);
    assert!(rig.rx.session_active());
    assert_eq!(rig.h.music_closes, 1);
    rig.advance(6_000_000);
    assert_eq!(rig.h.music_closes, 2);
    assert_eq!(rig.h.music_states.last().map(|s| s.0), Some(MusicState::Stopped));
    // no plist: nothing happens
    assert_eq!(b.request(&mut rig, "TEARDOWN", "rtsp://x/1", &[], &[]).status, 200);
    assert!(rig.rx.session_active());
    let r = b.plist_request(&mut rig, "TEARDOWN", "rtsp://x/1", &dict(vec![]));
    assert_eq!((r.status, r.header("Connection")), (200, Some("close")));
    assert!(b.closed(&mut rig));
    assert!(!rig.rx.session_active());
    // the TXT goes back (ANNOUNCE is held to five at once, then one every 10 s: it may take a while)
    for _ in 0..30 {
        rig.advance(1_000_000);
    }
    let last = rig.h.announces.iter().rev().find(|a| a.0 == 0).unwrap();
    assert_eq!(txt_value(&last.2, "flags").as_deref(), Some("0x4"));
    assert_eq!(txt_value(&last.2, "gid"), txt_value(&last.2, "pi"));
    // never more than five in any ten seconds' window after the start
    assert!(rig.h.announces.len() <= 2 + 5 + 3, "{} announces", rig.h.announces.len());
}

#[test]
fn device_volume_follows_the_sender_within_hassmics_rates() {
    let mut rig = Rig::new(VolumeMode::Device);
    rig.rx.volume(&mut rig.h, 30);
    let mut c = rig.client();
    c.pair(&mut rig);
    // the device's volume is what a sender is offered
    let r = c.request(&mut rig, "GET_PARAMETER", "rtsp://x/1", &[], b"volume\r\n");
    assert_eq!(r.body, b"\r\nvolume: -21.000000\r\n");
    c.setup_session(&mut rig, "g");
    c.setup_stream(&mut rig, buffered_stream());
    let set = |c: &mut Client, rig: &mut Rig, db: &str| {
        let r = c.request(rig, "SET_PARAMETER", "rtsp://x/1", &[("Content-Type", "text/parameters")], format!("volume: {db}\r\n").as_bytes());
        assert_eq!(r.status, 200);
    };
    set(&mut c, &mut rig, "-15.000000");
    assert_eq!(rig.h.volumes, vec![50]);
    // a slider dragged: many changes in a burst, few VOLUME_SETs, the last one wins
    for i in 0..20 {
        set(&mut c, &mut rig, &format!("{:.6}", -15.0 + f64::from(i) * 0.5));
    }
    assert!(rig.h.volumes.len() <= 4, "{:?}", rig.h.volumes);
    for _ in 0..20 {
        rig.advance(500_000);
    }
    assert_eq!(rig.h.volumes.last(), Some(&82), "{:?}", rig.h.volumes);
    // mute
    set(&mut c, &mut rig, "-144.000000");
    for _ in 0..10 {
        rig.advance(500_000);
    }
    assert_eq!(rig.h.volumes.last(), Some(&0));
    // the device's own volume is what GET_PARAMETER says now
    rig.rx.volume(&mut rig.h, 100);
    let r = c.request(&mut rig, "GET_PARAMETER", "rtsp://x/1", &[], b"volume\r\n");
    assert_eq!(r.body, b"\r\nvolume: 0.000000\r\n");
}

#[test]
fn ignore_and_software_modes_leave_the_device_volume() {
    for mode in [VolumeMode::Ignore, VolumeMode::Software] {
        let mut rig = Rig::new(mode);
        let mut c = rig.client();
        c.setup_session(&mut rig, "g");
        c.setup_stream(&mut rig, buffered_stream());
        let r = c.request(&mut rig, "SET_PARAMETER", "rtsp://x/1", &[("Content-Type", "text/parameters")], b"volume: -15.000000\r\n");
        assert_eq!(r.status, 200);
        rig.advance(1_000_000);
        assert!(rig.h.volumes.is_empty());
        let r = c.request(&mut rig, "GET_PARAMETER", "rtsp://x/1", &[], b"volume\r\n");
        assert_eq!(r.body, b"\r\nvolume: -15.000000\r\n");
    }
}

fn s(v: &str) -> Value {
    Value::String(v.into())
}

/// A `POST /command` now-playing body as iOS sends it (feature bit 50): KEYS under params.params, named without
/// their `kMRMediaRemoteNowPlayingInfo` prefix.
fn npi_body(policy: &str, keys: &[(&str, Value)]) -> Vec<u8> {
    let inner: Vec<(String, Value)> = keys.iter().map(|(k, v)| (format!("kMRMediaRemoteNowPlayingInfo{k}"), v.clone())).collect();
    let mut d = Dictionary::new();
    for (k, v) in inner {
        d.insert(k, v);
    }
    bplist(&dict(vec![
        ("type", s("updateMRNowPlayingInfo")),
        ("params", dict(vec![("type", s("npi-text")), ("mergePolicy", s(policy)), ("params", Value::Dictionary(d))])),
    ]))
}

/// The title and artist of the last MUSIC_STATE.
fn shown(rig: &Rig) -> (String, String) {
    rig.h.music_states.last().map(|s| (s.1.clone(), s.2.clone())).unwrap_or_default()
}

fn command(c: &mut Client, rig: &mut Rig, body: &[u8]) -> u16 {
    c.request(rig, "POST", "/command", &[("Content-Type", "application/x-apple-binary-plist")], body).status
}

#[test]
fn now_playing_from_post_command_shows_the_principals_track() {
    let mut rig = Rig::new(VolumeMode::Ignore);
    rig.h.tracing = true;
    let mut c = rig.client();
    c.pair(&mut rig);
    c.setup_session(&mut rig, "g");
    // what iOS sends before the stream's SETUP: the commands it takes, then what plays (with its cover art)
    let cmds = bplist(&dict(vec![("type", s("updateMRSupportedCommands")), ("params", dict(vec![("mrSupportedCommandsFromSender", Value::Array(vec![]))]))]));
    assert_eq!(command(&mut c, &mut rig, &cmds), 200);
    let first = npi_body(
        "replace",
        &[("Title", s("Song One")), ("Artist", s("Artist One")), ("Album", s("Album")), ("UniqueIdentifier", uint(11)), ("ArtworkData", Value::Data(vec![0xFF; 200_000]))],
    );
    assert_eq!(command(&mut c, &mut rig, &first), 200);
    assert!(rig.h.music_states.is_empty(), "nothing plays yet");
    c.setup_stream(&mut rig, buffered_stream());
    assert_eq!(rig.h.music_states.last().map(|s| s.0), Some(MusicState::Playing));
    assert_eq!(shown(&rig), ("Song One".into(), "Artist One".into()), "the track said before the stream's SETUP");
    // a merge with only the position keeps it (no MUSIC_STATE for nothing new)
    let n = rig.h.music_states.len();
    assert_eq!(command(&mut c, &mut rig, &npi_body("merge", &[("ElapsedTime", Value::Real(4.0)), ("UniqueIdentifier", uint(11))])), 200);
    assert_eq!(rig.h.music_states.len(), n);
    // the next track
    assert_eq!(command(&mut c, &mut rig, &npi_body("replace", &[("Title", s("Song Two")), ("Artist", s("Artist Two")), ("UniqueIdentifier", uint(12))])), 200);
    assert_eq!(shown(&rig), ("Song Two".into(), "Artist Two".into()));
    // a merge naming another track starts over: never the old title with the new track
    assert_eq!(command(&mut c, &mut rig, &npi_body("merge", &[("UniqueIdentifier", uint(13)), ("Artist", s("Artist Three"))])), 200);
    assert_eq!(shown(&rig), ("AirPlay".into(), "Artist Three".into()));
    // other commands, garbage, /audioMode: 200, nothing changes
    let state = bplist(&dict(vec![("type", s("updateMRPlaybackState")), ("params", dict(vec![("mrPlaybackState", uint(2))]))]));
    let n = rig.h.music_states.len();
    assert_eq!(command(&mut c, &mut rig, &state), 200);
    assert_eq!(command(&mut c, &mut rig, b"bplist00 not really"), 200);
    assert_eq!(c.request(&mut rig, "POST", "/audioMode", &[("Content-Type", "application/x-apple-binary-plist")], &bplist(&dict(vec![("audioMode", s("default"))]))).status, 200);
    assert_eq!(rig.h.music_states.len(), n);

    // another sender's connection (another address) says something else: not shown (it does not play)
    let mut other = rig.client_at(Ipv4Addr::new(192, 0, 2, 7));
    other.pair(&mut rig);
    other.setup_session(&mut rig, "h");
    assert_eq!(command(&mut other, &mut rig, &npi_body("replace", &[("Title", s("Not Playing"))])), 200);
    assert_eq!(shown(&rig).1, "Artist Three");
    // ... until it takes over: then its track shows
    other.setup_stream(&mut rig, buffered_stream());
    assert!(c.closed(&mut rig));
    assert_eq!(rig.h.music_states.iter().rev().find(|s| s.0 == MusicState::Playing).map(|s| s.1.as_str()), Some("Not Playing"));

    // the trace: one line a request, the keys and the cover art's size, never a value but `type`
    let t: Vec<&String> = rig.h.traces.iter().filter(|t| t.contains("POST /command")).collect();
    assert!(t.len() >= 8, "{t:?}");
    let replace = t.iter().find(|l| l.contains("artwork 200000 B")).expect("the first now-playing line");
    assert!(replace.contains("type=updateMRNowPlayingInfo npi-text replace [Title,Artist,Album,UniqueIdentifier,ArtworkData]"), "{replace}");
    assert!(replace.ends_with("-> 200 - 0"), "{replace}");
    assert!(rig.h.traces.iter().all(|l| !l.contains("Song One") && !l.contains("Artist One")), "no metadata values");
    let pair = rig.h.traces.iter().find(|l| l.contains("POST /pair-setup")).expect("pairing traced");
    assert!(pair.contains(" plain ") && !pair.contains('{'), "no pairing body: {pair}");
    assert!(rig.h.traces.iter().any(|l| l.contains(" open")) && rig.h.traces.iter().any(|l| l.contains(" closed (")));
    // the session ends: nothing is said to play any more
    let r = other.plist_request(&mut rig, "TEARDOWN", "rtsp://x/1", &dict(vec![]));
    assert_eq!(r.status, 200);
    assert!(other.closed(&mut rig));
    let mut third = rig.client();
    third.setup_session(&mut rig, "k");
    third.setup_stream(&mut rig, buffered_stream());
    assert_eq!(shown(&rig), ("AirPlay".into(), "Test iPhone".into()));
}

#[test]
fn now_playing_on_the_senders_remote_control_connection_is_shown() {
    let mut rig = Rig::new(VolumeMode::Ignore);
    // one sender: its PTP connection plays, its remote-control-only connection carries the now-playing info
    // (shairport-sync keeps one store for every connection, metadata_hub_handle_command_plist.c:74-125)
    let mut pc = rig.client();
    pc.pair(&mut rig);
    pc.setup_session(&mut rig, "g");
    pc.setup_stream(&mut rig, buffered_stream());
    let mut rc = rig.client();
    rc.pair(&mut rig);
    let v = dict(vec![("timingProtocol", Value::String("None".into())), ("isRemoteControlOnly", Value::Boolean(true))]);
    assert_eq!(rc.plist_request(&mut rig, "SETUP", "rtsp://127.0.0.1/1", &v).status, 200);
    assert_eq!(shown(&rig), ("AirPlay".into(), "Test iPhone".into()));
    assert_eq!(command(&mut rc, &mut rig, &npi_body("replace", &[("Title", s("Song RC")), ("Artist", s("Artist RC")), ("UniqueIdentifier", uint(5))])), 200);
    assert_eq!(shown(&rig), ("Song RC".into(), "Artist RC".into()), "from the sender that plays, whichever connection");
    // one store: a merge on the PTP connection keeps the title said on the other
    assert_eq!(command(&mut pc, &mut rig, &npi_body("merge", &[("Artist", s("Artist PTP"))])), 200);
    assert_eq!(shown(&rig), ("Song RC".into(), "Artist PTP".into()));
    // another sender (another address) never changes it, on any connection
    let mut other = rig.client_at(Ipv4Addr::new(192, 0, 2, 7));
    other.pair(&mut rig);
    assert_eq!(other.plist_request(&mut rig, "SETUP", "rtsp://127.0.0.1/1", &v).status, 200);
    let n = rig.h.music_states.len();
    assert_eq!(command(&mut other, &mut rig, &npi_body("replace", &[("Title", s("Not Playing"))])), 200);
    assert_eq!(rig.h.music_states.len(), n);
    assert_eq!(shown(&rig), ("Song RC".into(), "Artist PTP".into()));
}

#[test]
fn now_playing_said_on_the_remote_control_connection_before_play_is_shown_when_it_plays() {
    let mut rig = Rig::new(VolumeMode::Ignore);
    let rc_setup = dict(vec![("timingProtocol", Value::String("None".into())), ("isRemoteControlOnly", Value::Boolean(true))]);
    // the sender's remote-control connection says what plays before its PTP connection plays
    let mut pc = rig.client();
    pc.pair(&mut rig);
    pc.setup_session(&mut rig, "g");
    let mut rc = rig.client();
    rc.pair(&mut rig);
    assert_eq!(rc.plist_request(&mut rig, "SETUP", "rtsp://127.0.0.1/1", &rc_setup).status, 200);
    assert_eq!(command(&mut rc, &mut rig, &npi_body("replace", &[("Title", s("Said Early")), ("Artist", s("RC"))])), 200);
    // another sender's, newer, is never taken
    let mut other = rig.client_at(Ipv4Addr::new(192, 0, 2, 7));
    other.pair(&mut rig);
    assert_eq!(other.plist_request(&mut rig, "SETUP", "rtsp://127.0.0.1/1", &rc_setup).status, 200);
    assert_eq!(command(&mut other, &mut rig, &npi_body("replace", &[("Title", s("Not Mine"))])), 200);
    pc.setup_stream(&mut rig, buffered_stream());
    assert_eq!(shown(&rig), ("Said Early".into(), "RC".into()), "carried over from the sender's other connection");
    // the store goes on from there: a merge on the PTP connection keeps the title
    assert_eq!(command(&mut pc, &mut rig, &npi_body("merge", &[("Artist", s("PTP"))])), 200);
    assert_eq!(shown(&rig), ("Said Early".into(), "PTP".into()));

    // a connection's own, newer than its remote-control connection's, is what it starts with
    let mut rig = Rig::new(VolumeMode::Ignore);
    let mut rc = rig.client();
    rc.pair(&mut rig);
    assert_eq!(rc.plist_request(&mut rig, "SETUP", "rtsp://127.0.0.1/1", &rc_setup).status, 200);
    assert_eq!(command(&mut rc, &mut rig, &npi_body("replace", &[("Title", s("Older")), ("Artist", s("RC"))])), 200);
    let mut pc = rig.client();
    pc.pair(&mut rig);
    pc.setup_session(&mut rig, "g");
    assert_eq!(command(&mut pc, &mut rig, &npi_body("replace", &[("Title", s("Newer")), ("Artist", s("PTP"))])), 200);
    pc.setup_stream(&mut rig, buffered_stream());
    assert_eq!(shown(&rig), ("Newer".into(), "PTP".into()));
}

#[test]
fn a_new_principal_of_the_same_sender_keeps_the_merged_now_playing() {
    let mut rig = Rig::new(VolumeMode::Ignore);
    let rc_setup = dict(vec![("timingProtocol", Value::String("None".into())), ("isRemoteControlOnly", Value::Boolean(true))]);
    // the sender's PTP connection says the track and artist, its remote-control connection (accepted after) merges
    // a new title: both connections then hold an update of the same age
    let mut pc = rig.client();
    pc.pair(&mut rig);
    pc.setup_session(&mut rig, "g");
    pc.setup_stream(&mut rig, buffered_stream());
    let mut rc = rig.client();
    rc.pair(&mut rig);
    assert_eq!(rc.plist_request(&mut rig, "SETUP", "rtsp://127.0.0.1/1", &rc_setup).status, 200);
    assert_eq!(command(&mut pc, &mut rig, &npi_body("replace", &[("Title", s("A")), ("Artist", s("X"))])), 200);
    assert_eq!(command(&mut rc, &mut rig, &npi_body("merge", &[("Title", s("A2"))])), 200);
    assert_eq!(shown(&rig), ("A2".into(), "X".into()));
    // a new connection of the same sender takes over while the old one is still open: the merged store goes on,
    // never the remote-control connection's part of it
    let mut n = rig.client();
    n.pair(&mut rig);
    n.setup_session(&mut rig, "g");
    n.setup_stream(&mut rig, buffered_stream());
    assert!(pc.closed(&mut rig));
    assert_eq!(shown(&rig), ("A2".into(), "X".into()), "the artist said on the PTP connection is kept");
}

#[test]
fn now_playing_of_an_ended_session_is_not_shown_for_the_next() {
    let mut rig = Rig::new(VolumeMode::Ignore);
    let rc_setup = dict(vec![("timingProtocol", Value::String("None".into())), ("isRemoteControlOnly", Value::Boolean(true))]);
    // the sender plays; its long-lived remote-control connection says what plays
    let mut pc = rig.client();
    pc.pair(&mut rig);
    pc.setup_session(&mut rig, "g");
    pc.setup_stream(&mut rig, buffered_stream());
    let mut rc = rig.client();
    rc.pair(&mut rig);
    assert_eq!(rc.plist_request(&mut rig, "SETUP", "rtsp://127.0.0.1/1", &rc_setup).status, 200);
    assert_eq!(command(&mut rc, &mut rig, &npi_body("replace", &[("Title", s("Song A")), ("Artist", s("X"))])), 200);
    assert_eq!(shown(&rig), ("Song A".into(), "X".into()));
    // the session ends; the remote-control connection stays open
    assert_eq!(pc.plist_request(&mut rig, "TEARDOWN", "rtsp://x/1", &dict(vec![])).status, 200);
    assert!(pc.closed(&mut rig));
    // a later session of the same sender that says nothing (yet): the fallback, never the earlier session's track
    let mut n = rig.client();
    n.pair(&mut rig);
    n.setup_session(&mut rig, "g");
    n.setup_stream(&mut rig, buffered_stream());
    assert_eq!(shown(&rig), ("AirPlay".into(), "Test iPhone".into()));
    // what the remote-control connection says from now on is shown, and carried as before
    assert_eq!(command(&mut rc, &mut rig, &npi_body("replace", &[("Title", s("Song B")), ("Artist", s("Y"))])), 200);
    assert_eq!(shown(&rig), ("Song B".into(), "Y".into()));
    // said on the remote-control connection between the sessions: still carried into the next
    assert_eq!(n.plist_request(&mut rig, "TEARDOWN", "rtsp://x/1", &dict(vec![])).status, 200);
    assert!(n.closed(&mut rig));
    assert_eq!(command(&mut rc, &mut rig, &npi_body("replace", &[("Title", s("Song C")), ("Artist", s("Z"))])), 200);
    let mut m = rig.client();
    m.pair(&mut rig);
    m.setup_session(&mut rig, "g");
    m.setup_stream(&mut rig, buffered_stream());
    assert_eq!(shown(&rig), ("Song C".into(), "Z".into()));
}

#[test]
fn a_body_too_large_to_keep_is_skipped_and_the_session_goes_on() {
    let mut rig = Rig::new(VolumeMode::Ignore);
    rig.h.tracing = true;
    let mut c = rig.client();
    c.pair(&mut rig);
    c.setup_session(&mut rig, "g");
    c.setup_stream(&mut rig, buffered_stream());
    assert_eq!(command(&mut c, &mut rig, &npi_body("replace", &[("Title", s("Kept")), ("Artist", s("Who"))])), 200);
    // a now-playing plist whose cover art is past 1 MiB, then a request right behind it (pipelined)
    let big = npi_body("replace", &[("Title", s("Too Big")), ("ArtworkData", Value::Data(vec![0xFF; 1_300_000]))]);
    let mut bytes = c.request_bytes("POST", "/command", &[("Content-Type", "application/x-apple-binary-plist")], &big);
    let big_cseq = c.cseq;
    bytes.extend(c.request_bytes("GET_PARAMETER", "rtsp://x/1", &[("Content-Type", "text/parameters")], b"volume\r\n"));
    let next_cseq = c.cseq;
    let wire = c.cipher.as_mut().unwrap().encrypt(&bytes).unwrap();
    assert!(feed(&mut rig, &mut c, &wire), "the connection stays");
    let r = c.response(&mut rig);
    assert_eq!((r.status, r.header("CSeq")), (200, Some(big_cseq.to_string().as_str())), "POST answered 200 as shairport-sync does");
    let r = c.response(&mut rig);
    assert_eq!((r.status, r.header("CSeq")), (200, Some(next_cseq.to_string().as_str())), "and the next request in order");
    assert!(r.body.starts_with(b"\r\nvolume: "));
    assert!(rig.rx.session_active());
    // what it said is not read, and the track said before is not shown for it (shairport-sync starts over on the
    // "replace" it reads): the fallback, never the previous track's title
    assert_eq!(shown(&rig), ("AirPlay".into(), "Test iPhone".into()), "the previous track is not shown for the new one");
    // a merge with only the position keeps the fallback; the next update with a title shows it
    assert_eq!(command(&mut c, &mut rig, &npi_body("merge", &[("ElapsedTime", Value::Real(4.0))])), 200);
    assert_eq!(shown(&rig), ("AirPlay".into(), "Test iPhone".into()));
    assert_eq!(command(&mut c, &mut rig, &npi_body("merge", &[("Title", s("Too Big")), ("Artist", s("Who"))])), 200);
    assert_eq!(shown(&rig), ("Too Big".into(), "Who".into()));
    assert!(rig.h.logs.iter().any(|l| l.contains("not read")), "{:?}", rig.h.logs);
    assert!(rig.h.traces.iter().any(|l| l.contains("POST /command bplist") && l.contains("not read") && l.ends_with("-> 200 - 0")), "{:?}", rig.h.traces);
    // another sender's /command that large drops nothing of what the principal's sender said
    let mut o = rig.client_at(Ipv4Addr::new(192, 0, 2, 9));
    o.pair(&mut rig);
    let bytes = o.request_bytes("POST", "/command", &[("Content-Type", "application/x-apple-binary-plist")], &big);
    let wire = o.cipher.as_mut().unwrap().encrypt(&bytes).unwrap();
    assert!(feed(&mut rig, &mut o, &wire));
    assert_eq!(o.response(&mut rig).status, 200);
    assert_eq!(shown(&rig), ("Too Big".into(), "Who".into()), "another sender's oversized update");
    // a GET that large: 413, and the connection still goes on
    let mut bytes = c.request_bytes("GET", "/info", &[], &vec![0u8; 1_100_000]);
    let get_cseq = c.cseq;
    bytes.extend(c.request_bytes("OPTIONS", "*", &[], &[]));
    let wire = c.cipher.as_mut().unwrap().encrypt(&bytes).unwrap();
    assert!(feed(&mut rig, &mut c, &wire));
    let r = c.response(&mut rig);
    assert_eq!((r.status, r.header("CSeq")), (413, Some(get_cseq.to_string().as_str())));
    assert_eq!(c.response(&mut rig).status, 200);
    assert!(rig.rx.session_active());
    // before pairing such a head is refused (400) and the connection closes
    let mut u = rig.client();
    u.send_bytes(format!("POST /command RTSP/1.0\r\nCSeq: 1\r\nContent-Length: {}\r\n\r\n", 2_000_000).as_bytes());
    assert_eq!(u.response(&mut rig).status, 400);
    assert!(u.closed(&mut rig));
    // past the most that is skipped: 400, closed
    let mut d = rig.client();
    d.pair(&mut rig);
    d.send_bytes(format!("POST /command RTSP/1.0\r\nCSeq: 9\r\nContent-Length: {}\r\n\r\n", 64 * 1024 * 1024 + 1).as_bytes());
    assert_eq!(d.response(&mut rig).status, 400);
    assert!(d.closed(&mut rig));
}

#[test]
fn a_volume_that_does_not_read_leaves_the_volume() {
    let mut rig = Rig::new(VolumeMode::Device);
    let mut c = rig.client();
    c.pair(&mut rig);
    c.setup_session(&mut rig, "g");
    c.setup_stream(&mut rig, buffered_stream());
    let set = |c: &mut Client, rig: &mut Rig, body: &[u8]| c.request(rig, "SET_PARAMETER", "rtsp://x/1", &[("Content-Type", "text/parameters")], body).status;
    assert_eq!(set(&mut c, &mut rig, b"volume: -15.000000\r\n"), 200);
    assert_eq!(rig.h.volumes, vec![50]);
    // shairport-sync's atof would make these 0 dB, full volume: here they change nothing (and are still 200)
    for bad in [&b"volume: loud\r\n"[..], b"volume: nan\r\n", b"volume: \r\n", b"volume: inf\r\n"] {
        assert_eq!(set(&mut c, &mut rig, bad), 200);
    }
    for _ in 0..10 {
        rig.advance(500_000);
    }
    assert_eq!(rig.h.volumes, vec![50]);
    let r = c.request(&mut rig, "GET_PARAMETER", "rtsp://x/1", &[], b"volume\r\n");
    assert_eq!(r.body, b"\r\nvolume: -15.000000\r\n");
}

fn dmap_item(tag: &[u8; 4], v: &[u8]) -> Vec<u8> {
    let mut o = tag.to_vec();
    o.extend_from_slice(&(v.len() as u32).to_be_bytes());
    o.extend_from_slice(v);
    o
}

#[test]
fn metadata_and_music_commands() {
    let mut rig = Rig::new(VolumeMode::Ignore);
    let mut c = rig.client();
    c.pair(&mut rig);
    c.setup_session(&mut rig, "g");
    // the event connection, as the sender opens it right after the SETUP reply
    let (mut ev, ev_fd) = rig.connect(1);
    assert!(rig.h.watched.contains(&ev_fd));
    let mut ev_cipher = HapChannel::client(&c.shared, ChannelKind::Events);
    let mut ev_raw = Vec::new();
    let mut ev_plain = Vec::new();
    let mut ev_read = |ev: &mut TcpStream, ev_cipher: &mut HapChannel| {
        let mut buf = [0u8; 65536];
        for _ in 0..50 {
            match ev.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => ev_raw.extend_from_slice(&buf[..n]),
                Err(_) => std::thread::sleep(Duration::from_millis(2)),
            }
            let p = ev_cipher.decrypt(&mut ev_raw).unwrap();
            ev_plain.extend_from_slice(&p);
            if let Ok(Some((req, n))) = parse_request(&ev_plain) {
                ev_plain.drain(..n);
                return Some(req);
            }
        }
        None
    };
    let upd = ev_read(&mut ev, &mut ev_cipher).expect("updateInfo on the event connection");
    assert_eq!((upd.method.as_str(), upd.path.as_str()), ("POST", "/command"));
    let v = plist::from_bytes::<Value>(&upd.body).unwrap();
    assert_eq!(v.as_dictionary().unwrap().get("type").and_then(Value::as_string), Some("updateInfo"));

    c.setup_stream(&mut rig, buffered_stream());
    // DMAP metadata names the track
    let mut inner = dmap_item(b"minm", b"Song Title");
    inner.extend(dmap_item(b"asar", b"An Artist"));
    let body = dmap_item(b"mlit", &inner);
    let r = c.request(&mut rig, "SET_PARAMETER", "rtsp://x/1", &[("Content-Type", "application/x-dmap-tagged")], &body);
    assert_eq!(r.status, 200);
    let last = rig.h.music_states.last().unwrap().clone();
    assert_eq!(last, (MusicState::Playing, "Song Title".to_string(), "An Artist".to_string()));

    // the Echo's button: paused here, and asked of the sender
    rig.rx.music_cmd(&mut rig.h, MusicCmd::Pause);
    assert_eq!(rig.h.music_states.last().map(|s| s.0), Some(MusicState::Paused));
    let cmd = ev_read(&mut ev, &mut ev_cipher).expect("a MediaRemote command");
    let v = plist::from_bytes::<Value>(&cmd.body).unwrap();
    assert_eq!(v.as_dictionary().unwrap().get("type").and_then(Value::as_string), Some("sendMediaRemoteCommand"));
    assert_eq!(get_u64(&v, "modernMediaRemoteCommand"), Some(1));
    // nothing is written while paused
    let fd = rig.h.music_fd.unwrap();
    rig.rx.music_writable(&mut rig.h, fd);
    let mut got = vec![0u8; 1 << 16];
    assert!(rig.h.music.as_mut().unwrap().read(&mut got).is_err(), "nothing written while paused");
    rig.rx.music_cmd(&mut rig.h, MusicCmd::Resume);
    assert_eq!(rig.h.music_states.last().map(|s| s.0), Some(MusicState::Playing));
    let cmd = ev_read(&mut ev, &mut ev_cipher).expect("play");
    assert_eq!(get_u64(&plist::from_bytes::<Value>(&cmd.body).unwrap(), "modernMediaRemoteCommand"), Some(0));
    rig.rx.music_cmd(&mut rig.h, MusicCmd::Next);
    let cmd = ev_read(&mut ev, &mut ev_cipher).expect("next");
    assert_eq!(get_u64(&plist::from_bytes::<Value>(&cmd.body).unwrap(), "modernMediaRemoteCommand"), Some(4));

    // the sender pauses: PAUSED once the grace is over; plays again: PLAYING
    let r = c.plist_request(&mut rig, "SETRATEANCHORTIME", "rtsp://x/1", &dict(vec![("rate", uint(0))]));
    assert_eq!(r.status, 200);
    assert_eq!(rig.h.music_states.last().map(|s| s.0), Some(MusicState::Playing), "silence for a moment");
    rig.advance(GRACE_US + 100_000);
    assert_eq!(rig.h.music_states.last().map(|s| s.0), Some(MusicState::Paused));
    let anchor = dict(vec![
        ("networkTimeSecs", uint(1000)),
        ("networkTimeFrac", uint(1 << 63)),
        ("networkTimeTimelineID", uint(0xFEDC_BA98_7654_3210)),
        ("rtpTime", uint(12345)),
        ("rate", uint(1)),
    ]);
    assert_eq!(c.plist_request(&mut rig, "SETRATEANCHORTIME", "rtsp://x/1", &anchor).status, 200);
    assert_eq!(rig.h.music_states.last().map(|s| s.0), Some(MusicState::Playing));
    assert!(rig.h.logs.iter().any(|l| l.contains("play (rtp 12345 at 1000.500000000 on fedcba9876543210")), "{:?}", rig.h.logs);
    let fb = c.request(&mut rig, "POST", "/feedback", &[], &[]);
    let v = plist::from_bytes::<Value>(&fb.body).unwrap();
    let st = &v.as_dictionary().unwrap().get("streams").and_then(Value::as_array).unwrap()[0];
    assert_eq!((get_u64(st, "type"), st.as_dictionary().unwrap().get("sr").and_then(Value::as_real)), (Some(103), Some(44100.0)));
    // FLUSHBUFFERED, both kinds
    let f = dict(vec![("flushUntilSeq", uint(100)), ("flushUntilTS", uint(50000))]);
    assert_eq!(c.plist_request(&mut rig, "FLUSHBUFFERED", "rtsp://x/1", &f).status, 200);
    let f = dict(vec![("flushFromSeq", uint(90)), ("flushFromTS", uint(40000)), ("flushUntilSeq", uint(100)), ("flushUntilTS", uint(50000))]);
    assert_eq!(c.plist_request(&mut rig, "FLUSHBUFFERED", "rtsp://x/1", &f).status, 200);

    // STOP: asked of the sender, and the session ends here
    rig.rx.music_cmd(&mut rig.h, MusicCmd::Stop);
    assert!(!rig.rx.session_active());
    assert!(c.closed(&mut rig));
    assert_eq!(rig.h.music_states.last().map(|s| s.0), Some(MusicState::Stopped));
    assert!(rig.h.music.is_none());
}

fn sealed_rtp(key: &[u8; 32], seq: u16, ts: u32, payload: &[u8]) -> Vec<u8> {
    let mut h = [0u8; 12];
    h[0] = 0x80;
    h[1] = 0x60;
    h[2..4].copy_from_slice(&seq.to_be_bytes());
    h[4..8].copy_from_slice(&ts.to_be_bytes());
    h[8..12].copy_from_slice(&0x1234_5678u32.to_be_bytes());
    ap_audio::seal(key, &h, payload, u64::from(seq).to_le_bytes())
}

#[test]
fn realtime_stream_anchors_and_asks_for_what_went_missing() {
    let mut rig = Rig::new(VolumeMode::Ignore);
    let (data_fd, data_port) = rig.fd_of_udp(0);
    let (ctl_fd, ctl_port) = rig.fd_of_udp(1);
    let sender_ctl = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let sender_ctl_port = sender_ctl.local_addr().unwrap().port();
    let mut c = rig.client();
    c.pair(&mut rig);
    c.setup_session(&mut rig, "g");
    let key = [3u8; 32];
    let st = dict(vec![
        ("type", uint(96)),
        ("ct", uint(2)),
        ("sr", uint(44100)),
        ("spf", uint(352)),
        ("shk", Value::Data(key.to_vec())),
        ("controlPort", uint(u64::from(sender_ctl_port))),
    ]);
    let s2 = c.setup_stream(&mut rig, st);
    let st = &s2.as_dictionary().unwrap().get("streams").and_then(Value::as_array).unwrap()[0];
    assert_eq!(get_u64(st, "type"), Some(96));
    assert_eq!(get_u64(st, "dataPort"), Some(u64::from(data_port)));
    assert_eq!(get_u64(st, "controlPort"), Some(u64::from(ctl_port)));
    assert_eq!(rig.h.music_opens, vec![(44100, 2)]);

    // a sync packet (0xD7) on our control port: the anchor (not playable yet: no PTP master here)
    let mut sync = vec![0x90, 0xD7, 0, 4];
    sync.extend_from_slice(&88200u32.to_be_bytes());
    sync.extend_from_slice(&5_000_000_000u64.to_be_bytes());
    sync.extend_from_slice(&(88200u32 + 77175).to_be_bytes());
    sync.extend_from_slice(&0x1122_3344_5566_7788u64.to_be_bytes());
    sender_ctl.send_to(&sync, (Ipv4Addr::LOCALHOST, ctl_port)).unwrap();
    // audio packets with a gap: 10, then 14 (11..13 missing). The payload is not ALAC: decode errors, no panic
    let data_sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    for seq in [10u16, 14] {
        let p = sealed_rtp(&key, seq, u32::from(seq) * 352, &[0xAB; 64]);
        data_sender.send_to(&p, (Ipv4Addr::LOCALHOST, data_port)).unwrap();
    }
    // a datagram that is not one of ours
    data_sender.send_to(&[1, 2, 3], (Ipv4Addr::LOCALHOST, data_port)).unwrap();
    std::thread::sleep(Duration::from_millis(20));
    rig.pump(ctl_fd);
    rig.pump(data_fd);
    let resend: Vec<_> = rig.h.udp_sent.iter().filter(|s| s.2 == sender_ctl_port).collect();
    assert_eq!(resend.len(), 1, "{:?}", rig.h.udp_sent);
    let (handle, to, _, req) = resend[0];
    assert_eq!((*handle, *to), (2, Ipv4Addr::LOCALHOST), "from the control port's handle");
    assert_eq!(&req[..2], &[0x80, 0xD5]);
    assert_eq!(&req[4..8], &[0, 11, 0, 3], "first 11, count 3");
    // and the output runs (silence: no clock)
    let fd = rig.h.music_fd.unwrap();
    rig.rx.music_writable(&mut rig.h, fd);
    let mut got = vec![0u8; 1 << 20];
    assert!(rig.h.music.as_mut().unwrap().read(&mut got).unwrap() > 0);
}

/// A realtime stream on the rig: (data fd, data port, control fd, control port, the sender's control socket, key).
fn realtime_rig(rig: &mut Rig, c: &mut Client) -> (RawFd, u16, RawFd, u16, UdpSocket, [u8; 32]) {
    let (data_fd, data_port) = rig.fd_of_udp(0);
    let (ctl_fd, ctl_port) = rig.fd_of_udp(1);
    let sender_ctl = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let sender_ctl_port = sender_ctl.local_addr().unwrap().port();
    c.pair(rig);
    c.setup_session(rig, "g");
    let key = [5u8; 32];
    let st = dict(vec![
        ("type", uint(96)),
        ("ct", uint(2)),
        ("sr", uint(44100)),
        ("spf", uint(352)),
        ("shk", Value::Data(key.to_vec())),
        ("controlPort", uint(u64::from(sender_ctl_port))),
    ]);
    c.setup_stream(rig, st);
    (data_fd, data_port, ctl_fd, ctl_port, sender_ctl, key)
}

fn sync_packet(first: bool) -> Vec<u8> {
    let mut sync = vec![if first { 0x90 } else { 0x80 }, 0xD7, 0, 4];
    sync.extend_from_slice(&88200u32.to_be_bytes());
    sync.extend_from_slice(&5_000_000_000u64.to_be_bytes());
    sync.extend_from_slice(&(88200u32 + 77175).to_be_bytes());
    sync.extend_from_slice(&0x1122_3344_5566_7788u64.to_be_bytes());
    sync
}

#[test]
fn a_realtime_stream_paused_by_the_sender_plays_again_when_its_audio_goes_on() {
    // shairport-sync never stops a realtime stream on rate 0 (only its anchor is reset until the next sync packet):
    // a sender that pauses one and never says rate 1 again must not leave the speaker silent for good
    let mut rig = Rig::new(VolumeMode::Ignore);
    rig.freeze_clock();
    let mut c = rig.client();
    let (data_fd, data_port, ctl_fd, ctl_port, sender_ctl, key) = realtime_rig(&mut rig, &mut c);
    let data_sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let send = |rig: &mut Rig, seq: u16| {
        data_sender.send_to(&sealed_rtp(&key, seq, u32::from(seq) * 352, &[0xAB; 64]), (Ipv4Addr::LOCALHOST, data_port)).unwrap();
        std::thread::sleep(Duration::from_millis(10));
        rig.pump(data_fd);
    };
    send(&mut rig, 1);
    rate(&mut c, &mut rig, 0);
    // what was on its way when it paused does not undo the pause
    rig.advance(200_000);
    send(&mut rig, 2);
    rig.advance(GRACE_US);
    assert_eq!(state(&rig), Some(MusicState::Paused));
    // nothing comes for a while; then its audio goes on: it plays
    rig.advance(5_000_000);
    assert_eq!(state(&rig), Some(MusicState::Paused));
    send(&mut rig, 3);
    assert!(rig.h.logs.iter().any(|l| l.contains("realtime audio goes on after its pause")), "{:?}", rig.h.logs);
    assert_eq!(state(&rig), Some(MusicState::Playing));
    assert_eq!(rig.h.music_opens.len(), 2, "opened anew after PAUSED");

    // a sync packet marked as the first after a (re)start plays it at once
    rate(&mut c, &mut rig, 0);
    rig.advance(GRACE_US + 100_000);
    assert_eq!(state(&rig), Some(MusicState::Paused));
    sender_ctl.send_to(&sync_packet(false), (Ipv4Addr::LOCALHOST, ctl_port)).unwrap();
    std::thread::sleep(Duration::from_millis(10));
    rig.pump(ctl_fd);
    assert_eq!(state(&rig), Some(MusicState::Paused), "an ordinary sync packet does not");
    sender_ctl.send_to(&sync_packet(true), (Ipv4Addr::LOCALHOST, ctl_port)).unwrap();
    std::thread::sleep(Duration::from_millis(10));
    rig.pump(ctl_fd);
    assert!(rig.h.logs.iter().any(|l| l.contains("realtime stream starts again")), "{:?}", rig.h.logs);
    assert_eq!(state(&rig), Some(MusicState::Playing));
}

#[test]
fn a_silent_stream_says_why_in_the_log() {
    // issue #2: "volume control but no sound" (a realtime stream from Spotify). Eight seconds of play with nothing
    // heard: one line with the packets, the anchor, the PTP master and the output
    let mut rig = Rig::new(VolumeMode::Ignore);
    rig.freeze_clock();
    let mut c = rig.client();
    let (data_fd, data_port, ctl_fd, ctl_port, sender_ctl, key) = realtime_rig(&mut rig, &mut c);
    assert!(rig.h.logs.iter().any(|l| l.contains("a realtime stream (type 96) from 127.0.0.1")), "{:?}", rig.h.logs);
    sender_ctl.send_to(&sync_packet(true), (Ipv4Addr::LOCALHOST, ctl_port)).unwrap();
    let data_sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    for seq in 1..=3u16 {
        data_sender.send_to(&sealed_rtp(&key, seq, u32::from(seq) * 352, &[0xAB; 64]), (Ipv4Addr::LOCALHOST, data_port)).unwrap();
    }
    std::thread::sleep(Duration::from_millis(20));
    rig.pump(ctl_fd);
    rig.pump(data_fd);
    assert!(
        rig.h.logs.iter().any(|l| l.contains("realtime anchor (rtp 77175 at 5.000000000 on 1122334455667788, not on a clock we follow yet; PTP master none yet)")),
        "{:?}",
        rig.h.logs
    );
    for _ in 0..7 {
        rig.advance(1_000_000);
    }
    assert!(!rig.h.logs.iter().any(|l| l.contains("no sound")), "not before 8 s");
    rig.advance(1_100_000);
    let lines: Vec<&String> = rig.h.logs.iter().filter(|l| l.contains("no sound")).collect();
    assert_eq!(lines.len(), 1, "{:?}", rig.h.logs);
    let l = lines[0];
    for part in [
        "realtime stream, Alac 44100 Hz 2 ch",
        "3 packets, 0 decoded",
        "3 undecodable",
        "anchor on 1122334455667788 (not on a clock we follow)",
        "PTP master none",
        "output Playing, no MUSIC_POS yet",
    ] {
        assert!(l.contains(part), "{part:?} not in {l:?}");
    }
    // once a play
    for _ in 0..10 {
        rig.advance(1_000_000);
    }
    assert_eq!(rig.h.logs.iter().filter(|l| l.contains("no sound")).count(), 1);
}

#[test]
fn stop_closes_everything() {
    let mut rig = Rig::new(VolumeMode::Ignore);
    let mut c = rig.client();
    c.setup_session(&mut rig, "g");
    c.setup_stream(&mut rig, buffered_stream());
    rig.rx.stop(&mut rig.h);
    assert!(rig.h.watched.is_empty(), "{:?}", rig.h.watched);
    assert_eq!(rig.h.withdrawn, vec![0, 1]);
    assert!(rig.h.music.is_none());
    assert!(rig.rx.next_wakeup_us().is_none());
    assert!(c.closed(&mut rig));
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
    fn mutate(&mut self, seed: &[u8]) -> Vec<u8> {
        let mut b = seed.to_vec();
        match self.below(4) {
            0 => b.truncate(self.below(b.len() + 1)),
            1 => {
                for _ in 0..=self.below(8) {
                    let i = self.below(b.len());
                    if let Some(x) = b.get_mut(i) {
                        *x ^= 1 << self.below(8);
                    }
                }
            }
            2 => {
                let i = self.below(b.len() + 1);
                let k = self.below(40);
                let extra = self.bytes(k);
                b.splice(i..i, extra);
            }
            _ => {
                let i = self.below(b.len());
                if let Some(x) = b.get_mut(i) {
                    *x = self.next() as u8;
                }
            }
        }
        b
    }
}

/// Write WIRE (already enciphered) as the receiver takes it, reading what comes back; false once the connection
/// closed.
fn feed(rig: &mut Rig, c: &mut Client, wire: &[u8]) -> bool {
    let mut at = 0;
    for _ in 0..100_000 {
        if at >= wire.len() {
            break;
        }
        match c.sock.write(&wire[at..]) {
            Ok(n) => at += n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                rig.pump(c.server_fd);
                if c.read_some().is_none() {
                    return false;
                }
            }
            Err(_) => return false,
        }
    }
    for _ in 0..3 {
        rig.pump(c.server_fd);
    }
    c.read_some().is_some()
}

/// Send something, let the receiver read it, take whatever comes back; false once the connection closed.
fn poke(rig: &mut Rig, c: &mut Client, bytes: &[u8]) -> bool {
    if c.sock.set_nonblocking(false).is_err() || c.sock.write_all(bytes).is_err() {
        return false;
    }
    let _ = c.sock.set_nonblocking(true);
    for _ in 0..3 {
        rig.pump(c.server_fd);
        let mut buf = [0u8; 65536];
        match c.sock.read(&mut buf) {
            Ok(0) => return false,
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => return false,
        }
    }
    true
}

#[test]
fn hostile_input_never_panics() {
    let mut rig = Rig::new(VolumeMode::Software);
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let tpi = dict(vec![("Addresses", Value::Array(vec![Value::String("127.0.0.1".into())])), ("ID", Value::String("x".into()))]);
    let seeds: Vec<Vec<u8>> = vec![
        bplist(&dict(vec![("timingProtocol", Value::String("PTP".into())), ("groupUUID", Value::String("g".into())), ("timingPeerInfo", tpi)])),
        bplist(&dict(vec![("timingProtocol", Value::String("None".into())), ("isRemoteControlOnly", Value::Boolean(true))])),
        bplist(&dict(vec![("streams", Value::Array(vec![buffered_stream()]))])),
        bplist(&dict(vec![(
            "streams",
            Value::Array(vec![dict(vec![("type", uint(96)), ("ct", uint(2)), ("sr", uint(44100)), ("spf", uint(352)), ("shk", Value::Data(vec![1; 32]))])]),
        )])),
        bplist(&dict(vec![
            ("networkTimeSecs", uint(5)),
            ("networkTimeFrac", uint(u64::MAX)),
            ("networkTimeTimelineID", uint(u64::MAX)),
            ("rtpTime", uint(u64::MAX)),
            ("rate", uint(1)),
        ])),
        bplist(&dict(vec![("flushFromSeq", uint(1)), ("flushFromTS", uint(2)), ("flushUntilSeq", uint(u64::MAX)), ("flushUntilTS", uint(3))])),
        bplist(&dict(vec![("streams", Value::Array(vec![]))])),
        bplist(&Value::Array(vec![Value::String("127.0.0.1".into()), dict(vec![("Addresses", Value::Array(vec![Value::String("10.1.1.1".into())]))])])),
        bplist(&dict(vec![("ConfigurationDictionary", dict(vec![("Enable_HK_Access_Control", Value::Boolean(true))]))])),
        bplist(&dict(vec![("qualifier", Value::Array(vec![Value::String("txtAirPlay".into())]))])),
        b"volume: -12.5\r\nprogress: 1/2/3\r\n".to_vec(),
        dmap_item(b"mlit", &dmap_item(b"minm", b"x")),
        vec![0x46, 0x50, 0x4c, 0x59, 3, 1, 1, 0, 0, 0, 0, 4, 2, 0, 1, 0xbb],
        // POST /command (feature bit 50): now playing (replace, merge, a new track), the commands, the play state
        npi_body("replace", &[("Title", s("T")), ("Artist", s("A")), ("UniqueIdentifier", uint(1)), ("ArtworkData", Value::Data(vec![0xFF; 600]))]),
        npi_body("merge", &[("ElapsedTime", Value::Real(3.5)), ("UniqueIdentifier", uint(u64::MAX))]),
        npi_body("merge", &[("Title", Value::Integer(5.into())), ("Artist", Value::Data(vec![1, 2]))]),
        bplist(&dict(vec![("type", s("updateMRPlaybackState")), ("params", dict(vec![("mrPlaybackState", uint(2))]))])),
        bplist(&dict(vec![(
            "type",
            s("updateMRSupportedCommands"),
        ), ("params", dict(vec![("mrSupportedCommandsFromSender", Value::Array(vec![Value::Data(bplist(&dict(vec![("kCommandInfoCommandKey", uint(1))])))]))]))])),
    ];
    let methods = [
        "SETUP", "GET", "POST", "SETRATEANCHORTIME", "SETRATEANCHORTI", "FLUSHBUFFERED", "TEARDOWN", "SET_PARAMETER", "GET_PARAMETER",
        "SETPEERS", "SETPEERSX", "FLUSH", "RECORD", "OPTIONS", "ANNOUNCE",
    ];
    let paths = ["/info", "/pair-setup", "/pair-verify", "/fp-setup", "/configure", "/feedback", "/command", "/command", "/audioMode", "/pair-add", "rtsp://x/1"];
    let types = ["application/x-apple-binary-plist", "text/parameters", "application/x-dmap-tagged", "application/octet-stream"];
    let mut c = rig.client();
    // a session that plays, so the stream handlers run too
    c.setup_session(&mut rig, "g");
    c.setup_stream(&mut rig, buffered_stream());
    let rounds: usize = std::env::var("AP_RECEIVER_FUZZ_ROUNDS").ok().and_then(|v| v.parse().ok()).unwrap_or(3000);
    for _ in 0..rounds {
        let m = methods[rng.below(methods.len())];
        let p = paths[rng.below(paths.len())];
        let seed = &seeds[rng.below(seeds.len())];
        let body = match rng.below(3) {
            0 => {
                let k = rng.below(300);
                rng.bytes(k)
            }
            1 => rng.mutate(seed),
            _ => seed.clone(),
        };
        let ct = types[rng.below(types.len())];
        let mut req = c.request_bytes(m, p, &[("Content-Type", ct), ("RTP-Info", "rtptime=99")], &body);
        if rng.below(100) == 0 {
            // a head whose body is too large to keep (a plain connection: refused, it closes)
            req = format!("{m} {p} RTSP/1.0\r\nCSeq: 1\r\nContent-Length: {}\r\n\r\n", 1_048_577 + rng.below(1 << 20)).into_bytes();
        }
        let req = if rng.below(20) == 0 { rng.mutate(&req) } else { req };
        if !poke(&mut rig, &mut c, &req) {
            c = rig.client();
            c.setup_session(&mut rig, "g");
            c.setup_stream(&mut rig, buffered_stream());
        }
        if rng.below(50) == 0 {
            rig.advance(rng.below(3_000_000) as u64);
            rig.rx.music_pos(&mut rig.h, rng.next(), rng.next(), rng.next() as u32);
            if let Some(fd) = rig.h.music_fd {
                rig.rx.music_writable(&mut rig.h, fd);
                let mut sink = vec![0u8; 1 << 20];
                let _ = rig.h.music.as_mut().map(|m| m.read(&mut sink));
            }
        }
    }

    // paired (encrypted), with the trace on: the handlers of bit 50's requests, and bodies too large to keep (skipped
    // whole, the connection going on), among random requests
    rig.h.tracing = true;
    let mut c = rig.client();
    c.pair(&mut rig);
    c.setup_session(&mut rig, "g");
    c.setup_stream(&mut rig, buffered_stream());
    let paired_rounds = (rounds / 20).max(60);
    for i in 0..paired_rounds {
        let m = ["POST", "SET_PARAMETER", "GET", "SETRATEANCHORTIME", "FLUSHBUFFERED"][rng.below(5)];
        let p = ["/command", "/audioMode", "/info", "rtsp://x/1"][rng.below(4)];
        let ct = types[rng.below(types.len())];
        let seed = &seeds[rng.below(seeds.len())];
        let body = if rng.below(2) == 0 { rng.mutate(seed) } else { seed.clone() };
        let mut req = c.request_bytes(m, p, &[("Content-Type", ct)], &body);
        if i % 25 == 0 {
            // a body past 1 MiB: skipped unread, then answered
            let n = 1_048_577 + rng.below(200_000);
            req = c.request_bytes(m, p, &[("Content-Type", ct)], &vec![0x5A; n]);
        }
        let wire = c.cipher.as_mut().unwrap().encrypt(&req).unwrap();
        if !feed(&mut rig, &mut c, &wire) {
            c = rig.client();
            c.pair(&mut rig);
            c.setup_session(&mut rig, "g");
            c.setup_stream(&mut rig, buffered_stream());
            continue;
        }
        // whatever came back (the replies are read so they never hold the connection back)
        let _ = c.read_some();
        c.plain.clear();
    }
    rig.h.tracing = false;
    assert!(rig.h.traces.iter().any(|t| t.contains("POST /command")), "traced");
    assert!(rig.h.traces.iter().any(|t| t.contains("not read") && t.contains("-> 200")), "a body too large to keep went by, answered");

    // the data connection: framed garbage, plausible headers with random payloads, and a broken frame
    let mut c = rig.client();
    c.setup_session(&mut rig, "g");
    c.setup_stream(&mut rig, buffered_stream());
    let (mut data, data_fd) = rig.connect(2);
    assert!(rig.h.watched.contains(&data_fd), "the data connection is taken");
    for i in 0..2000u32 {
        let mut pkt = vec![0x80, 0, 0, 0];
        pkt[1..4].copy_from_slice(&(i & 0x7F_FFFF).to_be_bytes()[1..]);
        pkt.extend_from_slice(&(i * 1024).to_be_bytes());
        let ssrc = [0x1600_0000u32, 0x1500_0000, 0x1700_0000, 0x0000_FACE, rng.next() as u32][rng.below(5)];
        pkt.extend_from_slice(&ssrc.to_be_bytes());
        let n = rng.below(600);
        pkt.extend(rng.bytes(n));
        let mut framed = ((pkt.len() + 2) as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&pkt);
        let _ = data.set_nonblocking(false);
        if data.write_all(&framed).is_err() {
            break;
        }
        if i % 50 == 0 {
            rig.pump(data_fd);
        }
    }
    let _ = data.write_all(&[0, 1, 2, 3]);
    for _ in 0..20 {
        rig.pump(data_fd);
        rig.advance(10_000);
    }

    // datagrams of any size at every UDP port
    let s = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let ports: Vec<(RawFd, u16)> = rig.h.udp.iter().map(|u| (u.1, u.2)).chain(rig.h.ptp.iter().map(|p| (p.1, p.2))).collect();
    for round in 0..200 {
        for &(_, port) in &ports {
            let n = rng.below(1400);
            let mut d = rng.bytes(n);
            if round % 3 == 0 && d.len() > 2 {
                d[0] = 0x80 | (d[0] & 0x1f);
                d[1] = [0xD7, 0xD6, 0x60][rng.below(3)];
            }
            let _ = s.send_to(&d, (Ipv4Addr::LOCALHOST, port));
        }
        if round % 10 == 0 {
            for &(fd, _) in &ports {
                rig.pump(fd);
            }
        }
    }
    for &(fd, _) in &ports {
        rig.pump(fd);
    }
    rig.advance(2_000_000);
    rig.rx.stop(&mut rig.h);
}


/// A binary plist dictionary of 8-byte integers written as Apple's senders write them (marker 0x13, the value's 64
/// bits whatever their sign: airplay-esp32 docs/rtsp-spec.md SETRATEANCHORTIME). The plist crate's own writer would
/// store a value of 2^63 or more as a 16-byte integer.
fn bplist_u64_dict(items: &[(&str, u64)]) -> Vec<u8> {
    let n = items.len();
    let mut out = b"bplist00".to_vec();
    let mut offsets = vec![out.len()];
    out.push(0xD0 | n as u8);
    out.extend((0..n).map(|i| (1 + i) as u8));
    out.extend((0..n).map(|i| (1 + n + i) as u8));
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
    out.extend(offsets.iter().map(|&o| o as u8));
    let mut trailer = [0u8; 32];
    trailer[6] = 1;
    trailer[7] = 1;
    trailer[8..16].copy_from_slice(&(offsets.len() as u64).to_be_bytes());
    trailer[24..32].copy_from_slice(&(table as u64).to_be_bytes());
    out.extend_from_slice(&trailer);
    out
}

fn state(rig: &Rig) -> Option<MusicState> {
    rig.h.music_states.last().map(|s| s.0)
}

fn rate(c: &mut Client, rig: &mut Rig, r: u64) {
    assert_eq!(c.plist_request(rig, "SETRATEANCHORTIME", "rtsp://x/1", &dict(vec![("rate", uint(r))])).status, 200);
}

#[test]
fn an_anchor_with_8_byte_values_above_2_63_reads_as_apple_sends_it() {
    let mut rig = Rig::new(VolumeMode::Ignore);
    let mut c = rig.client();
    c.pair(&mut rig);
    c.setup_session(&mut rig, "g");
    c.setup_stream(&mut rig, buffered_stream());
    let body = bplist_u64_dict(&[
        ("networkTimeSecs", 1000),
        ("networkTimeFrac", 0xC000_0000_0000_0000),
        ("networkTimeTimelineID", 0xC416_8FB7_ECF9_0008),
        ("rtpTime", 12345),
        ("rate", 1),
    ]);
    assert!(body.contains(&0x13));
    let r = c.request(&mut rig, "SETRATEANCHORTIME", "rtsp://x/1", &[("Content-Type", "application/x-apple-binary-plist")], &body);
    assert_eq!(r.status, 200);
    // secs + 0.75 s, on timeline c4168fb7ecf90008
    assert!(
        rig.h.logs.iter().any(|l| l.contains("play (rtp 12345 at 1000.750000000 on c4168fb7ecf90008")),
        "{:?}",
        rig.h.logs
    );
}

#[test]
fn a_next_stream_of_the_same_format_goes_on_in_the_open_output() {
    let mut rig = Rig::new(VolumeMode::Ignore);
    let mut c = rig.client();
    c.pair(&mut rig);
    c.setup_session(&mut rig, "g");
    c.setup_stream(&mut rig, buffered_stream());
    assert_eq!(rig.h.music_opens.len(), 1);
    let fd = rig.h.music_fd.unwrap();
    rig.rx.music_writable(&mut rig.h, fd);
    // a second stream SETUP of the same format: no MUSIC_CLOSE, no MUSIC_OPEN, still PLAYING
    c.setup_stream(&mut rig, buffered_stream());
    assert_eq!((rig.h.music_opens.len(), rig.h.music_closes), (1, 0), "{:?}", rig.h.music_opens);
    assert_eq!(state(&rig), Some(MusicState::Playing));
    // TEARDOWN of the streams, then a new one within a few seconds (a change of stream type): the same
    let td = dict(vec![("streams", Value::Array(vec![dict(vec![("type", uint(103))])]))]);
    assert_eq!(c.plist_request(&mut rig, "TEARDOWN", "rtsp://x/1", &td).status, 200);
    rig.advance(1_000_000);
    c.setup_stream(&mut rig, buffered_stream());
    assert_eq!((rig.h.music_opens.len(), rig.h.music_closes), (1, 0));
    // another format: opened anew at it
    let st = dict(vec![
        ("type", uint(103)),
        ("audioFormat", uint(0x80_0000)),
        ("ct", uint(4)),
        ("spf", uint(1024)),
        ("sr", uint(48000)),
        ("shk", Value::Data(vec![7; 32])),
        ("controlPort", uint(6001)),
    ]);
    c.setup_stream(&mut rig, st);
    assert_eq!(rig.h.music_opens, vec![(44100, 2), (48000, 2)]);
    assert_eq!(rig.h.music_closes, 1);
}

/// The sender's pause goes on in the open output (silence) this long before PAUSED (receiver.rs
/// `SENDER_PAUSE_GRACE_US`).
const GRACE_US: u64 = 3_000_000;

/// Everything written to the output so far, read off the host's end of the music socket.
fn drain_music(rig: &mut Rig) -> usize {
    let mut n = 0;
    let mut got = vec![0u8; 1 << 16];
    while let Some(m) = rig.h.music.as_mut() {
        match m.read(&mut got) {
            Ok(k) if k > 0 => n += k,
            _ => break,
        }
    }
    n
}

#[test]
fn a_seek_a_skip_or_a_quick_pause_goes_on_in_the_open_output() {
    // Saying PAUSED made hassmic drop what was queued, so every play after it opened the output anew: one of
    // hassmic's ten MUSIC_OPENs a minute for each seek, skip and pause. Now the output writes silence through the
    // sender's pause, and says PAUSED only if play does not come back within the grace.
    let mut rig = Rig::new(VolumeMode::Ignore);
    rig.freeze_clock();
    let mut c = rig.client();
    c.pair(&mut rig);
    c.setup_session(&mut rig, "g");
    c.setup_stream(&mut rig, buffered_stream());
    rate(&mut c, &mut rig, 1);
    let fd = rig.h.music_fd.unwrap();
    rig.rx.music_writable(&mut rig.h, fd);
    assert!(drain_music(&mut rig) > 0);
    // a quick pause and play
    rate(&mut c, &mut rig, 0);
    assert_eq!(state(&rig), Some(MusicState::Playing));
    rig.advance(1_000_000);
    rig.rx.music_writable(&mut rig.h, fd);
    assert!(drain_music(&mut rig) > 0, "silence is written through the pause");
    rate(&mut c, &mut rig, 1);
    // a seek or a skip: an immediate flush, then play
    let f = dict(vec![("flushUntilSeq", uint(100)), ("flushUntilTS", uint(50000))]);
    assert_eq!(c.plist_request(&mut rig, "FLUSHBUFFERED", "rtsp://x/1", &f).status, 200);
    assert_eq!(state(&rig), Some(MusicState::Playing));
    rig.advance(400_000);
    rate(&mut c, &mut rig, 1);
    for _ in 0..10 {
        rig.advance(1_000_000);
    }
    assert_eq!((rig.h.music_opens.len(), rig.h.music_closes), (1, 0), "nothing reopened");
    assert!(rig.h.music_states.iter().all(|s| s.0 == MusicState::Playing), "{:?}", rig.h.music_states);
    // the grace starts at the pause: a flush that follows it does not lengthen it
    rate(&mut c, &mut rig, 0);
    rig.advance(2_000_000);
    assert_eq!(c.plist_request(&mut rig, "FLUSHBUFFERED", "rtsp://x/1", &f).status, 200);
    rig.advance(1_100_000);
    assert_eq!(state(&rig), Some(MusicState::Paused));
    assert!(rig.rx.next_wakeup_us().is_some());
}

#[test]
fn playing_again_after_a_long_pause_opens_the_output_anew() {
    // hassmic drops what it reads while the stream is not PLAYING, and MUSIC_POS does not count it: after a pause
    // the frames counted here and the frames it played differ by what was queued. A new output counts from 0 again.
    let mut rig = Rig::new(VolumeMode::Ignore);
    rig.freeze_clock();
    let mut c = rig.client();
    c.pair(&mut rig);
    c.setup_session(&mut rig, "g");
    c.setup_stream(&mut rig, buffered_stream());
    let fd = rig.h.music_fd.unwrap();
    rig.rx.music_writable(&mut rig.h, fd);
    rate(&mut c, &mut rig, 1);
    assert_eq!(rig.h.music_opens.len(), 1);
    rate(&mut c, &mut rig, 0);
    // the grace ends at a wakeup of its own (not only at the next second's housekeeping)
    let due = rig.rx.next_wakeup_us().unwrap();
    let now = rig.h.now_us();
    assert!(due <= now + GRACE_US, "wakes up when the grace ends: {} µs", due.saturating_sub(now));
    rig.advance(GRACE_US);
    assert_eq!(state(&rig), Some(MusicState::Paused));
    assert_eq!(rig.h.music_closes, 0, "paused, not closed");
    drain_music(&mut rig);
    rig.rx.music_writable(&mut rig.h, fd);
    assert_eq!(drain_music(&mut rig), 0, "nothing written while PAUSED");
    rate(&mut c, &mut rig, 1);
    assert_eq!(state(&rig), Some(MusicState::Playing));
    assert_eq!((rig.h.music_opens.len(), rig.h.music_closes), (2, 1));
    // the new stream is written from its start
    let fd = rig.h.music_fd.unwrap();
    rig.rx.music_writable(&mut rig.h, fd);
    assert!(drain_music(&mut rig) > 0);
    // hassmic still busy with the stream before (it plays out what was written): opened a moment later
    rate(&mut c, &mut rig, 0);
    rig.advance(GRACE_US);
    assert_eq!(state(&rig), Some(MusicState::Paused));
    rig.h.music_busy = 1;
    rate(&mut c, &mut rig, 1);
    assert!(rig.h.music.is_none());
    rig.advance(200_000);
    assert!(rig.h.music.is_some(), "opened again after BUSY");
    assert_eq!(state(&rig), Some(MusicState::Playing));
}

#[test]
fn the_last_opens_of_a_minute_are_kept_for_playing_again() {
    // hassmic allows ten MUSIC_OPENs a minute; the eleventh is LIMIT, and the speaker stayed silent until the minute
    // was over. With few left, a pause holds the output (silence, PLAYING) instead of saying PAUSED, so playing again
    // needs no open; once one is free again it says PAUSED.
    let mut rig = Rig::new(VolumeMode::Ignore);
    rig.freeze_clock();
    let mut c = rig.client();
    c.pair(&mut rig);
    c.setup_session(&mut rig, "g");
    c.setup_stream(&mut rig, buffered_stream());
    rate(&mut c, &mut rig, 1);
    // long pauses, each played again: one open each
    for _ in 0..7 {
        rate(&mut c, &mut rig, 0);
        rig.advance(GRACE_US + 10_000);
        assert_eq!(state(&rig), Some(MusicState::Paused));
        rate(&mut c, &mut rig, 1);
        assert_eq!(state(&rig), Some(MusicState::Playing));
    }
    assert_eq!(rig.h.music_opens.len(), 8);
    // two left this minute: the next pause holds the output past the grace
    rate(&mut c, &mut rig, 0);
    rig.advance(GRACE_US + 10_000);
    assert_eq!(state(&rig), Some(MusicState::Playing), "held: an open is not affordable");
    assert!(rig.h.logs.iter().any(|l| l.contains("(2 more this minute)")), "{:?}", rig.h.logs);
    // until the first open of the minute is a minute old (the wakeup is set for it)
    let first_open_age = 7 * (GRACE_US + 10_000) + GRACE_US + 10_000;
    let due = rig.rx.next_wakeup_us().unwrap();
    assert!(due <= rig.h.now_us() + 60_000_000 - first_open_age + 1_000_000);
    rig.advance(60_000_000 - first_open_age + 10_000);
    assert_eq!(state(&rig), Some(MusicState::Paused));
    rate(&mut c, &mut rig, 1);
    assert_eq!(rig.h.music_opens.len(), 9);
    assert_eq!(state(&rig), Some(MusicState::Playing));
}

#[test]
fn an_output_refused_for_the_minute_is_opened_when_hassmic_allows_it() {
    let mut rig = Rig::new(VolumeMode::Ignore);
    rig.freeze_clock();
    let mut c = rig.client();
    c.pair(&mut rig);
    c.setup_session(&mut rig, "g");
    // ten streams of two formats in turn, each opened anew (a change of format always is)
    let other = || {
        dict(vec![
            ("type", uint(103)),
            ("audioFormat", uint(0x80_0000)),
            ("ct", uint(4)),
            ("spf", uint(1024)),
            ("sr", uint(48000)),
            ("shk", Value::Data(vec![7; 32])),
            ("controlPort", uint(6001)),
        ])
    };
    for i in 0..10 {
        c.setup_stream(&mut rig, if i % 2 == 0 { buffered_stream() } else { other() });
        rig.advance(1_000_000);
    }
    assert_eq!(rig.h.music_opens.len(), 10);
    // hassmic answers the eleventh LIMIT (the mock counts as plugin.c does)
    rig.h.music_limit = true;
    c.setup_stream(&mut rig, buffered_stream());
    assert!(rig.h.music.is_none());
    assert!(rig.h.logs.iter().any(|l| l.contains("hassmic allows ten a minute; again in 50.")), "{:?}", rig.h.logs);
    // tried again when the first open is a minute old, not every few seconds before that
    let tries = rig.h.music_open_tries;
    for _ in 0..49 {
        rig.advance(1_000_000);
    }
    assert!(rig.h.music.is_none());
    assert_eq!(rig.h.music_open_tries, tries, "not asked again before the minute is over");
    rig.h.music_limit = false;
    rig.advance(1_100_000);
    assert!(rig.h.music.is_some(), "opened once allowed");
    assert_eq!(state(&rig), Some(MusicState::Playing));
}

#[test]
fn an_output_that_ends_before_it_plays_is_opened_again() {
    // hassmic ends the stream at once when it cannot open the speaker (plugin.c: plug_open failed): no MUSIC_POS
    // ever came. That is not another source taking the speaker: opened again, and the sender is not paused.
    let mut rig = Rig::new(VolumeMode::Ignore);
    rig.freeze_clock();
    let mut c = rig.client();
    c.pair(&mut rig);
    c.setup_session(&mut rig, "g");
    c.setup_stream(&mut rig, buffered_stream());
    rate(&mut c, &mut rig, 1);
    let fd = rig.h.music_fd.unwrap();
    rig.h.music = None;
    rig.rx.music_writable(&mut rig.h, fd);
    assert_eq!(rig.h.music_closes, 1);
    assert!(rig.h.logs.iter().any(|l| l.contains("ended before it played")), "{:?}", rig.h.logs);
    assert!(!rig.h.music_states.iter().any(|s| s.0 == MusicState::Paused), "not paused");
    rig.advance(3_100_000);
    assert_eq!(rig.h.music_opens.len(), 2, "opened again");
    // once it played (MUSIC_POS came), an end is another source's: paused, the speaker not taken back
    let now = rig.h.now_us();
    rig.rx.music_pos(&mut rig.h, 0, now, 0);
    let fd = rig.h.music_fd.unwrap();
    rig.h.music = None;
    rig.rx.music_writable(&mut rig.h, fd);
    assert_eq!(state(&rig), Some(MusicState::Paused));
    for _ in 0..10 {
        rig.advance(1_000_000);
    }
    assert_eq!(rig.h.music_opens.len(), 2);
}

#[test]
fn the_senders_play_lifts_hassmics_pause() {
    let mut rig = Rig::new(VolumeMode::Ignore);
    let mut c = rig.client();
    c.pair(&mut rig);
    c.setup_session(&mut rig, "g");
    c.setup_stream(&mut rig, buffered_stream());
    rate(&mut c, &mut rig, 1);
    // the Echo's button: paused here (and asked of the sender)
    rig.rx.music_cmd(&mut rig.h, MusicCmd::Pause);
    assert_eq!(state(&rig), Some(MusicState::Paused));
    // the sender obeys, then the user presses play on the phone
    rate(&mut c, &mut rig, 0);
    assert_eq!(state(&rig), Some(MusicState::Paused));
    rate(&mut c, &mut rig, 1);
    assert_eq!(state(&rig), Some(MusicState::Playing), "the sender's play is heard");
    let fd = rig.h.music_fd.unwrap();
    rig.rx.music_writable(&mut rig.h, fd);
    let mut got = vec![0u8; 1 << 20];
    assert!(rig.h.music.as_mut().unwrap().read(&mut got).unwrap() > 0, "written again");
    // a sender that ignores the pause (play never off) does not lift it by anchoring again
    rig.rx.music_cmd(&mut rig.h, MusicCmd::Pause);
    let anchor = dict(vec![("networkTimeSecs", uint(1000)), ("rtpTime", uint(1)), ("rate", uint(1))]);
    assert_eq!(c.plist_request(&mut rig, "SETRATEANCHORTIME", "rtsp://x/1", &anchor).status, 200);
    assert_eq!(state(&rig), Some(MusicState::Paused));
    // a new stream does
    c.setup_stream(&mut rig, buffered_stream());
    assert_eq!(state(&rig), Some(MusicState::Playing));
}

#[test]
fn when_another_source_takes_the_speaker_it_keeps_it() {
    let mut rig = Rig::new(VolumeMode::Ignore);
    let mut c = rig.client();
    c.pair(&mut rig);
    c.setup_session(&mut rig, "g");
    c.setup_stream(&mut rig, buffered_stream());
    rate(&mut c, &mut rig, 1);
    // it plays (hassmic reports where), then another plugin opens a stream: ours ends, writes fail (EPIPE)
    let now = rig.h.now_us();
    rig.rx.music_pos(&mut rig.h, 0, now, 0);
    let fd = rig.h.music_fd.unwrap();
    rig.h.music = None;
    rig.rx.music_writable(&mut rig.h, fd);
    assert_eq!(rig.h.music_closes, 1);
    assert_eq!(state(&rig), Some(MusicState::Paused));
    // not opened again on its own, however long
    for _ in 0..30 {
        rig.advance(1_000_000);
    }
    assert_eq!(rig.h.music_opens.len(), 1, "the speaker is not taken back");
    // the sender pauses (asked to) and plays again: that is the owner's doing
    rate(&mut c, &mut rig, 0);
    rate(&mut c, &mut rig, 1);
    assert_eq!(rig.h.music_opens.len(), 2);
    assert_eq!(state(&rig), Some(MusicState::Playing));
}

#[test]
fn a_volume_set_on_the_echo_stands() {
    let mut rig = Rig::new(VolumeMode::Device);
    rig.rx.volume(&mut rig.h, 30);
    let mut c = rig.client();
    c.pair(&mut rig);
    c.setup_session(&mut rig, "g");
    c.setup_stream(&mut rig, buffered_stream());
    let set = |c: &mut Client, rig: &mut Rig, db: &str| {
        let r = c.request(rig, "SET_PARAMETER", "rtsp://x/1", &[("Content-Type", "text/parameters")], format!("volume: {db}\r\n").as_bytes());
        assert_eq!(r.status, 200);
    };
    set(&mut c, &mut rig, "-15.000000");
    assert_eq!(rig.h.volumes, vec![50]);
    // hassmic says so (our own set coming back): nothing changes
    rig.rx.volume(&mut rig.h, 50);
    // the owner turns the Echo down to 20 %: that stands, nothing sets it back
    rig.rx.volume(&mut rig.h, 20);
    for _ in 0..20 {
        rig.advance(500_000);
    }
    assert_eq!(rig.h.volumes, vec![50], "the Echo's own change was not undone");
    // a burst from the slider: hassmic reports values of it in between; the last one still goes out
    for i in 0..12 {
        set(&mut c, &mut rig, &format!("{:.6}", -20.0 + f64::from(i)));
    }
    let first = rig.h.volumes.clone();
    if let Some(&v) = first.get(1) {
        rig.rx.volume(&mut rig.h, v);
    }
    for _ in 0..20 {
        rig.advance(500_000);
    }
    assert_eq!(rig.h.volumes.last(), Some(&ap_receiver::volume::db_to_percent(-9.0)), "{:?}", rig.h.volumes);
    // the session ends; the owner moves the volume; switching the setting to Echo volume moves nothing
    let r = c.plist_request(&mut rig, "TEARDOWN", "rtsp://x/1", &dict(vec![]));
    assert_eq!(r.status, 200);
    assert!(c.closed(&mut rig));
    rig.rx.volume(&mut rig.h, 35);
    let n = rig.h.volumes.len();
    let mut cfg2 = rig.rx.config_ref().clone();
    cfg2.volume_mode = VolumeMode::Ignore;
    rig.rx.config(&mut rig.h, cfg2.clone());
    cfg2.volume_mode = VolumeMode::Device;
    rig.rx.config(&mut rig.h, cfg2);
    for _ in 0..10 {
        rig.advance(500_000);
    }
    assert_eq!(rig.h.volumes.len(), n, "{:?}", rig.h.volumes);
}

/// The next request on event connection EV, deciphered with CIPHER (None: none came, or it does not decipher).
fn event_request(ev: &mut TcpStream, cipher: &mut HapChannel) -> Option<String> {
    let mut raw = Vec::new();
    let mut plain = Vec::new();
    let mut buf = [0u8; 65536];
    for _ in 0..100 {
        match ev.read(&mut buf) {
            Ok(0) => return None,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
            Err(_) => std::thread::sleep(Duration::from_millis(2)),
        }
        plain.extend(cipher.decrypt(&mut raw).ok()?);
        if let Ok(Some((req, _))) = parse_request(&plain) {
            let v = plist::from_bytes::<Value>(&req.body).ok();
            let ty = v.as_ref().and_then(|v| v.as_dictionary()?.get("type")?.as_string().map(str::to_string)).unwrap_or_default();
            return Some(format!("{} {} {ty}", req.method, req.path));
        }
    }
    None
}

#[test]
fn remote_control_and_ptp_sessions_of_one_sender_get_their_own_event_connections() {
    let mut rig = Rig::new(VolumeMode::Ignore);
    // a Mac: its remote-control-only connection and its PTP one, both from 127.0.0.1, both answered before either
    // event connection comes, and the connections then come in the other order
    let mut rc = rig.client();
    rc.pair(&mut rig);
    let mut pc = rig.client();
    pc.pair(&mut rig);
    let v = dict(vec![("timingProtocol", Value::String("None".into())), ("isRemoteControlOnly", Value::Boolean(true))]);
    let r = rc.plist_request(&mut rig, "SETUP", "rtsp://127.0.0.1/1", &v);
    let rc_reply = plist::from_bytes::<Value>(&r.body).unwrap();
    assert_eq!(get_u64(&rc_reply, "eventPort"), Some(u64::from(LISTEN_BASE + 3)), "the remote-control port");
    let s1 = pc.setup_session(&mut rig, "g");
    assert_eq!(get_u64(&s1, "eventPort"), Some(u64::from(LISTEN_BASE + 1)));
    let (mut ev_ptp, _) = rig.connect(1);
    let (mut ev_rc, _) = rig.connect(3);
    let mut k_ptp = HapChannel::client(&pc.shared, ChannelKind::Events);
    let mut k_rc = HapChannel::client(&rc.shared, ChannelKind::Events);
    assert_eq!(event_request(&mut ev_ptp, &mut k_ptp).as_deref(), Some("POST /command updateInfo"), "the PTP session's keys");
    assert_eq!(event_request(&mut ev_rc, &mut k_rc).as_deref(), Some("POST /command updateInfo"), "the remote-control session's keys");

    // its type-130 stream with a seed: a data port (once), whose connection is held open
    let st = dict(vec![("type", uint(130)), ("seed", Value::Integer(0xF00D_0000_0000_0001u64.into())), ("clientID", Value::String("x".into()))]);
    let r = rc.setup_stream(&mut rig, st.clone());
    let s = &r.as_dictionary().unwrap().get("streams").and_then(Value::as_array).unwrap()[0];
    assert_eq!((get_u64(s, "type"), get_u64(s, "streamID")), (Some(130), Some(1)));
    assert_eq!(get_u64(s, "dataPort"), Some(u64::from(LISTEN_BASE + 3)));
    let (mut data, _) = rig.connect(3);
    std::thread::sleep(Duration::from_millis(5));
    let mut b = [0u8; 16];
    assert!(matches!(data.read(&mut b), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock), "held open");
    let r = rc.setup_stream(&mut rig, st);
    let s = &r.as_dictionary().unwrap().get("streams").and_then(Value::as_array).unwrap()[0];
    assert_eq!(get_u64(s, "dataPort"), None, "only the first time");
    // without a seed: none
    let mut rc2 = rig.client();
    rc2.plist_request(&mut rig, "SETUP", "rtsp://127.0.0.1/1", &v);
    let r = rc2.setup_stream(&mut rig, dict(vec![("type", uint(130))]));
    let s = &r.as_dictionary().unwrap().get("streams").and_then(Value::as_array).unwrap()[0];
    assert_eq!(get_u64(s, "dataPort"), None);
    // the remote-control connection ends: its data connection with it
    let td = rc.plist_request(&mut rig, "TEARDOWN", "rtsp://x/1", &dict(vec![]));
    assert_eq!(td.status, 200);
    assert!(rc.closed(&mut rig));
    for _ in 0..50 {
        match data.read(&mut b) {
            Ok(0) => break,
            _ => std::thread::sleep(Duration::from_millis(2)),
        }
    }
    assert!(matches!(data.read(&mut b), Ok(0)), "closed with its session");
}

#[test]
fn the_principals_event_connection_is_never_the_one_evicted() {
    let mut rig = Rig::new(VolumeMode::Ignore);
    let mut c = rig.client();
    c.pair(&mut rig);
    c.setup_session(&mut rig, "g");
    let (mut ev, _) = rig.connect(1);
    let mut k = HapChannel::client(&c.shared, ChannelKind::Events);
    assert_eq!(event_request(&mut ev, &mut k).as_deref(), Some("POST /command updateInfo"));
    c.setup_stream(&mut rig, buffered_stream());
    // others fill the event slots, again and again, from SETUPs without pairing
    let mut others = Vec::new();
    for _ in 0..12 {
        let mut o = rig.client();
        o.setup_session(&mut rig, "h");
        let (e, _) = rig.connect(1);
        others.push((o, e));
    }
    // still open: the principal's MediaRemote commands still go out on it
    rig.rx.music_cmd(&mut rig.h, MusicCmd::Next);
    assert_eq!(event_request(&mut ev, &mut k).as_deref(), Some("POST /command sendMediaRemoteCommand"));
}

#[test]
fn pipelined_requests_that_are_not_read_hold_the_sender_back() {
    let mut rig = Rig::new(VolumeMode::Ignore);
    let mut c = rig.client();
    // GET /info after GET /info, none of the replies read (more than any socket buffers hold)
    const N: usize = 3000;
    let mut all = Vec::new();
    for _ in 0..N {
        all.extend(c.request_bytes("GET", "/info", &[], &[]));
    }
    let mut at = 0;
    let write_some = |c: &mut Client, at: &mut usize| {
        while *at < all.len() {
            match c.sock.write(&all[*at..]) {
                Ok(n) => *at += n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("{e}"),
            }
        }
    };
    for _ in 0..2000 {
        write_some(&mut c, &mut at);
        rig.pump(c.server_fd);
        if !rig.h.watched.contains(&c.server_fd) {
            break;
        }
    }
    assert!(!rig.h.watched.contains(&c.server_fd), "not read while its replies wait");
    // the sender reads: everything is answered, in order, and the connection is read again
    let mut answered = 0;
    for _ in 0..20_000 {
        write_some(&mut c, &mut at);
        rig.advance(30_000);
        // (the host's poll: readable while it is watched and has something)
        if rig.h.watched.contains(&c.server_fd) {
            rig.pump(c.server_fd);
        }
        assert!(c.read_some().is_some(), "still open");
        while let Ok(Some((r, n))) = parse_response(&c.plain) {
            c.plain.drain(..n);
            answered += 1;
            assert_eq!(r.header("CSeq"), Some(answered.to_string().as_str()));
        }
        if answered == N {
            break;
        }
    }
    assert_eq!(answered, N);
    assert!(rig.h.watched.contains(&c.server_fd), "read again");
    assert_eq!(c.request(&mut rig, "OPTIONS", "*", &[], &[]).status, 200);
}

#[test]
fn large_bodies_on_many_connections_stay_within_the_memory_budget() {
    let mut rig = Rig::new(VolumeMode::Ignore);
    // before pairing nothing large is taken
    let mut u = rig.client();
    let head = format!("POST /fp-setup RTSP/1.0\r\nCSeq: 1\r\nContent-Length: {}\r\n\r\n", 1_000_000);
    u.send_bytes(head.as_bytes());
    u.send_bytes(&vec![0u8; 70_000]);
    assert!(u.closed(&mut rig), "an unpaired connection's large body");
    // paired: each holds most of a 1 MB body; the principal's survives, the others go once they hold too much
    let mut p = rig.client();
    p.pair(&mut rig);
    p.setup_session(&mut rig, "g");
    p.setup_stream(&mut rig, buffered_stream());
    let mut clients = Vec::new();
    for _ in 0..9 {
        let mut c = rig.client();
        c.pair(&mut rig);
        let head = format!("POST /configure RTSP/1.0\r\nCSeq: 9\r\nContent-Length: {}\r\n\r\n", 1_000_000);
        let mut b = head.into_bytes();
        b.extend(vec![0u8; 990_000]);
        let wire = c.cipher.as_mut().unwrap().encrypt(&b).unwrap();
        // fed as the receiver takes it
        let mut at = 0;
        for _ in 0..10_000 {
            if at >= wire.len() {
                break;
            }
            match c.sock.write(&wire[at..]) {
                Ok(n) => at += n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => rig.pump(c.server_fd),
                Err(_) => break,
            }
        }
        for _ in 0..40 {
            rig.pump(c.server_fd);
        }
        clients.push(c);
    }
    let closed = clients
        .iter_mut()
        .filter(|c| {
            let mut b = [0u8; 16];
            match (&c.sock).read(&mut b) {
                Ok(0) => true,
                Ok(_) => false,
                Err(e) => e.kind() != std::io::ErrorKind::WouldBlock,
            }
        })
        .count();
    assert!(closed >= 3, "{closed} closed to stay within the budget");
    assert_eq!(p.request(&mut rig, "OPTIONS", "*", &[], &[]).status, 200, "the principal's connection lives");
    assert!(rig.rx.session_active());
}

#[test]
fn pairing_again_inside_an_encrypted_session_keeps_what_came_after_it() {
    let mut rig = Rig::new(VolumeMode::Ignore);
    let mut c = rig.client();
    c.pair(&mut rig);
    // pair-setup again, on the encrypted channel; M3 and a GET /info sent together (both with the old keys)
    let mut t = TransientSetup::new("3939");
    let hdr = [("Content-Type", "application/octet-stream"), ("X-Apple-HKP", "4")];
    let r = c.request(&mut rig, "POST", "/pair-setup", &hdr, &t.m1());
    assert_eq!(r.status, 200);
    let m3 = t.m3(&r.body).unwrap();
    let mut both = c.request_bytes("POST", "/pair-setup", &hdr, &m3);
    both.extend(c.request_bytes("GET", "/info", &[], &[]));
    c.send_bytes(&both);
    // the M4 reply comes with the old keys, what follows with the new ones
    let mut raw = Vec::new();
    let mut m4: Option<Response> = None;
    let mut info: Option<Response> = None;
    let mut new_cipher: Option<HapChannel> = None;
    let mut plain_new = Vec::new();
    let mut plain_old = Vec::new();
    for _ in 0..200 {
        rig.pump(c.server_fd);
        let mut buf = [0u8; 65536];
        match c.sock.read(&mut buf) {
            Ok(0) => panic!("the connection was closed"),
            Ok(n) => raw.extend_from_slice(&buf[..n]),
            Err(_) => std::thread::sleep(Duration::from_millis(2)),
        }
        loop {
            if raw.len() < 2 {
                break;
            }
            let len = u16::from_le_bytes([raw[0], raw[1]]) as usize;
            if raw.len() < 2 + len + 16 {
                break;
            }
            let mut frame: Vec<u8> = raw.drain(..2 + len + 16).collect();
            match new_cipher.as_mut() {
                None => {
                    plain_old.extend(c.cipher.as_mut().unwrap().decrypt(&mut frame).unwrap());
                    if let Ok(Some((r, n))) = parse_response(&plain_old) {
                        plain_old.drain(..n);
                        let k = t.finish(&r.body).unwrap();
                        new_cipher = Some(HapChannel::client(&k, ChannelKind::Control));
                        m4 = Some(r);
                    }
                }
                Some(nc) => {
                    plain_new.extend(nc.decrypt(&mut frame).unwrap());
                    if let Ok(Some((r, _))) = parse_response(&plain_new) {
                        info = Some(r);
                    }
                }
            }
        }
        if info.is_some() {
            break;
        }
    }
    assert_eq!(m4.map(|r| r.status), Some(200));
    let info = info.expect("the request after the pairing was answered");
    assert_eq!(info.status, 200);
    assert_eq!(info.header("CSeq"), Some(c.cseq.to_string().as_str()));
}

/// A slider dragged as an iPhone sends it: a new volume every 60 ms for 2.4 s, then let go.
fn drag(rig: &mut Rig, c: &mut Client, from_db: f64, to_db: f64) {
    for i in 0..=40 {
        let db = from_db + (to_db - from_db) * f64::from(i) / 40.0;
        let r = c.request(rig, "SET_PARAMETER", "rtsp://x/1", &[("Content-Type", "text/parameters")], format!("volume: {db:.6}\r\n").as_bytes());
        assert_eq!(r.status, 200);
        rig.advance(60_000);
    }
}

#[test]
fn a_dragged_slider_lands_at_once_and_never_meets_hassmics_limits() {
    let mut rig = Rig::new(VolumeMode::Device);
    rig.freeze_clock();
    rig.h.hassmic_rates = true;
    rig.rx.volume(&mut rig.h, 30);
    let mut c = rig.client();
    c.pair(&mut rig);
    c.setup_session(&mut rig, "g");
    c.setup_stream(&mut rig, buffered_stream());
    // one press of the phone's volume key: the Echo follows at once
    let r = c.request(&mut rig, "SET_PARAMETER", "rtsp://x/1", &[("Content-Type", "text/parameters")], b"volume: -15.000000\r\n");
    assert_eq!(r.status, 200);
    assert_eq!(rig.h.volumes, vec![50]);
    // drags, one after another, more than hassmic's minute allows if every step went out
    let ends = [-3.0, -27.0, -6.0, -24.0, -9.0, -21.0, -12.0, 0.0];
    let mut from = -15.0;
    for (n, &to) in ends.iter().enumerate() {
        rig.advance(1_000_000);
        let before = rig.h.volumes.len();
        drag(&mut rig, &mut c, from, to);
        // (once the minute's budget runs low only where each drag ends is set: the first drags move it all along)
        if n < 4 {
            assert!(rig.h.volumes.len() > before + 1, "drag {n}: the Echo moved while the slider did: {:?}", &rig.h.volumes[before..]);
        }
        // let go: the last value is the Echo's within 0.9 s
        let want = ap_receiver::volume::db_to_percent(to);
        let mut waited = 0;
        while rig.h.volumes.last() != Some(&want) && waited < 900_000 {
            rig.advance(50_000);
            waited += 50_000;
        }
        assert_eq!(rig.h.volumes.last(), Some(&want), "drag {n}: the last value after {waited} us: {:?}", rig.h.volumes);
        from = to;
    }
    assert_eq!(rig.h.volume_busies, 0, "hassmic said BUSY: {:?}", rig.h.volumes);
    // never two VOLUME_SETs closer than hassmic applies them (500 ms)
    for w in rig.h.volume_at.windows(2).skip(1) {
        assert!(w[1] - w[0] >= 500_000, "{} us apart", w[1] - w[0]);
    }
}

/// The next request the sender reads on its event connection, with its body.
fn event_next(ev: &mut TcpStream, cipher: &mut HapChannel, raw: &mut Vec<u8>, plain: &mut Vec<u8>, tries: u32) -> Option<ap_testsender::rtsp::Request> {
    let mut buf = [0u8; 65536];
    for _ in 0..tries {
        if let Ok(Some((req, n))) = parse_request(plain) {
            plain.drain(..n);
            return Some(req);
        }
        match ev.read(&mut buf) {
            Ok(0) => return None,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
            Err(_) => std::thread::sleep(Duration::from_millis(2)),
        }
        plain.extend(cipher.decrypt(raw).ok()?);
    }
    None
}

fn dvlc(req: &ap_testsender::rtsp::Request) -> Option<f64> {
    let v = plist::from_bytes::<Value>(&req.body).ok()?;
    let d = v.as_dictionary()?;
    if d.get("type")?.as_string()? != "sendMediaRemoteCommand" || d.get("value")?.as_string()? != "dvlc" {
        return None;
    }
    let f = d.get("volume")?.as_real()?;
    assert_eq!(d.get("params")?.as_dictionary()?.get("volume")?.as_real(), Some(f));
    Some(f)
}

#[test]
fn the_echos_own_volume_is_told_to_the_sender() {
    let mut rig = Rig::new(VolumeMode::Device);
    rig.freeze_clock();
    rig.rx.volume(&mut rig.h, 30);
    let mut c = rig.client();
    c.pair(&mut rig);
    c.setup_session(&mut rig, "g");
    let (mut ev, _) = rig.connect(1);
    let mut cipher = HapChannel::client(&c.shared, ChannelKind::Events);
    let (mut raw, mut plain) = (Vec::new(), Vec::new());
    let upd = event_next(&mut ev, &mut cipher, &mut raw, &mut plain, 100).expect("updateInfo");
    assert_eq!(upd.path, "/command");
    c.setup_stream(&mut rig, buffered_stream());
    let r = c.request(&mut rig, "SET_PARAMETER", "rtsp://x/1", &[("Content-Type", "text/parameters")], b"volume: -15.000000\r\n");
    assert_eq!(r.status, 200);
    assert_eq!(rig.h.volumes, vec![50]);
    // our own value coming back is not told
    rig.rx.volume(&mut rig.h, 50);
    assert!(event_next(&mut ev, &mut cipher, &mut raw, &mut plain, 20).is_none(), "our own value was told back");
    // the Echo's key turns it down: the sender hears 0.2 at once
    rig.rx.volume(&mut rig.h, 20);
    let req = event_next(&mut ev, &mut cipher, &mut raw, &mut plain, 100).expect("the volume told");
    assert_eq!((req.method.as_str(), req.path.as_str()), ("POST", "/command"));
    assert_eq!(dvlc(&req), Some(0.2));
    // two more presses at once: the last is told, once
    rig.rx.volume(&mut rig.h, 30);
    rig.rx.volume(&mut rig.h, 40);
    rig.advance(300_000);
    let req = event_next(&mut ev, &mut cipher, &mut raw, &mut plain, 100).expect("the last volume told");
    assert_eq!(dvlc(&req), Some(0.4));
    rig.advance(300_000);
    assert!(event_next(&mut ev, &mut cipher, &mut raw, &mut plain, 20).is_none(), "told more than once");
    // none of it was set back on the Echo
    assert_eq!(rig.h.volumes, vec![50]);
    // the sender sends it back as its volume: nothing to set, the Echo has it
    let r = c.request(&mut rig, "SET_PARAMETER", "rtsp://x/1", &[("Content-Type", "text/parameters")], b"volume: -18.000000\r\n");
    assert_eq!(r.status, 200);
    rig.advance(1_000_000);
    assert_eq!(rig.h.volumes, vec![50]);
}

/// A session in Echo volume mode with its event connection read: (rig, client, event connection, its cipher).
fn device_session() -> (Rig, Client, TcpStream, HapChannel, Vec<u8>, Vec<u8>) {
    let mut rig = Rig::new(VolumeMode::Device);
    rig.freeze_clock();
    rig.rx.volume(&mut rig.h, 30);
    let mut c = rig.client();
    c.pair(&mut rig);
    c.setup_session(&mut rig, "g");
    let (mut ev, _) = rig.connect(1);
    let mut cipher = HapChannel::client(&c.shared, ChannelKind::Events);
    let (mut raw, mut plain) = (Vec::new(), Vec::new());
    event_next(&mut ev, &mut cipher, &mut raw, &mut plain, 100).expect("updateInfo");
    c.setup_stream(&mut rig, buffered_stream());
    (rig, c, ev, cipher, raw, plain)
}

fn set_db(c: &mut Client, rig: &mut Rig, db: f64) {
    let r = c.request(rig, "SET_PARAMETER", "rtsp://x/1", &[("Content-Type", "text/parameters")], format!("volume: {db:.6}\r\n").as_bytes());
    assert_eq!(r.status, 200);
}

#[test]
fn a_slow_drag_still_lands_at_once() {
    // 30 s of a slow drag: a message every 60 ms, the percent changing only every ~600 ms
    let (mut rig, mut c, ..) = device_session();
    rig.h.hassmic_rates = true;
    let (from, to) = (-27.14, -12.14);
    for i in 0..=500 {
        set_db(&mut c, &mut rig, from + (to - from) * f64::from(i) / 500.0);
        rig.advance(60_000);
    }
    let want = ap_receiver::volume::db_to_percent(to);
    let mut waited = 60_000;
    while rig.h.volumes.last() != Some(&want) && waited < 600_000 {
        rig.advance(50_000);
        waited += 50_000;
    }
    assert_eq!(rig.h.volumes.last(), Some(&want), "the last value after {waited} us: {:?}", rig.h.volumes);
    assert_eq!(rig.h.volume_busies, 0);
}

#[test]
fn a_sender_repeating_a_told_volume_does_not_undo_the_echos_keys() {
    let (mut rig, mut c, mut ev, mut cipher, mut raw, mut plain) = device_session();
    set_db(&mut c, &mut rig, -15.0);
    assert_eq!(rig.h.volumes, vec![50]);
    rig.rx.volume(&mut rig.h, 50);
    // the key held down: 40 told at once, 35 waits for its turn
    rig.rx.volume(&mut rig.h, 40);
    assert_eq!(event_next(&mut ev, &mut cipher, &mut raw, &mut plain, 100).as_ref().and_then(dvlc), Some(0.4));
    rig.advance(100_000);
    rig.rx.volume(&mut rig.h, 35);
    // the sender sends back the 0.4 it was told: the Echo stays at 35
    set_db(&mut c, &mut rig, ap_receiver::volume::percent_to_db(40));
    rig.advance(2_000_000);
    assert_eq!(rig.h.volumes, vec![50], "the told value, sent back, was set again");
    // and the sender's word replaced the 35 still to be told: nothing older than its own is told to it
    assert!(event_next(&mut ev, &mut cipher, &mut raw, &mut plain, 20).is_none(), "a stale volume was told");
    // a new word of the sender's own is set as ever
    set_db(&mut c, &mut rig, -9.0);
    assert_eq!(rig.h.volumes.last(), Some(&ap_receiver::volume::db_to_percent(-9.0)));
}

#[test]
fn a_key_back_to_a_value_we_set_is_still_told() {
    let (mut rig, mut c, mut ev, mut cipher, mut raw, mut plain) = device_session();
    set_db(&mut c, &mut rig, -15.0);
    rig.rx.volume(&mut rig.h, 50);
    rig.advance(1_000_000);
    rig.rx.volume(&mut rig.h, 40);
    assert_eq!(event_next(&mut ev, &mut cipher, &mut raw, &mut plain, 100).as_ref().and_then(dvlc), Some(0.4));
    rig.advance(1_000_000);
    // the key goes back up to 50, which we set 2 s ago: it is the owner's, and told
    rig.rx.volume(&mut rig.h, 50);
    rig.advance(300_000);
    assert_eq!(event_next(&mut ev, &mut cipher, &mut raw, &mut plain, 100).as_ref().and_then(dvlc), Some(0.5));
    assert_eq!(rig.h.volumes, vec![50]);
}

#[test]
fn hassmic_busy_resyncs_and_the_last_value_still_lands() {
    let (mut rig, mut c, ..) = device_session();
    rig.h.hassmic_rates = true;
    // hassmic's minute nearly spent (by sets before ours knew of it)
    rig.h.vol_min = Some((0.5, rig.h.now_us() / 1000));
    drag(&mut rig, &mut c, -20.0, -5.0);
    let want = ap_receiver::volume::db_to_percent(-5.0);
    let mut waited = 0;
    while rig.h.volumes.last() != Some(&want) && waited < 4_000_000 {
        rig.advance(100_000);
        waited += 100_000;
    }
    assert_eq!(rig.h.volumes.last(), Some(&want), "after {waited} us: {:?}", rig.h.volumes);
    assert!(rig.h.volume_busies <= 1, "{} BUSY", rig.h.volume_busies);
}

#[test]
fn a_tell_waiting_when_the_mode_changes_is_not_sent() {
    let (mut rig, mut c, mut ev, mut cipher, mut raw, mut plain) = device_session();
    set_db(&mut c, &mut rig, -15.0);
    rig.rx.volume(&mut rig.h, 50);
    rig.rx.volume(&mut rig.h, 40);
    assert_eq!(event_next(&mut ev, &mut cipher, &mut raw, &mut plain, 100).as_ref().and_then(dvlc), Some(0.4));
    rig.rx.volume(&mut rig.h, 30);
    let mut cfg2 = rig.rx.config_ref().clone();
    cfg2.volume_mode = VolumeMode::Software;
    rig.rx.config(&mut rig.h, cfg2);
    rig.advance(500_000);
    assert!(event_next(&mut ev, &mut cipher, &mut raw, &mut plain, 20).is_none(), "told in Software mode");
}

#[test]
fn queued_volume_ends_with_the_session() {
    let (mut rig, mut c, ..) = device_session();
    set_db(&mut c, &mut rig, -24.0);
    set_db(&mut c, &mut rig, 0.0);
    assert_eq!(rig.h.volumes, [20]);
    assert_eq!(c.plist_request(&mut rig, "TEARDOWN", "rtsp://x/1", &dict(vec![])).status, 200);
    rig.advance(4_000_000);
    assert_eq!(rig.h.volumes, [20], "a departed sender changed the Echo");
}

#[test]
fn queued_volume_ends_when_echo_volume_is_disabled() {
    for mode in [VolumeMode::Ignore, VolumeMode::Software] {
        let (mut rig, mut c, ..) = device_session();
        set_db(&mut c, &mut rig, -24.0);
        set_db(&mut c, &mut rig, 0.0);
        rig.rx.config(&mut rig.h, cfg(mode));
        rig.advance(4_000_000);
        assert_eq!(rig.h.volumes, [20], "{mode:?}");
    }
}

#[test]
fn replacing_the_stream_respects_the_last_local_volume() {
    let (mut rig, mut c, ..) = device_session();
    set_db(&mut c, &mut rig, -3.0);
    rig.rx.volume(&mut rig.h, 90);
    rig.rx.volume(&mut rig.h, 15);
    rig.advance(5_000_000);
    c.setup_stream(&mut rig, buffered_stream());
    rig.advance(5_000_000);
    assert_eq!(rig.h.volumes, [90], "a new stream must not replay the old slider value");
    set_db(&mut c, &mut rig, -6.0);
    assert_eq!(rig.h.volumes, [90, 80]);
}

fn stream_request(c: &mut Client, rig: &mut Rig, streams: Vec<Value>) -> u16 {
    c.plist_request(rig, "SETUP", "rtsp://x/1", &dict(vec![("streams", Value::Array(streams))])).status
}

#[test]
fn an_unplayable_setup_leaves_the_current_sender_playing() {
    let (mut rig, mut a, ..) = device_session();
    let mut b = rig.client_at(Ipv4Addr::new(192, 168, 1, 25));
    b.pair(&mut rig);
    b.setup_session(&mut rig, "second");
    set_db(&mut b, &mut rig, 0.0);
    for streams in [
        vec![],
        vec![dict(vec![("type", uint(103))])],
        vec![dict(vec![("type", uint(96)), ("shk", Value::Data(vec![0; 16]))])],
        vec![dict(vec![("type", uint(96)), ("ct", uint(8)), ("shk", Value::Data(vec![0; 32]))])],
        vec![dict(vec![("type", uint(96)), ("sr", uint(96000)), ("shk", Value::Data(vec![0; 32]))])],
        vec![dict(vec![("type", uint(103)), ("audioFormat", uint(1 << 39)), ("shk", Value::Data(vec![0; 32]))])],
    ] {
        let status = stream_request(&mut b, &mut rig, streams);
        assert_eq!(rig.h.music_closes, 0, "the first sender was evicted, status {status}");
        assert!((400..500).contains(&status), "{status}");
        assert!(rig.h.volumes.is_empty());
    }
    // An auxiliary stream on a PTP connection is also no reason to evict the owner.
    stream_request(&mut b, &mut rig, vec![dict(vec![("type", uint(130))])]);
    assert_eq!(rig.h.music_closes, 0);
    assert_eq!(a.request(&mut rig, "FLUSH", "rtsp://x/1", &[], &[]).status, 200);
    // A subsequent valid retry can take over.
    b.setup_stream(&mut rig, buffered_stream());
    assert_eq!(rig.h.music_closes, 1);
    assert_eq!(rig.h.volumes, [100]);
}

#[test]
fn missing_stream_key_fails_before_the_output_opens() {
    let mut rig = Rig::new(VolumeMode::Ignore);
    let mut c = rig.client();
    c.pair(&mut rig);
    c.setup_session(&mut rig, "g");
    for kind in [96, 103] {
        let status = stream_request(&mut c, &mut rig, vec![dict(vec![("type", uint(kind))])]);
        assert!((400..500).contains(&status), "type {kind} returned {status}");
        assert!(!rig.rx.session_active());
        assert!(rig.h.music_opens.is_empty());
    }
}

#[test]
fn missing_ports_recover_without_duplicate_sockets_or_early_announcements() {
    let mut h = Mock { busy_ptp_port: Some(319), busy_listener: Some(1), busy_udp: Some(0), ..Mock::default() };
    let mut rx = Receiver::new(cfg(VolumeMode::Ignore));
    rx.start(&mut h);
    assert!(h.announces.is_empty(), "a sender cannot set up yet");
    h.busy_listener = None;
    h.busy_udp = None;
    h.skew_us.set(5_000_000);
    rx.tick(&mut h);
    assert_eq!(h.udp.len(), 2);
    assert_eq!(h.ptp.len(), 1);
    assert!(h.announces.is_empty(), "PTP still unavailable");
    h.busy_ptp_port = None;
    h.skew_us.set(40_000_000);
    rx.tick(&mut h);
    assert_eq!(h.announces.len(), 2);
    assert_eq!(h.ptp.len(), 2);
    assert_eq!(h.udp.len(), 2);
    assert_eq!(h.watched.len(), 4);
    rx.stop(&mut h);
    assert!(h.watched.is_empty());
}

#[test]
fn missing_ptp_refuses_cached_route_until_ready() {
    let mut rig = Rig::new(VolumeMode::Ignore);
    rig.rx.stop(&mut rig.h);
    rig.h.busy_ptp_port = Some(320);
    rig.rx.start(&mut rig.h);
    let mut c = rig.client();
    c.pair(&mut rig);
    let ptp = dict(vec![("timingProtocol", Value::String("PTP".into()))]);
    assert_eq!(c.plist_request(&mut rig, "SETUP", "rtsp://x/1", &ptp).status, 503);
    rig.h.busy_ptp_port = None;
    rig.advance(10_000_000);
    c.setup_session(&mut rig, "g");
    c.setup_stream(&mut rig, buffered_stream());
    assert!(rig.rx.session_active());
}

#[test]
fn realtime_restart_marker_resumes_after_acknowledged_button_pause() {
    let mut rig = Rig::new(VolumeMode::Ignore);
    let mut c = rig.client();
    let (_, _, fd, port, sender, _) = realtime_rig(&mut rig, &mut c);
    rig.rx.music_cmd(&mut rig.h, MusicCmd::Pause);
    rate(&mut c, &mut rig, 0);
    assert_eq!(state(&rig), Some(MusicState::Paused));
    sender.send_to(&sync_packet(true), (Ipv4Addr::LOCALHOST, port)).unwrap();
    for _ in 0..100 {
        rig.pump(fd);
        if state(&rig) == Some(MusicState::Playing) { break; }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(state(&rig), Some(MusicState::Playing));
    assert_eq!(rig.h.music_opens.len(), 2);
}

#[test]
fn realtime_alac_larger_than_2k_and_its_resend_decode() {
    let mut rig = Rig::new(VolumeMode::Ignore);
    let mut c = rig.client();
    c.pair(&mut rig);
    c.setup_session(&mut rig, "g");
    let key = [7; 32];
    let st = dict(vec![
        ("type", uint(96)), ("ct", uint(2)), ("audioFormat", uint(1 << 21)),
        ("spf", uint(352)), ("shk", Value::Data(key.to_vec())),
    ]);
    c.setup_stream(&mut rig, st);
    // ALAC CPE, uncompressed, 352 stereo 24-bit frames of silence, END.
    let mut au = vec![0; (23 + 352 * 2 * 24 + 3usize).div_ceil(8)];
    au[0] = 0x20;
    au[2] = 2;
    let end = au.len() - 2;
    au[end] = 1;
    au[end + 1] = 0xc0;
    let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    for entry in 0..=1 {
        let (fd, port) = rig.fd_of_udp(entry);
        let mut pkt = if entry == 1 { vec![0x80, 0xD6, 0, 1] } else { vec![] };
        pkt.extend_from_slice(&sealed_rtp(&key, u16::from(entry), u32::from(entry) * 352, &au));
        assert!(pkt.len() > 2048);
        sender.send_to(&pkt, (Ipv4Addr::LOCALHOST, port)).unwrap();
        std::thread::sleep(Duration::from_millis(20));
        rig.pump(fd);
    }
    rig.rx.music_cmd(&mut rig.h, MusicCmd::Stop);
    assert!(rig.h.logs.iter().any(|l| l.contains("2 packets, 2 decoded")), "{:?}", rig.h.logs);
}

#[test]
fn pipelined_info_finishes_without_more_input() {
    let mut rig = Rig::new(VolumeMode::Ignore);
    let mut c = rig.client();
    let mut requests = Vec::new();
    for _ in 0..80 {
        requests.extend(c.request_bytes("GET", "/info", &[], &[]));
    }
    c.send_bytes(&requests);
    // A single readable event can leave over 64 KiB of replies. The sender consumes the
    // replies without making a single additional request.
    std::thread::sleep(Duration::from_millis(20));
    rig.pump(c.server_fd);
    let mut answered = 0;
    for _ in 0..100 {
        rig.advance(30_000);
        assert!(c.read_some().is_some());
        while let Some((r, n)) = parse_response(&c.plain).unwrap() {
            c.plain.drain(..n);
            answered += 1;
            assert_eq!(r.header("CSeq"), Some(answered.to_string().as_str()));
        }
        if answered == 80 { break; }
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(answered, 80);
    assert!(rig.h.watched.contains(&c.server_fd));
}

#[test]
fn a_new_session_has_its_own_speaker_start_retries() {
    let mut rig = Rig::new(VolumeMode::Ignore);
    rig.freeze_clock();
    for session in 0..2 {
        let mut c = rig.client();
        c.pair(&mut rig);
        c.setup_session(&mut rig, "g");
        c.setup_stream(&mut rig, buffered_stream());
        for _ in 0..2 {
            let fd = rig.h.music_fd.unwrap();
            rig.h.music = None;
            rig.rx.music_writable(&mut rig.h, fd);
            rig.advance(3_100_000);
            assert!(rig.h.music_fd.is_some(), "failed to retry in session {session}");
        }
        rig.rx.music_cmd(&mut rig.h, MusicCmd::Stop);
    }
}

#[test]
fn no_false_claim_of_home_access_control() {
    let mut rig = Rig::new(VolumeMode::Ignore);
    let mut c = rig.client();
    c.pair(&mut rig);
    let configure = dict(vec![("ConfigurationDictionary", dict(vec![("Enable_HK_Access_Control", Value::Boolean(true))]))]);
    let r = c.plist_request(&mut rig, "POST", "/configure", &configure);
    let info = c.request(&mut rig, "GET", "/info", &[], &[]);
    let info = plist::from_bytes::<Value>(&info.body).unwrap();
    assert_eq!(get_u64(&info, "statusFlags").unwrap() & (1 << 10), 0);
    assert_eq!(r.status, 501);
}

#[test]
fn a_changed_echo_address_releases_the_old_session() {
    let mut rig = Rig::new(VolumeMode::Ignore);
    let mask = Ipv4Addr::new(255, 255, 255, 0);
    let first = Ipv4Addr::new(192, 168, 1, 10);
    rig.rx.net(&mut rig.h, first, mask, true);
    let mut c = rig.client();
    c.pair(&mut rig);
    c.setup_session(&mut rig, "g");
    c.setup_stream(&mut rig, buffered_stream());
    rig.rx.net(&mut rig.h, first, mask, true);
    assert!(rig.rx.session_active());
    rig.rx.net(&mut rig.h, Ipv4Addr::UNSPECIFIED, mask, false);
    rig.advance(1_000_000);
    rig.rx.net(&mut rig.h, first, mask, true);
    assert!(rig.rx.session_active(), "a short interruption should be recoverable");
    rig.rx.net(&mut rig.h, Ipv4Addr::new(192, 168, 1, 20), mask, true);
    assert!(!rig.rx.session_active());
    assert_eq!(rig.h.music_closes, 1);
    assert!(c.closed(&mut rig));
    let mut next = rig.client();
    next.pair(&mut rig);
    next.setup_session(&mut rig, "next");
    next.setup_stream(&mut rig, buffered_stream());
    rig.rx.net(&mut rig.h, Ipv4Addr::UNSPECIFIED, mask, false);
    rig.advance(20_000_000);
    assert!(!rig.rx.session_active());
    assert_eq!(rig.h.music_closes, 2);
}

#[test]
fn a_volume_never_sent_to_the_phone_is_not_an_echo() {
    let mut rig = Rig::new(VolumeMode::Device);
    rig.freeze_clock();
    let mut c = rig.client();
    c.pair(&mut rig);
    c.setup_session(&mut rig, "g");
    c.setup_stream(&mut rig, buffered_stream());
    // No event channel was connected. A slider change to a recent value is genuine.
    rig.rx.volume(&mut rig.h, 40);
    rig.rx.volume(&mut rig.h, 30);
    set_db(&mut c, &mut rig, ap_receiver::volume::percent_to_db(40));
    rig.advance(1_000_000);
    assert_eq!(rig.h.volumes, [40]);
}

#[test]
fn a_delayed_slider_echo_is_not_replayed_after_a_mode_change() {
    let (mut rig, mut c, mut ev, mut cipher, mut raw, mut plain) = device_session();
    rig.rx.volume(&mut rig.h, 70);
    assert_eq!(event_next(&mut ev, &mut cipher, &mut raw, &mut plain, 100).as_ref().and_then(dvlc), Some(0.7));
    rig.rx.volume(&mut rig.h, 20);
    set_db(&mut c, &mut rig, ap_receiver::volume::percent_to_db(70));
    rig.rx.config(&mut rig.h, cfg(VolumeMode::Ignore));
    rig.rx.config(&mut rig.h, cfg(VolumeMode::Device));
    rig.advance(1_000_000);
    assert!(rig.h.volumes.is_empty(), "{:?}", rig.h.volumes);
}

#[test]
fn a_stale_position_does_not_disable_output_start_recovery() {
    let (mut rig, _c, ..) = device_session();
    let fd = rig.h.music_fd.unwrap();
    let now = rig.h.now_us();
    // The new socket has had no writes yet. These frames belong to an earlier output.
    rig.rx.music_pos(&mut rig.h, 88_200, now, 0);
    rig.h.music = None;
    rig.rx.music_writable(&mut rig.h, fd);
    rig.advance(3_100_000);
    assert!(rig.h.music_fd.is_some());
}

// A peer can leave Wi-Fi without a FIN while the Echo stays online. Activity on the
// principal channel and long explicit pauses must both keep that session alive.
#[test]
fn an_abandoned_stream_releases_the_speaker_but_pauses_and_feedback_survive() {
    let mut rig = Rig::new(VolumeMode::Ignore);
    rig.freeze_clock();
    let mut c = rig.client();
    let (_, _, _, _, _sender, _) = realtime_rig(&mut rig, &mut c);
    let seconds = |r: &mut Rig, n: usize| {
        for _ in 0..n {
            r.advance(1_000_000);
        }
    };
    for _ in 0..3 {
        seconds(&mut rig, 90);
        assert!(rig.rx.session_active());
        assert_eq!(c.request(&mut rig, "POST", "/feedback", &[], &[]).status, 200);
    }
    rate(&mut c, &mut rig, 0);
    seconds(&mut rig, 300);
    assert!(rig.rx.session_active(), "explicit sender pause");
    rate(&mut c, &mut rig, 1);
    rig.rx.music_cmd(&mut rig.h, MusicCmd::Pause);
    seconds(&mut rig, 300);
    assert!(rig.rx.session_active(), "local pause");
    rig.rx.music_cmd(&mut rig.h, MusicCmd::Resume);
    let closes = rig.h.music_closes;
    seconds(&mut rig, 110);
    assert!(rig.rx.session_active(), "transient loss");
    seconds(&mut rig, 15);
    assert!(!rig.rx.session_active(), "no RTSP, packets, queued PCM or PTP master for two minutes");
    assert_eq!(rig.h.music_closes, closes + 1);
    assert!(c.closed(&mut rig));
}
