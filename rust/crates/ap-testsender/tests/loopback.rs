//! End-to-end: `run_session` against a mock receiver on loopback. The mock has its own SRP-6a
//! server (RFC 5054 math with pair_ap's hashing conventions), answers like shairport-sync, and
//! checks every byte the sender produces: pairing, the HAP channel, both SETUPs, the event
//! connection, decryptable buffered packets carrying the fixture's access units in order, the
//! anchor, and the fake PTP master's offset.

use ap_testsender::aac::{split_adts, FIXTURE_ADTS};
use ap_testsender::hap::{ChannelKind, HapChannel};
use ap_testsender::ptp::{self, monotonic_ns, parse_header, parse_timestamp};
use ap_testsender::rtp::{decrypt_buffered, take_tcp_packets, BufferedHeader, SSRC_AAC_44100_F24_2};
use ap_testsender::rtsp::parse_request;
use ap_testsender::session::{from_plist, secs_frac_to_ns, to_bplist};
use ap_testsender::srp::group_3072;
use ap_testsender::tlv8;
use ap_testsender::{run_session, SenderOptions};
use num_bigint::BigUint;
use plist::{Dictionary, Value};
use sha2::{Digest, Sha512};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

fn sha(parts: &[&[u8]]) -> Vec<u8> {
    let mut d = Sha512::new();
    for p in parts {
        d.update(p);
    }
    d.finalize().to_vec()
}

fn pad(x: &BigUint, n: usize) -> Vec<u8> {
    let b = x.to_bytes_be();
    let mut v = vec![0u8; n - b.len()];
    v.extend(b);
    v
}

#[derive(Default)]
struct Seen {
    methods: Vec<String>,
    setup1: Option<Dictionary>,
    setup2_stream: Option<Dictionary>,
    setpeers: Vec<String>,
    anchor: Option<Dictionary>,
    pause_seen: bool,
    flush: Option<Dictionary>,
    volume_body: Option<String>,
    /// POST /command bodies' (type, params.mergePolicy, title)
    commands: Vec<(String, Option<String>, Option<String>)>,
    packets: Vec<(BufferedHeader, Vec<u8>)>,
    bad_packets: usize,
    event_reply_ok: bool,
    ptp: Vec<(u8, Option<u64>, u64)>, // (type, precise ts for Follow_Up, local rx ns)
    pair_shared: Option<Vec<u8>>,
}

type Shared = Arc<Mutex<Seen>>;

struct SrpServer {
    salt: [u8; 16],
    b: BigUint,
    b_pub: BigUint,
    v: BigUint,
}

impl SrpServer {
    fn new(pin: &str) -> Self {
        let g = group_3072();
        let mut salt = [0u8; 16];
        getrandom::getrandom(&mut salt).unwrap();
        salt[0] |= 0x80; // keep the minimal and raw salt encodings equal (see srp.rs docs)
        let mut bb = [0u8; 32];
        getrandom::getrandom(&mut bb).unwrap();
        let b = BigUint::from_bytes_be(&bb);
        let k = BigUint::from_bytes_be(&sha(&[&pad(&g.n, 384), &pad(&g.g, 384)]));
        let x = BigUint::from_bytes_be(&sha(&[&salt, &sha(&[b"Pair-Setup:", pin.as_bytes()])]));
        let v = g.g.modpow(&x, &g.n);
        let b_pub = (&k * &v + g.g.modpow(&b, &g.n)) % &g.n;
        SrpServer { salt, b, b_pub, v }
    }

    fn m4(&self, a_bytes: &[u8], m1: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
        let g = group_3072();
        let a = BigUint::from_bytes_be(a_bytes);
        let u = BigUint::from_bytes_be(&sha(&[&pad(&a, 384), &pad(&self.b_pub, 384)]));
        let s = (&a * self.v.modpow(&u, &g.n)).modpow(&self.b, &g.n);
        let key = sha(&[&s.to_bytes_be()]);
        let hx: Vec<u8> = sha(&[&g.n.to_bytes_be()]).iter().zip(sha(&[&g.g.to_bytes_be()])).map(|(x, y)| x ^ y).collect();
        let want = sha(&[&hx, &sha(&[b"Pair-Setup"]), &self.salt, &a.to_bytes_be(), &self.b_pub.to_bytes_be(), &key]);
        if want != m1 {
            return None;
        }
        Some((sha(&[&a.to_bytes_be(), m1, &key]), key))
    }
}

fn bplist_dict(items: Vec<(&str, Value)>) -> Vec<u8> {
    let mut d = Dictionary::new();
    for (k, v) in items {
        d.insert(k.into(), v);
    }
    to_bplist(&Value::Dictionary(d)).unwrap()
}

fn response(cseq: &str, ct: Option<&str>, body: &[u8]) -> Vec<u8> {
    let mut s = format!("RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nServer: AirTunes/377.40.00\r\nContent-Length: {}\r\n", body.len());
    if let Some(ct) = ct {
        s.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    s.push_str("\r\n");
    let mut v = s.into_bytes();
    v.extend_from_slice(body);
    v
}

fn data_thread(l: TcpListener, shk: [u8; 32], seen: Shared) -> JoinHandle<()> {
    std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match s.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
            for p in take_tcp_packets(&mut buf).unwrap() {
                let mut st = seen.lock().unwrap();
                match decrypt_buffered(&shk, &p) {
                    Some(x) => st.packets.push(x),
                    None => st.bad_packets += 1,
                }
            }
        }
    })
}

fn event_thread(l: TcpListener, shared: Vec<u8>, seen: Shared) -> JoinHandle<()> {
    std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut ch = HapChannel::server(&shared, ChannelKind::Events);
        let body = bplist_dict(vec![("type", Value::String("updateInfo".into())), ("value", Value::Dictionary(Dictionary::new()))]);
        let mut req = format!("POST /command RTSP/1.0\r\nContent-Length: {}\r\nContent-Type: application/x-apple-binary-plist\r\n\r\n", body.len()).into_bytes();
        req.extend(body);
        s.write_all(&ch.encrypt(&req).unwrap()).unwrap();
        let mut raw = Vec::new();
        let mut plain = Vec::new();
        let mut chunk = [0u8; 1024];
        while !plain.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = s.read(&mut chunk).unwrap();
            if n == 0 {
                return;
            }
            raw.extend_from_slice(&chunk[..n]);
            plain.extend(ch.decrypt(&mut raw).unwrap());
        }
        seen.lock().unwrap().event_reply_ok = plain.starts_with(b"RTSP/1.0 200");
        // keep the connection open until the sender closes it
        let _ = s.read(&mut chunk);
    })
}

fn rtsp_thread(l: TcpListener, seen: Shared) -> JoinHandle<Vec<JoinHandle<()>>> {
    std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut aux = Vec::new();
        let mut cipher: Option<HapChannel> = None;
        let mut shared_secret: Option<Vec<u8>> = None;
        let srp = SrpServer::new("3939");
        let (mut raw, mut plain) = (Vec::new(), Vec::new());
        let mut chunk = [0u8; 16384];
        loop {
            let n = match s.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            match &mut cipher {
                Some(c) => {
                    raw.extend_from_slice(&chunk[..n]);
                    plain.extend(c.decrypt(&mut raw).unwrap());
                }
                None => plain.extend_from_slice(&chunk[..n]),
            }
            while let Some((req, used)) = parse_request(&plain).unwrap() {
                plain.drain(..used);
                let cseq = req.header("CSeq").unwrap().to_string();
                seen.lock().unwrap().methods.push(format!("{} {}", req.method, req.path));
                let mut enable_after: Option<Vec<u8>> = None;
                let mut close = false;
                let reply: Vec<u8> = match (req.method.as_str(), req.path.as_str()) {
                    ("GET", "/info") => {
                        let b = bplist_dict(vec![
                            ("deviceID", Value::String("AA:BB:CC:DD:EE:FF".into())),
                            ("name", Value::String("Mock".into())),
                            ("model", Value::String("AudioAccessory5,1".into())),
                            ("features", Value::Integer(0x1C340405F4A00u64.into())),
                            ("pi", Value::String("00000000-1111-2222-3333-444444444444".into())),
                            ("pk", Value::Data(vec![7; 32])),
                        ]);
                        response(&cseq, Some("application/x-apple-binary-plist"), &b)
                    }
                    ("POST", "/pair-setup") => {
                        assert_eq!(req.header("X-Apple-HKP"), Some("4"));
                        let items = tlv8::decode(&req.body).unwrap();
                        match tlv8::get(&items, tlv8::T_STATE) {
                            Some([1]) => {
                                assert_eq!(tlv8::get(&items, tlv8::T_FLAGS), Some(&[0x10u8][..]));
                                assert_eq!(tlv8::get(&items, tlv8::T_METHOD), Some(&[0u8][..]));
                                let b = tlv8::encode(&[(tlv8::T_STATE, &[2]), (tlv8::T_SALT, &srp.salt), (tlv8::T_PUBLIC_KEY, &srp.b_pub.to_bytes_be())]);
                                response(&cseq, Some("application/octet-stream"), &b)
                            }
                            Some([3]) => {
                                let a = tlv8::get(&items, tlv8::T_PUBLIC_KEY).unwrap();
                                let m1 = tlv8::get(&items, tlv8::T_PROOF).unwrap();
                                let (m2, key) = srp.m4(a, m1).expect("client SRP proof");
                                let b = tlv8::encode(&[(tlv8::T_STATE, &[4]), (tlv8::T_PROOF, &m2)]);
                                enable_after = Some(key);
                                response(&cseq, Some("application/octet-stream"), &b)
                            }
                            other => panic!("pair-setup state {other:?}"),
                        }
                    }
                    ("SETUP", _) => {
                        assert!(cipher.is_some(), "SETUP before encryption");
                        let p = from_plist(&req.body).unwrap();
                        let d = p.as_dictionary().unwrap().clone();
                        if let Some(streams) = d.get("streams") {
                            let st = streams.as_array().unwrap()[0].as_dictionary().unwrap().clone();
                            let shk: [u8; 32] = st.get("shk").unwrap().as_data().unwrap().try_into().unwrap();
                            let dl = TcpListener::bind("127.0.0.1:0").unwrap();
                            let port = dl.local_addr().unwrap().port();
                            aux.push(data_thread(dl, shk, seen.clone()));
                            seen.lock().unwrap().setup2_stream = Some(st);
                            let mut sd = Dictionary::new();
                            sd.insert("type".into(), Value::Integer(103u64.into()));
                            sd.insert("dataPort".into(), Value::Integer((port as u64).into()));
                            sd.insert("controlPort".into(), Value::Integer(0u64.into()));
                            sd.insert("audioBufferSize".into(), Value::Integer(8388608u64.into()));
                            let b = bplist_dict(vec![("streams", Value::Array(vec![Value::Dictionary(sd)]))]);
                            response(&cseq, Some("application/x-apple-binary-plist"), &b)
                        } else {
                            let el = TcpListener::bind("127.0.0.1:0").unwrap();
                            let port = el.local_addr().unwrap().port();
                            aux.push(event_thread(el, shared_secret.clone().unwrap(), seen.clone()));
                            seen.lock().unwrap().setup1 = Some(d);
                            let b = bplist_dict(vec![("eventPort", Value::Integer((port as u64).into())), ("timingPort", Value::Integer(0u64.into()))]);
                            response(&cseq, Some("application/x-apple-binary-plist"), &b)
                        }
                    }
                    ("SETPEERS", _) => {
                        let p = from_plist(&req.body).unwrap();
                        seen.lock().unwrap().setpeers = p.as_array().unwrap().iter().map(|v| v.as_string().unwrap().to_string()).collect();
                        response(&cseq, None, &[])
                    }
                    ("SETRATEANCHORTIME", _) => {
                        let d = from_plist(&req.body).unwrap().as_dictionary().unwrap().clone();
                        let rate = d.get("rate").and_then(|v| v.as_unsigned_integer()).unwrap();
                        let mut st = seen.lock().unwrap();
                        if rate & 1 == 1 {
                            st.anchor = Some(d);
                        } else {
                            st.pause_seen = true;
                        }
                        response(&cseq, None, &[])
                    }
                    ("FLUSHBUFFERED", _) => {
                        seen.lock().unwrap().flush = Some(from_plist(&req.body).unwrap().as_dictionary().unwrap().clone());
                        response(&cseq, None, &[])
                    }
                    ("SET_PARAMETER", _) => {
                        seen.lock().unwrap().volume_body = Some(String::from_utf8(req.body.clone()).unwrap());
                        response(&cseq, None, &[])
                    }
                    ("TEARDOWN", _) => {
                        close = req.body.is_empty();
                        response(&cseq, None, &[])
                    }
                    ("POST", "/command") => {
                        assert!(cipher.is_some(), "POST /command before encryption");
                        let v = from_plist(&req.body).unwrap();
                        let d = v.as_dictionary().unwrap();
                        let ty = d.get("type").and_then(|v| v.as_string()).unwrap().to_string();
                        let params = d.get("params").and_then(|v| v.as_dictionary());
                        let policy = params.and_then(|p| p.get("mergePolicy")).and_then(|v| v.as_string()).map(str::to_string);
                        let title = params
                            .and_then(|p| p.get("params"))
                            .and_then(|v| v.as_dictionary())
                            .and_then(|p| p.get("kMRMediaRemoteNowPlayingInfoTitle"))
                            .and_then(|v| v.as_string())
                            .map(str::to_string);
                        seen.lock().unwrap().commands.push((ty, policy, title));
                        response(&cseq, None, &[])
                    }
                    ("RECORD", _) | ("POST", "/feedback") => response(&cseq, None, &[]),
                    (m, p) => panic!("unexpected request {m} {p}"),
                };
                let wire = match &mut cipher {
                    Some(c) => c.encrypt(&reply).unwrap(),
                    None => reply,
                };
                s.write_all(&wire).unwrap();
                if let Some(key) = enable_after {
                    cipher = Some(HapChannel::server(&key, ChannelKind::Control));
                    seen.lock().unwrap().pair_shared = Some(key.clone());
                    shared_secret = Some(key);
                }
                if close {
                    return aux;
                }
            }
        }
        aux
    })
}

fn ptp_thread(sock: UdpSocket, seen: Shared, stop: Arc<Mutex<bool>>) -> JoinHandle<()> {
    std::thread::spawn(move || {
        sock.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        let mut b = [0u8; 512];
        while !*stop.lock().unwrap() {
            if let Ok(n) = sock.recv(&mut b) {
                let rx = monotonic_ns();
                let h = parse_header(&b[..n]).unwrap();
                let precise = if h.msg_type == ptp::MSG_FOLLOW_UP { parse_timestamp(&b[34..44]) } else { None };
                seen.lock().unwrap().ptp.push((h.msg_type, precise, rx));
            }
        }
    })
}

#[test]
fn full_session_against_mock_receiver() {
    let seen: Shared = Arc::new(Mutex::new(Seen::default()));
    let rtsp_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let target: SocketAddr = rtsp_l.local_addr().unwrap();
    let ev = UdpSocket::bind("127.0.0.1:0").unwrap();
    let gen = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut opts = SenderOptions::new(target);
    opts.ptp_event_port = ev.local_addr().unwrap().port();
    opts.ptp_general_port = gen.local_addr().unwrap().port();
    opts.audio_secs = 1.0;
    opts.anchor_delay_ms = 200;
    opts.lead_ms = 400;
    opts.ptp_warmup_ms = 300;
    opts.tail_ms = 100;
    opts.clock_offset_ns = 7_000_000_000_000;
    opts.clock_id = Some(0x8000_1122_3344_5566); // top bit set: exercises the bplist 128-bit int path

    let stop = Arc::new(Mutex::new(false));
    let p1 = ptp_thread(ev, seen.clone(), stop.clone());
    let p2 = ptp_thread(gen, seen.clone(), stop.clone());
    let srv = rtsp_thread(rtsp_l, seen.clone());

    let rep = run_session(&opts).expect("session");
    for h in srv.join().unwrap() {
        h.join().unwrap();
    }
    *stop.lock().unwrap() = true;
    p1.join().unwrap();
    p2.join().unwrap();

    let st = seen.lock().unwrap();
    // RTSP sequence
    let methods: Vec<&str> = st.methods.iter().map(String::as_str).collect();
    let first: Vec<&str> = methods.iter().take(10).map(|m| m.split(' ').next().unwrap()).collect();
    assert_eq!(first, ["GET", "POST", "POST", "GET", "SETUP", "SETPEERS", "POST", "POST", "SETUP", "RECORD"], "{methods:?}");
    assert_eq!(methods[1], "POST /pair-setup");
    let tail: Vec<&str> = methods.iter().rev().take(4).rev().map(|m| m.split(' ').next().unwrap()).collect();
    assert_eq!(tail, ["SETRATEANCHORTIME", "FLUSHBUFFERED", "TEARDOWN", "TEARDOWN"]);
    assert_eq!(rep.requests.len(), methods.len());
    assert!(rep.requests.iter().all(|r| r.2 == 200));

    // pairing / info
    assert_eq!(rep.shared_secret_len, 64);
    assert_eq!(rep.info_device_id.as_deref(), Some("AA:BB:CC:DD:EE:FF"));
    assert_eq!(rep.info_features, Some(0x1C340405F4A00));
    assert_eq!(rep.info_pk.as_deref(), Some(&[7u8; 32][..]));

    // SETUP 1, event port
    let s1 = st.setup1.as_ref().unwrap();
    assert_eq!(s1.get("timingProtocol").unwrap().as_string(), Some("PTP"));
    let tpi = s1.get("timingPeerInfo").unwrap().as_dictionary().unwrap();
    assert_eq!(tpi.get("Addresses").unwrap().as_array().unwrap()[0].as_string(), Some("127.0.0.1"));
    assert!(rep.event_connected);
    assert!(st.event_reply_ok, "sender did not answer the event-port request");
    assert_eq!(rep.event_requests, vec!["POST /command updateInfo".to_string()]);
    assert_eq!(st.setpeers, vec!["127.0.0.1".to_string(), "127.0.0.1".to_string()]);
    assert!(st.volume_body.as_deref().unwrap().starts_with("volume: -15.0"));
    // now playing (feature bit 50): the commands the sender takes, what plays, then a merge once it plays
    let title = Some("1 kHz Test Tone".to_string());
    assert_eq!(
        st.commands,
        vec![
            ("updateMRSupportedCommands".to_string(), None, None),
            ("updateMRNowPlayingInfo".to_string(), Some("replace".to_string()), title),
            ("updateMRNowPlayingInfo".to_string(), Some("merge".to_string()), None),
        ]
    );
    assert_eq!(rep.now_playing_sent, 2);

    // SETUP 2
    let s2 = st.setup2_stream.as_ref().unwrap();
    assert_eq!(s2.get("type").unwrap().as_unsigned_integer(), Some(103));
    assert_eq!(s2.get("audioFormat").unwrap().as_unsigned_integer(), Some(0x400000));
    assert_eq!(s2.get("spf").unwrap().as_unsigned_integer(), Some(1024));
    assert_eq!(s2.get("shk").unwrap().as_data(), Some(&rep.shk[..]));
    assert_eq!(rep.audio_buffer_size, Some(8388608));

    // audio: every packet decrypts, in order, carrying the fixture AUs
    let (_, aus) = split_adts(FIXTURE_ADTS).unwrap();
    let want = (44100f64 / 1024.0).ceil() as usize;
    assert_eq!(st.bad_packets, 0);
    assert_eq!(st.packets.len(), want);
    assert_eq!(rep.packets_sent as usize, want);
    for (i, (h, au)) in st.packets.iter().enumerate() {
        assert_eq!(h.seq, (rep.first_seq + i as u32) & 0x7F_FFFF);
        assert_eq!(h.timestamp, rep.first_rtp.wrapping_add(1024 * i as u32));
        assert_eq!(h.ssrc, SSRC_AAC_44100_F24_2);
        assert_eq!(au, &aus[i % aus.len()]);
    }

    // anchor
    let a = st.anchor.as_ref().unwrap();
    let secs = a.get("networkTimeSecs").unwrap().as_unsigned_integer().unwrap();
    let frac = a.get("networkTimeFrac").unwrap().as_unsigned_integer().unwrap();
    assert!(secs_frac_to_ns(secs, frac).abs_diff(rep.anchor_network_ns) <= 1);
    assert_eq!(a.get("rtpTime").unwrap().as_unsigned_integer(), Some(rep.first_rtp as u64));
    assert_eq!(a.get("networkTimeTimelineID").unwrap().as_unsigned_integer(), Some(0x8000_1122_3344_5566));
    assert!(st.pause_seen);
    let f = st.flush.as_ref().unwrap();
    assert_eq!(f.get("flushUntilSeq").unwrap().as_unsigned_integer(), Some(rep.next_seq as u64));
    assert_eq!(f.get("flushUntilTS").unwrap().as_unsigned_integer(), Some(rep.next_rtp as u64));

    // PTP: Sync on the event port, Follow_Up + Announce on the general port, offset as configured
    let count = |t: u8| st.ptp.iter().filter(|p| p.0 == t).count();
    assert!(count(ptp::MSG_SYNC) >= 8, "{}", count(ptp::MSG_SYNC));
    assert!(count(ptp::MSG_FOLLOW_UP) >= 8);
    assert!(count(ptp::MSG_ANNOUNCE) >= 1);
    for (_, precise, rx) in st.ptp.iter().filter(|p| p.0 == ptp::MSG_FOLLOW_UP) {
        let off = precise.unwrap() as i128 - *rx as i128;
        assert!((off - 7_000_000_000_000).abs() < 50_000_000, "offset {off}");
    }
    assert_eq!(rep.ptp_send_errors, 0);
}

#[test]
fn wrong_pin_is_reported_not_panicked() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = l.local_addr().unwrap();
    // A receiver that answers M1 with an Error TLV, the way pair_ap refuses.
    let t = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = s.read(&mut chunk).unwrap_or(0);
            if n == 0 {
                return;
            }
            buf.extend_from_slice(&chunk[..n]);
            while let Some((req, used)) = parse_request(&buf).unwrap() {
                buf.drain(..used);
                let cseq = req.header("CSeq").unwrap().to_string();
                let body = if req.path == "/info" {
                    bplist_dict(vec![("deviceID", Value::String("AA:BB:CC:DD:EE:FF".into()))])
                } else {
                    tlv8::encode(&[(tlv8::T_STATE, &[2]), (tlv8::T_ERROR, &[2])])
                };
                s.write_all(&response(&cseq, None, &body)).unwrap();
            }
        }
    });
    let mut o = SenderOptions::new(target);
    o.ptp = false;
    let e = run_session(&o).expect_err("must fail");
    assert!(e.contains("Error"), "{e}");
    t.join().unwrap();
}
