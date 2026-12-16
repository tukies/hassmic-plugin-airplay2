//! End to end on loopback: the receiver runs in ap-standalone's host (no mDNS, PTP on free ports, the music written
//! to a file) and a sender plays against it, with its own PTP master (CLOCK_MONOTONIC + 1e15 ns) throughout.
//!
//! - Buffered (type 103): ap-testsender's whole iPhone-like session: GET /info, transient pair-setup, encrypted
//!   SETUP (PTP) and the event connection, SETPEERS, SETUP of a buffered AAC-LC stream, RECORD, volume, the
//!   encrypted audio packets on the data connection, SETRATEANCHORTIME, feedback, pause, flush and teardown.
//! - Realtime (type 96): a sender made of ap-testsender's pieces sets up an ALAC stream on our UDP ports, anchors it
//!   with 0xD7 sync packets on the control port and sends sealed RTP packets (uncompressed ALAC frames, built here).
//!
//! What it checks: every request is answered 200; the event connection got `POST /command updateInfo`; what the
//! sender said plays (`POST /command` now-playing info with its cover art, feature bit 50) is the host's
//! MUSIC_STATE title and artist; the file holds the decoded audio sample for sample; and the frame the anchor names
//! is heard when the anchor says, to within a few milliseconds. When a frame is heard comes from the host's MUSIC_POS (frames heard at a
//! CLOCK_MONOTONIC time) recorded beside the file: the same clock the sender's master is derived from.

use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use ap_audio::{format_from_setup, Decoder};
use ap_host::MusicState;
use ap_receiver::{Config, Receiver, VolumeMode};
use ap_standalone::{Event, Output, StandaloneHost, VolumeChoice};
use ap_testsender::aac::{split_adts, FIXTURE_ADTS};
use ap_testsender::hap::{ChannelKind, HapChannel};
use ap_testsender::pairing::pair_setup_transient;
use ap_testsender::ptp::{MasterClock, PtpMaster, PtpMasterConfig};
use ap_testsender::rtsp::RtspClient;
use ap_testsender::session::{from_plist, setup1_plist, to_bplist, SessionIds};
use ap_testsender::tone::analyze;
use ap_testsender::{run_session, SenderOptions, SessionReport};
use plist::{Dictionary, Value};

const RATE: f64 = 44100.0;

struct Run {
    report: SessionReport,
    /// MUSIC_STATE as the host was told it, each change
    states: Vec<(MusicState, String, String)>,
    /// MUSIC_POS as the host reported it: (frames heard, at µs)
    pos: Vec<(u64, u64)>,
    /// the music written, interleaved stereo
    out: Vec<i16>,
}

fn scratch_dir(tag: &str) -> PathBuf {
    let base = std::env::var_os("CARGO_TARGET_TMPDIR").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    let d = base.join(format!("ap-receiver-e2e-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("scratch dir");
    d
}

/// The receiver in a standalone host on a thread of its own, its music going to a file.
struct Harness {
    rtsp: u16,
    ptp_event: u16,
    ptp_general: u16,
    stop: Arc<AtomicBool>,
    pos: Arc<Mutex<Vec<(u64, u64)>>>,
    /// MUSIC_POS with where its stream begins in the output file: (frames heard, at µs, the stream's first frame in
    /// the file). A stream opened again (after a pause) counts from 0, and its frames follow the first's in the file.
    pos_file: Arc<Mutex<Vec<(u64, u64, u64)>>>,
    /// MUSIC_STATE, each change
    states: Arc<Mutex<Vec<(MusicState, String, String)>>>,
    thread: Option<JoinHandle<()>>,
    dir: PathBuf,
}

impl Harness {
    fn start(tag: &str, volume: VolumeMode) -> Harness {
        let dir = scratch_dir(tag);
        let host_cfg = ap_standalone::Config {
            name: format!("e2e {tag}"),
            port: 0,
            out: Output::File(dir.join("out.raw")),
            output_latency_ms: Some(0),
            state_dir: dir.join("state"),
            mdns: false,
            ptp_event_port: 0,
            ptp_general_port: 0,
            volume: VolumeChoice::Ignore,
            verbose: false,
            ..ap_standalone::Config::default()
        };
        let rx_cfg = Config {
            name: format!("e2e {tag}"),
            volume_mode: volume,
            latency_offset_ms: 0,
            rtsp_entry: 0,
            event_entry: 1,
            data_entry: 2,
            rc_entry: Some(3),
            rt_data_udp: 0,
            rt_control_udp: 1,
        };
        let stop = Arc::new(AtomicBool::new(false));
        let pos: Arc<Mutex<Vec<(u64, u64)>>> = Arc::new(Mutex::new(Vec::new()));
        let pos_file: Arc<Mutex<Vec<(u64, u64, u64)>>> = Arc::new(Mutex::new(Vec::new()));
        let states: Arc<Mutex<Vec<(MusicState, String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let (tx, ports_rx) = mpsc::channel();
        let (stop2, pos2, pos_file2, states2) = (stop.clone(), pos.clone(), pos_file.clone(), states.clone());
        let out_path = dir.join("out.raw");
        let thread = std::thread::spawn(move || {
            let mut host = StandaloneHost::new(host_cfg).expect("host");
            let mut rx = Receiver::new(rx_cfg);
            rx.start(&mut host);
            rx.net(&mut host, Ipv4Addr::LOCALHOST, Ipv4Addr::new(255, 0, 0, 0), true);
            let ports = (host.listen_port(0), host.ptp_local_port(319), host.ptp_local_port(320));
            tx.send(ports).expect("ports");
            host.set_wakeup(rx.next_wakeup_us());
            host.run(|h, ev| {
                match ev {
                    Event::Accepted { entry, fd, peer } => rx.accepted(h, entry, fd, peer),
                    Event::Readable(fd) => rx.readable(h, fd),
                    Event::MusicWritable(fd) => rx.music_writable(h, fd),
                    Event::MusicPos { frames, at_us, queued_us } => {
                        if let Ok(mut p) = pos2.lock() {
                            p.push((frames, at_us));
                        }
                        // (every frame handed to the file output is in the file: what precedes this stream's is the
                        // file's length less what this stream relayed)
                        let in_file = std::fs::metadata(&out_path).map_or(0, |m| m.len() / 4);
                        if let (Ok(mut p), Some(relayed)) = (pos_file2.lock(), h.music_relayed_frames()) {
                            p.push((frames, at_us, in_file.saturating_sub(relayed)));
                        }
                        rx.music_pos(h, frames, at_us, queued_us)
                    }
                    Event::Tick | Event::Wakeup => rx.tick(h),
                    Event::Signal => {}
                }
                if let (Some(now), Ok(mut st)) = (h.last_music_state(), states2.lock()) {
                    if st.last() != Some(now) {
                        st.push(now.clone());
                    }
                }
                if stop2.load(Ordering::SeqCst) {
                    rx.stop(h);
                    h.quit();
                    return;
                }
                h.set_wakeup(rx.next_wakeup_us());
            });
        });
        let (rtsp, ev, gen) = ports_rx.recv_timeout(Duration::from_secs(10)).expect("the receiver started");
        Harness {
            rtsp: rtsp.expect("RTSP port"),
            ptp_event: ev.expect("PTP event port"),
            ptp_general: gen.expect("PTP general port"),
            stop,
            pos,
            pos_file,
            states,
            thread: Some(thread),
            dir,
        }
    }

    /// MUSIC_STATE so far, each change.
    fn states(&self) -> Vec<(MusicState, String, String)> {
        self.states.lock().map(|s| s.clone()).unwrap_or_default()
    }

    /// Stop the receiver (after what is left played out) and take what it wrote and when it was heard.
    fn finish(mut self) -> (Vec<(u64, u64)>, Vec<i16>) {
        std::thread::sleep(Duration::from_millis(300));
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            t.join().expect("the receiver thread");
        }
        let bytes = std::fs::read(self.dir.join("out.raw")).expect("the output file");
        let out: Vec<i16> = bytes.as_chunks::<2>().0.iter().map(|&b| i16::from_le_bytes(b)).collect();
        let pos = self.pos.lock().map(|p| p.clone()).unwrap_or_default();
        let _ = std::fs::remove_dir_all(&self.dir);
        (pos, out)
    }

    /// As `finish`, with MUSIC_POS as `pos_file` has it.
    fn finish_with_streams(self) -> (Vec<(u64, u64, u64)>, Vec<i16>) {
        let pos_file = self.pos_file.clone();
        let (_, out) = self.finish();
        let p = pos_file.lock().map(|p| p.clone()).unwrap_or_default();
        (p, out)
    }
}

fn run(tag: &str, volume: VolumeMode, tweak: impl FnOnce(&mut SenderOptions)) -> Run {
    let hs = Harness::start(tag, volume);
    let mut opts = SenderOptions::new(SocketAddr::from((Ipv4Addr::LOCALHOST, hs.rtsp)));
    opts.ptp_event_port = hs.ptp_event;
    opts.ptp_general_port = hs.ptp_general;
    opts.io_timeout_ms = 15_000;
    tweak(&mut opts);
    let report = run_session(&opts);
    let states = hs.states();
    let (pos, out) = hs.finish();
    Run { report: report.expect("the session"), states, pos, out }
}

/// The sender's access units decoded in order, as the receiver should have decoded them (stereo, interleaved).
fn reference(packets: u64) -> Vec<i16> {
    let (_, aus) = split_adts(FIXTURE_ADTS).expect("fixture");
    let f = format_from_setup(4, Some(0x40_0000), None, None).expect("AAC-LC 44.1k");
    let mut d = Decoder::new(&f).expect("decoder");
    let mut pcm = Vec::new();
    for i in 0..packets {
        let au = &aus[(i % aus.len() as u64) as usize];
        d.decode(au, &mut pcm).expect("decode");
    }
    pcm
}

/// When frame `k` of the output was heard (µs, CLOCK_MONOTONIC), from the MUSIC_POS sample nearest to it.
fn heard_at(pos: &[(u64, u64)], k: u64) -> f64 {
    let (f, at) = *pos.iter().filter(|(f, _)| *f > 0).min_by_key(|(f, _)| f.abs_diff(k)).expect("MUSIC_POS samples");
    at as f64 + (k as f64 - f as f64) * 1e6 / RATE
}

/// The output frame where `want` (a run of reference frames) is found, searching around `around`: matches (within
/// `tol`) of its first frames first, then the share of the whole run that matches.
fn find(out: &[i16], want: &[i16], around: usize, span: usize, tol: i32) -> Option<(usize, f64)> {
    let frames = out.len() / 2;
    let n = want.len() / 2;
    let lo = around.saturating_sub(span);
    let hi = (around + span).min(frames.saturating_sub(n));
    let close = |a: i16, b: i16| (i32::from(a) - i32::from(b)).abs() <= tol;
    // candidates: where 16 frames from the first loud one in `want` match
    let probe = (0..n.saturating_sub(16)).find(|&i| i32::from(want[2 * i]).abs() > 4 * tol + 8).unwrap_or(0);
    let mut best: Option<(usize, f64)> = None;
    for k in lo..=hi {
        if !(0..32).all(|i| close(out[2 * (k + probe) + i], want[2 * probe + i])) {
            continue;
        }
        let same = (0..n).filter(|&i| close(out[2 * (k + i)], want[2 * i]) && close(out[2 * (k + i) + 1], want[2 * i + 1])).count();
        let score = same as f64 / n as f64;
        if best.is_none_or(|(_, s)| score > s) {
            best = Some((k, score));
        }
    }
    best
}

/// Find `want` in the output near where it should have been heard (`expected_us`, CLOCK_MONOTONIC), and return
/// how far from that it was heard (µs).
fn locate(pos: &[(u64, u64)], out: &[i16], want: &[i16], expected_us: f64, tol: i32) -> f64 {
    assert!(pos.len() > 10, "MUSIC_POS came: {}", pos.len());
    // one stream, opened once: positions never go back
    assert!(pos.windows(2).all(|w| w[1].0 >= w[0].0), "MUSIC_POS frames went back (the output opened twice?)");
    // the frame the host heard at that time
    let (f0, at0) = *pos.iter().filter(|(f, _)| *f > 0).min_by_key(|(_, at)| (*at as f64 - expected_us).abs() as u64).unwrap();
    let around = (f0 as f64 + (expected_us - at0 as f64) * RATE / 1e6).max(0.0) as usize;
    let (k, score) = find(out, want, around, 22_050, tol).unwrap_or_else(|| {
        panic!("the reference audio is not in the output near frame {around} (output: {} frames)", out.len() / 2)
    });
    assert!(score > 0.95, "only {:.1} % of the frames match at {k}", score * 100.0);
    let err_us = heard_at(pos, k as u64) - expected_us;
    eprintln!("e2e: found at output frame {k} ({:.1} % match), heard {err_us:+.0} µs from its anchor time", score * 100.0);
    err_us
}

fn check_session(r: &Run) {
    let rep = &r.report;
    for (m, uri, status) in &rep.requests {
        assert_eq!(*status, 200, "{m} {uri} answered {status}");
    }
    let methods: Vec<&str> = rep.requests.iter().map(|(m, _, _)| m.as_str()).collect();
    for m in ["GET", "POST", "SETUP", "SETPEERS", "RECORD", "SETRATEANCHORTIME", "FLUSHBUFFERED", "TEARDOWN"] {
        assert!(methods.contains(&m), "{m} was sent: {methods:?}");
    }
    assert!(rep.info_device_id.as_deref().is_some_and(|d| d.len() == 17), "deviceID {:?}", rep.info_device_id);
    assert_eq!(rep.info_features, Some(ap_proto::info::FEATURES));
    assert_eq!(rep.info_pk.as_ref().map(Vec::len), Some(32));
    assert_eq!(rep.shared_secret_len, 64, "transient pairing's SRP session key");
    assert!(rep.event_connected);
    assert!(
        rep.event_requests.iter().any(|e| e == "POST /command updateInfo"),
        "the event connection's requests: {:?}",
        rep.event_requests
    );
    assert_eq!(rep.audio_buffer_size, Some(8 * 1024 * 1024));
    assert!(rep.control_port.is_some_and(|p| p > 0));
    assert!(rep.ptp_syncs_sent >= 8, "the sender's PTP master ran");
}

/// What the sender said plays is what the host was told while it played: from the start (the now-playing info came
/// before the stream's SETUP), and through the merge that has only the position (the title stays).
fn check_now_playing(r: &Run, title: &str, artist: &str) {
    assert!(r.report.now_playing_sent >= 2, "the sender sent its now-playing info");
    let playing: Vec<&(MusicState, String, String)> = r.states.iter().filter(|s| s.0 == MusicState::Playing).collect();
    assert!(!playing.is_empty(), "MUSIC_STATE: {:?}", r.states);
    for s in &playing {
        assert_eq!((s.1.as_str(), s.2.as_str()), (title, artist), "every PLAYING names the track: {:?}", r.states);
    }
}

/// Where the audio is and when it was heard; the error against the anchor.
fn check_timing(r: &Run, gain: f64) -> f64 {
    let rep = &r.report;
    let reference = reference(rep.packets_sent);
    let ref_frames = reference.len() / 2;
    assert!(ref_frames as u64 >= rep.frames_sent - 1024, "{ref_frames} frames decoded");

    // the onset: the first block is muted (as shairport-sync mutes the first AAC block), so 512 frames of silence
    // then the tone. A window across it matches in one place only (a stretch of the tone alone repeats every 441
    // frames: 10 periods of 1 kHz at 44.1 kHz, exactly once the gain has rounded the codec's noise away)
    let j = 512usize;
    let n = 4_410usize;
    let want: Vec<i16> = reference[2 * j..2 * (j + n)]
        .iter()
        .enumerate()
        .map(|(i, &s)| if j + i / 2 < 1024 { 0 } else { (f64::from(s) * gain).round() as i16 })
        .collect();
    let tol = if gain == 1.0 { 0 } else { 1 };
    let expected_us = rep.anchor_local_ns as f64 / 1000.0 + j as f64 * 1e6 / RATE;
    let err_us = locate(&r.pos, &r.out, &want, expected_us, tol);

    // the output, made full scale again, is the 1 kHz tone for as long as it was sent (less the muted first block)
    let loud: Vec<i16> = r.out.iter().map(|&s| (f64::from(s) / gain).round().clamp(-32768.0, 32767.0) as i16).collect();
    let all = analyze(&loud, 2, 44100, 1000.0);
    assert!(all.looks_like(1000.0, (rep.frames_sent as usize * 9) / 10), "not the 1 kHz tone: {all:?}");
    let audible_s = all.audible_frames as f64 / RATE;
    let sent_s = rep.frames_sent as f64 / RATE;
    assert!((audible_s - sent_s).abs() < 0.1, "{audible_s:.3} s audible, {sent_s:.3} s sent");
    err_us
}

#[test]
fn cold_buffered_clip_keeps_its_opening() {
    // The first complete PTP window takes a second. At a cold start a short clip
    // can have been replaced by queued silence by then, despite a successful SETUP.
    let r = run("cold-short-aac", VolumeMode::Ignore, |o| {
        o.ptp_warmup_ms = 0;
        o.anchor_delay_ms = 900;
        o.audio_secs = 0.250;
        o.tail_ms = 200;
        o.volume_db = None;
    });
    check_session(&r);
    let pcm = reference(r.report.packets_sent);
    let onset = |s: &[i16]| s.as_chunks::<2>().0.iter().position(|p| p[0].unsigned_abs() > 500);
    let first = onset(&pcm).expect("reference tone");
    let k = onset(&r.out).expect("the short clip was silent");
    // Match the opening 100 ms at the first audible frame, not a later repetition of the tone.
    let want = &pcm[2 * first..2 * (first + 4410)];
    assert!(r.out.len() >= 2 * k + want.len(), "the opening was cut short");
    let (_, score) = find(&r.out, want, k, 0, 2).expect("missing opening samples");
    assert!(score > 0.95, "only {:.1}% of the opening matched", score * 100.0);
    let due = r.report.anchor_local_ns as f64 / 1000.0 + first as f64 * 1e6 / RATE;
    let error_us = heard_at(&r.pos, k as u64) - due;
    assert!(error_us.abs() < 5_000.0, "opening was {error_us:.0} µs from its anchor");
}

#[test]
fn buffered_aac_session_plays_at_the_anchor_time() {
    let r = run("buffered", VolumeMode::Ignore, |o| {
        o.audio_secs = 3.0;
        o.volume_db = Some(-15.0);
        // a cover art the size iOS sends (hundreds of kB; shairport-sync sizes its buffer for 256 KiB, rtsp.c:607-610)
        if let Some(np) = o.now_playing.as_mut() {
            np.artwork_bytes = 300 * 1024;
        }
    });
    check_session(&r);
    check_now_playing(&r, "1 kHz Test Tone", "ap-testsender");
    let err_us = check_timing(&r, 1.0);
    eprintln!("e2e: frame heard {:+.0} µs from its anchor time", err_us);
    assert!(err_us.abs() < 5_000.0, "heard {err_us:.0} µs from the anchor's time");
}

#[test]
fn software_volume_scales_the_samples_as_shairport_sync() {
    // the sender's -15 dB through shairport-sync's software curve (0 to -96.3 dB, vol2attn): -28.89 dB
    let gain = f64::from(ap_receiver::volume::software_gain(-15.0));
    assert!((gain - 10f64.powf(-2889.0 / 2000.0)).abs() < 1e-6);
    let r = run("software", VolumeMode::Software, |o| {
        o.audio_secs = 2.0;
        o.volume_db = Some(-15.0);
        // and AirPlay 1's DMAP after it, naming the same track
        o.now_playing = Some(ap_testsender::NowPlayingInfo {
            title: "Hyperballad".into(),
            artist: "Bj\u{f6}rk".into(),
            album: "Post".into(),
            id: 7,
            artwork_bytes: 0,
        });
        o.now_playing_dmap = true;
    });
    check_session(&r);
    check_now_playing(&r, "Hyperballad", "Bj\u{f6}rk");
    let err_us = check_timing(&r, gain);
    eprintln!("e2e (software volume): heard {:+.0} µs from its anchor time", err_us);
    assert!(err_us.abs() < 5_000.0, "heard {err_us:.0} µs from the anchor's time");
}

/// Bits written most significant first.
struct Bits {
    out: Vec<u8>,
    acc: u8,
    n: u32,
}

impl Bits {
    fn put(&mut self, v: u32, bits: u32) {
        for i in (0..bits).rev() {
            self.acc = (self.acc << 1) | ((v >> i) & 1) as u8;
            self.n += 1;
            if self.n == 8 {
                self.out.push(self.acc);
                self.acc = 0;
                self.n = 0;
            }
        }
    }
}

/// One ALAC frame of 352 stereo frames, the samples sent verbatim: a channel pair element (tag 1) with the
/// "uncompressed" flag set, then the end tag (Apple's ALAC bitstream; what symphonia's decoder reads).
fn alac_verbatim(frames: &[i16]) -> Vec<u8> {
    let mut b = Bits { out: Vec::new(), acc: 0, n: 0 };
    b.put(1, 3); // CPE
    b.put(0, 4); // element instance tag
    b.put(0, 12); // unused
    b.put(0, 1); // not a partial frame: 352 frames
    b.put(0, 2); // no shift
    b.put(1, 1); // uncompressed
    for s in frames {
        b.put(u32::from(*s as u16), 16);
    }
    b.put(7, 3); // END
    while b.n != 0 {
        b.put(0, 1);
    }
    b.out
}

/// A 0xD7 sync packet: frame `rtp` (the stream's timeline) plays at master time `network_ns`. On the wire it is
/// `frame_1 = rtp + 11025` (rtp.c:1758-1804 subtracts that again), `frame_2 = frame_1 + 77175`.
fn sync_packet(first: bool, rtp: u32, network_ns: u64, clock_id: u64) -> Vec<u8> {
    let frame_1 = rtp.wrapping_add(11025);
    let mut p = vec![if first { 0x90 } else { 0x80 }, 0xD7, 0x00, 0x04];
    p.extend_from_slice(&frame_1.to_be_bytes());
    p.extend_from_slice(&network_ns.to_be_bytes());
    p.extend_from_slice(&frame_1.wrapping_add(77175).to_be_bytes());
    p.extend_from_slice(&clock_id.to_be_bytes());
    p
}

fn get_u64(v: &Value, k: &str) -> Option<u64> {
    v.as_dictionary()?.get(k)?.as_unsigned_integer()
}

#[test]
fn realtime_alac_plays_at_the_sync_anchor() {
    let hs = Harness::start("realtime", VolumeMode::Ignore);
    let localhost = Ipv4Addr::LOCALHOST;
    let offset: i64 = 1_000_000_000_000_000;
    let clock_id: u64 = 0x5EED_0000_1234_5678;
    let mut master = PtpMaster::start(PtpMasterConfig::new(localhost, hs.ptp_event, hs.ptp_general, clock_id, offset)).expect("PTP master");
    let clock = MasterClock { offset_ns: offset };
    const BPLIST: Option<&str> = Some("application/x-apple-binary-plist");

    let tcp = TcpStream::connect((localhost, hs.rtsp)).expect("connect");
    let mut rtsp = RtspClient::new(tcp, Duration::from_secs(15)).expect("rtsp");
    let shared = pair_setup_transient(&mut rtsp, "3939").expect("pairing");
    rtsp.enable_encryption(HapChannel::client(&shared, ChannelKind::Control));
    let ids = SessionIds::random().expect("ids");
    let uri = "rtsp://127.0.0.1/77";
    rtsp.request_ok("SETUP", uri, &[], BPLIST, &to_bplist(&setup1_plist(&ids, localhost)).unwrap()).expect("SETUP 1");
    let our_control = UdpSocket::bind((localhost, 0)).unwrap();
    let key = [0x42u8; 32];
    let mut st = Dictionary::new();
    st.insert("type".into(), Value::from(96u64));
    st.insert("ct".into(), Value::from(2u64));
    st.insert("audioFormat".into(), Value::from(0x40000u64));
    st.insert("sr".into(), Value::from(44100u64));
    st.insert("spf".into(), Value::from(352u64));
    st.insert("shk".into(), Value::Data(key.to_vec()));
    st.insert("controlPort".into(), Value::from(u64::from(our_control.local_addr().unwrap().port())));
    let mut body = Dictionary::new();
    body.insert("streams".into(), Value::Array(vec![Value::Dictionary(st)]));
    let r = rtsp.request_ok("SETUP", uri, &[], BPLIST, &to_bplist(&Value::Dictionary(body)).unwrap()).expect("SETUP 2");
    let reply = from_plist(&r.body).unwrap();
    let stream = reply.as_dictionary().unwrap().get("streams").and_then(Value::as_array).unwrap()[0].clone();
    assert_eq!(get_u64(&stream, "type"), Some(96));
    let data_port = get_u64(&stream, "dataPort").expect("dataPort") as u16;
    let control_port = get_u64(&stream, "controlPort").expect("controlPort") as u16;
    rtsp.request_ok("RECORD", uri, &[], None, &[]).expect("RECORD");

    // let the receiver follow the master
    std::thread::sleep(Duration::from_millis(1500));

    // 2 s of a 1 kHz tone from frame `rtp0`, which the anchor puts 1.2 s from now
    let rtp0: u32 = 0xFFFF_0000; // the timestamps wrap during the stream
    let t0 = clock.now_ns() + 1_200_000_000;
    let packets = 251u32;
    let pcm: Vec<i16> = (0..packets as usize * 352)
        .flat_map(|i| {
            let s = (8000.0 * (2.0 * std::f64::consts::PI * 1000.0 * i as f64 / RATE).sin()).round() as i16;
            [s, -s]
        })
        .collect();
    let sender = UdpSocket::bind((localhost, 0)).unwrap();
    let send_sync = |k: u32, first: bool| {
        let p = sync_packet(first, rtp0.wrapping_add(k * 44100), t0 + u64::from(k) * 1_000_000_000, clock_id);
        our_control.send_to(&p, (localhost, control_port)).unwrap();
    };
    send_sync(0, true);
    let seq0: u16 = 0xFFF0;
    let mut syncs = 1u32;
    for i in 0..packets {
        let mut h = [0u8; 12];
        h[0] = 0x80;
        h[1] = 0x60;
        h[2..4].copy_from_slice(&seq0.wrapping_add(i as u16).to_be_bytes());
        h[4..8].copy_from_slice(&rtp0.wrapping_add(i * 352).to_be_bytes());
        h[8..12].copy_from_slice(&0x0BAD_CAFEu32.to_be_bytes());
        let frames = &pcm[(i as usize) * 704..(i as usize + 1) * 704];
        let p = ap_audio::seal(&key, &h, &alac_verbatim(frames), u64::from(i).to_le_bytes());
        sender.send_to(&p, (localhost, data_port)).unwrap();
        // faster than real time, a little at a time (the receiver's socket buffer is not endless)
        if i % 16 == 15 {
            std::thread::sleep(Duration::from_millis(30));
            if clock.now_ns() > t0 + u64::from(syncs) * 1_000_000_000 {
                send_sync(syncs, false);
                syncs += 1;
            }
        }
    }
    // keep anchoring once a second until it has played, as a sender does
    let end = t0 + 2_300_000_000;
    while clock.now_ns() < end {
        if clock.now_ns() > t0 + u64::from(syncs) * 1_000_000_000 {
            send_sync(syncs, false);
            syncs += 1;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let td = to_bplist(&Value::Dictionary(Dictionary::from_iter([(
        "streams".to_string(),
        Value::Array(vec![Value::Dictionary(Dictionary::from_iter([("type".to_string(), Value::from(96u64))]))]),
    )])))
    .unwrap();
    rtsp.request_ok("TEARDOWN", uri, &[], BPLIST, &td).expect("TEARDOWN streams");
    rtsp.request_ok("TEARDOWN", uri, &[], BPLIST, &to_bplist(&Value::Dictionary(Dictionary::new())).unwrap())
        .expect("TEARDOWN");
    rtsp.shutdown();
    master.stop();
    let (pos, out) = hs.finish();

    // the onset: silence, then the tone from frame rtp0, sample for sample
    let want = &pcm[..2 * 4410];
    let expected_us = (t0 as i128 - i128::from(offset)) as f64 / 1000.0;
    let err_us = locate(&pos, &out, want, expected_us, 0);
    eprintln!("e2e (realtime): heard {err_us:+.0} µs from its anchor time");
    assert!(err_us.abs() < 5_000.0, "heard {err_us:.0} µs from the anchor's time");
    let all = analyze(&out, 2, 44100, 1000.0);
    assert!(all.looks_like(1000.0, 85_000), "not the 1 kHz tone: {all:?}");
    let audible_s = all.audible_frames as f64 / RATE;
    assert!((audible_s - f64::from(packets * 352) / RATE).abs() < 0.05, "{audible_s:.3} s audible");
}

/// A pause shorter than the receiver's grace (3 s) goes on in the open output, writing silence: nothing is dropped,
/// nothing reopened, and the audio after the new anchor is heard at its time.
#[test]
fn realtime_pause_and_resume_plays_at_the_new_anchor() {
    pause_and_resume("pause", 600, false);
}

/// hassmic drops what is queued in the music socket when the stream says PAUSED (and MUSIC_POS does not count it),
/// as the standalone host now does too. After a pause longer than the grace (PAUSED said) the sender plays again:
/// the audio after the new anchor must still be heard at its time, the output opened anew so that the frames
/// counted on both sides match again.
#[test]
fn realtime_long_pause_and_resume_plays_at_the_new_anchor() {
    pause_and_resume("longpause", 3_600, true);
}

fn pause_and_resume(tag: &str, pause_ms: u64, reopened: bool) {
    let hs = Harness::start(tag, VolumeMode::Ignore);
    let localhost = Ipv4Addr::LOCALHOST;
    let offset: i64 = 1_000_000_000_000_000;
    let clock_id: u64 = 0x5EED_0000_8765_4321;
    let mut master = PtpMaster::start(PtpMasterConfig::new(localhost, hs.ptp_event, hs.ptp_general, clock_id, offset)).expect("PTP master");
    let clock = MasterClock { offset_ns: offset };
    const BPLIST: Option<&str> = Some("application/x-apple-binary-plist");

    let tcp = TcpStream::connect((localhost, hs.rtsp)).expect("connect");
    let mut rtsp = RtspClient::new(tcp, Duration::from_secs(15)).expect("rtsp");
    let shared = pair_setup_transient(&mut rtsp, "3939").expect("pairing");
    rtsp.enable_encryption(HapChannel::client(&shared, ChannelKind::Control));
    let ids = SessionIds::random().expect("ids");
    let uri = "rtsp://127.0.0.1/78";
    rtsp.request_ok("SETUP", uri, &[], BPLIST, &to_bplist(&setup1_plist(&ids, localhost)).unwrap()).expect("SETUP 1");
    let our_control = UdpSocket::bind((localhost, 0)).unwrap();
    let key = [0x24u8; 32];
    let mut st = Dictionary::new();
    st.insert("type".into(), Value::from(96u64));
    st.insert("ct".into(), Value::from(2u64));
    st.insert("audioFormat".into(), Value::from(0x40000u64));
    st.insert("sr".into(), Value::from(44100u64));
    st.insert("spf".into(), Value::from(352u64));
    st.insert("shk".into(), Value::Data(key.to_vec()));
    st.insert("controlPort".into(), Value::from(u64::from(our_control.local_addr().unwrap().port())));
    let mut body = Dictionary::new();
    body.insert("streams".into(), Value::Array(vec![Value::Dictionary(st)]));
    let r = rtsp.request_ok("SETUP", uri, &[], BPLIST, &to_bplist(&Value::Dictionary(body)).unwrap()).expect("SETUP 2");
    let reply = from_plist(&r.body).unwrap();
    let stream = reply.as_dictionary().unwrap().get("streams").and_then(Value::as_array).unwrap()[0].clone();
    let data_port = get_u64(&stream, "dataPort").expect("dataPort") as u16;
    let control_port = get_u64(&stream, "controlPort").expect("controlPort") as u16;
    rtsp.request_ok("RECORD", uri, &[], None, &[]).expect("RECORD");
    std::thread::sleep(Duration::from_millis(1500));

    let tone = |hz: f64, frames: usize| -> Vec<i16> {
        (0..frames)
            .flat_map(|i| {
                let s = (8000.0 * (2.0 * std::f64::consts::PI * hz * i as f64 / RATE).sin()).round() as i16;
                [s, -s]
            })
            .collect()
    };
    let sender = UdpSocket::bind((localhost, 0)).unwrap();
    let mut seq: u16 = 100;
    let send_segment = |rtp_first: u32, pcm: &[i16], t_first: u64, seq: &mut u16| {
        let packets = pcm.len() / 704;
        let mut syncs = 0u32;
        let send_sync = |k: u32| {
            let p = sync_packet(k == 0, rtp_first.wrapping_add(k * 44100), t_first + u64::from(k) * 1_000_000_000, clock_id);
            our_control.send_to(&p, (localhost, control_port)).unwrap();
        };
        send_sync(0);
        syncs += 1;
        for i in 0..packets {
            let mut h = [0u8; 12];
            h[0] = 0x80;
            h[1] = 0x60;
            h[2..4].copy_from_slice(&seq.to_be_bytes());
            h[4..8].copy_from_slice(&rtp_first.wrapping_add((i * 352) as u32).to_be_bytes());
            h[8..12].copy_from_slice(&0x0BAD_CAFEu32.to_be_bytes());
            let p = ap_audio::seal(&key, &h, &alac_verbatim(&pcm[i * 704..(i + 1) * 704]), u64::from(*seq).to_le_bytes());
            sender.send_to(&p, (localhost, data_port)).unwrap();
            *seq = seq.wrapping_add(1);
            if i % 16 == 15 {
                std::thread::sleep(Duration::from_millis(30));
                if clock.now_ns() > t_first + u64::from(syncs) * 1_000_000_000 {
                    send_sync(syncs);
                    syncs += 1;
                }
            }
        }
    };

    // 1 kHz from rtp0, anchored 1.2 s from now; paused by the sender 0.7 s into it (the socket then holds ~190 ms)
    let rtp0: u32 = 50_000;
    let t0 = clock.now_ns() + 1_200_000_000;
    send_segment(rtp0, &tone(1000.0, 126 * 352), t0, &mut seq);
    while clock.now_ns() < t0 + 700_000_000 {
        std::thread::sleep(Duration::from_millis(5));
    }
    let mut d = Dictionary::new();
    d.insert("rate".into(), Value::from(0u64));
    rtsp.request_ok("SETRATEANCHORTIME", uri, &[], BPLIST, &to_bplist(&Value::Dictionary(d)).unwrap()).expect("pause");
    std::thread::sleep(Duration::from_millis(pause_ms));

    // play again: 750 Hz from a new position, anchored 0.8 s from now
    let mut d = Dictionary::new();
    d.insert("rate".into(), Value::from(1u64));
    rtsp.request_ok("SETRATEANCHORTIME", uri, &[], BPLIST, &to_bplist(&Value::Dictionary(d)).unwrap()).expect("play");
    let rtp1: u32 = rtp0 + 20 * 44100;
    let t1 = clock.now_ns() + 800_000_000;
    let pcm1 = tone(750.0, 126 * 352);
    send_segment(rtp1, &pcm1, t1, &mut seq);
    while clock.now_ns() < t1 + 1_300_000_000 {
        std::thread::sleep(Duration::from_millis(20));
    }
    rtsp.request_ok("TEARDOWN", uri, &[], BPLIST, &to_bplist(&Value::Dictionary(Dictionary::new())).unwrap()).expect("TEARDOWN");
    rtsp.shutdown();
    master.stop();
    let (pos, out) = hs.finish_with_streams();

    // after a long pause the output was opened anew to play again (its MUSIC_POS frames start again from 0), and the
    // file, emptied at that MUSIC_OPEN, holds that stream (where it begins in the file: `base`, 0); after a short
    // one it is the same output throughout
    let restart = pos.windows(2).rposition(|w| w[1].0 < w[0].0).map(|i| i + 1);
    if reopened {
        assert!(restart.is_some(), "the output was opened anew to play again: MUSIC_POS frames never went back");
    } else {
        assert!(restart.is_none(), "the output went on through the pause: MUSIC_POS frames went back");
    }
    let restart = restart.unwrap_or(0);
    let base = pos.last().expect("MUSIC_POS").2;
    assert_eq!(base, 0, "the file holds the stream opened last");
    let p2: Vec<(u64, u64)> = pos[restart..].iter().filter(|p| p.0 > 0).map(|p| (p.0, p.1)).collect();
    assert!(p2.len() > 5, "MUSIC_POS of the stream after the pause: {}", p2.len());
    let expected_us = (t1 as i128 - i128::from(offset)) as f64 / 1000.0;
    let (f0, at0) = *p2.iter().min_by_key(|(_, at)| (*at as f64 - expected_us).abs() as u64).unwrap();
    let around = base as f64 + f0 as f64 + (expected_us - at0 as f64) * RATE / 1e6;
    let want = &pcm1[..2 * 4410];
    let (k, score) = find(&out, want, around.max(0.0) as usize, 22_050, 0).expect("the audio after the pause is in the output");
    assert!(score > 0.95, "{score}");
    let (f, at) = *p2.iter().min_by_key(|(f, _)| (base + f).abs_diff(k as u64)).unwrap();
    let heard_us = at as f64 + (k as f64 - (base + f) as f64) * 1e6 / RATE;
    let err_us = heard_us - expected_us;
    eprintln!("e2e (pause of {pause_ms} ms, resume): heard {err_us:+.0} µs from the new anchor's time");
    assert!(err_us.abs() < 5_000.0, "heard {err_us:.0} µs from the anchor's time");
}
