//! A fake PTP grandmaster, as an iPhone/Mac appears to an AirPlay 2 receiver: IEEE 1588-2008 /
//! 802.1AS (transportSpecific 1) Announce, and two-step Sync + Follow_Up, unicast to the receiver.
//! Sync goes to the receiver's event port (319), Follow_Up and Announce to its general port (320).
//!
//! Written from IEEE 1588-2008 (13.3 header, 13.5 Announce, 13.6 Sync, 13.7 Follow_Up, 16.2 path
//! trace TLV) and 802.1AS-2011 11.4.4.3 (Follow_Up information TLV). The master's timebase is
//! `CLOCK_MONOTONIC + offset_ns`, so a receiver on the same host should measure that offset.

use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

pub const MSG_SYNC: u8 = 0x0;
pub const MSG_DELAY_REQ: u8 = 0x1;
pub const MSG_FOLLOW_UP: u8 = 0x8;
pub const MSG_DELAY_RESP: u8 = 0x9;
pub const MSG_ANNOUNCE: u8 = 0xB;
pub const MSG_SIGNALING: u8 = 0xC;

pub const HEADER_LEN: usize = 34;
pub const SYNC_LEN: usize = 44;
pub const FOLLOW_UP_LEN: usize = 76; // 44 + 802.1AS Follow_Up information TLV (32)
pub const ANNOUNCE_LEN: usize = 76; // 64 + path trace TLV with one identity (12)

const FLAG_TWO_STEP: u16 = 0x0200;
const FLAG_PTP_TIMESCALE: u16 = 0x0008;

/// CLOCK_MONOTONIC in nanoseconds (the timebase the Host trait uses too).
pub fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: clock_gettime only writes the timespec we pass.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    if rc != 0 {
        return 0;
    }
    (ts.tv_sec as u64).saturating_mul(1_000_000_000).saturating_add(ts.tv_nsec as u64)
}

/// The fake master's clock: CLOCK_MONOTONIC shifted by `offset_ns`.
#[derive(Clone, Copy, Debug)]
pub struct MasterClock {
    pub offset_ns: i64,
}

impl MasterClock {
    pub fn now_ns(&self) -> u64 {
        self.from_local(monotonic_ns())
    }
    pub fn from_local(&self, local_ns: u64) -> u64 {
        let v = local_ns as i128 + self.offset_ns as i128;
        v.clamp(0, u64::MAX as i128) as u64
    }
}

/// PTP Timestamp (10 bytes): 48-bit seconds, 32-bit nanoseconds.
pub fn timestamp_bytes(ns: u64) -> [u8; 10] {
    let secs = ns / 1_000_000_000;
    let nanos = (ns % 1_000_000_000) as u32;
    let mut b = [0u8; 10];
    b[..6].copy_from_slice(&secs.to_be_bytes()[2..]);
    b[6..].copy_from_slice(&nanos.to_be_bytes());
    b
}

pub fn parse_timestamp(b: &[u8]) -> Option<u64> {
    let b: &[u8; 10] = b.get(..10)?.try_into().ok()?;
    let mut s = [0u8; 8];
    s[2..].copy_from_slice(&b[..6]);
    let secs = u64::from_be_bytes(s);
    let nanos = u32::from_be_bytes([b[6], b[7], b[8], b[9]]) as u64;
    secs.checked_mul(1_000_000_000)?.checked_add(nanos)
}

fn header(msg_type: u8, len: usize, flags: u16, clock_id: u64, seq: u16, control: u8, log_interval: i8) -> Vec<u8> {
    let mut h = Vec::with_capacity(len);
    h.push(0x10 | (msg_type & 0x0F)); // transportSpecific 1 (802.1AS), messageType
    h.push(0x02); // versionPTP 2
    h.extend_from_slice(&(len as u16).to_be_bytes());
    h.push(0); // domainNumber
    h.push(0); // reserved / minorSdoId
    h.extend_from_slice(&flags.to_be_bytes());
    h.extend_from_slice(&[0; 8]); // correctionField
    h.extend_from_slice(&[0; 4]); // messageTypeSpecific
    h.extend_from_slice(&clock_id.to_be_bytes()); // sourcePortIdentity.clockIdentity
    h.extend_from_slice(&1u16.to_be_bytes()); // sourcePortIdentity.portNumber
    h.extend_from_slice(&seq.to_be_bytes());
    h.push(control);
    h.push(log_interval as u8);
    h
}

/// Two-step Sync (originTimestamp is the approximate send time; the precise one follows).
pub fn build_sync(clock_id: u64, seq: u16, log_interval: i8, approx_ns: u64) -> Vec<u8> {
    let mut m = header(MSG_SYNC, SYNC_LEN, FLAG_TWO_STEP | FLAG_PTP_TIMESCALE, clock_id, seq, 0, log_interval);
    m.extend_from_slice(&timestamp_bytes(approx_ns));
    m
}

/// Follow_Up with preciseOriginTimestamp and the 802.1AS Follow_Up information TLV.
pub fn build_follow_up(clock_id: u64, seq: u16, log_interval: i8, precise_ns: u64) -> Vec<u8> {
    let mut m = header(MSG_FOLLOW_UP, FOLLOW_UP_LEN, FLAG_PTP_TIMESCALE, clock_id, seq, 2, log_interval);
    m.extend_from_slice(&timestamp_bytes(precise_ns));
    m.extend_from_slice(&0x0003u16.to_be_bytes()); // ORGANIZATION_EXTENSION
    m.extend_from_slice(&28u16.to_be_bytes());
    m.extend_from_slice(&[0x00, 0x80, 0xC2, 0x00, 0x00, 0x01]); // IEEE 802.1, subtype 1
    m.extend_from_slice(&0i32.to_be_bytes()); // cumulativeScaledRateOffset
    m.extend_from_slice(&0u16.to_be_bytes()); // gmTimeBaseIndicator
    m.extend_from_slice(&[0; 12]); // lastGmPhaseChange
    m.extend_from_slice(&0i32.to_be_bytes()); // scaledLastGmFreqChange
    m
}

/// Announce from a grandmaster with priority1/priority2 248, clockClass 248 (a default, iPhone-like
/// master), stepsRemoved 0, timeSource internal oscillator, plus a path trace TLV.
pub fn build_announce(clock_id: u64, seq: u16, log_interval: i8, priority1: u8) -> Vec<u8> {
    let mut m = header(MSG_ANNOUNCE, ANNOUNCE_LEN, FLAG_PTP_TIMESCALE, clock_id, seq, 5, log_interval);
    m.extend_from_slice(&[0; 10]); // originTimestamp
    m.extend_from_slice(&37i16.to_be_bytes()); // currentUtcOffset
    m.push(0); // reserved
    m.push(priority1); // grandmasterPriority1
    m.extend_from_slice(&[248, 0xFE, 0xFF, 0xFF]); // clockClass, clockAccuracy, offsetScaledLogVariance
    m.push(248); // grandmasterPriority2
    m.extend_from_slice(&clock_id.to_be_bytes()); // grandmasterIdentity
    m.extend_from_slice(&0u16.to_be_bytes()); // stepsRemoved
    m.push(0xA0); // timeSource INTERNAL_OSCILLATOR
    m.extend_from_slice(&0x0008u16.to_be_bytes()); // PATH_TRACE
    m.extend_from_slice(&8u16.to_be_bytes());
    m.extend_from_slice(&clock_id.to_be_bytes());
    m
}

/// A parsed message header (enough for tests and the mock receiver).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PtpHeader {
    pub msg_type: u8,
    pub length: u16,
    pub flags: u16,
    pub clock_id: u64,
    pub seq: u16,
}

pub fn parse_header(b: &[u8]) -> Option<PtpHeader> {
    let h = b.get(..HEADER_LEN)?;
    if h[1] & 0x0F != 2 {
        return None;
    }
    Some(PtpHeader {
        msg_type: h[0] & 0x0F,
        length: u16::from_be_bytes([h[2], h[3]]),
        flags: u16::from_be_bytes([h[6], h[7]]),
        clock_id: u64::from_be_bytes(h[20..28].try_into().ok()?),
        seq: u16::from_be_bytes([h[30], h[31]]),
    })
}

#[derive(Clone, Debug)]
pub struct PtpMasterConfig {
    pub clock_id: u64,
    pub offset_ns: i64,
    /// Where the receiver listens: Sync to `event`, Follow_Up/Announce to `general`.
    pub event: SocketAddrV4,
    pub general: SocketAddrV4,
    /// Local ports to send from (0 = any). A real master sends from 319/320, and nqptp
    /// (shairport-sync) drops packets whose source port differs from the destination port.
    /// `new` asks for the destination ports; `start` falls back to any port if they are taken.
    pub bind_event_port: u16,
    pub bind_general_port: u16,
    /// Sync/Follow_Up per second (8 = logSyncInterval -3).
    pub sync_hz: u32,
    /// One Announce every this many Syncs (8 at 8 Hz = once a second).
    pub announce_every: u32,
    pub priority1: u8,
}

impl PtpMasterConfig {
    pub fn new(receiver: Ipv4Addr, event_port: u16, general_port: u16, clock_id: u64, offset_ns: i64) -> Self {
        PtpMasterConfig {
            clock_id,
            offset_ns,
            event: SocketAddrV4::new(receiver, event_port),
            general: SocketAddrV4::new(receiver, general_port),
            bind_event_port: event_port,
            bind_general_port: general_port,
            sync_hz: 8,
            announce_every: 8,
            priority1: 248,
        }
    }
}

#[derive(Default, Debug)]
pub struct PtpStats {
    pub syncs: AtomicU64,
    pub follow_ups: AtomicU64,
    pub announces: AtomicU64,
    pub send_errors: AtomicU64,
    /// Packets that arrived on our sockets (a receiver's Delay_Req / "awakening" Announce).
    pub received: AtomicU64,
}

/// The running fake master. Dropping it stops the thread.
pub struct PtpMaster {
    pub clock: MasterClock,
    pub clock_id: u64,
    pub stats: Arc<PtpStats>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

fn log_interval_for(hz: u32) -> i8 {
    // log2(1/hz), rounded: 8 Hz -> -3, 1 Hz -> 0
    let mut l: i8 = 0;
    let mut v = hz.max(1);
    while v > 1 {
        v >>= 1;
        l -= 1;
    }
    l
}

impl PtpMaster {
    pub fn start(cfg: PtpMasterConfig) -> std::io::Result<PtpMaster> {
        let bind = |port: u16| {
            UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port))
                .or_else(|_| UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)))
        };
        let ev = bind(cfg.bind_event_port)?;
        let gen = bind(cfg.bind_general_port)?;
        ev.set_nonblocking(true)?;
        gen.set_nonblocking(true)?;
        let clock = MasterClock { offset_ns: cfg.offset_ns };
        let clock_id = cfg.clock_id;
        let stats = Arc::new(PtpStats::default());
        let stop = Arc::new(AtomicBool::new(false));
        let (st, sp) = (stats.clone(), stop.clone());
        let thread = std::thread::Builder::new().name("fake-ptp-master".into()).spawn(move || {
            run_master(cfg, clock, ev, gen, st, sp);
        })?;
        Ok(PtpMaster { clock, clock_id, stats, stop, thread: Some(thread) })
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for PtpMaster {
    fn drop(&mut self) {
        self.stop();
    }
}

fn run_master(cfg: PtpMasterConfig, clock: MasterClock, ev: UdpSocket, gen: UdpSocket, st: Arc<PtpStats>, stop: Arc<AtomicBool>) {
    let hz = cfg.sync_hz.clamp(1, 16);
    let period = Duration::from_nanos(1_000_000_000 / hz as u64);
    let sync_log = log_interval_for(hz);
    let announce_every = cfg.announce_every.max(1);
    let announce_log = log_interval_for(hz / announce_every.min(hz).max(1));
    let mut sync_seq: u16 = 0;
    let mut ann_seq: u16 = 0;
    let mut tick: u32 = 0;
    let mut rx = [0u8; 1500];
    let count = |r: std::io::Result<usize>, c: &AtomicU64| match r {
        Ok(_) => {
            c.fetch_add(1, Ordering::Relaxed);
        }
        Err(_) => {
            st.send_errors.fetch_add(1, Ordering::Relaxed);
        }
    };
    while !stop.load(Ordering::SeqCst) {
        if tick.is_multiple_of(announce_every) {
            let a = build_announce(cfg.clock_id, ann_seq, announce_log, cfg.priority1);
            count(gen.send_to(&a, cfg.general), &st.announces);
            ann_seq = ann_seq.wrapping_add(1);
        }
        let t = clock.now_ns();
        count(ev.send_to(&build_sync(cfg.clock_id, sync_seq, sync_log, t), cfg.event), &st.syncs);
        count(gen.send_to(&build_follow_up(cfg.clock_id, sync_seq, sync_log, t), cfg.general), &st.follow_ups);
        sync_seq = sync_seq.wrapping_add(1);
        tick = tick.wrapping_add(1);
        for s in [&ev, &gen] {
            while s.recv_from(&mut rx).is_ok() {
                st.received.fetch_add(1, Ordering::Relaxed);
            }
        }
        // sleep in small steps so stop() is quick
        let until = monotonic_ns().saturating_add(period.as_nanos() as u64);
        while !stop.load(Ordering::SeqCst) {
            let now = monotonic_ns();
            if now >= until {
                break;
            }
            std::thread::sleep(Duration::from_nanos((until - now).min(20_000_000)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps() {
        let ns = 0x1234_5678 * 1_000_000_000 + 987_654_321;
        let b = timestamp_bytes(ns);
        assert_eq!(&b[..6], &[0x00, 0x00, 0x12, 0x34, 0x56, 0x78]);
        // seconds beyond u64 nanoseconds do not panic
        assert_eq!(parse_timestamp(&[0xFF; 10]), None);
        assert_eq!(u32::from_be_bytes([b[6], b[7], b[8], b[9]]), 987_654_321);
        assert_eq!(parse_timestamp(&b), Some(ns));
        assert_eq!(parse_timestamp(&b[..9]), None);
    }

    #[test]
    fn message_layouts() {
        let id = 0x0011_22FF_FE33_4455;
        let s = build_sync(id, 7, -3, 5_000_000_123);
        assert_eq!(s.len(), SYNC_LEN);
        assert_eq!(s[0], 0x10);
        assert_eq!(s[1], 0x02);
        assert_eq!(u16::from_be_bytes([s[2], s[3]]) as usize, SYNC_LEN);
        assert_eq!(u16::from_be_bytes([s[6], s[7]]) & FLAG_TWO_STEP, FLAG_TWO_STEP);
        assert_eq!(s[32], 0);
        assert_eq!(s[33], 0xFD);
        let h = parse_header(&s).unwrap();
        assert_eq!((h.msg_type, h.clock_id, h.seq), (MSG_SYNC, id, 7));

        let f = build_follow_up(id, 7, -3, 5_000_000_123);
        assert_eq!(f.len(), FOLLOW_UP_LEN);
        assert_eq!(f[0], 0x18);
        assert_eq!(f[32], 2);
        assert_eq!(parse_timestamp(&f[34..44]), Some(5_000_000_123));
        assert_eq!(&f[44..48], &[0x00, 0x03, 0x00, 28]);

        let a = build_announce(id, 1, 0, 248);
        assert_eq!(a.len(), ANNOUNCE_LEN);
        assert_eq!(a[0], 0x1B);
        assert_eq!(a[32], 5);
        assert_eq!(a[47], 248); // grandmasterPriority1
        assert_eq!(u64::from_be_bytes(a[53..61].try_into().unwrap()), id); // grandmasterIdentity
        assert_eq!(a[63], 0xA0);
        assert_eq!(&a[64..68], &[0x00, 0x08, 0x00, 0x08]);
        assert_eq!(log_interval_for(8), -3);
        assert_eq!(log_interval_for(1), 0);
    }

    #[test]
    fn master_sends_to_loopback_ports_with_offset() {
        let ev = UdpSocket::bind("127.0.0.1:0").unwrap();
        let gen = UdpSocket::bind("127.0.0.1:0").unwrap();
        ev.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        gen.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let offset = 1_000_000_000_000i64;
        let cfg = PtpMasterConfig::new(
            Ipv4Addr::LOCALHOST,
            ev.local_addr().unwrap().port(),
            gen.local_addr().unwrap().port(),
            0xABCD,
            offset,
        );
        let mut m = PtpMaster::start(cfg).unwrap();
        let mut buf = [0u8; 200];
        let n = ev.recv(&mut buf).unwrap();
        assert_eq!(parse_header(&buf[..n]).unwrap().msg_type, MSG_SYNC);
        let mut seen_fu = false;
        let mut seen_ann = false;
        for _ in 0..6 {
            let n = gen.recv(&mut buf).unwrap();
            let h = parse_header(&buf[..n]).unwrap();
            if h.msg_type == MSG_FOLLOW_UP {
                let local = monotonic_ns() as i64;
                let master = parse_timestamp(&buf[34..44]).unwrap() as i64;
                let measured = master - local;
                assert!((measured - offset).abs() < 100_000_000, "offset {measured}");
                seen_fu = true;
            }
            seen_ann |= h.msg_type == MSG_ANNOUNCE;
        }
        assert!(seen_fu && seen_ann);
        m.stop();
        assert!(m.stats.syncs.load(Ordering::Relaxed) >= 1);
    }
}
