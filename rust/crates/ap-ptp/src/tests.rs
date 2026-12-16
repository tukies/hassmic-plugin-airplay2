//! Whole-follower tests against synthetic PTP masters.

use super::*;
use msg::{build_announce, build_delay_resp, build_follow_up, build_sync, AnnounceSpec, Body};

const OWN: u64 = 0x0200_00FF_FE00_0001;
const S: u64 = NS_PER_S;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }
}

/// A device sending us PTP: its own identity `src`, the grandmaster it announces `gm`, and a clock running at
/// `ppb` against our local clock, reading `master0` at local `start`.
struct Dev {
    ip: Ipv4Addr,
    src: u64,
    gm: u64,
    steps: u16,
    priority1: u8,
    start: u64,
    master0: u64,
    ppb: f64,
    seq: u16,
    aseq: u16,
}

impl Dev {
    fn new(ip: [u8; 4], src: u64, gm: u64, start: u64, master0: u64, ppb: f64) -> Dev {
        Dev {
            ip: Ipv4Addr::from(ip),
            src,
            gm,
            steps: if src == gm { 0 } else { 1 },
            priority1: 248,
            start,
            master0,
            ppb,
            seq: 0,
            aseq: 0,
        }
    }
    fn master_at(&self, local: u64) -> u64 {
        let dt = local as i128 - self.start as i128;
        (self.master0 as i128 + dt + (dt as f64 * self.ppb / 1e9) as i128) as u64
    }
    fn theta(&self, local: u64) -> f64 {
        self.master_at(local) as f64 - local as f64
    }
    fn announce(&mut self) -> Vec<u8> {
        self.aseq = self.aseq.wrapping_add(1);
        build_announce(&AnnounceSpec {
            sdo_major: 1,
            domain: 0,
            clock_id: self.src,
            port: 0x8005,
            sequence: self.aseq,
            grandmaster: self.gm,
            priority1: self.priority1,
            priority2: 248,
            quality: ClockQuality { class: 248, accuracy: 0xFE, variance: 0x436A },
            steps_removed: self.steps,
            time_source: 0xA0,
            log_interval: 0,
            flags: 0x0408,
        })
    }
    /// The Sync and Follow_Up for a Sync leaving at local `send`. The time is split between preciseOriginTimestamp
    /// and both correction fields, as 802.1AS allows.
    fn sync_pair(&mut self, send: u64) -> (Vec<u8>, Vec<u8>) {
        self.seq = self.seq.wrapping_add(1);
        let t = self.master_at(send);
        let sync = build_sync(self.src, 0x8005, self.seq, Timestamp::default(), true, 300 * 65536);
        let fu = build_follow_up(self.src, 0x8005, self.seq, Timestamp::from_ns(t - 1_000), 700 * 65536, &[]);
        (sync, fu)
    }
}

/// Drive `c` with `dev` for `secs` seconds from local `from`: an Announce each second, 8 Sync/Follow_Up pairs a
/// second, delays `delay(rng)` ns; Follow_Up sometimes before its Sync. Returns the worst |offset error| seen after
/// `settle` seconds, checked at every packet via local_to_master.
fn drive(c: &mut PtpClock, dev: &mut Dev, from: u64, secs: u64, settle: u64, rng: &mut Rng, delay: &dyn Fn(&mut Rng) -> u64) -> f64 {
    let mut worst: f64 = 0.0;
    for i in 0..secs * 8 {
        let send = from + i * S / 8;
        if i % 8 == 0 {
            let a = dev.announce();
            c.on_packet(320, dev.ip, &a, send + delay(rng));
        }
        let (sy, fu) = dev.sync_pair(send);
        let rx_sync = send + delay(rng);
        let rx_fu = rx_sync + 50_000 + (rng.unit() * 300_000.0) as u64;
        if rng.unit() < 0.2 {
            // the general socket happened to be read first
            c.on_packet(320, dev.ip, &fu, rx_fu);
            c.on_packet(319, dev.ip, &sy, rx_fu + 10_000);
        } else {
            c.on_packet(319, dev.ip, &sy, rx_sync);
            c.on_packet(320, dev.ip, &fu, rx_fu);
        }
        if i % 8 == 4 {
            c.on_tick(send);
        }
        if i >= settle * 8 {
            let now = send + 3 * S / 16;
            let m = c.local_to_master(now).expect("master after settling");
            let err = m as f64 - dev.master_at(now) as f64;
            worst = worst.max(err.abs());
        }
    }
    worst
}

fn jitter(r: &mut Rng) -> u64 {
    let mut d = 200_000.0 + r.unit() * 5e6;
    if r.unit() < 0.03 {
        d += 20e6 + r.unit() * 400e6;
    }
    d as u64
}

#[test]
fn follows_drifting_master_within_a_millisecond() {
    for (ppb, seed) in [(50_000.0, 11u64), (-50_000.0, 12), (0.0, 13), (90_000.0, 14)] {
        let mut c = PtpClock::new(OWN);
        let start = 1_000 * S;
        let mut dev = Dev::new([192, 168, 1, 20], 0xAA, 0xAA, start, 0x0000_1234_5678_9ABC, ppb);
        c.set_peers(&[dev.ip]);
        let mut rng = Rng(seed);
        let worst = drive(&mut c, &mut dev, start, 300, 20, &mut rng, &jitter);
        assert!(worst < 1_000_000.0, "ppb {ppb}: worst error {worst} ns");
        let m = c.master().unwrap();
        assert_eq!(m.clock_id, 0xAA);
        let truth = dev.theta(m.last_update_local_ns);
        assert!((m.offset_ns as f64 - truth).abs() < 1_000_000.0);
        let d = c.drift_ppb().unwrap();
        assert!((d - ppb).abs() < 2_000.0, "drift {d} vs {ppb}");
        // the two mappings are inverse
        for k in 0..5u64 {
            let local = start + 299 * S + k * 777_777;
            let mt = c.local_to_master(local).unwrap();
            let back = c.master_to_local(mt).unwrap();
            assert!((back as i64 - local as i64).abs() <= 1, "{back} vs {local}");
        }
        // nothing is sent while passive, beyond the one awakening pair
        assert_eq!(c.stats().sent, 2);
    }
}

#[test]
fn ready_quickly_and_reports_since() {
    let mut c = PtpClock::new(OWN);
    let start = 50 * S;
    let mut dev = Dev::new([10, 0, 0, 2], 0xBB, 0xBB, start, 10 * S, 0.0);
    c.set_peers(&[dev.ip]);
    assert!(c.master().is_none());
    let mut rng = Rng(5);
    drive(&mut c, &mut dev, start, 2, 99, &mut rng, &|_| 1_000_000);
    let m = c.master().expect("ready after two seconds");
    assert!((m.offset_ns as f64 - dev.theta(start)).abs() < 1_500_000.0);
    let since = c.master_since_local_ns().unwrap();
    assert!(since >= start && since <= start + 2 * S);
}

#[test]
fn nothing_before_peers_or_announce() {
    let mut c = PtpClock::new(OWN);
    let start = 10 * S;
    let mut dev = Dev::new([10, 0, 0, 3], 0xCC, 0xCC, start, 7 * S, 0.0);
    // samples before any Announce are unusable
    let (sy, fu) = dev.sync_pair(start);
    c.on_packet(319, dev.ip, &sy, start + 1000);
    c.on_packet(320, dev.ip, &fu, start + 2000);
    assert_eq!(c.stats().unusable, 1);
    // heard, converging, but not followed until it is a timing peer
    let mut rng = Rng(1);
    drive(&mut c, &mut dev, start + S, 3, 99, &mut rng, &|_| 500_000);
    assert!(c.master().is_none());
    assert!(c.clocks()[0].offset_ns.is_some());
    // pre-acquired: ready as soon as it is named
    c.set_peers(&[dev.ip]);
    assert_eq!(c.master().unwrap().clock_id, 0xCC);
    c.set_peers(&[]);
    assert!(c.master().is_none());
}

#[test]
fn awakening_announces() {
    let mut c = PtpClock::new(OWN);
    let t0 = 100 * S;
    let mut sender = Dev::new([192, 168, 1, 5], 0x5E, 0x5E, t0, S, 0.0);
    sender.priority1 = 200;
    let mut other = Dev::new([192, 168, 1, 6], 0x6E, 0x5E, t0, S, 0.0);
    c.set_peers(&[sender.ip, other.ip]);

    // another peer's Announce: no awakening (only the sender gets one)
    assert!(c.on_packet(320, other.ip, &other.announce(), t0).is_empty());

    let out = c.on_packet(320, sender.ip, &sender.announce(), t0 + 1);
    assert_eq!(out.len(), 1);
    let o = &out[0];
    assert_eq!((o.from_port, o.to, o.port), (320, sender.ip, 320));
    let m = msg::parse(&o.data).unwrap();
    assert_eq!(m.header.clock_id, OWN);
    assert_eq!(m.header.port, AWAKEN_PORT_NUMBER);
    match m.body {
        Body::Announce(a) => {
            assert_eq!(a.priority1, 199);
            assert_eq!(a.gm_identity, OWN);
        }
        other => panic!("{other:?}"),
    }
    // the second, 150 ms later
    assert_eq!(c.next_wakeup_ns(), Some(t0 + 1 + 150_000_000));
    assert!(c.on_tick(t0 + 100_000_000).is_empty());
    let out = c.on_tick(t0 + 151_000_000);
    assert_eq!(out.len(), 1);
    match msg::parse(&out[0].data).unwrap().body {
        Body::Announce(a) => assert_eq!(a.priority1, 201),
        other => panic!("{other:?}"),
    }
    assert_eq!(c.next_wakeup_ns(), None);

    // a second Announce: nothing; the third without any Follow_Up: the silent-clock awakening, once
    assert!(c.on_packet(320, sender.ip, &sender.announce(), t0 + S).is_empty());
    let out = c.on_packet(320, sender.ip, &sender.announce(), t0 + 2 * S);
    assert_eq!(out.len(), 1, "silent clock poked");
    c.on_tick(t0 + 3 * S);
    for k in 3..10 {
        assert!(c.on_packet(320, sender.ip, &sender.announce(), t0 + k * S).is_empty());
    }
    // the same list again: not re-armed; a new list: re-armed
    c.set_peers(&[sender.ip, other.ip]);
    assert!(c.on_packet(320, sender.ip, &sender.announce(), t0 + 11 * S).is_empty());
    c.set_peers(&[sender.ip]);
    assert_eq!(c.on_packet(320, sender.ip, &sender.announce(), t0 + 12 * S).len(), 1);
    assert!(c.take_log().iter().any(|l| l.contains("awakening")));
}

#[test]
fn sends_are_rate_limited() {
    let mut c = PtpClock::new(OWN);
    let t0 = 10 * S;
    let mut sent: Vec<u64> = Vec::new();
    // a hostile sender changing identity and the peer list on every packet
    for i in 0..400u64 {
        let ip = Ipv4Addr::new(10, 0, (i % 3) as u8, 1);
        c.set_peers(&[ip, Ipv4Addr::new(10, 0, 0, (i % 7) as u8 + 2)]);
        let mut d = Dev::new(ip.octets(), 0x100 + i, 0x100 + i, t0, S, 0.0);
        let now = t0 + i * 10_000_000;
        for _ in c.on_packet(320, ip, &d.announce(), now) {
            sent.push(now);
        }
        for _ in c.on_tick(now + 5_000_000) {
            sent.push(now + 5_000_000);
        }
    }
    assert!(!sent.is_empty());
    for (i, t) in sent.iter().enumerate() {
        let in_window = sent[i..].iter().take_while(|u| **u < t + S).count();
        assert!(in_window <= MAX_SENDS_PER_SEC, "{in_window} sends within a second");
    }
}

#[test]
fn master_switch_to_direct_grandmaster_and_to_a_new_one() {
    let mut c = PtpClock::new(OWN);
    let t0 = 1_000 * S;
    let gm_a = 0xA0A0;
    // the sender relays grandmaster A (a HomePod) with its own 0.4 ms error
    let mut sender = Dev::new([192, 168, 1, 10], 0x5E5E, gm_a, t0, 5_000 * S + 400_000, 20_000.0);
    let mut homepod = Dev::new([192, 168, 1, 11], gm_a, gm_a, t0, 5_000 * S, 20_000.0);
    c.set_peers(&[sender.ip, homepod.ip]);
    let mut rng = Rng(77);
    let mut rng2 = Rng(78);
    let d = |r: &mut Rng| 300_000 + (r.unit() * 3e6) as u64;

    drive(&mut c, &mut sender, t0, 5, 99, &mut rng, &d);
    assert_eq!(c.master().unwrap().clock_id, gm_a);
    assert_eq!(c.clocks().iter().find(|i| i.followed).unwrap().ip, sender.ip);

    // the HomePod (the grandmaster itself) starts sending to us: it becomes the source
    for s in 0..30u64 {
        let base = t0 + (5 + s) * S;
        drive(&mut c, &mut sender, base, 1, 99, &mut rng, &d);
        drive(&mut c, &mut homepod, base, 1, 99, &mut rng2, &d);
    }
    assert_eq!(c.clocks().iter().find(|i| i.followed).unwrap().ip, homepod.ip);
    let m = c.master().unwrap();
    assert_eq!(m.clock_id, gm_a);
    assert!((m.offset_ns as f64 - homepod.theta(m.last_update_local_ns)).abs() < 1_000_000.0);
    let anchor_master = homepod.master_at(t0 + 40 * S);
    assert!(c.take_log().iter().any(|l| l.contains("directly")));

    // the sender becomes grandmaster B, with its own unrelated timeline
    let gm_b = 0x5E5E;
    let mut sender_b = Dev::new([192, 168, 1, 10], 0x5E5E, gm_b, t0, 77 * S, -30_000.0);
    sender_b.seq = 1000;
    let changes = c.stats().master_changes;
    for s in 0..20u64 {
        let base = t0 + (35 + s) * S;
        drive(&mut c, &mut sender_b, base, 1, 99, &mut rng, &d);
        // the HomePod now follows B too and stops being a grandmaster
        homepod.gm = gm_b;
        homepod.steps = 1;
        let a = homepod.announce();
        c.on_packet(320, homepod.ip, &a, base + 1);
        // the clock may never be missing while the change happens
        assert!(c.master().is_some());
    }
    let m = c.master().unwrap();
    assert_eq!(m.clock_id, gm_b);
    assert!(c.stats().master_changes > changes);
    assert!((m.offset_ns as f64 - sender_b.theta(m.last_update_local_ns)).abs() < 1_000_000.0);
    // an anchor in A's timeline still maps, from the retired estimate
    let l = c.master_to_local_for(gm_a, anchor_master).expect("old timeline kept");
    assert!((l as i64 - (t0 + 40 * S) as i64).abs() < 2_000_000, "{l}");
    assert!(c.local_to_master_for(gm_b, t0 + 50 * S).is_some());
    assert!(c.master_to_local_for(0xDEAD, 0).is_none());
}

#[test]
fn step_of_the_master_clock() {
    let mut c = PtpClock::new(OWN);
    let t0 = 100 * S;
    let mut dev = Dev::new([10, 1, 1, 1], 0x11, 0x11, t0, 9_000 * S, 0.0);
    c.set_peers(&[dev.ip]);
    let mut rng = Rng(3);
    drive(&mut c, &mut dev, t0, 30, 99, &mut rng, &jitter);
    dev.master0 += 3 * S; // jumps 3 s forward
    drive(&mut c, &mut dev, t0 + 30 * S, 10, 99, &mut rng, &jitter);
    let worst = drive(&mut c, &mut dev, t0 + 40 * S, 20, 0, &mut rng, &jitter);
    assert!(worst < 1_000_000.0, "{worst}");
    assert!(c.take_log().iter().any(|l| l.contains("stepped")));
}

#[test]
fn follow_up_alone_when_syncs_do_not_arrive() {
    let mut c = PtpClock::new(OWN);
    let t0 = 100 * S;
    let mut dev = Dev::new([10, 1, 1, 2], 0x22, 0x22, t0, 9 * S, 10_000.0);
    c.set_peers(&[dev.ip]);
    c.on_packet(320, dev.ip, &dev.announce(), t0);
    for i in 0..10 * 8u64 {
        let send = t0 + i * S / 8;
        let (_, fu) = dev.sync_pair(send);
        c.on_packet(320, dev.ip, &fu, send + 1_000_000);
    }
    let m = c.master().unwrap();
    // the Follow_Up's time stamp includes the Sync's correction only when the Sync is there: 300 ns less
    assert!((m.offset_ns as f64 - dev.theta(m.last_update_local_ns)).abs() < 1_100_000.0);
}

#[test]
fn stopped_grandmaster_clock() {
    let mut c = PtpClock::new(OWN);
    let t0 = 100 * S;
    let mut dev = Dev::new([10, 1, 1, 3], 0x33, 0x33, t0, 9 * S, 0.0);
    c.set_peers(&[dev.ip]);
    let first = c.on_packet(320, dev.ip, &dev.announce(), t0);
    assert_eq!(first.len(), 1);
    c.on_tick(t0 + S / 2);
    // the clock runs for one second, then stops: Follow_Ups keep coming with the same time
    let mut sent_after = 0;
    for i in 0..70 * 8u64 {
        let send = t0 + i * S / 8;
        let at = if i < 8 { send } else { t0 + S };
        dev.seq = dev.seq.wrapping_add(1);
        let sy = build_sync(dev.src, 0x8005, dev.seq, Timestamp::default(), true, 0);
        let fu = build_follow_up(dev.src, 0x8005, dev.seq, Timestamp::from_ns(dev.master_at(at)), 0, &[]);
        sent_after += c.on_packet(319, dev.ip, &sy, send + 100_000).len();
        sent_after += c.on_packet(320, dev.ip, &fu, send + 200_000).len();
        if i % 8 == 0 {
            sent_after += c.on_packet(320, dev.ip, &dev.announce(), send + 300_000).len();
            sent_after += c.on_tick(send + 400_000).len();
        }
    }
    assert!(c.stats().unusable > 400);
    assert_eq!(sent_after, 2, "one awakening pair after a minute stopped");
    assert!(c.take_log().iter().any(|l| l.contains("stopped")));
}

#[test]
fn delay_requests_correct_the_one_way_bias() {
    // 2 ms each way at best, plus jitter: passive reads 2 ms early, Delay_Req fixes it
    let fixed = 2_000_000u64;
    for on in [false, true] {
        let mut c = PtpClock::new(OWN);
        c.set_delay_requests(on);
        let t0 = 100 * S;
        let mut dev = Dev::new([10, 2, 2, 2], 0x44, 0x44, t0, 1_000 * S, 30_000.0);
        c.set_peers(&[dev.ip]);
        let mut rng = Rng(21);
        let mut reqs = 0;
        for i in 0..120 * 8u64 {
            let send = t0 + i * S / 8;
            if i % 8 == 0 {
                c.on_packet(320, dev.ip, &dev.announce(), send + fixed);
            }
            let (sy, fu) = dev.sync_pair(send);
            let rx = send + fixed + (rng.unit() * 2e6) as u64;
            c.on_packet(319, dev.ip, &sy, rx);
            let out = c.on_packet(320, dev.ip, &fu, rx + 100_000);
            for o in out.iter().filter(|o| o.port == 319) {
                reqs += 1;
                let q = msg::parse(&o.data).unwrap();
                assert_eq!(q.header.message_type, msg::TYPE_DELAY_REQ);
                // the request leaves a little after we were handed it, and takes `fixed` + jitter to arrive
                let t3 = rx + 100_000 + 300_000;
                let t4 = dev.master_at(t3 + fixed + (rng.unit() * 2e6) as u64);
                let resp = build_delay_resp(dev.src, 0x8005, q.header.sequence, Timestamp::from_ns(t4), OWN, 1);
                c.on_packet(320, dev.ip, &resp, t3 + 2 * fixed);
            }
            if i % 8 == 0 {
                c.on_tick(send);
            }
        }
        let m = c.master().unwrap();
        let err = m.offset_ns as f64 - dev.theta(m.last_update_local_ns);
        if on {
            assert!((55..=61).contains(&reqs), "{reqs} Delay_Reqs in 120 s");
            assert!(err.abs() < 500_000.0, "with Delay_Req: {err}");
            let p = c.path_delay_ns().unwrap();
            assert!((p - fixed as i64).abs() < 500_000, "path {p}");
        } else {
            assert_eq!(reqs, 0);
            assert!((err + fixed as f64).abs() < 500_000.0, "passive reads early by the delay: {err}");
            assert!(c.path_delay_ns().is_none());
        }
    }
}

#[test]
fn large_timestamps_u48() {
    // a master time beyond 2^32 seconds (needs the 48-bit seconds field) and a local clock near 2^63
    let mut c = PtpClock::new(OWN);
    let t0 = (1u64 << 62) + 12_345;
    let master0 = ((1u64 << 33) + 5) * S;
    let mut dev = Dev::new([10, 3, 3, 3], 0x55, 0x55, t0, master0, 5_000.0);
    c.set_peers(&[dev.ip]);
    let mut rng = Rng(8);
    let worst = drive(&mut c, &mut dev, t0, 60, 10, &mut rng, &jitter);
    assert!(worst < 1_000_000.0, "{worst}");
    let local = t0 + 59 * S;
    let m = c.local_to_master(local).unwrap();
    assert_eq!(c.master_to_local(m).map(|l| (l as i64 - local as i64).abs() <= 1), Some(true));
    // mapping a time that would fall before zero or beyond u64 gives None, not a wrap
    assert_eq!(c.master_to_local(0), None);
    assert!(c.local_to_master(u64::MAX).is_none() || master0 < t0);
    // offsets beyond i64 are refused, not wrapped: master at ~2^64 ns, local near 0
    let mut c2 = PtpClock::new(OWN);
    let mut far = Dev::new([10, 3, 3, 4], 0x56, 0x56, 10 * S, u64::MAX - 100 * S, 0.0);
    c2.set_peers(&[far.ip]);
    let mut rng = Rng(9);
    for i in 0..30u64 {
        let send = 10 * S + i * S / 8;
        if i % 8 == 0 {
            c2.on_packet(320, far.ip, &far.announce(), send);
        }
        let (sy, fu) = far.sync_pair(send);
        c2.on_packet(319, far.ip, &sy, send + (rng.unit() * 1e6) as u64);
        c2.on_packet(320, far.ip, &fu, send + 1_000_000);
    }
    assert!(c2.master().is_none());
    assert!(c2.stats().unusable > 0);
}

#[test]
fn malformed_and_hostile_input() {
    let mut c = PtpClock::new(OWN);
    let ip = Ipv4Addr::new(10, 9, 9, 9);
    c.set_peers(&[ip]);
    let mut rng = Rng(1234);
    let mut buf = [0u8; 200];
    for i in 0..20_000u64 {
        let n = (rng.next() % 200) as usize;
        for b in buf.iter_mut().take(n) {
            *b = rng.next() as u8;
        }
        if n > 2 && rng.unit() < 0.7 {
            buf[1] = 2; // mostly valid version, to reach the bodies
            if n > 4 {
                buf[2] = 0;
                buf[3] = n as u8;
            }
        }
        let from = Ipv4Addr::new(10, 9, (rng.next() % 40) as u8, 9);
        let _ = c.on_packet(if i % 2 == 0 { 319 } else { 320 }, from, &buf[..n], rng.next());
        if i % 100 == 0 {
            let _ = c.on_tick(rng.next());
            let _ = c.master();
            let _ = c.local_to_master(rng.next());
            let _ = c.master_to_local(rng.next());
            let _ = c.clocks();
        }
    }
    assert!(c.stats().malformed > 1000);
    assert!(c.clocks().len() <= MAX_PEERS);
    // our own packets looped back are ignored
    let mut me = Dev::new([10, 9, 9, 9], OWN, OWN, 0, 0, 0.0);
    let before = c.stats().unusable;
    let (sy, fu) = me.sync_pair(S);
    c.on_packet(319, ip, &me.announce(), S);
    c.on_packet(319, ip, &sy, S);
    c.on_packet(320, ip, &fu, S);
    assert_eq!(c.stats().unusable, before);
}

#[test]
fn a_named_peer_cannot_supply_an_expired_clock_forever() {
    let mut c = PtpClock::new(OWN);
    let start = 100 * S;
    let mut dev = Dev::new([10, 0, 0, 2], 0xBB, 0xBB, start, 10 * S, 0.0);
    c.set_peers(&[dev.ip]);
    drive(&mut c, &mut dev, start, 5, 99, &mut Rng(1), &|_| 100_000);
    let instant = start + 5 * S;
    let anchor = c.local_to_master(instant).unwrap();
    c.on_tick(instant + 60 * S);
    assert!(c.master_to_local_for(dev.gm, anchor).is_some(), "a short gap is bridged");
    c.on_tick(instant + 1200 * S);
    assert!(c.master().is_none());
    assert!(c.master_to_local_for(dev.gm, anchor).is_none(), "a stale anchor still plays");
    drive(&mut c, &mut dev, instant + 1201 * S, 5, 99, &mut Rng(2), &|_| 100_000);
    assert!(c.master().is_some());
}

#[test]
fn provisional_playout_is_only_for_a_cold_stable_direct_sender() {
    let start = 100 * S;
    for (gm, delay, extra, expected) in [
        (0xBB, 220_000, false, true),
        (0xBB, 25_000_000, false, false),
        (0xCC, 220_000, false, false),
        (0xBB, 220_000, true, false),
    ] {
        let mut c = PtpClock::new(OWN);
        let mut d = Dev::new([10, 0, 0, 2], 0xBB, gm, start, 10 * S, 20_000.0);
        let mut peers = vec![d.ip];
        if extra {
            peers.push(Ipv4Addr::new(10, 0, 0, 3));
        }
        c.set_peers(&peers);
        c.on_packet(320, d.ip, &d.announce(), start);
        let due = d.master_at(start + S / 2);
        for (t, jitter) in [(start, 200_000), (start + S / 8, delay)] {
            assert_eq!(c.startup_local_for(gm, due), None);
            let (sy, fu) = d.sync_pair(t);
            c.on_packet(319, d.ip, &sy, t + jitter);
            c.on_packet(320, d.ip, &fu, t + jitter + 100_000);
        }
        assert_eq!(c.startup_local_for(0xDD, due), None);
        let local = c.startup_local_for(gm, due);
        assert_eq!(local.is_some(), expected);
        if let Some(t) = local {
            assert!(t.abs_diff(start + S / 2) < 500_000);
        }
        assert!(c.master().is_none());
        assert!(c.master_to_local_for(gm, due).is_none());
        c.on_tick(start + 2 * S);
        assert!(c.startup_local_for(gm, due).is_none());
        assert!(c.master_to_local_for(gm, due).is_some());
    }
}
