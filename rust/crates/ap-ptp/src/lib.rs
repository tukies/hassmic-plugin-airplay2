//! A PTPv2 follower for AirPlay 2: pure logic, no I/O. Packets in (with the local CLOCK_MONOTONIC time the caller
//! read when it received them), datagrams to send out, and the mapping between local time and the master's.
//!
//! # What it follows (behaviour learned from nqptp and shairport-sync; no code taken)
//!
//! * AirPlay 2 senders run unicast PTP (IEEE 1588 v2 / 802.1AS flavour, domain 0, `majorSdoId` 1) with the devices
//!   in their timing peer list: Announce about once a second, Sync + Follow_Up eight times a second (two-step),
//!   Signaling now and then. A receiver may stay passive; nqptp only ever sends "awakening" Announces.
//! * The time to use is the **Follow_Up's `preciseOriginTimestamp` plus the correction fields** of the Sync and the
//!   Follow_Up (802.1AS 11.4.4.2.1: their sum is the grandmaster time at the Sync's egress). The Sync's own
//!   `originTimestamp` is unused in two-step mode. The TLVs after it, the 802.1AS Follow_Up information TLV
//!   (00-80-C2/1: rate ratio, `lastGmPhaseChange`) and Apple's own (00-0D-93), carry no better timestamp for us:
//!   they are parsed ([`msg`]) and ignored by the estimator.
//! * The local time of a sample is the receive time of the **Sync** (the event message), matched to its Follow_Up
//!   by `sequenceId` and source port identity (either may arrive first: they come on different sockets). Only if a
//!   peer's Syncs are not reaching us at all (no Sync for [`SYNC_MISSING_NS`]) is the Follow_Up's own receive time
//!   used (as nqptp does throughout).
//! * The master clock identity is the **grandmasterIdentity** the peer announces (what SETRATEANCHORTIME's
//!   `networkTimeTimelineID` names), not the identity of the device relaying it.
//! * Which device's packets give the time: `set_peers(&[sender, others...])`, the first address is the sender of
//!   the session (nqptp's `T <ip>`, which shairport-sync sends with the client's address). The grandmaster is the
//!   one the sender's Announce names. If a peer of the list *is* that grandmaster (its own identity is the GM and
//!   it sends us Syncs) it is followed directly; otherwise the sender's relayed time is used (a relay adds its own
//!   error: airplay-esp32 saw an iPhone two steps from a HomePod master run 5 ms off).
//! * Awakening (nqptp's behaviour, our own code): to the sender only, from port 320 to its 320, two Announces 150 ms
//!   apart naming us as grandmaster, the first one priority1 better than the sender's GM, the second one worse. Sent
//!   once at its first Announce after `set_peers`, once more if it then announces three times without a Follow_Up
//!   (a silent clock), and when its own grandmaster clock stops (identical timestamps for a minute) within two
//!   seconds of it starting. All sends are rate-limited to [`MAX_SENDS_PER_SEC`] (hassmic allows 20).
//! * Optional Delay_Req (off by default; nqptp never sends one): see [`PtpClock::set_delay_requests`].
//!
//! # Offset estimation
//! See [`estimator`]: one-way samples, best-of-each-second, upper envelope of a least-squares line over the last
//! four minutes, drift blended with a prior, step and pause handling. Each peer gets its own estimator per
//! grandmaster it relays, so a group's other peers are already converged when the master changes, and an anchor
//! given in the previous grandmaster's timeline can still be mapped ([`PtpClock::master_to_local_for`]).

pub mod estimator;
pub mod msg;

use estimator::{Estimator, KNOWN_SIGMA_PPB, NS_PER_S, PRIOR_SIGMA_PPB};
use msg::{Body, ClockQuality, Header, Timestamp};
use std::collections::VecDeque;
use std::net::Ipv4Addr;

/// The most datagrams we send in any second (hassmic's PTP_SEND allows 20).
pub const MAX_SENDS_PER_SEC: usize = 6;
/// Peers tracked at most (the least recently heard one outside the peer list goes first).
pub const MAX_PEERS: usize = 16;
/// A Follow_Up's own receive time stands in for its Sync's only when no Sync came from the peer for this long.
pub const SYNC_MISSING_NS: u64 = 2 * NS_PER_S;
/// A peer whose samples are older than this is not chosen as a new master.
pub const FRESH_SAMPLES_NS: u64 = 3 * NS_PER_S;
/// An Announce older than this does not make its sender a direct grandmaster.
pub const FRESH_ANNOUNCE_NS: u64 = 8 * NS_PER_S;
/// The master is reported for this long after its last sample, extrapolated.
pub const MASTER_HOLD_NS: u64 = 120 * NS_PER_S;
/// Interval between Delay_Reqs, when enabled.
pub const DELAY_REQ_INTERVAL_NS: u64 = 2 * NS_PER_S;
/// Our port number in the Announces we send (nqptp's value).
pub const AWAKEN_PORT_NUMBER: u16 = 0x8008;
/// Our port number in Delay_Reqs.
pub const DELAY_REQ_PORT_NUMBER: u16 = 1;

const AWAKEN_GAP_NS: u64 = 150_000_000;
const GM_STOPPED_NS: u64 = 60 * NS_PER_S;
const GM_STOPPED_SOON_NS: u64 = 2 * NS_PER_S;
const PENDING_MAX: usize = 32;
const PENDING_LATE_NS: u64 = 2 * NS_PER_S;
const RETIRED_MAX: usize = 4;
const RETIRED_KEEP_NS: u64 = 600 * NS_PER_S;
const PEER_FORGET_NS: u64 = 600 * NS_PER_S;
const RATE_MEMORY: usize = 8;
const LOG_MAX: usize = 32;
const PATH_SAMPLES: usize = 64;
const PATH_KEEP_NS: u64 = 600 * NS_PER_S;
const PATH_MAX_NS: i64 = 100_000_000;
const DELAY_REQ_TIMEOUT_NS: u64 = NS_PER_S;

/// One datagram to send through the PTP socket of `from_port` (hassmic's PTP_SEND).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outgoing {
    pub from_port: u16,
    pub to: Ipv4Addr,
    pub port: u16,
    pub data: Vec<u8>,
}

/// The clock followed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Master {
    /// grandmasterIdentity (= SETRATEANCHORTIME's networkTimeTimelineID)
    pub clock_id: u64,
    /// master − local, at `last_update_local_ns`
    pub offset_ns: i64,
    /// local time of the newest sample
    pub last_update_local_ns: u64,
}

/// What is known about one device heard (diagnostics).
#[derive(Debug, Clone, PartialEq)]
pub struct ClockInfo {
    pub ip: Ipv4Addr,
    /// its own clockIdentity
    pub clock_id: u64,
    /// the grandmaster it announces
    pub grandmaster: Option<u64>,
    pub steps_removed: Option<u16>,
    pub priority1: Option<u8>,
    pub priority2: Option<u8>,
    pub quality: Option<ClockQuality>,
    pub in_peer_list: bool,
    pub followed: bool,
    pub samples: u64,
    /// master − local now (`at`), if its estimator is ready
    pub offset_ns: Option<i64>,
    pub drift_ppb: Option<f64>,
    pub last_heard_local_ns: u64,
}

/// Counters (diagnostics).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Stats {
    pub packets: u64,
    pub malformed: u64,
    pub samples: u64,
    /// Sync/Follow_Up dropped: before the peer's first Announce, or a stopped grandmaster clock
    pub unusable: u64,
    pub sent: u64,
    /// sends dropped by the rate limit
    pub dropped_sends: u64,
    pub master_changes: u64,
    pub delay_responses: u64,
}

#[derive(Debug, Clone, Copy)]
struct AnnounceInfo {
    a: msg::Announce,
    rx: u64,
}

#[derive(Debug, Clone, Copy)]
struct PendingSync {
    seq: u16,
    clock: u64,
    port: u16,
    rx: u64,
    corr: i64,
}

#[derive(Debug, Clone, Copy)]
struct PendingFu {
    seq: u16,
    clock: u64,
    port: u16,
    /// preciseOriginTimestamp + Follow_Up correction
    t: i128,
}

#[derive(Debug, Clone)]
struct Peer {
    ip: Ipv4Addr,
    clock_id: u64,
    port: u16,
    domain: u8,
    sdo: u8,
    announce: Option<AnnounceInfo>,
    last_heard: u64,
    last_sync_rx: Option<u64>,
    pending_sync: Option<PendingSync>,
    pending_fu: Option<PendingFu>,
    est: Estimator,
    /// the grandmaster `est` measures
    est_gm: u64,
    last_sample: Option<u64>,
    prev_master_t: Option<i128>,
    stopped_since: Option<u64>,
    stopped_poked: bool,
    announces_without_fu: u8,
    follow_ups: u32,
    wakeup_sent: bool,
    silent_poked: bool,
}

impl Peer {
    fn new(ip: Ipv4Addr, now: u64) -> Self {
        Peer {
            ip,
            clock_id: 0,
            port: 0,
            domain: 0,
            sdo: 1,
            announce: None,
            last_heard: now,
            last_sync_rx: None,
            pending_sync: None,
            pending_fu: None,
            est: Estimator::new(0.0, PRIOR_SIGMA_PPB),
            est_gm: 0,
            last_sample: None,
            prev_master_t: None,
            stopped_since: None,
            stopped_poked: false,
            announces_without_fu: 0,
            follow_ups: 0,
            wakeup_sent: false,
            silent_poked: false,
        }
    }

    fn gm(&self) -> Option<u64> {
        self.announce.map(|a| a.a.gm_identity)
    }

    fn fresh(&self, now: u64) -> bool {
        self.est.ready() && self.last_sample.is_some_and(|t| now.saturating_sub(t) <= FRESH_SAMPLES_NS)
    }
}

#[derive(Debug, Clone)]
struct Retired {
    ip: Ipv4Addr,
    gm: u64,
    est: Estimator,
    at: u64,
}

#[derive(Debug, Clone, Copy)]
struct Outstanding {
    seq: u16,
    ip: Ipv4Addr,
    t3: u64,
}

/// The PTP follower. See the crate documentation.
#[derive(Debug, Clone)]
pub struct PtpClock {
    own: u64,
    peer_list: Vec<Ipv4Addr>,
    peers: Vec<Peer>,
    followed: Option<Ipv4Addr>,
    followed_gm: Option<u64>,
    master_since: Option<u64>,
    retired: Vec<Retired>,
    rates: VecDeque<(u64, f64)>,
    pending: VecDeque<(u64, Outgoing)>,
    sent_at: VecDeque<u64>,
    announce_seq: u16,
    delay_req: bool,
    dreq_seq: u16,
    next_dreq: u64,
    outstanding: Option<Outstanding>,
    path: VecDeque<(u64, i64)>,
    path_ip: Option<Ipv4Addr>,
    now: u64,
    log: VecDeque<String>,
    stats: Stats,
}

fn ns_i128(t: Timestamp) -> Option<i128> {
    t.to_ns().map(i128::from)
}

fn to_u64(v: i128) -> Option<u64> {
    u64::try_from(v).ok()
}

impl PtpClock {
    /// `own_clock_id`: our EUI-64 clockIdentity (e.g. from the MAC: aa:bb:cc:ff:fe:dd:ee:ff).
    pub fn new(own_clock_id: u64) -> Self {
        PtpClock {
            own: own_clock_id,
            peer_list: Vec::new(),
            peers: Vec::new(),
            followed: None,
            followed_gm: None,
            master_since: None,
            retired: Vec::new(),
            rates: VecDeque::new(),
            pending: VecDeque::new(),
            sent_at: VecDeque::new(),
            announce_seq: 0,
            delay_req: false,
            dreq_seq: 0,
            next_dreq: 0,
            outstanding: None,
            path: VecDeque::new(),
            path_ip: None,
            now: 0,
            log: VecDeque::new(),
            stats: Stats::default(),
        }
    }

    pub fn own_clock_id(&self) -> u64 {
        self.own
    }

    /// The timing peers: the **first is the session's sender** (whose Announce names the grandmaster and who gets
    /// the awakening Announces), the rest the group's other devices (SETPEERS / SETPEERSX, IPv4 only). Empty: stop
    /// following (nqptp's bare `T`). Estimators are kept across calls (a clock already heard stays converged); a
    /// changed list re-arms the awakening. Returns nothing to send at once (awakening waits for the sender's next
    /// Announce, as in nqptp).
    pub fn set_peers(&mut self, peers: &[Ipv4Addr]) -> Vec<Outgoing> {
        let mut list: Vec<Ipv4Addr> = Vec::new();
        for p in peers {
            if !p.is_unspecified() && !p.is_broadcast() && !list.contains(p) {
                list.push(*p);
            }
        }
        if list != self.peer_list {
            for p in self.peers.iter_mut() {
                if list.contains(&p.ip) {
                    p.wakeup_sent = false;
                    p.silent_poked = false;
                    p.announces_without_fu = 0;
                    p.follow_ups = 0;
                }
            }
            self.push_log(format!("ptp: timing peers {}", fmt_list(&list)));
            self.peer_list = list;
        }
        let now = self.now;
        self.select(now);
        Vec::new()
    }

    /// Whether to measure the path delay with Delay_Req (one every 2 s, to the followed peer's 319, from ours).
    /// Off by default. When on and answered, half the smallest round trip seen in the last ten minutes is added
    /// to the one-way offset (which otherwise reads early by the smallest master→us delay).
    pub fn set_delay_requests(&mut self, on: bool) {
        self.delay_req = on;
        if !on {
            self.outstanding = None;
        }
    }

    /// One datagram received on PTP port `port` (319 or 320) from `from`, read at local `rx_local_ns`.
    pub fn on_packet(&mut self, port: u16, from: Ipv4Addr, data: &[u8], rx_local_ns: u64) -> Vec<Outgoing> {
        let _ = port; // the message type says what it is; Apple's event and general messages are handled alike
        let rx = rx_local_ns;
        self.now = self.now.max(rx);
        self.stats.packets = self.stats.packets.saturating_add(1);
        let m = match msg::parse(data) {
            Ok(m) => m,
            Err(_) => {
                self.stats.malformed = self.stats.malformed.saturating_add(1);
                return self.drain(rx);
            }
        };
        let h = m.header;
        if h.clock_id == self.own || h.clock_id == 0 || from.is_unspecified() {
            return self.drain(rx);
        }
        let idx = self.peer_index(from, rx);
        let mut sampled = false;
        match m.body {
            Body::Announce(a) => self.on_announce(idx, &h, a, rx),
            Body::Sync { origin } => {
                if let Some(p) = self.peers.get_mut(idx) {
                    p.last_heard = rx;
                    p.last_sync_rx = Some(rx);
                }
                if h.two_step() {
                    let ps = PendingSync { seq: h.sequence, clock: h.clock_id, port: h.port, rx, corr: h.correction_ns() };
                    let fu = self.peers.get_mut(idx).and_then(|p| {
                        p.pending_sync = Some(ps);
                        match p.pending_fu {
                            Some(f) if f.seq == ps.seq && f.clock == ps.clock && f.port == ps.port => p.pending_fu.take(),
                            _ => None,
                        }
                    });
                    if let Some(f) = fu {
                        if let Some(p) = self.peers.get_mut(idx) {
                            p.pending_sync = None;
                        }
                        sampled = self.sample(idx, f.t + i128::from(ps.corr), rx);
                    }
                } else if let Some(t) = ns_i128(origin) {
                    sampled = self.sample(idx, t + i128::from(h.correction_ns()), rx);
                }
            }
            Body::FollowUp { precise_origin, .. } => {
                let Some(t) = ns_i128(precise_origin) else { return self.drain(rx) };
                let t = t + i128::from(h.correction_ns());
                let mut use_rx = None;
                if let Some(p) = self.peers.get_mut(idx) {
                    p.last_heard = rx;
                    p.announces_without_fu = 0;
                    p.follow_ups = p.follow_ups.saturating_add(1);
                    match p.pending_sync {
                        Some(s) if s.seq == h.sequence && s.clock == h.clock_id && s.port == h.port => {
                            p.pending_sync = None;
                            use_rx = Some((t + i128::from(s.corr), s.rx));
                        }
                        _ => {
                            let syncs_missing =
                                p.last_sync_rx.is_none_or(|s| rx.saturating_sub(s) > SYNC_MISSING_NS);
                            if syncs_missing {
                                use_rx = Some((t, rx));
                            } else {
                                p.pending_fu = Some(PendingFu { seq: h.sequence, clock: h.clock_id, port: h.port, t });
                            }
                        }
                    }
                }
                if let Some((t, x)) = use_rx {
                    sampled = self.sample(idx, t, x);
                }
            }
            Body::DelayResp { receive, requesting_clock, requesting_port } => {
                self.on_delay_resp(from, &h, receive, requesting_clock, requesting_port);
            }
            Body::Signaling { .. } | Body::DelayReq { .. } | Body::Other => {
                if let Some(p) = self.peers.get_mut(idx) {
                    p.last_heard = rx;
                }
            }
        }
        self.select(rx);
        if sampled && Some(from) == self.followed {
            if let Some(o) = self.maybe_delay_req(from, rx) {
                self.pending.push_back((rx, o));
            }
        }
        self.drain(rx)
    }

    /// Housekeeping: call about once a second, and at [`PtpClock::next_wakeup_ns`].
    pub fn on_tick(&mut self, now_local_ns: u64) -> Vec<Outgoing> {
        let now = now_local_ns;
        self.now = self.now.max(now);
        for p in self.peers.iter_mut() {
            p.est.flush(now);
        }
        let list = self.peer_list.clone();
        self.peers.retain(|p| list.contains(&p.ip) || now.saturating_sub(p.last_heard) <= PEER_FORGET_NS);
        self.retired.retain(|r| now.saturating_sub(r.at) <= RETIRED_KEEP_NS);
        if let Some(o) = self.outstanding {
            if now.saturating_sub(o.t3) > DELAY_REQ_TIMEOUT_NS {
                self.outstanding = None;
            }
        }
        self.select(now);
        self.drain(now)
    }

    /// When `on_tick` should run next for a queued send (the second awakening Announce), if any is waiting.
    pub fn next_wakeup_ns(&self) -> Option<u64> {
        let due = self.pending.iter().map(|(t, _)| *t).min()?;
        if self.sent_at.len() >= MAX_SENDS_PER_SEC {
            if let Some(first) = self.sent_at.front() {
                return Some(due.max(first.saturating_add(NS_PER_S)));
            }
        }
        Some(due)
    }

    /// The master followed, once its offset is known.
    pub fn master(&self) -> Option<Master> {
        let (gm, est, ip) = self.master_line()?;
        let last = est.last_x()?;
        let off = est.offset_at(last)? + self.path_for(ip);
        Some(Master { clock_id: gm, offset_ns: off.round() as i64, last_update_local_ns: last })
    }

    /// Local time the current master became the one followed.
    pub fn master_since_local_ns(&self) -> Option<u64> {
        self.master_line()?;
        self.master_since
    }

    /// Drift of the master against our clock, parts per billion (master runs fast: positive).
    pub fn drift_ppb(&self) -> Option<f64> {
        self.master_line()?.1.ppb()
    }

    /// Half the smallest measured round trip added to the offset (Delay_Req on and answered), ns.
    pub fn path_delay_ns(&self) -> Option<i64> {
        let ip = self.followed?;
        if self.path_ip != Some(ip) {
            return None;
        }
        self.path_min().map(|m| m / 2)
    }

    pub fn local_to_master(&self, local_ns: u64) -> Option<u64> {
        let (_, est, ip) = self.master_line()?;
        l2m(est, self.path_for(ip), local_ns)
    }

    pub fn master_to_local(&self, master_ns: u64) -> Option<u64> {
        let (_, est, ip) = self.master_line()?;
        m2l(est, self.path_for(ip), master_ns)
    }

    /// Like [`PtpClock::local_to_master`] in the timeline of grandmaster `clock_id`, which need not be the current
    /// master: any peer relaying it, or the estimate kept from before a master change (extrapolated).
    pub fn local_to_master_for(&self, clock_id: u64, local_ns: u64) -> Option<u64> {
        let (est, path) = self.line_for(clock_id)?;
        l2m(est, path, local_ns)
    }

    /// Like [`PtpClock::master_to_local`] for the timeline of grandmaster `clock_id` (an anchor given before a
    /// master change keeps mapping until the sender re-anchors).
    pub fn master_to_local_for(&self, clock_id: u64, master_ns: u64) -> Option<u64> {
        let (est, path) = self.line_for(clock_id)?;
        m2l(est, path, master_ns)
    }

    /// Experimental playout-only shortcut for a cold, direct sender. Never select
    /// a master, move an anchor or discard incoming packets using this estimate.
    pub fn startup_local_for(&self, clock_id: u64, master_ns: u64) -> Option<u64> {
        let [sender] = self.peer_list.as_slice() else { return None };
        if self.followed.is_some() || self.master_since.is_some() {
            return None;
        }
        let peer = self.peers.iter().find(|p| p.ip == *sender)?;
        if peer.clock_id != clock_id || peer.gm()? != clock_id || peer.est_gm != clock_id
            || peer.announce.as_ref()?.a.steps_removed != 0 || peer.stopped_since.is_some()
        {
            return None;
        }
        let offset = peer.est.startup_offset(self.now)?;
        u64::try_from(i128::from(master_ns) - i128::from(offset)).ok()
    }

    /// Every device heard, for logging.
    pub fn clocks(&self) -> Vec<ClockInfo> {
        let now = self.now;
        self.peers
            .iter()
            .map(|p| ClockInfo {
                ip: p.ip,
                clock_id: p.clock_id,
                grandmaster: p.gm(),
                steps_removed: p.announce.map(|a| a.a.steps_removed),
                priority1: p.announce.map(|a| a.a.priority1),
                priority2: p.announce.map(|a| a.a.priority2),
                quality: p.announce.map(|a| a.a.quality),
                in_peer_list: self.peer_list.contains(&p.ip),
                followed: self.followed == Some(p.ip),
                samples: p.est.samples(),
                offset_ns: p.est.offset_at(now).map(|v| v.round() as i64),
                drift_ppb: p.est.ppb(),
                last_heard_local_ns: p.last_heard,
            })
            .collect()
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// Lines worth logging (state changes only: master changes, steps, awakenings), oldest first.
    pub fn take_log(&mut self) -> Vec<String> {
        self.log.drain(..).collect()
    }

    // ---- internals ----

    fn push_log(&mut self, s: String) {
        if self.log.len() >= LOG_MAX {
            self.log.pop_front();
        }
        self.log.push_back(s);
    }

    fn peer_index(&mut self, ip: Ipv4Addr, now: u64) -> usize {
        if let Some(i) = self.peers.iter().position(|p| p.ip == ip) {
            return i;
        }
        if self.peers.len() >= MAX_PEERS {
            // evict the least recently heard, preferring one outside the peer list and not followed
            let victim = self
                .peers
                .iter()
                .enumerate()
                .min_by_key(|(_, p)| {
                    let keep = self.peer_list.contains(&p.ip) || self.followed == Some(p.ip);
                    (keep, p.last_heard)
                })
                .map(|(i, _)| i);
            if let Some(v) = victim {
                self.peers.swap_remove(v);
            }
        }
        self.peers.push(Peer::new(ip, now));
        self.peers.len() - 1
    }

    fn is_sender(&self, ip: Ipv4Addr) -> bool {
        self.peer_list.first() == Some(&ip)
    }

    fn remembered_rate(&self, gm: u64) -> Option<f64> {
        self.rates.iter().find(|(g, _)| *g == gm).map(|(_, r)| *r)
    }

    fn remember_rate(&mut self, gm: u64, est: &Estimator) {
        if est.span_ns() < 60 * NS_PER_S {
            return;
        }
        let Some(ppb) = est.ppb() else { return };
        self.rates.retain(|(g, _)| *g != gm);
        if self.rates.len() >= RATE_MEMORY {
            self.rates.pop_front();
        }
        self.rates.push_back((gm, ppb));
    }

    fn on_announce(&mut self, idx: usize, h: &Header, a: msg::Announce, rx: u64) {
        if a.gm_identity == 0 {
            return;
        }
        let Some(p) = self.peers.get_mut(idx) else { return };
        p.last_heard = rx;
        p.clock_id = h.clock_id;
        p.port = h.port;
        p.domain = h.domain;
        p.sdo = h.sdo_major;
        let old_gm = p.gm();
        p.announce = Some(AnnounceInfo { a, rx });
        if p.announces_without_fu < 5 {
            p.announces_without_fu += 1;
        }
        let ip = p.ip;
        if old_gm != Some(a.gm_identity) && p.est_gm != a.gm_identity {
            // this peer now relays another grandmaster: its timeline changed
            let old = std::mem::replace(&mut p.est, Estimator::new(0.0, PRIOR_SIGMA_PPB));
            let old_est_gm = p.est_gm;
            p.est_gm = a.gm_identity;
            p.last_sample = None;
            p.prev_master_t = None;
            p.stopped_since = None;
            p.pending_fu = None;
            if old.ready() && old_est_gm != 0 && self.peer_list.contains(&ip) {
                self.remember_rate(old_est_gm, &old);
                if self.retired.len() >= RETIRED_MAX {
                    self.retired.remove(0);
                }
                self.retired.push(Retired { ip, gm: old_est_gm, est: old, at: rx });
            }
            let prior = self.remembered_rate(a.gm_identity);
            if let Some(p) = self.peers.get_mut(idx) {
                p.est = match prior {
                    Some(r) => Estimator::new(r, KNOWN_SIGMA_PPB),
                    None => Estimator::new(0.0, PRIOR_SIGMA_PPB),
                };
            }
            self.push_log(format!("ptp: {ip} announces grandmaster {:016x} ({} steps)", a.gm_identity, a.steps_removed));
        }
        if !self.is_sender(ip) {
            return;
        }
        let Some(p) = self.peers.get_mut(idx) else { return };
        let poke = if !p.wakeup_sent {
            p.wakeup_sent = true;
            true
        } else if p.announces_without_fu >= 3 && p.follow_ups == 0 && !p.silent_poked {
            p.silent_poked = true;
            true
        } else {
            false
        };
        if poke {
            self.awaken(idx, rx, "first announce or silent");
        }
    }

    /// Queue the two awakening Announces to peer `idx`.
    fn awaken(&mut self, idx: usize, now: u64, why: &str) {
        let Some(p) = self.peers.get(idx) else { return };
        let Some(ai) = p.announce else { return };
        let (p1, p2) = (ai.a.priority1, ai.a.priority2);
        let (first_p1, first_p2) = if p1 > 2 { (p1 - 1, p2) } else { (248, 248) };
        let second_p1 = if p1 < 254 { p1 + 1 } else { 250 };
        let (ip, sdo, domain) = (p.ip, p.sdo, p.domain);
        let mut spec = msg::AnnounceSpec {
            sdo_major: sdo,
            domain,
            clock_id: self.own,
            port: AWAKEN_PORT_NUMBER,
            sequence: self.announce_seq,
            grandmaster: self.own,
            priority1: first_p1,
            priority2: first_p2,
            quality: ClockQuality { class: 248, accuracy: 0xFE, variance: 0x436A },
            steps_removed: 0,
            time_source: 0xA0,
            log_interval: -2,
            flags: msg::FLAG_UNICAST | msg::FLAG_PTP_TIMESCALE,
        };
        let a1 = msg::build_announce(&spec);
        spec.priority1 = second_p1;
        spec.priority2 = p2;
        spec.sequence = self.announce_seq.wrapping_add(1);
        let a2 = msg::build_announce(&spec);
        self.announce_seq = self.announce_seq.wrapping_add(2);
        let mk = |data| Outgoing { from_port: msg::PTP_GENERAL_PORT, to: ip, port: msg::PTP_GENERAL_PORT, data };
        self.queue(now, mk(a1));
        self.queue(now.saturating_add(AWAKEN_GAP_NS), mk(a2));
        self.push_log(format!("ptp: awakening {ip} ({why})"));
    }

    fn queue(&mut self, due: u64, o: Outgoing) {
        if self.pending.len() >= PENDING_MAX {
            self.pending.pop_front();
            self.stats.dropped_sends = self.stats.dropped_sends.saturating_add(1);
        }
        self.pending.push_back((due, o));
    }

    /// Sends that are due, within the rate limit.
    fn drain(&mut self, now: u64) -> Vec<Outgoing> {
        while let Some(f) = self.sent_at.front() {
            if now.saturating_sub(*f) >= NS_PER_S || *f > now {
                self.sent_at.pop_front();
            } else {
                break;
            }
        }
        let mut out = Vec::new();
        let mut keep = VecDeque::new();
        while let Some((due, o)) = self.pending.pop_front() {
            if now.saturating_sub(due) > PENDING_LATE_NS {
                self.stats.dropped_sends = self.stats.dropped_sends.saturating_add(1);
            } else if due > now {
                keep.push_back((due, o));
            } else if self.sent_at.len() < MAX_SENDS_PER_SEC {
                self.sent_at.push_back(now);
                self.stats.sent = self.stats.sent.saturating_add(1);
                out.push(o);
            } else {
                keep.push_back((due, o));
            }
        }
        self.pending = keep;
        out
    }

    /// Feed one (master time, local time) pair from peer `idx`. True if it was used.
    fn sample(&mut self, idx: usize, t: i128, x: u64) -> bool {
        let sender = self.peer_list.first().copied();
        let Some(p) = self.peers.get_mut(idx) else { return false };
        let Some(gm) = p.gm() else {
            self.stats.unusable = self.stats.unusable.saturating_add(1);
            return false;
        };
        if p.prev_master_t == Some(t) {
            // the grandmaster's clock has stopped: its time says nothing about ours
            let since = *p.stopped_since.get_or_insert(x);
            let started = p.est.first_x().unwrap_or(since);
            let poke = Some(p.ip) == sender
                && p.clock_id == gm
                && !p.stopped_poked
                && x.saturating_sub(since) >= GM_STOPPED_NS
                && since.saturating_sub(started) <= GM_STOPPED_SOON_NS;
            if poke {
                p.stopped_poked = true;
            }
            self.stats.unusable = self.stats.unusable.saturating_add(1);
            if poke {
                self.awaken(idx, x, "grandmaster clock stopped");
            }
            return false;
        }
        p.prev_master_t = Some(t);
        p.stopped_since = None;
        p.stopped_poked = false;
        let Ok(y) = i64::try_from(t - i128::from(x)) else {
            self.stats.unusable = self.stats.unusable.saturating_add(1);
            return false;
        };
        let steps = p.est.steps();
        p.est.add(x, y);
        p.last_sample = Some(p.last_sample.map_or(x, |l| l.max(x)));
        let stepped = p.est.steps() != steps;
        let ip = p.ip;
        self.stats.samples = self.stats.samples.saturating_add(1);
        if stepped {
            self.push_log(format!("ptp: clock {gm:016x} via {ip} stepped; fit restarted"));
        }
        true
    }

    /// Choose the device whose time we use.
    fn select(&mut self, now: u64) {
        let choice = self.choose(now);
        let peer_changed = choice != self.followed;
        self.followed = choice;
        let gm = self.master_line().map(|l| l.0);
        if gm != self.followed_gm || peer_changed {
            if gm != self.followed_gm {
                self.followed_gm = gm;
                if gm.is_some() {
                    self.master_since = Some(now);
                    self.stats.master_changes = self.stats.master_changes.saturating_add(1);
                }
            }
            let line = match (choice, gm) {
                (Some(ip), Some(gm)) => {
                    let how = if self.peers.iter().any(|p| p.ip == ip && p.clock_id == gm) { "directly" } else { "relayed" };
                    format!("ptp: master {gm:016x} via {ip} ({how})")
                }
                _ => "ptp: no master".to_string(),
            };
            self.push_log(line);
        }
    }

    /// The line a peer gives: its own estimator, or, while that one restarts for a new grandmaster, the one it
    /// had for the previous grandmaster (extrapolated, up to [`MASTER_HOLD_NS`] after its last sample).
    fn source_line<'a>(&'a self, p: &'a Peer, now: u64) -> Option<(u64, &'a Estimator)> {
        if p.est.ready() {
            let last = p.last_sample?;
            return (now.saturating_sub(last) <= MASTER_HOLD_NS).then_some((p.est_gm, &p.est));
        }
        let r = self.retired.iter().rev().find(|r| r.ip == p.ip)?;
        let last = r.est.last_x()?;
        (now.saturating_sub(last) <= MASTER_HOLD_NS).then_some((r.gm, &r.est))
    }

    fn choose(&self, now: u64) -> Option<Ipv4Addr> {
        let sender_ip = *self.peer_list.first()?;
        let current = self.followed.and_then(|ip| self.peers.iter().find(|p| p.ip == ip));
        let current_usable =
            current.filter(|p| self.peer_list.contains(&p.ip) && self.source_line(p, now).is_some());
        let Some(gm) = self.peers.iter().find(|p| p.ip == sender_ip).and_then(|p| p.gm()) else {
            return current_usable.map(|p| p.ip);
        };
        let usable_for_gm = |p: &&Peer| self.peer_list.contains(&p.ip) && p.est_gm == gm && p.fresh(now);
        // the grandmaster itself, if it sends to us
        let direct = |p: &&Peer| {
            p.clock_id == gm && p.announce.is_some_and(|a| now.saturating_sub(a.rx) <= FRESH_ANNOUNCE_NS)
        };
        if let Some(c) = current.filter(usable_for_gm).filter(direct) {
            return Some(c.ip);
        }
        if let Some(d) = self.peers.iter().filter(usable_for_gm).filter(direct).max_by_key(|p| p.est.points()) {
            return Some(d.ip);
        }
        if let Some(s) = self.peers.iter().find(|p| p.ip == sender_ip).filter(usable_for_gm) {
            return Some(s.ip);
        }
        if let Some(c) = current.filter(usable_for_gm) {
            return Some(c.ip);
        }
        // nothing measures the new grandmaster yet: keep what we have
        current_usable.map(|p| p.ip)
    }

    fn master_line(&self) -> Option<(u64, &Estimator, Ipv4Addr)> {
        let ip = self.followed?;
        let p = self.peers.iter().find(|p| p.ip == ip)?;
        let (gm, est) = self.source_line(p, self.now)?;
        Some((gm, est, ip))
    }

    fn line_for(&self, gm: u64) -> Option<(&Estimator, f64)> {
        if let Some((g, est, ip)) = self.master_line() {
            if g == gm {
                return Some((est, self.path_for(ip)));
            }
        }
        // A named peer may remain in the table for the whole session. Give its
        // last observation the same lifetime as a retired timeline, even then.
        let usable = |p: &&Peer| p.est_gm == gm && p.est.ready()
            && p.last_sample.is_some_and(|t| self.now.saturating_sub(t) <= RETIRED_KEEP_NS);
        if let Some(p) = self.peers.iter().filter(usable).max_by_key(|p| p.est.points()) {
            return Some((&p.est, 0.0));
        }
        self.retired.iter().rev().find(|r| r.gm == gm && r.est.ready()).map(|r| (&r.est, 0.0))
    }

    fn path_min(&self) -> Option<i64> {
        let newest = self.path.back()?.0;
        self.path
            .iter()
            .filter(|(t, _)| newest.saturating_sub(*t) <= PATH_KEEP_NS)
            .map(|(_, u)| *u)
            .min()
            .map(|m| m.clamp(0, PATH_MAX_NS))
    }

    fn path_for(&self, ip: Ipv4Addr) -> f64 {
        if self.path_ip == Some(ip) {
            self.path_min().map_or(0.0, |m| (m / 2) as f64)
        } else {
            0.0
        }
    }

    fn maybe_delay_req(&mut self, ip: Ipv4Addr, now: u64) -> Option<Outgoing> {
        if !self.delay_req || self.outstanding.is_some() || now < self.next_dreq {
            return None;
        }
        let p = self.peers.iter().find(|p| p.ip == ip)?;
        let (sdo, domain) = (p.sdo, p.domain);
        self.dreq_seq = self.dreq_seq.wrapping_add(1);
        let data = msg::build_delay_req(sdo, domain, self.own, DELAY_REQ_PORT_NUMBER, self.dreq_seq);
        self.outstanding = Some(Outstanding { seq: self.dreq_seq, ip, t3: now });
        self.next_dreq = now.saturating_add(DELAY_REQ_INTERVAL_NS);
        Some(Outgoing { from_port: msg::PTP_EVENT_PORT, to: ip, port: msg::PTP_EVENT_PORT, data })
    }

    fn on_delay_resp(&mut self, from: Ipv4Addr, h: &Header, receive: Timestamp, req_clock: u64, req_port: u16) {
        let Some(o) = self.outstanding else { return };
        if o.ip != from || o.seq != h.sequence || req_clock != self.own || req_port != DELAY_REQ_PORT_NUMBER {
            return;
        }
        self.outstanding = None;
        let Some(t4) = ns_i128(receive) else { return };
        let t4 = t4 + i128::from(h.correction_ns());
        let Some(p) = self.peers.iter().find(|p| p.ip == from) else { return };
        let Some(off) = p.est.offset_at(o.t3) else { return };
        // u = (t4 − t3) − (θ − d_min_down) ≈ d_up + d_min_down
        let u = (t4 - i128::from(o.t3)) as f64 - off;
        if !(-1_000_000.0..=PATH_MAX_NS as f64).contains(&u) {
            return;
        }
        if self.path_ip != Some(from) {
            self.path.clear();
            self.path_ip = Some(from);
        }
        if self.path.len() >= PATH_SAMPLES {
            self.path.pop_front();
        }
        self.path.push_back((o.t3, u.round() as i64));
        self.stats.delay_responses = self.stats.delay_responses.saturating_add(1);
    }
}

fn l2m(est: &Estimator, path: f64, local: u64) -> Option<u64> {
    let off = est.offset_at(local)? + path;
    to_u64(i128::from(local) + off.round() as i128)
}

fn m2l(est: &Estimator, path: f64, master: u64) -> Option<u64> {
    // solve x + off(x) = master by fixed-point rounds: off changes by the drift (ppm) per unit of x, so each round
    // shrinks the error by ~1e-4 (from up to the whole offset on the first)
    let mut x = i128::from(master);
    for _ in 0..8 {
        let xu = to_u64(x).unwrap_or(if x < 0 { 0 } else { u64::MAX });
        let off = est.offset_at(xu)? + path;
        let next = i128::from(master) - off.round() as i128;
        if next == x {
            break;
        }
        x = next;
    }
    to_u64(x)
}

fn fmt_list(l: &[Ipv4Addr]) -> String {
    if l.is_empty() {
        return "none".to_string();
    }
    l.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests;
