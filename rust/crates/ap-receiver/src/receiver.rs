//! The engine's event interface (docs/DESIGN.md "The engine's event interface"): [`Receiver`] owns everything the
//! AirPlay 2 receiver keeps, and the host (hassmic's client on an Echo, `ap_standalone` elsewhere) calls its event
//! methods from one thread. Every request to the outside goes through [`Host`].
//!
//! What it does follows shairport-sync in AirPlay 2 mode (rtsp.c, rtp.c, ap2_*.c; see the module docs of
//! the `session` module and [`crate::stream`]):
//!
//! - `start`: the identity (storage key `identity`), the TCP ports (RTSP, event, buffered data, remote control), the two
//!   realtime UDP ports, PTP's 319 and 320, and the `_airplay._tcp` / `_raop._tcp` announcements on the RTSP port;
//! - one principal session at a time (rtsp.c:357-430 `get_play_lock`): a valid audio SETUP from another
//!   connection ends the one playing;
//! - the audio of the principal session goes to the host's music stream at the time the sender's PTP clock says.

use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;

use ap_audio::Anchor;
use ap_hap::{Identity, SecureChannel};
use ap_host::{Host, HostError, MusicCmd, MusicState};
use ap_proto::info::{self, DeviceInfo};
use ap_proto::plist_util::to_bplist;
use ap_ptp::{Outgoing, PtpClock};

use crate::io::{owned, read_available, write_pending};
use crate::logbudget::{Limited, LogBudget};
use crate::nowplaying::NowPlaying;
use crate::session::Conn;
use crate::stream::{Pump, Stream};
use crate::volume;

/// The storage key of the receiver's identity ([`Identity::to_bytes`]).
pub const IDENTITY_KEY: &str = "identity";
/// The storage key of the [`Host::fingerprint`] of the device the identity was made on (or first started on): an
/// identity stored beside another device's fingerprint came with a copy of the storage, and is made anew, so two
/// devices never announce one `deviceid` and `pi`.
pub const IDENTITY_HOST_KEY: &str = "identity.host";
/// net.announce's entries (the manifest's): `_airplay._tcp` and `_raop._tcp`, both on the RTSP port.
pub const ANNOUNCE_AIRPLAY: u8 = 0;
pub const ANNOUNCE_RAOP: u8 = 1;
/// MediaRemote commands (airplay-esp32 docs/rtsp-spec.md "Event channel").
pub const REMOTE_PLAY: u8 = 0;
pub const REMOTE_PAUSE: u8 = 1;
pub const REMOTE_STOP: u8 = 3;
pub const REMOTE_NEXT: u8 = 4;
pub const REMOTE_PREVIOUS: u8 = 5;
/// PTP's event and general ports.
pub const PTP_EVENT_PORT: u16 = 319;
pub const PTP_GENERAL_PORT: u16 = 320;

/// RTSP connections kept at most (hassmic allows 20 connections at once over all entries).
const MAX_CONNS: usize = 12;
const MAX_EVENT_CONNS: usize = 8;
pub(crate) const MAX_AWAITING_EVENTS: usize = 8;
/// A sender connects to the event port about 30 ms after the SETUP reply (airplay-esp32 docs/rtsp-spec.md "Event
/// channel"); one that has not after this long is not waited for. PTP sessions share one event port (hassmic's
/// net.listen entries are few), remote-control-only ones another (`Config::rc_entry`); a connection to one is matched
/// to the oldest session of its address waiting on that port.
pub(crate) const EVENT_WAIT_US: u64 = 3_000_000;
const HOUSEKEEPING_US: u64 = 1_000_000;
/// Brief link interruptions can recover without making the sender pair again.
const NET_GRACE_US: u64 = 5_000_000;
/// Conservative fallback for a sender lost without TCP close, independent of link state.
const INACTIVE_STREAM_US: u64 = 120_000_000;
/// Retry only missing sockets, with a ceiling for persistent port conflicts.
const PORT_RETRY_MAX_US: u64 = 30_000_000;
/// hassmic's ANNOUNCE: five at once, then one every 10 s (PROTOCOL.md:1348).
const ANNOUNCE_BURST: u32 = 5;
const ANNOUNCE_REFILL_US: u64 = 10_000_000;
/// hassmic's VOLUME_SET (plugin.c `PM_VOLUME_SET`, `vol_flush`): a bucket of twenty a minute (full at the start,
/// one back every 3 s) beside five a second, and the Echo's volume set from the latest value at most every 500 ms.
/// So a value sent sooner than 500 ms after the one before only spends the minute: we send at most that often (which
/// also keeps far under five a second), keep our own copy of the minute's bucket a little under hassmic's, and spend
/// its last tokens only on a value that settled (the slider let go), so the last value of a drag always goes out at
/// once instead of 3 s later.
const VOLUME_SPACING_US: u64 = 500_000;
const VOLUME_MINUTE_CAP: f64 = 19.0;
const VOLUME_REFILL_US: f64 = 3_200_000.0;
/// tokens a value still moving may not spend: they are the settled value's
const VOLUME_RESERVE: f64 = 3.0;
/// below this many tokens a value still moving goes out only every second (the minute lasts longer)
const VOLUME_LOW: f64 = 10.0;
const VOLUME_LOW_SPACING_US: u64 = 1_000_000;
/// no new value from the sender this long: the drag ended and this one is the last
const VOLUME_SETTLE_US: u64 = 300_000;
/// The Echo's own volume told to the sender at most this often (the last one waits).
const VOLUME_TELL_SPACING_US: u64 = 250_000;
/// A sender's volume that repeats what we told it this recently is its echo, not a new word.
const VOLUME_TOLD_ECHO_US: u64 = 2_000_000;
/// Opening the music stream again after it failed or broke (hassmic: ten opens a minute).
const MUSIC_RETRY_US: u64 = 3_000_000;
/// A connection whose reply did not fit its socket is tried again this soon.
const OUT_RETRY_US: u64 = 20_000;
const UDP_DATAGRAMS_PER_EVENT: usize = 64;
/// One reusable buffer for a complete UDP datagram, including a resend's four-byte wrapper.
const UDP_PACKET_BYTES: usize = 65_535;
const EVENT_RAW_MAX: usize = 128 * 1024;
/// An event connection's bytes waiting to go out, at most (a sender that does not read loses it).
const EVENT_OUT_MAX: usize = 64 * 1024;
/// Remote-control sessions' data connections kept at most.
const MAX_RC_DATA_CONNS: usize = 4;
/// After a stream's TEARDOWN while it plays, the output stays open this long (writing silence), for a next stream
/// of the same format to go on in it (no MUSIC_CLOSE / MUSIC_OPEN: hassmic allows ten opens a minute).
const MUSIC_LINGER_US: u64 = 5_000_000;
/// Opening the output again after hassmic said BUSY: our own stream before is still ending (MUSIC_CLOSE lets what
/// was written play out; plugin.c `mstream_thread`).
const MUSIC_BUSY_RETRY_US: u64 = 150_000;
/// hassmic's MUSIC_OPEN: ten in any minute (plugin.c `MOPEN_MINUTE`, successful opens only), then LIMIT.
const MUSIC_OPENS_PER_MINUTE: usize = 10;
const MUSIC_OPEN_WINDOW_US: u64 = 60_000_000;
/// After the sender pauses (rate 0, an immediate flush: a pause, a seek, a skip) the output goes on writing silence
/// this long before it says PAUSED. Play back within it (a seek or a skip plays again in well under a second) goes on
/// in the same output: no MUSIC_CLOSE / MUSIC_OPEN, nothing of it dropped by hassmic, the frames counted on both
/// sides still the same. Saying PAUSED at once made every seek, skip and pause cost one of hassmic's ten opens a
/// minute, and the eleventh left the speaker silent until the minute was over.
pub(crate) const SENDER_PAUSE_GRACE_US: u64 = 3_000_000;
/// Past the grace the output still goes on (silence, PLAYING) while fewer than this many opens would be left this
/// minute: playing again then needs none (hassmic's own pauses and a change of format keep the rest).
const MUSIC_OPENS_KEPT_FREE: usize = 2;
/// A realtime stream the sender paused whose audio still comes this long after the pause plays again:
/// shairport-sync never stops a realtime stream on rate 0 (only its anchor is reset until the next sync packet),
/// and more than the realtime latency (~2 s) after the pause no packet is one sent before it.
const RT_GOES_ON_US: u64 = 2_500_000;
/// Nothing heard this long after the sender started to play: one log line says why (issue #2).
const NO_SOUND_AFTER_US: u64 = 8_000_000;
/// The output ended before hassmic ever reported where it was (it could not open the speaker): opened again, at
/// most this many times in a row, before it is taken for another source's (paused, the sender asked to pause).
const MUSIC_START_RETRIES: u32 = 2;
/// Every RTSP connection's buffers together, at most (hassmic holds the plugin to its manifest's memory_mb as
/// RLIMIT_AS, and a failed allocation aborts): past it, the connection holding the most goes (never the principal).
pub(crate) const CONN_BUDGET: usize = 6 * 1024 * 1024;
/// Grandmasters remembered as followed once (an anchor on one of them is never mapped through another).
const FOLLOWED_CLOCKS_MAX: usize = 8;
/// Music written per `music_writable`, at most (ms), and in pieces of (ms): hassmic wants pieces of 5 ms or more.
const MUSIC_PER_EVENT_MS: u32 = 300;
const MUSIC_PIECE_MS: u32 = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VolumeMode {
    /// the sender's volume sets the device's (hassmic's VOLUME_SET)
    Device,
    /// the samples are scaled (shairport-sync's software mixer curve)
    Software,
    /// the sender's volume is ignored
    Ignore,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// the name in the AirPlay picker
    pub name: String,
    pub volume_mode: VolumeMode,
    /// added to every frame's time (positive: later), -500..500 ms
    pub latency_offset_ms: i32,
    /// net.listen entries: RTSP, the event connection, the buffered audio data connection
    pub rtsp_entry: u8,
    pub event_entry: u8,
    pub data_entry: u8,
    /// net.listen entry of remote-control-only sessions (a sender's second connection beside its PTP one): their
    /// event connection, and the data connection a type-130 stream SETUP with a `seed` is given (`dataPort`), as
    /// shairport-sync gives every session ports of its own. None: they share `event_entry` and get no `dataPort`.
    pub rc_entry: Option<u8>,
    /// net.udp entries: realtime audio data and its control port
    pub rt_data_udp: u8,
    pub rt_control_udp: u8,
}

pub(crate) struct Udp {
    pub sock: UdpSocket,
    pub fd: RawFd,
    pub port: u16,
    pub handle: u32,
}

pub(crate) struct PtpSock {
    pub port: u16,
    pub sock: UdpSocket,
    pub fd: RawFd,
}

/// The event connection a sender opens after the first SETUP (ap2_event_receiver.c): the receiver sends
/// `POST /command` updateInfo on it and otherwise keeps it open.
pub(crate) struct EventConn {
    pub owner: u64,
    pub sock: TcpStream,
    pub fd: RawFd,
    pub cipher: Option<SecureChannel>,
    pub raw: Vec<u8>,
    pub out: Vec<u8>,
}

/// A remote-control session's data connection (the type-130 stream's `dataPort`): held open and never read, as
/// shairport-sync holds its (rtsp.c:3006-3063 binds and listens on it; nothing there reads from it).
pub(crate) struct RcData {
    pub owner: u64,
    /// (only held: dropped, it closes)
    pub _sock: TcpStream,
}

/// The host's music stream.
pub(crate) struct Music {
    pub sock: UnixStream,
    pub fd: RawFd,
    pub rate: u32,
    pub channels: u8,
    /// bytes made and not yet taken by the socket
    pub pending: Vec<u8>,
    /// frames made into this stream since it opened (MUSIC_POS counts the same frames)
    pub frames: u64,
    /// frames made before the current player's first one
    pub base: u64,
    /// what the host was told last
    pub state: MusicState,
    pub title: String,
    pub artist: String,
    /// a MUSIC_POS came for this stream (hassmic's thread runs: it opened the speaker)
    pub pos_seen: bool,
    /// the frames of the last MUSIC_POS
    pub last_pos_frames: u64,
    scratch: Vec<i16>,
}

struct Announcer {
    tokens: u32,
    refill_at_us: u64,
    want: [Option<(String, Vec<String>)>; 2],
    sent: [Option<(String, Vec<String>)>; 2],
}

impl Announcer {
    fn new() -> Self {
        Announcer { tokens: ANNOUNCE_BURST, refill_at_us: 0, want: [None, None], sent: [None, None] }
    }

    fn refill(&mut self, now: u64) {
        if self.tokens >= ANNOUNCE_BURST {
            self.refill_at_us = now.saturating_add(ANNOUNCE_REFILL_US);
            return;
        }
        while self.tokens < ANNOUNCE_BURST && now >= self.refill_at_us {
            self.tokens += 1;
            self.refill_at_us = self.refill_at_us.saturating_add(ANNOUNCE_REFILL_US);
        }
    }

    fn pending(&self) -> bool {
        self.want.iter().zip(self.sent.iter()).any(|(w, s)| w.is_some() && w != s)
    }

    fn due_us(&self) -> Option<u64> {
        if !self.pending() {
            return None;
        }
        Some(if self.tokens > 0 { 0 } else { self.refill_at_us })
    }

    fn run(&mut self, h: &mut dyn Host, now: u64) {
        for e in 0..2u8 {
            let i = usize::from(e);
            let Some(want) = self.want.get(i).cloned().flatten() else { continue };
            if self.sent.get(i).cloned().flatten().as_ref() == Some(&want) {
                continue;
            }
            self.refill(now);
            if self.tokens == 0 {
                return;
            }
            self.tokens -= 1;
            match h.announce(e, &want.0, &want.1) {
                Ok(()) => {
                    if let Some(s) = self.sent.get_mut(i) {
                        *s = Some(want);
                    }
                }
                Err(HostError::Busy | HostError::Failed | HostError::Io(_)) => {
                    self.tokens = 0;
                    self.refill_at_us = now.saturating_add(ANNOUNCE_REFILL_US);
                    return;
                }
                Err(err) => {
                    h.log(&format!("airplay: announce {} refused: {err:?}", if e == 0 { "_airplay._tcp" } else { "_raop._tcp" }));
                    // not tried again until it changes
                    if let Some(s) = self.sent.get_mut(i) {
                        *s = Some(want);
                    }
                }
            }
        }
    }
}

/// What we set the device's volume to lately: hassmic's VOLUME says so again (also values of a burst it passed
/// over), which is not the volume set elsewhere.
const VOLUME_ECHO_US: u64 = 5_000_000;

struct DeviceVolume {
    want: Option<u8>,
    sent: Option<u8>,
    /// our copy of hassmic's minute bucket, as of `at_us` (None: full, never used)
    tokens: f64,
    at_us: Option<u64>,
    last_us: Option<u64>,
    /// when the sender last sent a volume (a drag still moving is never settled, even while its percent stays)
    changed_us: u64,
    /// (percent, when) of our VOLUME_SETs lately
    recent: VecDeque<(u8, u64)>,
    /// the device's volume, set elsewhere, to tell the sender (a MediaRemote volume command), and when we last told
    tell: Option<u8>,
    told_us: Option<u64>,
    /// (percent, when) of what we told the sender lately
    told: VecDeque<(u8, u64)>,
}

impl DeviceVolume {
    fn new() -> Self {
        DeviceVolume {
            want: None,
            sent: None,
            tokens: VOLUME_MINUTE_CAP,
            at_us: None,
            last_us: None,
            changed_us: 0,
            recent: VecDeque::new(),
            tell: None,
            told_us: None,
            told: VecDeque::new(),
        }
    }

    /// Drop work that belongs to the old mode or session. Keep rate limits and the
    /// acknowledgements for changes we actually sent to the Echo.
    fn cancel_pending(&mut self) {
        self.want = None;
        self.tell = None;
        self.told.clear();
        self.told_us = None;
    }

    /// The sender's volume, as a device volume, to be set.
    fn set_want(&mut self, p: u8, now: u64) {
        self.want = Some(p);
        self.changed_us = now;
    }

    /// Whether hassmic's VOLUME P is what we set lately; if so, it and what we set before it are spent (hassmic
    /// applies our values in order and only ever moves on to a newer one, so none of those can come back).
    fn take_echo(&mut self, p: u8, now: u64) -> bool {
        self.recent.retain(|&(_, at)| now.saturating_sub(at) <= VOLUME_ECHO_US);
        match self.recent.iter().rposition(|&(v, _)| v == p) {
            Some(i) => {
                self.recent.drain(..=i);
                true
            }
            None => false,
        }
    }

    /// Whether the sender's volume P only repeats what we told it lately; if so, it and what was told before it
    /// are spent.
    fn take_told(&mut self, p: u8, now: u64) -> bool {
        self.told.retain(|&(_, at)| now.saturating_sub(at) <= VOLUME_TOLD_ECHO_US);
        match self.told.iter().rposition(|&(v, _)| v == p) {
            Some(i) => {
                self.told.drain(..=i);
                true
            }
            None => false,
        }
    }

    fn refill(&mut self, now: u64) {
        if let Some(at) = self.at_us {
            let gained = now.saturating_sub(at) as f64 / VOLUME_REFILL_US;
            self.tokens = (self.tokens + gained).min(VOLUME_MINUTE_CAP);
        }
        self.at_us = Some(now);
    }

    /// When the bucket holds `k` tokens (at once if it does).
    fn when_tokens(&self, k: f64) -> u64 {
        if self.tokens >= k {
            return 0;
        }
        let at = self.at_us.unwrap_or(0);
        at.saturating_add(((k - self.tokens) * VOLUME_REFILL_US).ceil() as u64)
    }

    fn due_us(&self) -> Option<u64> {
        if self.want.is_none() || self.want == self.sent {
            return None;
        }
        let spaced = self.last_us.map_or(0, |l| l.saturating_add(VOLUME_SPACING_US));
        // a value still moving spends only what is above the reserve, and slower once the bucket runs low; once
        // settled, any token
        let moving_spacing = if self.tokens >= VOLUME_LOW { VOLUME_SPACING_US } else { VOLUME_LOW_SPACING_US };
        let moving = self
            .last_us
            .map_or(0, |l| l.saturating_add(moving_spacing))
            .max(self.when_tokens(1.0 + VOLUME_RESERVE));
        let settled = spaced.max(self.changed_us.saturating_add(VOLUME_SETTLE_US)).max(self.when_tokens(1.0));
        Some(moving.min(settled))
    }

    fn run(&mut self, h: &mut dyn Host, now: u64) {
        let Some(p) = self.want else { return };
        if self.sent == Some(p) {
            return;
        }
        self.refill(now);
        if self.due_us().is_none_or(|t| t > now) {
            return;
        }
        self.tokens -= 1.0;
        self.last_us = Some(now);
        match h.volume_set(p) {
            Ok(()) => {
                self.sent = Some(p);
                self.recent.retain(|&(_, at)| now.saturating_sub(at) <= VOLUME_ECHO_US);
                if self.recent.len() >= 8 {
                    self.recent.pop_front();
                }
                self.recent.push_back((p, now));
            }
            Err(HostError::Busy) => {
                // hassmic's bucket is emptier than ours: start ours again from empty
                self.tokens = 0.0;
            }
            Err(e) => {
                h.log(&format!("airplay: volume_set {p}% refused: {e:?}"));
                self.sent = Some(p);
            }
        }
    }

    fn tell_due_us(&self) -> Option<u64> {
        self.tell?;
        Some(self.told_us.map_or(0, |t| t.saturating_add(VOLUME_TELL_SPACING_US)))
    }
}

/// The receiver. See the crate docs and docs/DESIGN.md.
pub struct Receiver {
    pub(crate) cfg: Config,
    pub(crate) started: bool,
    pub(crate) identity: Option<Identity>,
    pub(crate) device: Option<DeviceInfo>,
    pub(crate) rtsp_port: Option<u16>,
    pub(crate) event_port: Option<u16>,
    pub(crate) data_port: Option<u16>,
    /// remote-control sessions' port (Config::rc_entry)
    pub(crate) rc_port: Option<u16>,
    pub(crate) rt_data: Option<Udp>,
    pub(crate) rt_control: Option<Udp>,
    rt_packet: Vec<u8>,
    port_retry_us: Option<u64>,
    port_retry_delay_us: u64,
    pub(crate) ptp_socks: Vec<PtpSock>,
    pub(crate) ptp: Option<PtpClock>,
    /// our address (hassmic's NET)
    pub(crate) net_addr: Option<Ipv4Addr>,
    pub(crate) conns: Vec<Conn>,
    pub(crate) events: Vec<EventConn>,
    /// connections that answered a first SETUP and whose sender is to connect to the event port (FIFO): (connection,
    /// its address, since when, a remote-control session's)
    pub(crate) awaiting_events: VecDeque<(u64, Ipv4Addr, u64, bool)>,
    pub(crate) rc_data: Vec<RcData>,
    /// the connection playing (rtsp.c `principal_conn`)
    pub(crate) principal: Option<u64>,
    pub(crate) principal_client: Option<Ipv4Addr>,
    /// the principal's group (TXT `gid`, `gcgl`)
    pub(crate) gid: Option<String>,
    pub(crate) gcgl: bool,
    /// Last known address and expiry while the link is down.
    lost_net: Option<(Ipv4Addr, u64)>,
    /// Packet count and start of uninterrupted inactivity. Cleared on an owner's RTSP request.
    pub(crate) inactive_stream: Option<(u64, u64)>,
    pub(crate) stream: Option<Stream>,
    pub(crate) music: Option<Music>,
    pub(crate) music_retry_us: Option<u64>,
    /// no stream: the output open and playing silence until then, for the next stream (MUSIC_LINGER_US)
    pub(crate) music_linger_until: Option<u64>,
    /// when our last MUSIC_OPENs succeeded (newest last, at most MUSIC_OPENS_PER_MINUTE): hassmic's ten a minute
    pub(crate) music_opens: VecDeque<u64>,
    /// outputs in a row that ended before hassmic reported where they were
    pub(crate) music_start_failures: u32,
    /// when `tick` last ran (`next_wakeup_us` has no clock of its own)
    pub(crate) last_tick_us: u64,
    /// hassmic's PAUSE (or STOP) silenced the output, or another source took the speaker; RESUME lifts it, as does
    /// the sender starting to play again (rate 0 to 1, a new stream)
    pub(crate) user_paused: bool,
    pub(crate) title: Option<String>,
    pub(crate) artist: Option<String>,
    pub(crate) client_name: String,
    /// the last AirPlay volume any sender set (dB), shairport-sync's `config.airplay_volume`
    pub(crate) airplay_volume: f64,
    /// the principal's sender set a volume in this session
    pub(crate) sender_volume: bool,
    /// the device's volume (hassmic's VOLUME)
    pub(crate) device_volume: Option<u8>,
    dev_volume: DeviceVolume,
    announcer: Announcer,
    pub(crate) next_id: u64,
    next_housekeeping_us: u64,
    next_ptp_tick_us: u64,
    ptp_followed: Option<u64>,
    /// grandmasters followed so far (newest last)
    pub(crate) followed_clocks: Vec<u64>,
    ptp_send_errors: u64,
    /// CSeq of the requests we send on event connections
    event_cseq: u32,
    /// replies wait for a full socket: try again then
    pub(crate) out_retry_us: Option<u64>,
    log_budget: LogBudget,
    /// now-playing updates taken so far (`Conn::now_playing_seq`)
    pub(crate) now_playing_seq: u64,
}

/// A PTP master time on timeline `clock` to local ns: that grandmaster's line if known (also a previous master's).
/// A timeline never followed (the sender named a clock we have not heard as a grandmaster) maps through the current
/// master's line, as shairport-sync maps an anchor whose clock is not nqptp's (rtp.c:1469-1473, with no offset
/// known); one followed before is never mapped through another grandmaster's line: unrelated epochs, so every frame
/// would be seconds to hours off. The receiver moves anchors to a new grandmaster while both lines are known
/// ([`rebase_anchor_clock`]), so that does not happen in play.
pub(crate) fn master_to_local(ptp: Option<&PtpClock>, followed: &[u64], clock: u64, master_ns: u64) -> Option<u64> {
    let p = ptp?;
    p.master_to_local_for(clock, master_ns).or_else(|| if followed.contains(&clock) { None } else { p.master_to_local(master_ns) })
}

/// Anchor A, on the timeline of a grandmaster whose time at some local instant is OLD_MASTER_NS, moved to grandmaster
/// GM's timeline, whose time at that same instant is NEW_MASTER_NS: shairport-sync's `anchor_time -=
/// clock_change_offset; anchor_clock = actual_clock_id` (rtp.c:1469-1473).
pub fn rebase_anchor_clock(a: Anchor, old_master_ns: u64, new_master_ns: u64, gm: u64) -> Option<Anchor> {
    let d = i128::from(new_master_ns) - i128::from(old_master_ns);
    let n = u64::try_from(i128::from(a.network_ns).checked_add(d)?).ok()?;
    Some(Anchor { rtp: a.rtp, network_ns: n, clock_id: gm })
}

/// Keep HERE beside the stored identity: it is this device's.
fn keep_fingerprint(h: &mut dyn Host, here: &str) {
    if let Err(e) = h.store_put(IDENTITY_HOST_KEY, here.as_bytes()) {
        h.log(&format!("airplay: cannot keep the identity's device: {e:?}"));
    }
}

/// The PTP clockIdentity (EUI-64) of a MAC-style device id: aa:bb:cc:ff:fe:dd:ee:ff.
pub(crate) fn clock_id_of(device_id: &str) -> u64 {
    match info::parse_device_id(device_id) {
        Some([a, b, c, d, e, f]) => u64::from_be_bytes([a, b, c, 0xff, 0xfe, d, e, f]),
        None => 0x0200_00ff_fe00_0001,
    }
}

impl Receiver {
    pub fn new(cfg: Config) -> Self {
        Receiver {
            cfg,
            started: false,
            identity: None,
            device: None,
            rtsp_port: None,
            event_port: None,
            data_port: None,
            rc_port: None,
            rt_data: None,
            rt_control: None,
            rt_packet: vec![0; UDP_PACKET_BYTES],
            port_retry_us: None,
            port_retry_delay_us: HOUSEKEEPING_US,
            ptp_socks: Vec::new(),
            ptp: None,
            net_addr: None,
            conns: Vec::new(),
            events: Vec::new(),
            awaiting_events: VecDeque::new(),
            rc_data: Vec::new(),
            principal: None,
            principal_client: None,
            gid: None,
            gcgl: false,
            lost_net: None,
            inactive_stream: None,
            stream: None,
            music: None,
            music_retry_us: None,
            music_linger_until: None,
            music_opens: VecDeque::new(),
            music_start_failures: 0,
            last_tick_us: 0,
            user_paused: false,
            title: None,
            artist: None,
            client_name: String::new(),
            airplay_volume: info::DEFAULT_AIRPLAY_VOLUME,
            sender_volume: false,
            device_volume: None,
            dev_volume: DeviceVolume::new(),
            announcer: Announcer::new(),
            next_id: 1,
            next_housekeeping_us: 0,
            next_ptp_tick_us: 0,
            ptp_followed: None,
            followed_clocks: Vec::new(),
            ptp_send_errors: 0,
            event_cseq: 0,
            out_retry_us: None,
            log_budget: LogBudget::default(),
            now_playing_seq: 0,
        }
    }

    pub fn config_ref(&self) -> &Config {
        &self.cfg
    }

    /// The RTSP port, once started.
    pub fn rtsp_port(&self) -> Option<u16> {
        self.rtsp_port
    }

    /// The device id announced, once started ("AA:BB:CC:DD:EE:FF").
    pub fn device_id(&self) -> Option<&str> {
        self.identity.as_ref().map(|i| i.device_id.as_str())
    }

    /// Whether a sender's session is the principal one.
    pub fn session_active(&self) -> bool {
        self.principal.is_some()
    }

    // ------------------------------------------------------------------------------------------------- start / stop

    fn load_identity(&mut self, h: &mut dyn Host) -> Identity {
        let here = h.fingerprint().filter(|f| !f.is_empty());
        match h.store_get(IDENTITY_KEY) {
            Ok(Some(b)) => match Identity::from_bytes(&b) {
                Some(i) => {
                    let Some(here) = here.as_deref() else { return i };
                    match h.store_get(IDENTITY_HOST_KEY) {
                        Ok(Some(made)) if made == here.as_bytes() => return i,
                        Ok(Some(_)) => h.log(&format!(
                            "airplay: the stored identity ({}) was made on another device and copied here; making a new one",
                            i.device_id
                        )),
                        // kept before identities were bound to their device: this device's from now on
                        Ok(None) => {
                            keep_fingerprint(h, here);
                            return i;
                        }
                        // (it cannot be told: kept, as it was before)
                        Err(e) => {
                            h.log(&format!("airplay: storage: {e:?}; the identity's device is not checked"));
                            return i;
                        }
                    }
                }
                None => h.log("airplay: the stored identity does not read; making a new one"),
            },
            Ok(None) => {}
            Err(e) => h.log(&format!("airplay: storage: {e:?}; the identity may not last")),
        }
        let Some(id) = Identity::try_generate() else {
            // no randomness (getrandom failed): pairing cannot work now either (its salts and keys need it), so a
            // stand-in lets the receiver show up and say why; it is never kept, and the next start makes a real one
            h.log("airplay: no randomness for a new identity: pairing will fail until the next start");
            let now = h.now_us();
            let mut seed = [0x5au8; 32];
            for (i, b) in now.to_le_bytes().iter().enumerate() {
                if let Some(s) = seed.get_mut(i) {
                    *s ^= b;
                }
            }
            return Identity::from_parts("02:00:00:00:00:01".into(), "aa5d2f0c-6a5e-4f53-9a4e-0d4a2a1b3c4d".into(), seed);
        };
        match h.store_put(IDENTITY_KEY, &id.to_bytes()) {
            // (after the identity, never before: a fingerprint kept beside the copied identity would make it ours)
            Ok(()) => {
                if let Some(here) = here {
                    keep_fingerprint(h, &here);
                }
            }
            Err(e) => h.log(&format!("airplay: cannot keep the identity: {e:?}")),
        }
        id
    }

    /// Run F with the host's log held to the receiver's budget (crate::logbudget).
    fn limited<R>(&mut self, h: &mut dyn Host, f: impl FnOnce(&mut Self, &mut dyn Host) -> R) -> R {
        let mut budget = std::mem::take(&mut self.log_budget);
        let r = {
            let mut l = Limited { h, budget: &mut budget };
            f(self, &mut l)
        };
        self.log_budget = budget;
        r
    }

    /// After READY: the identity, the ports, PTP, the announcements.
    pub fn start(&mut self, h: &mut dyn Host) {
        self.limited(h, |s, h| s.start_impl(h))
    }

    fn start_impl(&mut self, h: &mut dyn Host) {
        if self.started {
            return;
        }
        self.started = true;
        let now = h.now_us();
        let id = self.load_identity(h);

        self.port_retry_delay_us = HOUSEKEEPING_US;
        self.open_missing_ports(h);
        self.ptp = Some(PtpClock::new(clock_id_of(&id.device_id)));
        self.device = Some(DeviceInfo::new(
            &self.cfg.name,
            &id.device_id,
            &id.pi,
            id.public_key(),
            self.rtsp_port.unwrap_or(0),
        ));
        h.log(&format!(
            "airplay: \"{}\" ({}) on port {} (event {}, data {}, realtime {}/{})",
            self.cfg.name,
            id.device_id,
            fmt_port(self.rtsp_port),
            fmt_port(self.event_port),
            fmt_port(self.data_port),
            fmt_port(self.rt_data.as_ref().map(|u| u.port)),
            fmt_port(self.rt_control.as_ref().map(|u| u.port)),
        ));
        self.identity = Some(id);
        self.next_housekeeping_us = now.saturating_add(HOUSEKEEPING_US);
        self.next_ptp_tick_us = now.saturating_add(HOUSEKEEPING_US);
        self.update_announcements();
        self.announcer.run(h, now);
    }

    /// Both advertised stream types need to work when the receiver becomes visible.
    pub(crate) fn ports_ready(&self) -> bool {
        self.rtsp_port.is_some() && self.event_port.is_some() && self.data_port.is_some()
            && (self.cfg.rc_entry.is_none() || self.rc_port.is_some())
            && self.rt_data.is_some() && self.rt_control.is_some() && self.ptp_socks.len() == 2
    }

    fn open_missing_ports(&mut self, h: &mut dyn Host) {
        let listen = |h: &mut dyn Host, entry: u8, what: &str| match h.listen(entry) {
            Ok(p) => Some(p),
            Err(e) => {
                h.log(&format!("airplay: cannot listen ({what}, entry {entry}): {e:?}"));
                None
            }
        };
        self.rtsp_port = self.rtsp_port.or_else(|| listen(h, self.cfg.rtsp_entry, "RTSP"));
        self.event_port = self.event_port.or_else(|| listen(h, self.cfg.event_entry, "event"));
        self.data_port = self.data_port.or_else(|| listen(h, self.cfg.data_entry, "audio data"));
        if self.rc_port.is_none() {
            self.rc_port = self.cfg.rc_entry.and_then(|e| listen(h, e, "remote control"));
        }
        if self.rt_data.is_none() {
            self.rt_data = self.open_udp(h, self.cfg.rt_data_udp, "realtime data");
        }
        if self.rt_control.is_none() {
            self.rt_control = self.open_udp(h, self.cfg.rt_control_udp, "realtime control");
        }
        for port in [PTP_EVENT_PORT, PTP_GENERAL_PORT] {
            if self.ptp_socks.iter().any(|p| p.port == port) {
                continue;
            }
            match h.ptp_open(port) {
                Ok(fd) => {
                    if let Some(o) = owned(fd) {
                        let sock = UdpSocket::from(o);
                        let fd = sock.as_raw_fd();
                        h.watch(fd);
                        self.ptp_socks.push(PtpSock { port, sock, fd });
                    }
                }
                Err(e) => h.log(&format!("airplay: no PTP port {port}: {e:?} (playback cannot be timed)")),
            }
        }
        if self.ports_ready() {
            self.port_retry_us = None;
        } else {
            self.port_retry_us = Some(h.now_us().saturating_add(self.port_retry_delay_us));
            self.port_retry_delay_us = (self.port_retry_delay_us * 2).min(PORT_RETRY_MAX_US);
        }
    }

    fn open_udp(&mut self, h: &mut dyn Host, entry: u8, what: &str) -> Option<Udp> {
        match h.udp_open(entry) {
            Ok(u) => {
                let sock = UdpSocket::from(owned(u.fd)?);
                let fd = sock.as_raw_fd();
                h.watch(fd);
                Some(Udp { sock, fd, port: u.port, handle: u.handle })
            }
            Err(e) => {
                h.log(&format!("airplay: no UDP port ({what}, entry {entry}): {e:?}"));
                None
            }
        }
    }

    /// New settings (CONFIG): the name (announced again), the volume mode, the latency.
    pub fn config(&mut self, h: &mut dyn Host, cfg: Config) {
        self.limited(h, |s, h| s.config_impl(h, cfg))
    }

    fn config_impl(&mut self, h: &mut dyn Host, cfg: Config) {
        let old = std::mem::replace(&mut self.cfg, cfg);
        if !self.started {
            return;
        }
        if old.name != self.cfg.name {
            if let Some(d) = self.device.as_mut() {
                d.name = self.cfg.name.clone();
            }
            h.log(&format!("airplay: name \"{}\"", self.cfg.name));
            self.update_announcements();
            let now = h.now_us();
            self.announcer.run(h, now);
        }
        if old.latency_offset_ms != self.cfg.latency_offset_ms {
            let us = self.latency_us();
            if let Some(s) = self.stream.as_mut() {
                s.set_latency_us(us);
            }
        }
        if old.volume_mode != self.cfg.volume_mode {
            self.dev_volume.cancel_pending();
            let g = self.gain();
            if let Some(s) = self.stream.as_mut() {
                s.set_gain(g);
            }
            // the sender's volume, if a sender plays and set one, now sets the device's; otherwise the device keeps
            // its own (a mode change alone moves nothing)
            if self.cfg.volume_mode == VolumeMode::Device && self.principal.is_some() && self.sender_volume {
                let now = h.now_us();
                self.dev_volume.set_want(volume::db_to_percent(self.airplay_volume), now);
                self.dev_volume.run(h, now);
            }
        }
    }

    /// End everything: the sessions, the output, the announcements, every descriptor.
    pub fn stop(&mut self, h: &mut dyn Host) {
        self.limited(h, |s, h| s.stop_impl(h))
    }

    fn stop_impl(&mut self, h: &mut dyn Host) {
        if !self.started {
            return;
        }
        let conns: Vec<Conn> = std::mem::take(&mut self.conns);
        for c in conns {
            self.close_conn(h, c, "stopping");
        }
        self.end_stream(h);
        self.close_music(h);
        for e in std::mem::take(&mut self.events) {
            h.unwatch(e.fd);
        }
        self.rc_data.clear();
        for p in std::mem::take(&mut self.ptp_socks) {
            h.unwatch(p.fd);
        }
        for u in [self.rt_data.take(), self.rt_control.take()].into_iter().flatten() {
            h.unwatch(u.fd);
        }
        h.withdraw(ANNOUNCE_AIRPLAY);
        h.withdraw(ANNOUNCE_RAOP);
        self.announcer = Announcer::new();
        self.rtsp_port = None;
        self.event_port = None;
        self.data_port = None;
        self.rc_port = None;
        self.port_retry_us = None;
        self.lost_net = None;
        self.net_addr = None;
        self.followed_clocks.clear();
        self.ptp_followed = None;
        self.awaiting_events.clear();
        self.ptp = None;
        self.started = false;
        h.log("airplay: stopped");
    }

    // ------------------------------------------------------------------------------------------------ events

    /// A connection to one of our listening entries.
    pub fn accepted(&mut self, h: &mut dyn Host, entry: u8, fd: OwnedFd, peer: SocketAddrV4) {
        self.limited(h, |s, h| s.accepted_impl(h, entry, fd, peer))
    }

    fn accepted_impl(&mut self, h: &mut dyn Host, entry: u8, fd: OwnedFd, peer: SocketAddrV4) {
        if !self.started {
            return;
        }
        if entry == self.cfg.rtsp_entry {
            if self.conns.len() >= MAX_CONNS {
                // room is made by one that is not playing: one that never paired or set anything up first, then the
                // oldest (connection ids grow with each accept)
                let victim = self
                    .conns
                    .iter()
                    .enumerate()
                    .filter(|(_, c)| Some(c.id) != self.principal)
                    .min_by_key(|(_, c)| (c.secret.is_some() || c.category != crate::session::Category::Unspecified, c.id))
                    .map(|(i, _)| i);
                if let Some(i) = victim {
                    let c = self.conns.remove(i);
                    self.close_conn(h, c, "too many connections");
                } else {
                    return;
                }
            }
            let id = self.next_id;
            self.next_id = self.next_id.wrapping_add(1);
            let c = Conn::new(id, TcpStream::from(fd), peer);
            h.watch(c.fd);
            if h.tracing() {
                h.trace(&format!("rtsp #{id} {peer} open"));
            }
            self.conns.push(c);
        } else if self.cfg.rc_entry == Some(entry) {
            // a remote-control session's event connection, else the data connection of its type-130 stream
            if let Some(fd) = self.event_accepted(h, fd, peer, Some(true)) {
                self.rc_data_accepted(fd, peer);
            }
        } else if entry == self.cfg.event_entry {
            let kind = if self.cfg.rc_entry.is_some() { Some(false) } else { None };
            drop(self.event_accepted(h, fd, peer, kind));
        } else if entry == self.cfg.data_entry {
            self.data_accepted(h, fd, peer);
        }
        // anything else: dropped, which closes it
    }

    /// A watched descriptor has something to read (or was closed).
    pub fn readable(&mut self, h: &mut dyn Host, fd: RawFd) {
        self.limited(h, |s, h| s.readable_impl(h, fd))
    }

    fn readable_impl(&mut self, h: &mut dyn Host, fd: RawFd) {
        if !self.started {
            h.unwatch(fd);
            return;
        }
        if let Some(i) = self.ptp_socks.iter().position(|p| p.fd == fd) {
            self.ptp_readable(h, i);
        } else if self.rt_data.as_ref().is_some_and(|u| u.fd == fd) {
            self.rt_data_readable(h);
        } else if self.rt_control.as_ref().is_some_and(|u| u.fd == fd) {
            self.rt_control_readable(h);
        } else if let Some(i) = self.conns.iter().position(|c| c.fd == fd) {
            self.conn_event(h, i);
        } else if let Some(i) = self.events.iter().position(|e| e.fd == fd) {
            self.event_readable(h, i);
        } else if self.stream.as_ref().and_then(|s| s.data.as_ref()).is_some_and(|d| d.fd == fd) {
            self.data_readable(h);
        } else {
            // not ours (any more)
            h.unwatch(fd);
        }
    }

    /// Read and answer on connection I (keeping its place among the others), then keep every connection's buffers
    /// within [`CONN_BUDGET`].
    fn conn_event(&mut self, h: &mut dyn Host, i: usize) {
        if i >= self.conns.len() {
            return;
        }
        let mut c = self.conns.remove(i);
        if self.conn_io(h, &mut c) {
            let waiting = !c.out.is_empty() || c.may_resume();
            self.conns.insert(i.min(self.conns.len()), c);
            if waiting && self.out_retry_us.is_none() {
                self.out_retry_us = Some(h.now_us().saturating_add(OUT_RETRY_US));
            }
        } else {
            self.close_conn(h, c, "closed");
        }
        self.keep_conn_budget(h);
    }

    /// What every RTSP connection's buffers hold together stays under [`CONN_BUDGET`]: past it, the connection that
    /// is not the principal's and holds the most goes, until it fits (one peer cannot make the plugin's allocations
    /// fail by holding requests and replies on many connections).
    fn keep_conn_budget(&mut self, h: &mut dyn Host) {
        loop {
            let total: usize = self.conns.iter().map(|c| c.footprint()).fold(0usize, usize::saturating_add);
            if total <= CONN_BUDGET {
                return;
            }
            let victim = self
                .conns
                .iter()
                .enumerate()
                .filter(|(_, c)| Some(c.id) != self.principal)
                .max_by_key(|(_, c)| c.footprint())
                .map(|(i, _)| i);
            let Some(i) = victim else { return };
            let c = self.conns.remove(i);
            h.log(&format!("airplay: {}: too much held for its connections; closing one", c.peer.ip()));
            self.close_conn(h, c, "over the memory budget");
        }
    }

    /// About once a second, and when `next_wakeup_us` comes.
    pub fn tick(&mut self, h: &mut dyn Host) {
        self.limited(h, |s, h| s.tick_impl(h));
        // the count of the lines the budget held back, once it has room
        self.log_budget.flush(h);
    }

    fn tick_impl(&mut self, h: &mut dyn Host) {
        if !self.started {
            return;
        }
        let now = h.now_us();
        self.last_tick_us = now;
        if self.port_retry_us.is_some_and(|at| now >= at) {
            self.open_missing_ports(h);
            if self.ports_ready() {
                if let (Some(device), Some(port)) = (&mut self.device, self.rtsp_port) {
                    device.port = port;
                }
                h.log("airplay: all listener and timing ports ready");
                self.update_announcements();
            }
        }
        if self.lost_net.is_some_and(|(_, until)| now >= until) {
            self.lost_net = None;
            self.end_network_sessions(h);
        }
        let ptp_due = self.ptp.as_ref().and_then(|p| p.next_wakeup_ns()).is_some_and(|t| t / 1000 <= now);
        if now >= self.next_ptp_tick_us || ptp_due {
            if let Some(p) = self.ptp.as_mut() {
                let out = p.on_tick(now.saturating_mul(1000));
                self.ptp_send(h, out);
            }
            if now >= self.next_ptp_tick_us {
                self.next_ptp_tick_us = now.saturating_add(HOUSEKEEPING_US);
            }
            self.ptp_log(h);
            self.move_anchor_to_master(h);
        }
        if self.announcer.due_us().is_some_and(|t| t <= now) {
            self.announcer.run(h, now);
        }
        if self.dev_volume.due_us().is_some_and(|t| t <= now) {
            self.dev_volume.run(h, now);
        }
        if self.dev_volume.tell_due_us().is_some_and(|t| t <= now) {
            self.tell_volume(h, now);
        }
        // replies that did not fit their sockets; a connection that stopped being read while its replies waited
        // (crate::session: back-pressure) is read again once they went
        let mut i = 0;
        while i < self.conns.len() {
            let (gone, resume) = match self.conns.get_mut(i) {
                Some(c) => (!c.flush_out() || (c.closing && c.out.is_empty()), c.may_resume()),
                None => (false, false),
            };
            if gone {
                let c = self.conns.remove(i);
                self.close_conn(h, c, "closed");
            } else if resume {
                if let Some(c) = self.conns.get_mut(i) {
                    c.watched = true;
                    h.watch(c.fd);
                }
                let before = self.conns.len();
                self.conn_event(h, i);
                if self.conns.len() >= before {
                    i += 1;
                }
            } else {
                i += 1;
            }
        }
        let mut i = 0;
        while i < self.events.len() {
            let broken = self.events.get_mut(i).is_some_and(|e| write_pending(&mut e.sock, &mut e.out).is_err());
            if broken {
                let e = self.events.remove(i);
                h.unwatch(e.fd);
            } else {
                i += 1;
            }
        }
        self.note_pending_out(now);
        let retry = self.music.is_none() && self.music_retry_us.is_some_and(|t| t <= now);
        let linger_over = self.music_linger_until.is_some_and(|t| t <= now);
        // a held output whose grace ended, or whose open is affordable again, says PAUSED now
        let hold_over = self.music.as_ref().is_some_and(|m| m.state == MusicState::Playing)
            && self.stream.as_ref().is_some_and(|s| s.paused_by_sender)
            && !self.holds_output(now);
        if retry || linger_over || hold_over {
            if retry {
                self.music_retry_us = None;
            }
            if linger_over {
                self.music_linger_until = None;
            }
            self.update_output(h);
        }
        self.resume_data(h);
        if now >= self.next_housekeeping_us {
            self.next_housekeeping_us = now.saturating_add(HOUSEKEEPING_US);
            self.flush_stream_log(h);
            self.check_no_sound(h, now);
            self.expire_inactive_stream(h, now);
        }
    }

    /// An unreachable sender can leave an open TCP connection long after its audio stops.
    /// Wait for the timing master to expire too. Explicit pauses, queued audio, media
    /// packets and RTSP requests (including feedback) all prevent expiry.
    fn expire_inactive_stream(&mut self, h: &mut dyn Host, now: u64) {
        let Some(s) = self.stream.as_ref() else { return };
        if self.user_paused || s.paused_by_sender || s.player.buffered_frames() > 0
            || self.ptp.as_ref().and_then(|p| p.master()).is_some()
        {
            self.inactive_stream = None;
            return;
        }
        let packets = s.stats.packets;
        let Some((_, since)) = self.inactive_stream.filter(|(prev, _)| *prev == packets) else {
            self.inactive_stream = Some((packets, now));
            return;
        };
        if now.saturating_sub(since) >= INACTIVE_STREAM_US {
            if let Some(i) = self.conns.iter().position(|c| Some(c.id) == self.principal) {
                let c = self.conns.remove(i);
                self.close_conn(h, c, "sender inactive");
            }
        }
    }

    /// The sender plays and nothing has been heard for [`NO_SOUND_AFTER_US`]: one line with what stands between its
    /// packets and the speaker (each play once), so that a field log says why a stream is silent.
    fn check_no_sound(&mut self, h: &mut dyn Host, now: u64) {
        let user_paused = self.user_paused;
        let Some(s) = self.stream.as_ref() else { return };
        let Some(since) = s.play_since_us else { return };
        if s.no_sound_logged || s.paused_by_sender || user_paused || now < since.saturating_add(NO_SOUND_AFTER_US) {
            return;
        }
        if s.player.stats().played_frames > s.played_at_play {
            return;
        }
        let kind = if s.kind == crate::stream::Kind::Realtime { "realtime" } else { "buffered" };
        let format = s.decoder_format().map_or_else(
            || "no decoder yet".to_string(),
            |f| format!("{:?} {} Hz {} ch", f.codec, f.sample_rate, f.channels),
        );
        let st = s.stats;
        let ptp = self.ptp.as_ref();
        let master = ptp.and_then(|p| p.master()).map_or_else(|| "none".to_string(), |m| format!("{:016x}", m.clock_id));
        let anchor = match s.player.anchor() {
            None => "none".to_string(),
            Some(a) => {
                let maps = master_to_local(ptp, &self.followed_clocks, a.clock_id, a.network_ns).is_some();
                format!("on {:016x}{}", a.clock_id, if maps { "" } else { " (not on a clock we follow)" })
            }
        };
        let output = match self.music.as_ref() {
            None if self.music_retry_us.is_some() => "not open (trying again)".to_string(),
            None => "not open".to_string(),
            Some(m) if !m.pos_seen => format!("{:?}, no MUSIC_POS yet", m.state),
            Some(m) => format!("{:?}, MUSIC_POS {} frames", m.state, m.last_pos_frames),
        };
        let line = format!(
            "airplay: no sound {} s after play: {kind} stream, {format}; {} packets, {} decoded, {} late, {} undecodable, \
             {} buffered frames; anchor {anchor}; PTP master {master}; output {output}",
            now.saturating_sub(since) / 1_000_000,
            st.packets,
            st.decoded,
            st.late,
            st.undecodable(),
            s.player.buffered_frames(),
        );
        if let Some(s) = self.stream.as_mut() {
            s.no_sound_logged = true;
        }
        h.log(&line);
    }

    /// Replies still wait for their sockets: try again a little later (not at once: the peer is not reading).
    pub(crate) fn note_pending_out(&mut self, now: u64) {
        let pending = self.conns.iter().any(|c| !c.out.is_empty() || c.may_resume())
            || self.events.iter().any(|e| !e.out.is_empty());
        self.out_retry_us = pending.then(|| now.saturating_add(OUT_RETRY_US));
    }

    /// When the loop should call `tick` next (CLOCK_MONOTONIC µs).
    pub fn next_wakeup_us(&self) -> Option<u64> {
        if !self.started {
            return None;
        }
        let mut t = self.next_housekeeping_us.min(self.next_ptp_tick_us);
        if let Some(w) = self.port_retry_us {
            t = t.min(w);
        }
        if let Some((_, w)) = self.lost_net {
            t = t.min(w);
        }
        if let Some(w) = self.ptp.as_ref().and_then(|p| p.next_wakeup_ns()) {
            t = t.min(w / 1000);
        }
        if let Some(w) = self.announcer.due_us() {
            t = t.min(w);
        }
        if let Some(w) = self.dev_volume.due_us() {
            t = t.min(w);
        }
        if let Some(w) = self.dev_volume.tell_due_us() {
            t = t.min(w);
        }
        if let Some(w) = self.music_retry_us {
            t = t.min(w);
        }
        if let Some(w) = self.music_linger_until {
            t = t.min(w);
        }
        if let Some(w) = self.output_hold_due_us() {
            t = t.min(w);
        }
        if let Some(w) = self.out_retry_us {
            t = t.min(w);
        }
        Some(t)
    }

    /// hassmic's NET: our address.
    pub fn net(&mut self, h: &mut dyn Host, addr: Ipv4Addr, mask: Ipv4Addr, up: bool) {
        self.limited(h, |s, h| s.net_impl(h, addr, mask, up))
    }

    fn net_impl(&mut self, h: &mut dyn Host, addr: Ipv4Addr, mask: Ipv4Addr, up: bool) {
        let _ = mask;
        let new = if up && !addr.is_unspecified() { Some(addr) } else { None };
        if new == self.net_addr {
            return;
        }
        let old = self.net_addr;
        self.net_addr = new;
        match new {
            Some(a) => {
                h.log(&format!("airplay: address {a}"));
                let lost = self.lost_net.take();
                if old.is_some_and(|b| b != a) || lost.is_some_and(|(b, until)| b != a || h.now_us() >= until) {
                    self.end_network_sessions(h);
                }
            }
            None => {
                h.log("airplay: network down");
                self.lost_net = old.map(|a| (a, h.now_us().saturating_add(NET_GRACE_US)));
            }
        }
    }

    /// An old TCP session can no longer be used after an address change, even if no FIN came.
    /// The broker keeps the wildcard listeners and announcements across network changes.
    fn end_network_sessions(&mut self, h: &mut dyn Host) {
        for c in std::mem::take(&mut self.conns) {
            self.close_conn(h, c, "network changed");
        }
        self.followed_clocks.clear();
        self.ptp_followed = None;
        if let Some(p) = self.ptp.as_mut() {
            *p = PtpClock::new(p.own_clock_id());
        }
    }

    /// hassmic's VOLUME: the device's volume moved (from anywhere). A volume set elsewhere (the Echo's keys, its
    /// voice, Home Assistant) stands until the sender sets a new one (PROTOCOL.md: "unless the volume is set
    /// elsewhere in between: then that stands"); what we set lately coming back is not that.
    ///
    /// In Echo volume mode such a change is also told to the playing sender, so its slider follows the Echo's keys
    /// ([`Receiver::tell_volume`]).
    pub fn volume(&mut self, h: &mut dyn Host, percent: u8) {
        let p = percent.min(100);
        let now = h.now_us();
        self.device_volume = Some(p);
        if self.dev_volume.take_echo(p, now) {
            return;
        }
        // set elsewhere: hassmic dropped whatever of ours waited, so nothing we set before can still come back
        self.dev_volume.recent.clear();
        self.dev_volume.sent = Some(p);
        self.dev_volume.want = Some(p);
        if self.cfg.volume_mode == VolumeMode::Device && self.principal.is_some() {
            // A later SETUP or mode change must not replay the slider position this key superseded.
            self.sender_volume = false;
            self.airplay_volume = volume::percent_to_db(p);
            self.dev_volume.tell = Some(p);
            if self.dev_volume.tell_due_us().is_some_and(|t| t <= now) {
                self.limited(h, |s, h| s.tell_volume(h, now));
            }
        }
    }

    /// The device's volume, set on the Echo, told to the playing sender as the MediaRemote volume command
    /// (airplay-esp32 docs/rtsp-spec.md "Event channel": `{type: "sendMediaRemoteCommand", value: "dvlc", volume: f,
    /// params: {volume: f}}`, `f` the slider's position 0..1, `(dB + 30) / 30`). Best effort: senders were seen to
    /// show the new volume and not to reply; one that sends it back as SET_PARAMETER sets what the device has already.
    fn tell_volume(&mut self, h: &mut dyn Host, now: u64) {
        let Some(p) = self.dev_volume.tell.take() else { return };
        self.dev_volume.told_us = Some(now);
        if self.cfg.volume_mode != VolumeMode::Device {
            return;
        }
        let f = f64::from(p.min(100)) / 100.0;
        let mut params = plist::Dictionary::new();
        params.insert("volume".into(), plist::Value::Real(f));
        let mut d = plist::Dictionary::new();
        d.insert("type".into(), plist::Value::String("sendMediaRemoteCommand".into()));
        d.insert("value".into(), plist::Value::String("dvlc".into()));
        d.insert("volume".into(), plist::Value::Real(f));
        d.insert("params".into(), plist::Value::Dictionary(params));
        if self.send_event_command(h, d) {
            let told = &mut self.dev_volume.told;
            if told.len() >= 8 {
                told.pop_front();
            }
            told.push_back((p, now));
        }
    }

    /// hassmic's MUSIC_CMD. shairport-sync has no way to these from AirPlay 2 here (its DACP remote needs the
    /// sender's DACP service, which the sandbox cannot browse for); airplay-esp32 found that senders take MediaRemote
    /// commands on the event connection, so each is also asked of the sender that way, best effort
    /// ([`Receiver::remote_command`]). Whatever the sender does: PAUSE silences the output here and says PAUSED
    /// (hassmic does not hear us after a PAUSE anyway); RESUME plays again from where the sender is; STOP ends the
    /// session (shairport-sync's `stop_play`, rtsp.c:303-321); NEXT and PREVIOUS are only asked of the sender.
    pub fn music_cmd(&mut self, h: &mut dyn Host, cmd: MusicCmd) {
        self.limited(h, |s, h| s.music_cmd_impl(h, cmd))
    }

    fn music_cmd_impl(&mut self, h: &mut dyn Host, cmd: MusicCmd) {
        match cmd {
            MusicCmd::Pause => {
                if !self.user_paused {
                    self.user_paused = true;
                    h.log("airplay: paused here");
                }
                self.remote_command_impl(h, REMOTE_PAUSE);
                self.update_output(h);
            }
            MusicCmd::Resume => {
                if self.user_paused {
                    self.user_paused = false;
                    h.log("airplay: resumed");
                }
                self.remote_command_impl(h, REMOTE_PLAY);
                self.update_output(h);
            }
            MusicCmd::Stop => {
                self.remote_command_impl(h, REMOTE_STOP);
                if let Some(id) = self.principal {
                    if let Some(i) = self.conns.iter().position(|c| c.id == id) {
                        let c = self.conns.remove(i);
                        self.close_conn(h, c, "stopped here");
                    }
                }
                self.user_paused = false;
                self.end_stream(h);
            }
            MusicCmd::Next => self.remote_command_impl(h, REMOTE_NEXT),
            MusicCmd::Previous => self.remote_command_impl(h, REMOTE_PREVIOUS),
        }
    }

    /// Ask the playing sender for a MediaRemote command on its event connection: `POST /command` with
    /// `{type: "sendMediaRemoteCommand", modernMediaRemoteCommand: N}` (airplay-esp32 docs/rtsp-spec.md "Event
    /// channel": 0 play, 1 pause, 2 toggle, 3 stop, 4 next, 5 previous; senders were seen not to reply). Nothing
    /// happens without an encrypted event connection of the principal session.
    pub fn remote_command(&mut self, h: &mut dyn Host, command: u8) {
        self.limited(h, |s, h| s.remote_command_impl(h, command))
    }

    pub(crate) fn remote_command_impl(&mut self, h: &mut dyn Host, command: u8) {
        let mut d = plist::Dictionary::new();
        d.insert("type".into(), plist::Value::String("sendMediaRemoteCommand".into()));
        d.insert("modernMediaRemoteCommand".into(), plist::Value::from(u64::from(command)));
        self.send_event_command(h, d);
    }

    /// `POST /command` with body `d` to the principal session's sender on its encrypted event connection; nothing
    /// without one. Returns whether the command was queued on a live connection.
    fn send_event_command(&mut self, h: &mut dyn Host, d: plist::Dictionary) -> bool {
        let Some(owner) = self.principal else { return false };
        let Some(i) = self.events.iter().position(|e| e.owner == owner && e.cipher.is_some()) else { return false };
        self.event_cseq = self.event_cseq.wrapping_add(1).max(1);
        let body = to_bplist(&plist::Value::Dictionary(d));
        let mut msg = format!(
            "POST /command RTSP/1.0\r\nCSeq: {}\r\nContent-Type: application/x-apple-binary-plist\r\nContent-Length: {}\r\n\r\n",
            self.event_cseq,
            body.len()
        )
        .into_bytes();
        msg.extend_from_slice(&body);
        let broken = match self.events.get_mut(i) {
            Some(e) => {
                if let Some(c) = e.cipher.as_mut() {
                    let enc = c.encrypt(&msg);
                    e.out.extend_from_slice(&enc);
                }
                // a sender that does not read its event connection loses it before it holds much
                write_pending(&mut e.sock, &mut e.out).is_err() || e.out.len() > EVENT_OUT_MAX
            }
            None => return false,
        };
        if broken {
            let e = self.events.remove(i);
            h.unwatch(e.fd);
        }
        !broken
    }

    // ------------------------------------------------------------------------------------------------------ PTP

    fn ptp_send(&mut self, h: &mut dyn Host, out: Vec<Outgoing>) {
        for o in out {
            if h.ptp_send(o.from_port, o.to, o.port, &o.data).is_err() {
                self.ptp_send_errors = self.ptp_send_errors.saturating_add(1);
            }
        }
    }

    fn ptp_log(&mut self, h: &mut dyn Host) {
        let Some(p) = self.ptp.as_mut() else { return };
        for line in p.take_log() {
            h.log(&line);
        }
        let followed = p.master().map(|m| m.clock_id);
        if followed != self.ptp_followed {
            self.ptp_followed = followed;
            if let Some(gm) = followed {
                self.followed_clocks.retain(|&c| c != gm);
                if self.followed_clocks.len() >= FOLLOWED_CLOCKS_MAX {
                    self.followed_clocks.remove(0);
                }
                self.followed_clocks.push(gm);
            }
            match p.master() {
                Some(m) => h.log(&format!("airplay: PTP master {:016x}", m.clock_id)),
                None => h.log("airplay: no PTP master"),
            }
        }
    }

    fn ptp_readable(&mut self, h: &mut dyn Host, i: usize) {
        let mut buf = [0u8; 1536];
        for _ in 0..UDP_DATAGRAMS_PER_EVENT {
            let Some(s) = self.ptp_socks.get(i) else { return };
            let port = s.port;
            match s.sock.recv_from(&mut buf) {
                Ok((n, SocketAddr::V4(from))) => {
                    let rx_ns = h.now_us().saturating_mul(1000);
                    let data = buf.get(..n).unwrap_or(&[]);
                    let out = match self.ptp.as_mut() {
                        Some(p) => p.on_packet(port, *from.ip(), data, rx_ns),
                        None => Vec::new(),
                    };
                    self.ptp_send(h, out);
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        self.ptp_log(h);
    }

    /// The grandmaster followed changed while the stream's anchor is on the one before: move the anchor to the new
    /// one's timeline while both lines are known (shairport-sync: rtp.c:1469-1473 with nqptp's offset between the
    /// two at the change). The old line is extrapolated with no new samples, and forgotten after 10 minutes; an
    /// anchor left on it would then map through no line at all ([`master_to_local`]).
    fn move_anchor_to_master(&mut self, h: &mut dyn Host) {
        let Some(p) = self.ptp.as_ref() else { return };
        let Some(gm) = p.master().map(|m| m.clock_id) else { return };
        let Some(s) = self.stream.as_mut() else { return };
        let Some(a) = s.player.anchor() else { return };
        if a.clock_id == gm {
            return;
        }
        let now_ns = h.now_us().saturating_mul(1000);
        let (Some(old), Some(new)) = (p.local_to_master_for(a.clock_id, now_ns), p.local_to_master(now_ns)) else { return };
        let Some(moved) = rebase_anchor_clock(a, old, new, gm) else { return };
        let playing = s.play_enabled;
        s.set_anchor(Some(moved), playing);
        h.log(&format!("airplay: the anchor moved from grandmaster {:016x} to {gm:016x}", a.clock_id));
    }

    /// The timing peers for the principal: its sender first, then the group's other devices (SETPEERS).
    pub(crate) fn set_timing_peers(&mut self, h: &mut dyn Host, client: Ipv4Addr, others: &[Ipv4Addr]) {
        let mut list = vec![client];
        list.extend(others.iter().copied().filter(|a| *a != client && Some(*a) != self.net_addr));
        if let Some(p) = self.ptp.as_mut() {
            let out = p.set_peers(&list);
            self.ptp_send(h, out);
        }
    }

    // ------------------------------------------------------------------------------------------- announcements

    /// The device as /info and the TXT records show it now.
    pub(crate) fn current_device(&self) -> Option<DeviceInfo> {
        let mut d = self.device.clone()?;
        d.status_flags = info::DEFAULT_STATUS_FLAGS
            | if self.principal.is_some() { info::STATUS_SESSION_ACTIVE } else { 0 };
        d.gid = self.gid.clone();
        d.group_contains_leader = self.gcgl;
        Some(d)
    }

    /// Recompute the TXT records; what changed goes out from `tick` (hassmic's ANNOUNCE rate, coalesced).
    pub(crate) fn update_announcements(&mut self) {
        if !self.ports_ready() {
            return;
        }
        let Some(d) = self.current_device() else { return };
        self.announcer.want = [
            Some((info::airplay_instance_name(&d), info::airplay_txt(&d))),
            Some((info::raop_instance_name(&d), info::raop_txt(&d))),
        ];
    }

    // ---------------------------------------------------------------------------------------------- sessions

    pub(crate) fn latency_us(&self) -> i64 {
        i64::from(self.cfg.latency_offset_ms.clamp(-500, 500)) * 1000
    }

    /// The software gain for the current volume (1 unless in Software mode).
    pub(crate) fn gain(&self) -> f32 {
        match self.cfg.volume_mode {
            VolumeMode::Software => volume::software_gain(self.airplay_volume),
            _ => 1.0,
        }
    }

    /// A sender's volume (SET_PARAMETER `volume:`), applied as the volume mode says.
    pub(crate) fn apply_volume(&mut self, h: &mut dyn Host, db: f64) {
        if self.cfg.volume_mode == VolumeMode::Device {
            self.dev_volume.tell = None;
            // A slider echo must not become the remembered volume for a later mode switch.
            if self.dev_volume.take_told(volume::db_to_percent(db), h.now_us()) {
                return;
            }
        }
        self.airplay_volume = db;
        self.sender_volume = true;
        match self.cfg.volume_mode {
            VolumeMode::Device => {
                let now = h.now_us();
                let p = volume::db_to_percent(db);
                self.dev_volume.set_want(p, now);
                self.dev_volume.run(h, now);
            }
            VolumeMode::Software => {
                let g = self.gain();
                if let Some(s) = self.stream.as_mut() {
                    s.set_gain(g);
                }
            }
            VolumeMode::Ignore => {}
        }
    }

    /// The AirPlay volume to offer a sender (`initialVolume`, GET_PARAMETER): in Device mode the device's own.
    pub(crate) fn suggested_volume(&self, own: Option<f64>) -> f64 {
        if self.cfg.volume_mode == VolumeMode::Device {
            if let Some(p) = self.device_volume {
                return volume::percent_to_db(p);
            }
        }
        own.unwrap_or(self.airplay_volume)
    }

    /// Connection `c` takes the play lock (rtsp.c:357-430 `get_play_lock` with interruption allowed): the session
    /// playing before ends.
    ///
    /// What C's sender said plays before C played goes on being shown: C's own, or what another connection from its
    /// address (its remote-control connection, or the connection it played on before) took after it, the newest.
    pub(crate) fn acquire_principal(&mut self, h: &mut dyn Host, c: &mut Conn) {
        if self.principal == Some(c.id) {
            return;
        }
        // (C is out of `conns` while it is handled; the others of its address are in it)
        let newer = self
            .conns
            .iter()
            .filter(|x| x.id != c.id && x.peer.ip() == c.peer.ip() && x.now_playing_seq > c.now_playing_seq)
            .max_by_key(|x| x.now_playing_seq)
            .map(|x| (x.now_playing.clone(), x.now_playing_seq));
        if let Some((np, seq)) = newer {
            c.now_playing = np;
            c.now_playing_seq = seq;
        }
        if let Some(old) = self.principal {
            if let Some(i) = self.conns.iter().position(|x| x.id == old) {
                let oc = self.conns.remove(i);
                self.close_conn(h, oc, "taken over by another sender");
            }
            self.release_principal(h);
        }
        self.principal = Some(c.id);
        self.principal_client = Some(*c.peer.ip());
        self.gid = c.gid.clone();
        self.gcgl = c.gcgl;
        self.client_name = c.name.clone();
        // what the sender said plays before it played (POST /command between its two SETUPs)
        self.title = c.now_playing.title.clone();
        self.artist = c.now_playing.artist.clone();
        self.user_paused = false;
        h.log(&format!("airplay: session from \"{}\" ({})", c.name, c.peer.ip()));
        self.update_announcements();
        let now = h.now_us();
        self.announcer.run(h, now);
    }

    /// The principal connection ended (rtsp.c:323-342 `release_play_lock`).
    ///
    /// What its sender said plays ends with the session: the stores of the sender's other connections (a
    /// remote-control connection outlives the session) are forgotten, so a later session of that sender never starts
    /// with the track of this one (shairport-sync starts each play lock with an empty store: the `ssnc 'conn'` it
    /// sends then, rtsp.c:2735-2742, empties it, metadata/hub.c:565-566).
    pub(crate) fn release_principal(&mut self, h: &mut dyn Host) {
        if self.principal.take().is_none() {
            return;
        }
        if let Some(ip) = self.principal_client.take() {
            for x in self.conns.iter_mut().filter(|x| *x.peer.ip() == ip) {
                x.now_playing = NowPlaying::default();
                x.now_playing_seq = 0;
            }
        }
        self.end_stream(h);
        self.title = None;
        self.artist = None;
        self.gid = None;
        self.gcgl = false;
        self.user_paused = false;
        self.sender_volume = false;
        self.dev_volume.cancel_pending();
        if let Some(p) = self.ptp.as_mut() {
            let _ = p.set_peers(&[]);
        }
        h.log("airplay: session ended");
        self.update_announcements();
        let now = h.now_us();
        self.announcer.run(h, now);
    }

    /// Close an RTSP connection: everything it set up goes with it.
    pub(crate) fn close_conn(&mut self, h: &mut dyn Host, c: Conn, why: &str) {
        h.unwatch(c.fd);
        if h.tracing() {
            h.trace(&format!("rtsp #{} {} closed ({why})", c.id, c.peer));
        }
        self.awaiting_events.retain(|(id, _, _, _)| *id != c.id);
        let mut i = 0;
        while i < self.events.len() {
            if self.events.get(i).is_some_and(|e| e.owner == c.id) {
                let e = self.events.remove(i);
                h.unwatch(e.fd);
            } else {
                i += 1;
            }
        }
        self.rc_data.retain(|d| d.owner != c.id);
        if self.principal == Some(c.id) {
            if why != "closed" {
                h.log(&format!("airplay: connection from {} ended ({why})", c.peer.ip()));
            }
            self.release_principal(h);
        }
        drop(c);
    }

    /// A new stream for the principal (SETUP with streams): the output opens at its rate, or goes on if it is open at
    /// that rate and playing. The sender starting a stream lifts a pause of hassmic's (PROTOCOL.md: the plugin may
    /// take the speaker back when it starts anew).
    pub(crate) fn start_stream(&mut self, h: &mut dyn Host, s: Stream) {
        self.stop_stream(h);
        self.user_paused = false;
        self.music_start_failures = 0;
        self.stream = Some(s);
        self.update_output(h);
    }

    /// The principal's stream ends: its data connection closes; the output stays as it is (see `teardown_stream`,
    /// `end_stream`).
    fn stop_stream(&mut self, h: &mut dyn Host) {
        self.inactive_stream = None;
        let Some(mut s) = self.stream.take() else { return };
        if let Some(d) = s.data.take() {
            h.unwatch(d.fd);
        }
        let st = s.stats;
        let ps = s.player.stats();
        for l in s.log.drain(..) {
            h.log(&l);
        }
        let jitter = s.player.pos_jitter_us().map_or_else(String::new, |j| format!("; MUSIC_POS jitter {j} µs"));
        h.log(&format!(
            "airplay: stream ended: {} packets, {} decoded, {} late, {} flushed, {}; {} frames inserted, {} dropped, {} resyncs{jitter}",
            st.packets,
            st.decoded,
            st.late,
            st.flushed,
            st.failures(),
            ps.inserted,
            ps.dropped,
            ps.resyncs
        ));
    }

    /// TEARDOWN of the streams (the session stays): an output that plays stays open a little, writing silence, for
    /// the sender's next stream (a change of format, realtime to buffered) to go on in it.
    pub(crate) fn teardown_stream(&mut self, h: &mut dyn Host) {
        self.stop_stream(h);
        self.music_linger_until = Some(h.now_us().saturating_add(MUSIC_LINGER_US));
        self.update_output(h);
    }

    /// The principal's stream and the output end (the session ended, or hassmic's STOP).
    pub(crate) fn end_stream(&mut self, h: &mut dyn Host) {
        self.stop_stream(h);
        self.close_music(h);
    }

    fn flush_stream_log(&mut self, h: &mut dyn Host) {
        if let Some(s) = self.stream.as_mut() {
            for l in s.log.drain(..) {
                h.log(&l);
            }
        }
    }

    // ------------------------------------------------------------------------------------------------- output

    /// The state the output should be in at NOW.
    fn wanted_state(&self, now: u64) -> MusicState {
        match &self.stream {
            None => MusicState::Stopped,
            Some(_) if self.user_paused => MusicState::Paused,
            Some(s) if s.paused_by_sender && !self.holds_output(now) => MusicState::Paused,
            Some(_) => MusicState::Playing,
        }
    }

    /// The sender paused and the output still goes on (PLAYING, writing silence): within [`SENDER_PAUSE_GRACE_US`]
    /// of the pause, or while playing again after PAUSED would need one of the last [`MUSIC_OPENS_KEPT_FREE`] opens
    /// of this minute.
    fn holds_output(&self, now: u64) -> bool {
        let Some(s) = self.stream.as_ref().filter(|s| s.paused_by_sender) else { return false };
        let playing = self.music.as_ref().is_some_and(|m| m.state == MusicState::Playing && (m.rate, m.channels) == s.output_format());
        if !playing {
            return false;
        }
        let in_grace = s.paused_at_us.is_some_and(|t| now < t.saturating_add(SENDER_PAUSE_GRACE_US));
        in_grace || self.music_opens_left(now) <= MUSIC_OPENS_KEPT_FREE
    }

    /// MUSIC_OPENs hassmic still allows in the minute up to NOW (by our own count of the ones that succeeded).
    pub(crate) fn music_opens_left(&self, now: u64) -> usize {
        let used = self.music_opens.iter().filter(|&&t| now < t.saturating_add(MUSIC_OPEN_WINDOW_US)).count();
        MUSIC_OPENS_PER_MINUTE.saturating_sub(used)
    }

    /// When the next MUSIC_OPEN is allowed again, if all of this minute's are used.
    fn music_open_frees_at(&self, now: u64) -> Option<u64> {
        if self.music_opens.len() < MUSIC_OPENS_PER_MINUTE {
            return None;
        }
        let oldest = *self.music_opens.front()?;
        let at = oldest.saturating_add(MUSIC_OPEN_WINDOW_US);
        (at > now).then_some(at)
    }

    /// When an output that goes on after the sender's pause is to be looked at again: the end of the grace, or (held
    /// for the opens) when the next of this minute's opens is a minute old; the first of them after the last tick.
    fn output_hold_due_us(&self) -> Option<u64> {
        let s = self.stream.as_ref().filter(|s| s.paused_by_sender)?;
        self.music.as_ref().filter(|m| m.state == MusicState::Playing)?;
        let after = self.last_tick_us;
        let grace_end = s.paused_at_us.map(|t| t.saturating_add(SENDER_PAUSE_GRACE_US));
        let opens_free = self.music_opens.iter().map(|t| t.saturating_add(MUSIC_OPEN_WINDOW_US));
        grace_end.into_iter().chain(opens_free).filter(|&t| t > after).min()
    }

    /// Bring the output (hassmic's music stream) in line with the stream and what it should do, and tell the host
    /// the state and what plays when either changed:
    ///
    /// - no stream: an output that plays stays open while it lingers after a TEARDOWN of the streams (silence),
    ///   any other closes (STOPPED);
    /// - open at another rate or channel count: opened anew;
    /// - the sender paused (rate 0, an immediate flush): it goes on PLAYING, writing silence, for
    ///   [`SENDER_PAUSE_GRACE_US`], and past that while playing again would need one of the last opens of the minute
    ///   ([`Receiver::holds_output`]); play back by then goes on in it, nothing reopened;
    /// - to play again after it said PAUSED (or was paused by hassmic): opened anew. hassmic drops what it reads
    ///   while it is not PLAYING (PROTOCOL.md "Music"; plugin.c `mstream_thread`), up to the socket's 32 kB, and
    ///   MUSIC_POS does not count it, so the frames we count and the frames it plays no longer match; a new stream
    ///   counts from 0 on both sides (one MUSIC_OPEN of its ten a minute);
    /// - open at the stream's format and playing: a new stream goes on in it, its frames counted from where the
    ///   output is (`Music::base`);
    /// - not open and to play: opened (unless a retry waits, or hassmic or another source paused it).
    pub(crate) fn update_output(&mut self, h: &mut dyn Host) {
        let now = h.now_us();
        let Some(fmt) = self.stream.as_ref().map(|s| s.output_format()) else {
            let keep = self.music.as_ref().is_some_and(|m| m.state == MusicState::Playing)
                && self.music_linger_until.is_some_and(|t| now < t);
            if !keep {
                self.close_music(h);
            }
            return;
        };
        self.music_linger_until = None;
        let want = self.wanted_state(now);
        let reopen = self
            .music
            .as_ref()
            .is_some_and(|m| (m.rate, m.channels) != fmt || (want == MusicState::Playing && m.state != MusicState::Playing));
        if reopen {
            if let Some(m) = self.music.take() {
                drop(m);
                h.music_close();
            }
        }
        match self.music.as_mut() {
            Some(m) => {
                if let Some(s) = self.stream.as_mut().filter(|s| s.output_changed) {
                    // the new player's frames start here in the stream
                    m.base = m.frames;
                    s.player.reset_output();
                    s.output_changed = false;
                }
            }
            None => {
                if want == MusicState::Playing && self.music_retry_us.is_none() {
                    self.open_music(h, fmt);
                }
            }
        }
        self.sync_music_state(h);
    }

    fn open_music(&mut self, h: &mut dyn Host, (rate, ch): (u32, u8)) {
        match h.music_open(rate, ch) {
            Ok(fd) => {
                let Some(o) = owned(fd) else { return };
                let sock = UnixStream::from(o);
                let fd = sock.as_raw_fd();
                self.music = Some(Music {
                    sock,
                    fd,
                    rate,
                    channels: ch,
                    pending: Vec::new(),
                    frames: 0,
                    base: 0,
                    // an open stream counts as playing until it says otherwise (PROTOCOL.md:351)
                    state: MusicState::Playing,
                    title: String::new(),
                    artist: String::new(),
                    pos_seen: false,
                    last_pos_frames: 0,
                    scratch: Vec::new(),
                });
                if let Some(s) = self.stream.as_mut() {
                    s.player.reset_output();
                    s.output_changed = false;
                }
                self.music_retry_us = None;
                let now = h.now_us();
                if self.music_opens.len() >= MUSIC_OPENS_PER_MINUTE {
                    self.music_opens.pop_front();
                }
                self.music_opens.push_back(now);
                h.log(&format!("airplay: output open, {rate} Hz, {ch} ch ({} more this minute)", self.music_opens_left(now)));
            }
            Err(HostError::Busy) => {
                // our own stream before is still playing out what was written: it ends within a moment
                self.music_retry_us = Some(h.now_us().saturating_add(MUSIC_BUSY_RETRY_US));
            }
            Err(HostError::Limit) => {
                // ten opens a minute (or four music plugins): again once the oldest of ours is a minute old
                let now = h.now_us();
                let at = self.music_open_frees_at(now).map_or(now.saturating_add(MUSIC_RETRY_US), |t| t.saturating_add(50_000));
                h.log(&format!(
                    "airplay: cannot open the output ({rate} Hz, {ch} ch): hassmic allows ten a minute; again in {:.1} s",
                    at.saturating_sub(now) as f64 / 1e6
                ));
                self.music_retry_us = Some(at);
            }
            Err(e) => {
                h.log(&format!("airplay: cannot open the output ({rate} Hz, {ch} ch): {e:?}"));
                self.music_retry_us = Some(h.now_us().saturating_add(MUSIC_RETRY_US));
            }
        }
    }

    pub(crate) fn close_music(&mut self, h: &mut dyn Host) {
        if let Some(m) = self.music.take() {
            h.music_state(MusicState::Stopped, &m.title, &m.artist);
            h.music_close();
            h.log("airplay: output closed");
        }
        self.music_retry_us = None;
        self.music_linger_until = None;
    }

    /// Tell the host the state and what plays, when either changed (hassmic's client keeps MUSIC_STATE to its five a
    /// second itself, the latest only).
    pub(crate) fn sync_music_state(&mut self, h: &mut dyn Host) {
        let state = self.wanted_state(h.now_us());
        let title = self.title.clone().filter(|t| !t.is_empty()).unwrap_or_else(|| "AirPlay".to_string());
        let artist = self.artist.clone().filter(|a| !a.is_empty()).unwrap_or_else(|| self.client_name.clone());
        let Some(m) = self.music.as_mut() else { return };
        // (lingering without a stream: it plays silence and says what it said)
        let state = if self.stream.is_none() { m.state } else { state };
        if m.state == state && m.title == title && m.artist == artist {
            return;
        }
        m.state = state;
        m.title = title;
        m.artist = artist;
        h.music_state(state, &m.title, &m.artist);
    }

    /// The music stream takes more: write what the player says plays next (silence until something is due).
    pub fn music_writable(&mut self, h: &mut dyn Host, fd: RawFd) {
        self.limited(h, |s, h| s.music_writable_impl(h, fd))
    }

    fn music_writable_impl(&mut self, h: &mut dyn Host, fd: RawFd) {
        let now_us = h.now_us();
        let Some(m) = self.music.as_mut() else { return };
        if m.fd != fd || m.state != MusicState::Playing {
            return;
        }
        let ch = usize::from(m.channels.max(1));
        let piece = usize::try_from(m.rate / (1000 / MUSIC_PIECE_MS)).unwrap_or(882).max(1);
        let most = usize::try_from(u64::from(m.rate) * u64::from(MUSIC_PER_EVENT_MS) / 1000).unwrap_or(13_230);
        let ptp = self.ptp.as_ref();
        let followed = self.followed_clocks.as_slice();
        let mut made = 0usize;
        let broken = loop {
            if !m.pending.is_empty() {
                if write_pending(&mut m.sock, &mut m.pending).is_err() {
                    break true;
                }
                if !m.pending.is_empty() {
                    break false;
                }
            }
            if made >= most {
                break false;
            }
            m.scratch.clear();
            let n = match self.stream.as_mut() {
                Some(s) if s.output_format() == (m.rate, m.channels) => {
                    let clock = s.player.anchor().map(|a| a.clock_id);
                    let m2l = |x: u64| {
                        let c = clock?;
                        master_to_local(ptp, followed, c, x).or_else(|| ptp?.startup_local_for(c, x))
                    };
                    s.player.fill(now_us, &m2l, &mut m.scratch, piece)
                }
                _ => {
                    m.scratch.resize(piece.saturating_mul(ch), 0);
                    piece
                }
            };
            if n == 0 {
                break false;
            }
            m.pending.reserve(m.scratch.len() * 2);
            for s in &m.scratch {
                m.pending.extend_from_slice(&s.to_le_bytes());
            }
            m.frames = m.frames.saturating_add(n as u64);
            made = made.saturating_add(n);
        };
        if broken {
            let started = self.music.as_ref().is_some_and(|m| m.pos_seen);
            if !started && self.music_start_failures < MUSIC_START_RETRIES {
                // hassmic's thread for the stream ended before its first MUSIC_POS: it could not open the speaker
                // (plugin.c mstream_thread: a failed plug_open ends the stream at once). Not another source's
                // doing: opened again in a moment, without pausing the sender
                self.music_start_failures = self.music_start_failures.saturating_add(1);
                h.log("airplay: the output ended before it played (the speaker did not open?): opening it again");
                if let Some(m) = self.music.take() {
                    drop(m);
                    h.music_close();
                }
                self.music_retry_us = Some(h.now_us().saturating_add(MUSIC_RETRY_US));
                return;
            }
            // another source took the speaker (another plugin opened a stream: ours ends, its writes fail with EPIPE,
            // PROTOCOL.md "Music"), or the host closed it. That is the owner's choice: we do not take the speaker
            // back on our own (an open would), but stay paused, and ask the sender to pause, until the sender or
            // hassmic plays again (rate 1 after 0, a new stream, RESUME)
            h.log("airplay: the output went away (another source took the speaker?): paused");
            if let Some(m) = self.music.take() {
                h.music_state(MusicState::Paused, &m.title, &m.artist);
                drop(m);
                h.music_close();
            }
            self.music_retry_us = None;
            if self.stream.is_some() {
                self.user_paused = true;
                self.remote_command_impl(h, REMOTE_PAUSE);
            }
            return;
        }
        self.resume_data(h);
    }

    /// MUSIC_POS: where the output is.
    pub fn music_pos(&mut self, _h: &mut dyn Host, frames: u64, at_us: u64, queued_us: u32) {
        let Some(m) = self.music.as_mut() else { return };
        // A late notification from a previous output can arrive during a reopen.
        // The speaker cannot have played more frames than the current output has produced.
        if frames > m.frames {
            return;
        }
        m.pos_seen = true;
        m.last_pos_frames = frames;
        self.music_start_failures = 0;
        if frames <= m.base {
            return;
        }
        if let Some(s) = self.stream.as_mut() {
            if s.output_format() == (m.rate, m.channels) {
                s.player.on_pos(frames - m.base, at_us, queued_us);
            }
        }
    }

    // ------------------------------------------------------------------------------------------- audio data

    fn data_accepted(&mut self, h: &mut dyn Host, fd: OwnedFd, peer: SocketAddrV4) {
        let ok = self.principal_client == Some(*peer.ip())
            && self.stream.as_ref().is_some_and(|s| s.kind == crate::stream::Kind::Buffered);
        if !ok {
            return;
        }
        let sock = TcpStream::from(fd);
        let fd = sock.as_raw_fd();
        if let Some(s) = self.stream.as_mut() {
            if let Some(old) = s.data.take() {
                h.unwatch(old.fd);
            }
            s.data = Some(crate::stream::DataConn { sock, fd, peer: *peer.ip(), inbuf: Vec::new(), watched: true });
            h.watch(fd);
        }
    }

    fn data_readable(&mut self, h: &mut dyn Host) {
        let now_ns = i64::try_from(h.now_us().saturating_mul(1000)).unwrap_or(i64::MAX);
        let ptp = self.ptp.as_ref();
        let followed = self.followed_clocks.as_slice();
        let Some(s) = self.stream.as_mut() else { return };
        let m2l = |c: u64, m: u64| master_to_local(ptp, followed, c, m);
        match s.pump_data(now_ns, &m2l) {
            Pump::Idle => {}
            Pump::Full => {
                if let Some(d) = s.data.as_mut() {
                    if d.watched {
                        d.watched = false;
                        h.unwatch(d.fd);
                    }
                }
            }
            Pump::Closed => {
                if let Some(d) = s.data.take() {
                    h.unwatch(d.fd);
                }
            }
        }
        self.after_audio(h);
    }

    /// A data connection that waited for room reads again once the player drained.
    pub(crate) fn resume_data(&mut self, h: &mut dyn Host) {
        let waiting = self
            .stream
            .as_ref()
            .is_some_and(|s| s.has_room() && s.data.as_ref().is_some_and(|d| !d.watched));
        if !waiting {
            return;
        }
        if let Some(d) = self.stream.as_mut().and_then(|s| s.data.as_mut()) {
            d.watched = true;
            h.watch(d.fd);
        }
        // what was read before it waited may be all there is: handle it now
        self.data_readable(h);
    }

    /// After audio came in: a change of format opens the output again; log lines go out.
    fn after_audio(&mut self, h: &mut dyn Host) {
        if self.stream.as_ref().is_some_and(|s| s.output_changed) {
            self.update_output(h);
        }
        if self.stream.as_ref().is_some_and(|s| !s.log.is_empty()) {
            self.flush_stream_log(h);
        }
    }

    fn rt_data_readable(&mut self, h: &mut dyn Host) {
        let buf = &mut self.rt_packet;
        let mut resends = Vec::new();
        let deciphered = |s: &Stream| s.stats.packets.saturating_sub(s.stats.decrypt_errors);
        let deciphered_before = self.stream.as_ref().map_or(0, deciphered);
        for _ in 0..UDP_DATAGRAMS_PER_EVENT {
            let Some(u) = self.rt_data.as_ref() else { return };
            match u.sock.recv_from(buf) {
                Ok((n, SocketAddr::V4(from))) => {
                    if Some(*from.ip()) != self.principal_client {
                        continue;
                    }
                    let now_us = h.now_us();
                    let now_ns = i64::try_from(now_us.saturating_mul(1000)).unwrap_or(i64::MAX);
                    let ptp = self.ptp.as_ref();
                    let followed = self.followed_clocks.as_slice();
                    let Some(s) = self.stream.as_mut().filter(|s| s.kind == crate::stream::Kind::Realtime) else {
                        continue;
                    };
                    let m2l = |c: u64, m: u64| master_to_local(ptp, followed, c, m);
                    if let Some(r) = s.realtime_packet(buf.get(..n).unwrap_or(&[]), false, now_ns, now_us, &m2l) {
                        resends.push(r);
                    }
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        for r in resends {
            if let Some(c) = self.rt_control.as_ref() {
                let req = ap_audio::resend_request(r.our_seq, r.first, r.count);
                let _ = h.udp_sendto(c.handle, *r.to.ip(), r.to.port(), &req);
            }
        }
        // a realtime stream the sender paused (rate 0) whose audio (packets sealed with its key) still comes well
        // after the pause: the sender plays it (shairport-sync never stops a realtime stream on rate 0; a sender
        // that never says rate 1 again would otherwise stay silent here). Its next sync packet anchors it.
        let now = h.now_us();
        let goes_on = self.stream.as_ref().is_some_and(|s| {
            s.kind == crate::stream::Kind::Realtime
                && s.paused_by_sender
                && deciphered(s) > deciphered_before
                && s.paused_at_us.is_some_and(|t| now >= t.saturating_add(RT_GOES_ON_US))
        });
        if goes_on {
            if let Some(s) = self.stream.as_mut() {
                s.sender_plays(now);
                let anchor = s.anchor;
                s.set_anchor(anchor, true);
            }
            h.log("airplay: the sender's realtime audio goes on after its pause: playing");
            self.update_output(h);
        }
        self.after_audio(h);
    }

    fn rt_control_readable(&mut self, h: &mut dyn Host) {
        let buf = &mut self.rt_packet;
        let mut resumed = false;
        for _ in 0..UDP_DATAGRAMS_PER_EVENT {
            let Some(u) = self.rt_control.as_ref() else { return };
            match u.sock.recv_from(buf) {
                Ok((n, SocketAddr::V4(from))) => {
                    if Some(*from.ip()) != self.principal_client {
                        continue;
                    }
                    let data = buf.get(..n).unwrap_or(&[]);
                    let now_us = h.now_us();
                    let now_ns = i64::try_from(now_us.saturating_mul(1000)).unwrap_or(i64::MAX);
                    let ptp = self.ptp.as_ref();
                    let followed = self.followed_clocks.as_slice();
                    let Some(s) = self.stream.as_mut().filter(|s| s.kind == crate::stream::Kind::Realtime) else {
                        continue;
                    };
                    if let Some(sync) = ap_audio::parse_realtime_sync(data) {
                        // the first sync packet after a (re)start (bit 0x10): the sender plays, whatever it said
                        if sync.sentinel && s.paused_by_sender {
                            s.sender_plays(now_us);
                            resumed = true;
                        }
                        let playing = s.play_enabled || resumed;
                        let a = sync.anchor();
                        s.set_anchor(Some(a), playing);
                        if !s.sync_logged {
                            s.sync_logged = true;
                            let maps = master_to_local(ptp, followed, a.clock_id, a.network_ns).is_some();
                            let m = ptp.and_then(|p| p.master()).map_or_else(|| "none yet".to_string(), |m| format!("{:016x}", m.clock_id));
                            h.log(&format!(
                                "airplay: realtime anchor (rtp {} at {}.{:09} on {:016x}{}; PTP master {m})",
                                a.rtp,
                                a.network_ns / 1_000_000_000,
                                a.network_ns % 1_000_000_000,
                                a.clock_id,
                                if maps { "" } else { ", not on a clock we follow yet" }
                            ));
                        }
                    } else if let Some(inner) = ap_audio::realtime_resent(data) {
                        let m2l = |c: u64, m: u64| master_to_local(ptp, followed, c, m);
                        let _ = s.realtime_packet(inner, true, now_ns, now_us, &m2l);
                    }
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        if resumed {
            // A restart marker after rate 0 has the same meaning as a new rate 1.
            // Regular sync packets and late audio cannot lift a local pause.
            self.user_paused = false;
            h.log("airplay: the sender's realtime stream starts again: playing");
            self.update_output(h);
        }
        self.after_audio(h);
    }

    // ------------------------------------------------------------------------------------- event connections

    /// A connection to an event port: it goes to the oldest session of its address still waiting for one (of the
    /// kind the port is for: `Some(true)` remote-control-only sessions, `Some(false)` the others, `None` any).
    /// Returns the connection if no session waits for it.
    fn event_accepted(&mut self, h: &mut dyn Host, fd: OwnedFd, peer: SocketAddrV4, rc: Option<bool>) -> Option<OwnedFd> {
        let now = h.now_us();
        self.awaiting_events.retain(|(_, _, since, _)| now.saturating_sub(*since) <= EVENT_WAIT_US);
        let Some(i) = self.awaiting_events.iter().position(|(_, ip, _, k)| ip == peer.ip() && rc.is_none_or(|r| r == *k)) else {
            return Some(fd);
        };
        let (owner, _, _, _) = self.awaiting_events.remove(i)?;
        let c = self.conns.iter().find(|c| c.id == owner)?;
        let cipher = c.secret.as_deref().map(SecureChannel::events);
        let sender = format!("{}:{}", c.peer.ip(), c.peer.port());
        let own_volume = c.volume;
        // one event connection a session (shairport-sync opens one port a session): a newer one replaces it; past
        // the cap the oldest that is not the principal's goes, never the principal's
        let mut k = 0;
        while k < self.events.len() {
            if self.events.get(k).is_some_and(|e| e.owner == owner) {
                let e = self.events.remove(k);
                h.unwatch(e.fd);
            } else {
                k += 1;
            }
        }
        if self.events.len() >= MAX_EVENT_CONNS {
            let victim = self.events.iter().position(|e| Some(e.owner) != self.principal)?;
            let e = self.events.remove(victim);
            h.unwatch(e.fd);
        }
        let sock = TcpStream::from(fd);
        let fd = sock.as_raw_fd();
        let mut e = EventConn { owner, sock, fd, cipher, raw: Vec::new(), out: Vec::new() };
        // ap2_event_receiver.c:189-206: right after the accept, POST /command {type: updateInfo, value: /info}
        // (sent only on an encrypted channel, as shairport-sync's write_encrypted does)
        if let (Some(cipher), Some(mut d)) = (e.cipher.as_mut(), self.current_device()) {
            d.initial_volume = self.suggested_volume(own_volume);
            let value = info::info_value(&d, Some(&sender));
            let mut cmd = plist::Dictionary::new();
            cmd.insert("type".into(), plist::Value::String("updateInfo".into()));
            cmd.insert("value".into(), value);
            let body = to_bplist(&plist::Value::Dictionary(cmd));
            let mut msg = format!(
                "POST /command RTSP/1.0\r\nContent-Length: {}\r\nContent-Type: application/x-apple-binary-plist\r\n\r\n",
                body.len()
            )
            .into_bytes();
            msg.extend_from_slice(&body);
            e.out = cipher.encrypt(&msg);
            if write_pending(&mut e.sock, &mut e.out).is_err() {
                return None;
            }
        }
        if h.tracing() {
            let sent = if e.cipher.is_some() { "POST /command updateInfo sent" } else { "not encrypted: nothing sent" };
            h.trace(&format!("event #{owner} {peer} open, {sent}"));
        }
        h.watch(fd);
        self.events.push(e);
        None
    }

    /// A connection to the remote-control port that is no event connection: the data connection of a type-130
    /// stream given a `dataPort` (session.rs), held open unread as shairport-sync holds its; anything else closes.
    fn rc_data_accepted(&mut self, fd: OwnedFd, peer: SocketAddrV4) {
        let Some(c) = self.conns.iter_mut().find(|c| c.rc_data_wanted && *c.peer.ip() == *peer.ip()) else { return };
        c.rc_data_wanted = false;
        let owner = c.id;
        if self.rc_data.len() >= MAX_RC_DATA_CONNS {
            self.rc_data.remove(0);
        }
        self.rc_data.push(RcData { owner, _sock: TcpStream::from(fd) });
    }

    fn event_readable(&mut self, h: &mut dyn Host, i: usize) {
        let Some(e) = self.events.get_mut(i) else { return };
        let (_, closed) = read_available(&mut e.sock, &mut e.raw, 64 * 1024);
        let mut bad = false;
        if let Some(c) = e.cipher.as_mut() {
            // the sender's answers (RTSP/1.0 200 OK) and anything else: read and let go
            match c.decrypt(&mut e.raw) {
                Ok(plain) if !plain.is_empty() && h.tracing() => {
                    let first = plain.split(|&b| b == b'\r' || b == b'\n').next().unwrap_or(&[]);
                    let first = crate::session::clip(&String::from_utf8_lossy(first.get(..first.len().min(80)).unwrap_or(&[])), 40);
                    h.trace(&format!("event #{} <- {first} ({} bytes)", e.owner, plain.len()));
                }
                Ok(_) => {}
                Err(_) => bad = true,
            }
        } else {
            e.raw.clear();
        }
        if closed || bad || e.raw.len() > EVENT_RAW_MAX {
            let e = self.events.remove(i);
            h.unwatch(e.fd);
        }
    }
}

fn fmt_port(p: Option<u16>) -> String {
    p.map_or_else(|| "-".to_string(), |p| p.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logbudget::tests::Logs;
    use crate::stream::{ssrc_format, Stream};
    use ap_ptp::msg::{build_announce, build_follow_up, build_sync, AnnounceSpec, ClockQuality, Timestamp};

    const S: u64 = 1_000_000_000;

    /// A device sending us PTP as the grandmaster GM: its clock reads MASTER0 at local START.
    struct Gm {
        ip: Ipv4Addr,
        gm: u64,
        start: u64,
        master0: u64,
        seq: u16,
    }

    impl Gm {
        fn master_at(&self, local: u64) -> u64 {
            self.master0 + (local - self.start)
        }
        /// SECS seconds of Announce (one a second) and Sync/Follow_Up (eight a second) from local FROM.
        fn drive(&mut self, c: &mut PtpClock, from: u64, secs: u64) {
            for i in 0..secs * 8 {
                let send = from + i * S / 8;
                self.seq = self.seq.wrapping_add(1);
                if i % 8 == 0 {
                    let a = build_announce(&AnnounceSpec {
                        sdo_major: 1,
                        domain: 0,
                        clock_id: self.gm,
                        port: 0x8005,
                        sequence: self.seq,
                        grandmaster: self.gm,
                        priority1: 248,
                        priority2: 248,
                        quality: ClockQuality { class: 248, accuracy: 0xFE, variance: 0x436A },
                        steps_removed: 0,
                        time_source: 0xA0,
                        log_interval: 0,
                        flags: 0x0408,
                    });
                    c.on_packet(320, self.ip, &a, send + 300_000);
                }
                let sync = build_sync(self.gm, 0x8005, self.seq, Timestamp::default(), true, 0);
                let fu = build_follow_up(self.gm, 0x8005, self.seq, Timestamp::from_ns(self.master_at(send)), 0, &[]);
                c.on_packet(319, self.ip, &sync, send + 300_000);
                c.on_packet(320, self.ip, &fu, send + 350_000);
                if i % 8 == 4 {
                    c.on_tick(send);
                }
            }
        }
    }

    #[test]
    fn rebasing_an_anchor_keeps_its_instant() {
        let a = Anchor { rtp: 7, network_ns: 5_000 * S, clock_id: 0xA };
        // at the same instant A reads 5000.5 s and B 77.25 s
        let b = rebase_anchor_clock(a, 5_000 * S + S / 2, 77 * S + S / 4, 0xB).unwrap();
        // (the anchor, half a second before A's reading, is half a second before B's: 76.75 s)
        assert_eq!(b, Anchor { rtp: 7, network_ns: 76 * S + 3 * S / 4, clock_id: 0xB });
        assert!(rebase_anchor_clock(Anchor { rtp: 0, network_ns: 1, clock_id: 1 }, 10, 0, 2).is_none(), "before 0");
        assert!(rebase_anchor_clock(Anchor { rtp: 0, network_ns: u64::MAX, clock_id: 1 }, 0, 10, 2).is_none(), "past u64");
    }

    #[test]
    fn a_grandmaster_change_moves_the_anchor_and_old_timelines_are_never_mapped_through_another() {
        let sender = Ipv4Addr::new(192, 168, 1, 10);
        let t0 = 1_000 * S;
        let mut c = PtpClock::new(0x0200_00FF_FE00_0001);
        c.set_peers(&[sender]);
        let mut a = Gm { ip: sender, gm: 0xA0A0, start: t0, master0: 5_000 * S, seq: 0 };
        a.drive(&mut c, t0, 6);
        assert_eq!(c.master().map(|m| m.clock_id), Some(0xA0A0));

        let mut rx = Receiver::new(Config {
            name: "t".into(),
            volume_mode: VolumeMode::Ignore,
            latency_offset_ms: 0,
            rtsp_entry: 0,
            event_entry: 1,
            data_entry: 2,
            rc_entry: None,
            rt_data_udp: 0,
            rt_control_udp: 1,
        });
        let mut h = Logs::default();
        rx.ptp = Some(c);
        rx.ptp_log(&mut h);
        // frame 1000 plays at local t0 + 60 s, on A's timeline
        let due_local = t0 + 60 * S;
        let mut st = Stream::buffered(ssrc_format(0x1600_0000), None, 0, 1.0);
        st.set_anchor(Some(Anchor { rtp: 1000, network_ns: a.master_at(due_local), clock_id: 0xA0A0 }), true);
        rx.stream = Some(st);

        // the sender becomes grandmaster B, an unrelated timeline
        let mut b = Gm { ip: sender, gm: 0xB0B0, start: t0, master0: 77 * S, seq: 5000 };
        let mut c = rx.ptp.take().unwrap();
        b.drive(&mut c, t0 + 6 * S, 20);
        assert_eq!(c.master().map(|m| m.clock_id), Some(0xB0B0));
        rx.ptp = Some(c);
        rx.ptp_log(&mut h);
        assert_eq!(rx.followed_clocks, vec![0xA0A0, 0xB0B0]);
        h.now.set((t0 + 26 * S) / 1000);
        rx.move_anchor_to_master(&mut h);
        let moved = rx.stream.as_ref().and_then(|s| s.player.anchor()).unwrap();
        assert_eq!((moved.rtp, moved.clock_id), (1000, 0xB0B0));
        assert!(moved.network_ns.abs_diff(b.master_at(due_local)) < 1_000_000, "the same instant on B's timeline");
        assert_eq!(rx.stream.as_ref().and_then(|s| s.anchor).map(|a| a.clock_id), Some(0xB0B0));
        let followed = rx.followed_clocks.clone();
        let p = rx.ptp.as_ref();
        let l = master_to_local(p, &followed, moved.clock_id, moved.network_ns).unwrap();
        assert!(l.abs_diff(due_local) < 1_000_000);

        // ten minutes on, A's line is forgotten: an anchor on A maps through nothing (silence), never through B's
        let mut c = rx.ptp.take().unwrap();
        b.drive(&mut c, t0 + 26 * S, 620);
        let old = a.master_at(t0 + 700 * S);
        assert!(c.master_to_local_for(0xA0A0, old).is_none(), "A forgotten");
        assert!(master_to_local(Some(&c), &followed, 0xA0A0, old).is_none());
        // a timeline never followed maps through the current master, as shairport-sync does
        assert!(master_to_local(Some(&c), &followed, 0xDEAD, b.master_at(t0 + 700 * S)).is_some());
    }

    // ------------------------------------------------------------------------------------- the identity's device

    fn rx() -> Receiver {
        Receiver::new(Config {
            name: "t".into(),
            volume_mode: VolumeMode::Ignore,
            latency_offset_ms: 0,
            rtsp_entry: 0,
            event_entry: 1,
            data_entry: 2,
            rc_entry: None,
            rt_data_udp: 0,
            rt_control_udp: 1,
        })
    }

    /// A host on the device FINGERPRINT, its storage empty.
    fn on(fingerprint: Option<&str>) -> Logs {
        Logs { fingerprint: fingerprint.map(str::to_string), ..Logs::default() }
    }

    fn stored(h: &Logs) -> Identity {
        Identity::from_bytes(h.store.get(IDENTITY_KEY).expect("an identity is stored")).expect("it reads")
    }

    fn host_key(h: &Logs) -> Option<&[u8]> {
        h.store.get(IDENTITY_HOST_KEY).map(Vec::as_slice)
    }

    #[test]
    fn a_fresh_store_gets_an_identity_bound_to_its_device() {
        let mut h = on(Some("kitchen-echo"));
        let id = rx().load_identity(&mut h);
        assert_eq!(stored(&h).device_id, id.device_id);
        assert_eq!(stored(&h).public_key(), id.public_key());
        assert_eq!(host_key(&h), Some(&b"kitchen-echo"[..]));
        assert!(h.lines.is_empty(), "{:?}", h.lines);
    }

    #[test]
    fn a_restart_on_the_same_device_keeps_the_identity() {
        let mut h = on(Some("kitchen-echo"));
        let first = rx().load_identity(&mut h);
        let again = rx().load_identity(&mut h);
        assert_eq!(again.device_id, first.device_id);
        assert_eq!(again.pi, first.pi);
        assert_eq!(again.public_key(), first.public_key());
        assert_eq!(host_key(&h), Some(&b"kitchen-echo"[..]));
        assert!(h.lines.is_empty(), "{:?}", h.lines);
    }

    #[test]
    fn an_identity_copied_from_another_device_is_made_anew() {
        let mut kitchen = on(Some("kitchen-echo"));
        let theirs = rx().load_identity(&mut kitchen);
        // "Copy plugins": the bedroom Echo gets the kitchen's storage as it is
        let mut bedroom = Logs { store: kitchen.store.clone(), ..on(Some("bedroom-echo")) };
        let ours = rx().load_identity(&mut bedroom);
        assert_ne!(ours.device_id, theirs.device_id);
        assert_ne!(ours.pi, theirs.pi);
        assert_ne!(ours.public_key(), theirs.public_key());
        assert_eq!(stored(&bedroom).device_id, ours.device_id);
        assert_eq!(host_key(&bedroom), Some(&b"bedroom-echo"[..]));
        assert_eq!(bedroom.lines.len(), 1, "{:?}", bedroom.lines);
        assert!(bedroom.lines[0].contains("made on another device"), "{:?}", bedroom.lines);
        assert!(bedroom.lines[0].contains(&theirs.device_id), "{:?}", bedroom.lines);
        // and it stays the bedroom's from then on
        let again = rx().load_identity(&mut bedroom);
        assert_eq!(again.device_id, ours.device_id);
        assert_eq!(bedroom.lines.len(), 1, "{:?}", bedroom.lines);
        // the kitchen's own is untouched
        assert_eq!(rx().load_identity(&mut kitchen).device_id, theirs.device_id);
    }

    #[test]
    fn an_identity_kept_before_fingerprints_stays_and_is_bound_to_its_device() {
        // what 0.1.1 kept: the identity alone
        let old = Identity::try_generate().unwrap();
        let mut h = on(Some("office-echo"));
        h.store.insert(IDENTITY_KEY.into(), old.to_bytes());
        let id = rx().load_identity(&mut h);
        assert_eq!(id.device_id, old.device_id);
        assert_eq!(id.pi, old.pi);
        assert_eq!(id.public_key(), old.public_key());
        assert_eq!(host_key(&h), Some(&b"office-echo"[..]));
        assert!(h.lines.is_empty(), "{:?}", h.lines);
        // and is checked from then on: a copy of it made now is made anew elsewhere
        let mut other = Logs { store: h.store.clone(), ..on(Some("bedroom-echo")) };
        assert_ne!(rx().load_identity(&mut other).device_id, old.device_id);
    }

    #[test]
    fn a_host_that_cannot_tell_its_device_keeps_what_is_stored() {
        let mut h = on(None);
        let first = rx().load_identity(&mut h);
        assert_eq!(host_key(&h), None);
        // a store with another device's fingerprint beside it is taken as it is: there is nothing to compare with
        h.store.insert(IDENTITY_HOST_KEY.into(), b"kitchen-echo".to_vec());
        assert_eq!(rx().load_identity(&mut h).device_id, first.device_id);
        // and an empty fingerprint is none
        let mut e = Logs { store: h.store.clone(), ..on(Some("")) };
        assert_eq!(rx().load_identity(&mut e).device_id, first.device_id);
    }
}
