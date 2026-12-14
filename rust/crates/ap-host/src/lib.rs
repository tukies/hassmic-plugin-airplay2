//! What the AirPlay engine asks of whatever runs it: hassmic's broker on an Echo (`hosts::hassmic`) or plain Linux
//! (`hosts::standalone`). Binding interface: see docs/DESIGN.md.
//!
//! Every time is CLOCK_MONOTONIC. Every descriptor returned is the caller's to own and close (wrap it in `OwnedFd`)
//! and arrives non-blocking; never try to change that (F_SETFL is refused in the sandbox).

use std::net::Ipv4Addr;
use std::os::fd::RawFd;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostError {
    /// not a capability or entry the plugin has, or an address it may not reach
    Denied,
    /// malformed, or before READY
    Bad,
    /// open already, or over a rate
    Busy,
    /// no room (ports, streams)
    Limit,
    NotFound,
    Failed,
    Unset,
    /// this host cannot do it at all
    Unsupported,
    /// an errno
    Io(i32),
}

pub type HostResult<T> = Result<T, HostError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MusicState {
    Playing,
    Paused,
    Stopped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MusicCmd {
    Pause,
    Resume,
    Stop,
    Next,
    Previous,
}

/// A UDP socket of the plugin's own (hassmic's net.udp): `handle` names it to `udp_peer`/`udp_sendto`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpSock {
    pub fd: RawFd,
    pub port: u16,
    pub handle: u32,
}

pub trait Host {
    /// CLOCK_MONOTONIC, microseconds
    fn now_us(&self) -> u64;
    /// one line into the host's log (hassmic keeps 50 a minute: log changes of state, not events)
    fn log(&mut self, line: &str);
    /// Whether the host takes the receiver's per-request trace ([`Host::trace`]): the receiver formats nothing when
    /// it does not. Default: no (hassmic keeps 50 log lines a minute; the standalone host says yes with `-v`).
    fn tracing(&self) -> bool {
        false
    }
    /// One trace line: an RTSP request and its answer, a connection opened or closed. Never held to the
    /// receiver's log budget: a host that says [`Host::tracing`] limits them itself. It never carries a key, a
    /// pairing body or a metadata value (only names, lengths and the volume).
    fn trace(&mut self, line: &str) {
        let _ = line;
    }

    /// listen on the TCP port of net.listen's ENTRY; connections arrive as `Receiver::accepted`
    fn listen(&mut self, entry: u8) -> HostResult<u16>;
    /// announce (again) net.announce's ENTRY as NAME with these TXT items ("key=value")
    fn announce(&mut self, entry: u8, name: &str, txt: &[String]) -> HostResult<()>;
    fn withdraw(&mut self, entry: u8);

    /// a UDP socket bound to PTP's port 319 or 320 (receive with recv/recvfrom)
    fn ptp_open(&mut self, port: u16) -> HostResult<RawFd>;
    /// one datagram out of the PTP socket of port FROM to TO:PORT (319 or 320); hassmic allows 20 a second
    fn ptp_send(&mut self, from: u16, to: Ipv4Addr, port: u16, data: &[u8]) -> HostResult<()>;

    /// a UDP port of the plugin's own (net.udp's ENTRY)
    fn udp_open(&mut self, entry: u8) -> HostResult<UdpSock>;
    /// fix the socket's peer: `send` on its fd then reaches TO:PORT only
    fn udp_peer(&mut self, handle: u32, to: Ipv4Addr, port: u16) -> HostResult<()>;
    /// one datagram to TO:PORT without fixing the peer (hassmic: 50 a second)
    fn udp_sendto(&mut self, handle: u32, to: Ipv4Addr, port: u16, data: &[u8]) -> HostResult<()>;

    /// the speaker: a stream socket taking s16le interleaved at RATE and CHANNELS; `Receiver::music_writable` says
    /// when it takes more, `Receiver::music_pos` where it is
    fn music_open(&mut self, rate: u32, channels: u8) -> HostResult<RawFd>;
    fn music_state(&mut self, state: MusicState, title: &str, artist: &str);
    fn music_close(&mut self);
    /// the device's own volume, 0..100 (hassmic: five a second, twenty a minute)
    fn volume_set(&mut self, percent: u8) -> HostResult<()>;

    fn store_get(&mut self, key: &str) -> HostResult<Option<Vec<u8>>>;
    fn store_put(&mut self, key: &str, value: &[u8]) -> HostResult<()>;
    /// What tells this device from another that may hold a copy of the plugin's storage (hassmic copies it from one
    /// Echo to another on "Copy plugins"), the same across restarts and address changes: hassmic's node name for
    /// the Echo. None (the default): the host cannot tell, and what is stored is taken as this device's.
    fn fingerprint(&self) -> Option<String> {
        None
    }

    /// poll FD for reading: `Receiver::readable(fd)` runs when it has something. `unwatch` before closing it
    fn watch(&mut self, fd: RawFd);
    fn unwatch(&mut self, fd: RawFd);
}
