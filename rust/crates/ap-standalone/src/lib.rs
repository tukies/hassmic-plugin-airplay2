//! `ap_host::Host` on a normal OS (Linux, macOS): real TCP/UDP sockets, mDNS through the `mdns-sd` crate, music to
//! `aplay` (or stdout, a file, nowhere), storage in a directory, and a poll(2) loop that hands the receiver the same
//! events hassmic's client does. See docs/DESIGN.md, section F.
//!
//! This crate never runs inside hassmic's sandbox: it creates sockets, spawns processes and writes files.

pub mod args;
pub mod music;
pub mod store;
mod sys;

use std::collections::HashMap;
use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, UdpSocket};
use std::os::fd::{AsRawFd, IntoRawFd, OwnedFd, RawFd};
use std::process::{Child, Command, Stdio};

use ap_host::{Host, HostError, HostResult, MusicState, UdpSock};

pub use args::{parse_args, Config, Output, VolumeChoice, USAGE};
use music::Music;
use store::Store;

/// the mDNS service types of net.announce's entries, as the plugin's manifest has them (both on listen entry 0)
pub const ANNOUNCE_TYPES: [&str; 2] = ["_airplay._tcp.local.", "_raop._tcp.local."];
/// PTP's ports as the receiver names them
pub const PTP_EVENT_PORT: u16 = 319;
pub const PTP_GENERAL_PORT: u16 = 320;
/// hassmic's rates, emulated so a receiver that is too eager shows up here too
const PTP_SEND_PER_S: u32 = 20;
const UDP_SENDTO_PER_S: u32 = 50;
const VOLUME_PER_S: u32 = 5;
/// `-v`'s trace lines a second at most: far above what a real session sends (a few requests a second), low enough
/// that a peer flooding tiny requests cannot fill a disk or stall the loop on stderr ([`TraceLimit`])
const TRACE_PER_S: u32 = 300;
const TICK_US: u64 = 1_000_000;
const ACCEPTS_PER_WAKE: usize = 16;

/// What the loop hands the handler.
#[derive(Debug)]
pub enum Event {
    /// a connection to listen entry ENTRY (non-blocking, the handler's to own)
    Accepted { entry: u8, fd: OwnedFd, peer: SocketAddrV4 },
    /// a watched descriptor has something to read (or an error / hang-up)
    Readable(RawFd),
    /// the music stream (the fd `music_open` returned) takes more
    MusicWritable(RawFd),
    /// where the music stream is, five times a second while it is open
    MusicPos { frames: u64, at_us: u64, queued_us: u32 },
    /// once a second
    Tick,
    /// the time `set_wakeup` named has come
    Wakeup,
    /// SIGINT or SIGTERM
    Signal,
}

struct Rate {
    per_s: u32,
    window_us: u64,
    count: u32,
}

impl Rate {
    fn new(per_s: u32) -> Self {
        Rate { per_s, window_us: 0, count: 0 }
    }
    fn take(&mut self, now_us: u64) -> bool {
        if now_us.saturating_sub(self.window_us) >= 1_000_000 {
            self.window_us = now_us;
            self.count = 0;
        }
        if self.count >= self.per_s {
            return false;
        }
        self.count = self.count.saturating_add(1);
        true
    }
}

/// What the Host contract asks of a host that traces (ap_host::Host::trace): its own limit. At most
/// [`TRACE_PER_S`] lines a second; the rest are counted and the count is said before the next line let through, or
/// from the loop's tick once the second they were dropped in is over ([`TraceLimit::pending`]), whichever is first:
/// a flood that stops is still accounted for.
struct TraceLimit {
    rate: Rate,
    dropped: u64,
}

impl TraceLimit {
    fn new(per_s: u32) -> Self {
        TraceLimit { rate: Rate::new(per_s), dropped: 0 }
    }

    /// Whether a line at NOW_US is written, and how many were dropped before it (to say first) when it is.
    fn admit(&mut self, now_us: u64) -> (bool, Option<u64>) {
        if !self.rate.take(now_us) {
            self.dropped = self.dropped.saturating_add(1);
            return (false, None);
        }
        let d = std::mem::take(&mut self.dropped);
        (true, (d > 0).then_some(d))
    }

    /// The count of the lines dropped, to say now (and forget), once the second they were dropped in is over.
    fn pending(&mut self, now_us: u64) -> Option<u64> {
        if self.dropped == 0 || now_us.saturating_sub(self.rate.window_us) < 1_000_000 {
            return None;
        }
        Some(std::mem::take(&mut self.dropped))
    }
}

struct Listener {
    entry: u8,
    sock: TcpListener,
    port: u16,
}

struct Udp {
    handle: u32,
    sock: UdpSocket,
}

pub struct StandaloneHost {
    cfg: Config,
    store: Store,
    listeners: Vec<Listener>,
    /// PTP's 319 / 320 → our copy of the socket (for ptp_send)
    ptp: HashMap<u16, UdpSocket>,
    udp: Vec<Udp>,
    next_udp_handle: u32,
    watched: Vec<RawFd>,
    music: Option<Music>,
    /// spawned processes (aplay, amixer) to reap
    children: Vec<Child>,
    mdns: Option<mdns_sd::ServiceDaemon>,
    /// entry → the fullname announced
    announced: HashMap<u8, String>,
    wakeup_us: Option<u64>,
    quit: bool,
    ptp_rate: Rate,
    udp_rate: Rate,
    volume_rate: Rate,
    trace_limit: TraceLimit,
    last_music_state: Option<(MusicState, String, String)>,
}

fn io_err(e: io::Error) -> HostError {
    match e.kind() {
        io::ErrorKind::AddrInUse => HostError::Busy,
        io::ErrorKind::PermissionDenied => HostError::Denied,
        io::ErrorKind::NotFound => HostError::NotFound,
        _ => e.raw_os_error().map_or(HostError::Failed, HostError::Io),
    }
}

impl StandaloneHost {
    pub fn new(cfg: Config) -> io::Result<Self> {
        let mdns = if cfg.mdns {
            let d = mdns_sd::ServiceDaemon::new().map_err(|e| io::Error::other(e.to_string()))?;
            if let Some(ifname) = &cfg.interface {
                let _ = d.disable_interface(mdns_sd::IfKind::All);
                let _ = d.enable_interface(mdns_sd::IfKind::Name(ifname.clone()));
            } else if let Some(ip) = cfg.ip {
                let _ = d.disable_interface(mdns_sd::IfKind::All);
                let _ = d.enable_interface(mdns_sd::IfKind::Addr(ip.into()));
            }
            Some(d)
        } else {
            None
        };
        Ok(StandaloneHost {
            store: Store::new(&cfg.state_dir),
            cfg,
            listeners: Vec::new(),
            ptp: HashMap::new(),
            udp: Vec::new(),
            next_udp_handle: 1,
            watched: Vec::new(),
            music: None,
            children: Vec::new(),
            mdns,
            announced: HashMap::new(),
            wakeup_us: None,
            quit: false,
            ptp_rate: Rate::new(PTP_SEND_PER_S),
            udp_rate: Rate::new(UDP_SENDTO_PER_S),
            volume_rate: Rate::new(VOLUME_PER_S),
            trace_limit: TraceLimit::new(TRACE_PER_S),
            last_music_state: None,
        })
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// a line only with -v
    pub fn debug(&mut self, line: &str) {
        if self.cfg.verbose {
            self.log(line);
        }
    }

    /// the address and mask to give the receiver as hassmic's NET: --ip, else --interface's, else the first
    /// IPv4 address that is not loopback
    pub fn local_net(&self) -> Option<(Ipv4Addr, Ipv4Addr)> {
        let ifs = if_addrs::get_if_addrs().ok()?;
        let v4 = ifs.iter().filter_map(|i| match &i.addr {
            if_addrs::IfAddr::V4(a) if !i.is_loopback() => Some((i.name.as_str(), a.ip, a.netmask)),
            _ => None,
        });
        let v4: Vec<_> = v4.collect();
        if let Some(ip) = self.cfg.ip {
            return Some(v4.iter().find(|(_, a, _)| *a == ip).map_or((ip, Ipv4Addr::new(255, 255, 255, 0)), |x| (x.1, x.2)));
        }
        if let Some(name) = &self.cfg.interface {
            return v4.iter().find(|(n, _, _)| n == name).map(|x| (x.1, x.2));
        }
        v4.first().map(|x| (x.1, x.2))
    }

    /// The last MUSIC_STATE the receiver gave: (state, title, artist).
    pub fn last_music_state(&self) -> Option<&(MusicState, String, String)> {
        self.last_music_state.as_ref()
    }

    /// Frames of the open music stream handed to the output so far (the file output's frames of this stream), if one
    /// is open: a test maps MUSIC_POS frames to the output this way.
    pub fn music_relayed_frames(&self) -> Option<u64> {
        self.music.as_ref().map(|m| m.model.relayed())
    }

    /// the TCP port listen ENTRY has, if it listens
    pub fn listen_port(&self, entry: u8) -> Option<u16> {
        self.listeners.iter().find(|l| l.entry == entry).map(|l| l.port)
    }

    /// the port actually bound for PTP's 319 or 320 (differs with --ptp-*-port)
    pub fn ptp_local_port(&self, port: u16) -> Option<u16> {
        self.ptp.get(&port).and_then(|s| s.local_addr().ok()).map(|a| a.port())
    }

    /// wake the loop (with `Event::Wakeup`) by this CLOCK_MONOTONIC µs; the receiver's `next_wakeup_us()`
    pub fn set_wakeup(&mut self, at_us: Option<u64>) {
        self.wakeup_us = at_us;
    }

    /// end `run` after the current event
    pub fn quit(&mut self) {
        self.quit = true;
    }

    fn reap(&mut self) {
        self.children.retain_mut(|c| !matches!(c.try_wait(), Ok(Some(_)) | Err(_)));
    }

    fn announce_inner(&mut self, entry: u8, name: &str, txt: &[String]) -> HostResult<()> {
        let ty = *ANNOUNCE_TYPES.get(usize::from(entry)).ok_or(HostError::Denied)?;
        let port = self.listen_port(0).ok_or(HostError::Bad)?;
        if name.is_empty() || name.len() > 63 {
            return Err(HostError::Bad);
        }
        if txt.len() > 32 || txt.iter().map(|t| t.len().saturating_add(1)).sum::<usize>() > 1300 {
            return Err(HostError::Bad);
        }
        let mut props = Vec::with_capacity(txt.len());
        for t in txt {
            if t.is_empty() || t.len() > 255 {
                return Err(HostError::Bad);
            }
            props.push(match t.split_once('=') {
                Some((k, v)) => mdns_sd::TxtProperty::from((k, v)),
                None => mdns_sd::TxtProperty::from(t.as_str()),
            });
        }
        let Some(daemon) = &self.mdns else {
            self.debug(&format!("announce {entry} {ty} {name:?} (mdns off)"));
            return Ok(());
        };
        let host = format!("{}.local.", host_label(&self.cfg.name));
        let addrs: Vec<std::net::IpAddr> = self.cfg.ip.map(|i| vec![i.into()]).unwrap_or_default();
        let info = mdns_sd::ServiceInfo::new(ty, name, &host, &addrs[..], port, props).map_err(|e| {
            let _ = writeln!(io::stderr(), "mdns: {e}");
            HostError::Bad
        })?;
        let info = if addrs.is_empty() { info.enable_addr_auto() } else { info };
        let full = info.get_fullname().to_string();
        if let Some(old) = self.announced.get(&entry) {
            if *old != full {
                let _ = daemon.unregister(old);
            }
        }
        daemon.register(info).map_err(|e| {
            let _ = writeln!(io::stderr(), "mdns: {e}");
            HostError::Failed
        })?;
        self.announced.insert(entry, full.clone());
        self.log(&format!("announced {full} on port {port}"));
        Ok(())
    }

    /// Run until `quit()`: poll the listeners, the watched descriptors and the music stream, and hand what happens
    /// to HANDLER, as hassmic's client hands it to the plugin.
    pub fn run(&mut self, mut handler: impl FnMut(&mut StandaloneHost, Event)) {
        sys::catch_signals();
        self.quit = false;
        let mut next_tick = sys::now_us().saturating_add(TICK_US);
        while !self.quit {
            let now = sys::now_us();
            self.reap();
            let mut pump_wake = None;
            let mut finished = false;
            if let Some(m) = self.music.as_mut() {
                let p = m.pump(now);
                pump_wake = p.wake_us;
                finished = m.finished();
                if p.broke {
                    self.log("music: the output went away; going on without it");
                }
            }
            if finished {
                self.music = None;
                self.debug("music: played out");
            }

            // what to wait for
            let mut fds: Vec<sys::PollFd> = Vec::new();
            enum Src {
                Listen(usize),
                Watch(RawFd),
                MusicOut(RawFd),
                Pump,
            }
            let mut srcs: Vec<Src> = Vec::new();
            for (i, l) in self.listeners.iter().enumerate() {
                fds.push(sys::PollFd { fd: l.sock.as_raw_fd(), events: sys::POLLIN, revents: 0 });
                srcs.push(Src::Listen(i));
            }
            for &fd in &self.watched {
                fds.push(sys::PollFd { fd, events: sys::POLLIN, revents: 0 });
                srcs.push(Src::Watch(fd));
            }
            let mut deadline = next_tick;
            if let Some(w) = self.wakeup_us {
                deadline = deadline.min(w);
            }
            if let Some(w) = pump_wake {
                deadline = deadline.min(w);
            }
            if let Some(m) = &self.music {
                if !m.closing {
                    deadline = deadline.min(m.next_pos_us);
                    if m.playing {
                        if now >= m.quiet_until_us {
                            if let Some(fd) = m.writable_fd() {
                                fds.push(sys::PollFd { fd, events: sys::POLLOUT, revents: 0 });
                                srcs.push(Src::MusicOut(m.theirs_raw));
                            }
                        } else {
                            deadline = deadline.min(m.quiet_until_us);
                        }
                    }
                }
                if let Some(fd) = m.read_fd() {
                    fds.push(sys::PollFd { fd, events: sys::POLLIN, revents: 0 });
                    srcs.push(Src::Pump);
                }
                if let Some(fd) = m.sink_fd() {
                    fds.push(sys::PollFd { fd, events: sys::POLLOUT, revents: 0 });
                    srcs.push(Src::Pump);
                }
            }
            let wait_us = deadline.saturating_sub(now);
            let timeout_ms = i32::try_from(wait_us.saturating_add(999) / 1000).unwrap_or(1000).min(1000);
            if let Err(e) = sys::poll(&mut fds, timeout_ms) {
                self.log(&format!("poll: {e}"));
                std::thread::sleep(std::time::Duration::from_millis(10));
                continue;
            }

            // what happened
            let mut events: Vec<Event> = Vec::new();
            if sys::take_signal() {
                events.push(Event::Signal);
            }
            let mut dead: Vec<RawFd> = Vec::new();
            for (p, s) in fds.iter().zip(srcs.iter()) {
                if p.revents == 0 {
                    continue;
                }
                match *s {
                    Src::Listen(i) => {
                        let Some(l) = self.listeners.get(i) else { continue };
                        for _ in 0..ACCEPTS_PER_WAKE {
                            match l.sock.accept() {
                                Ok((stream, SocketAddr::V4(peer))) => {
                                    if stream.set_nonblocking(true).is_ok() {
                                        events.push(Event::Accepted { entry: l.entry, fd: stream.into(), peer });
                                    }
                                }
                                Ok(_) => {}
                                Err(_) => break,
                            }
                        }
                    }
                    Src::Watch(fd) => {
                        if p.revents & sys::POLLNVAL != 0 {
                            dead.push(fd);
                        } else {
                            events.push(Event::Readable(fd));
                        }
                    }
                    Src::MusicOut(fd) => events.push(Event::MusicWritable(fd)),
                    Src::Pump => {}
                }
            }
            for fd in dead {
                self.watched.retain(|&w| w != fd);
                self.log(&format!("fd {fd} closed while watched; unwatched"));
            }
            let now = sys::now_us();
            if let Some(m) = self.music.as_mut() {
                // move what came in before saying where the speaker is
                let _ = m.pump(now);
                if !m.closing && now >= m.next_pos_us {
                    let (frames, queued_us) = m.pos(now);
                    events.push(Event::MusicPos { frames, at_us: now, queued_us });
                    m.next_pos_us = m.next_pos_us.saturating_add(music::POS_INTERVAL_US).max(now);
                }
            }
            if self.wakeup_us.is_some_and(|w| now >= w) {
                self.wakeup_us = None;
                events.push(Event::Wakeup);
            }
            if now >= next_tick {
                next_tick = next_tick.saturating_add(TICK_US).max(now);
                events.push(Event::Tick);
                // trace lines dropped in a second now over, with no line after them to say so
                if let Some(n) = self.trace_limit.pending(now) {
                    self.log(&format!("trace: {n} lines dropped (more than {TRACE_PER_S} a second)"));
                }
            }

            for ev in events {
                match ev {
                    // a descriptor unwatched by an earlier event of this round is not reported
                    Event::Readable(fd) if !self.watched.contains(&fd) => continue,
                    Event::MusicWritable(fd) => {
                        let Some(m) = self.music.as_ref() else { continue };
                        if m.closing || !m.playing || m.theirs_raw != fd {
                            continue;
                        }
                        let before = m.in_socket();
                        handler(self, Event::MusicWritable(fd));
                        // hassmic reads a piece smaller than 5 ms again 5 ms later at the earliest: do the same, so
                        // a player with nothing to write does not spin the loop
                        if let Some(m) = self.music.as_mut() {
                            let wrote = m.in_socket().saturating_sub(before);
                            if wrote < m.bytes_for_us(5_000) {
                                m.quiet_until_us = sys::now_us().saturating_add(5_000);
                            }
                        }
                    }
                    ev => handler(self, ev),
                }
                if self.quit {
                    break;
                }
            }
        }
    }
}

/// a DNS label from a name: letters, digits and '-'
fn host_label(name: &str) -> String {
    let mut s: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' })
        .collect();
    s = s.trim_matches('-').to_string();
    s.truncate(50);
    if s.is_empty() {
        s.push_str("airplay");
    }
    s
}

impl Drop for StandaloneHost {
    fn drop(&mut self) {
        if let Some(d) = self.mdns.take() {
            for full in self.announced.values() {
                let _ = d.unregister(full);
            }
            let _ = d.shutdown();
        }
    }
}

impl Host for StandaloneHost {
    fn now_us(&self) -> u64 {
        sys::now_us()
    }

    fn log(&mut self, line: &str) {
        let t = sys::now_us();
        // never eprintln!: it panics when stderr fails, and a panic aborts
        let _ = writeln!(io::stderr(), "[{:>6}.{:03}] {}", t / 1_000_000, (t / 1000) % 1000, line);
    }

    // -v: one line per RTSP request and its answer (the receiver's trace, not held to its log budget: held here to
    // TRACE_PER_S lines a second, as the Host contract asks)
    fn tracing(&self) -> bool {
        self.cfg.verbose
    }

    fn trace(&mut self, line: &str) {
        if !self.cfg.verbose {
            return;
        }
        let (write, dropped) = self.trace_limit.admit(sys::now_us());
        if let Some(n) = dropped {
            self.log(&format!("trace: {n} lines dropped (more than {TRACE_PER_S} a second)"));
        }
        if write {
            self.log(line);
        }
    }

    fn listen(&mut self, entry: u8) -> HostResult<u16> {
        if let Some(p) = self.listen_port(entry) {
            return Ok(p);
        }
        let port = if entry == 0 { self.cfg.port } else { 0 };
        let sock = TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)).map_err(io_err)?;
        sock.set_nonblocking(true).map_err(io_err)?;
        let port = sock.local_addr().map_err(io_err)?.port();
        self.listeners.push(Listener { entry, sock, port });
        self.debug(&format!("listen {entry}: port {port}"));
        Ok(port)
    }

    fn announce(&mut self, entry: u8, name: &str, txt: &[String]) -> HostResult<()> {
        self.announce_inner(entry, name, txt)
    }

    fn withdraw(&mut self, entry: u8) {
        if let Some(full) = self.announced.remove(&entry) {
            if let Some(d) = &self.mdns {
                let _ = d.unregister(&full);
            }
            self.log(&format!("withdrew {full}"));
        }
    }

    fn ptp_open(&mut self, port: u16) -> HostResult<RawFd> {
        let bind = match port {
            PTP_EVENT_PORT => self.cfg.ptp_event_port,
            PTP_GENERAL_PORT => self.cfg.ptp_general_port,
            _ => return Err(HostError::Bad),
        };
        if self.ptp.contains_key(&port) {
            return Err(HostError::Busy);
        }
        let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, bind)).map_err(|e| {
            let line = format!("ptp: cannot bind UDP {bind}: {e} (ports below 1024 need root or CAP_NET_BIND_SERVICE)");
            self.log(&line);
            io_err(e)
        })?;
        sock.set_nonblocking(true).map_err(io_err)?;
        let theirs: OwnedFd = sock.try_clone().map_err(io_err)?.into();
        self.ptp.insert(port, sock);
        Ok(theirs.into_raw_fd())
    }

    fn ptp_send(&mut self, from: u16, to: Ipv4Addr, port: u16, data: &[u8]) -> HostResult<()> {
        if port != PTP_EVENT_PORT && port != PTP_GENERAL_PORT {
            return Err(HostError::Bad);
        }
        if !self.ptp_rate.take(sys::now_us()) {
            return Err(HostError::Busy);
        }
        let sock = self.ptp.get(&from).ok_or(HostError::Bad)?;
        sock.send_to(data, (to, port)).map(|_| ()).map_err(io_err)
    }

    fn udp_open(&mut self, entry: u8) -> HostResult<UdpSock> {
        let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).map_err(io_err)?;
        sock.set_nonblocking(true).map_err(io_err)?;
        let port = sock.local_addr().map_err(io_err)?.port();
        let theirs: OwnedFd = sock.try_clone().map_err(io_err)?.into();
        let handle = self.next_udp_handle;
        self.next_udp_handle = self.next_udp_handle.wrapping_add(1).max(1);
        self.udp.push(Udp { handle, sock });
        self.debug(&format!("udp {entry}: port {port} handle {handle}"));
        Ok(UdpSock { fd: theirs.into_raw_fd(), port, handle })
    }

    fn udp_peer(&mut self, handle: u32, to: Ipv4Addr, port: u16) -> HostResult<()> {
        let u = self.udp.iter().find(|u| u.handle == handle).ok_or(HostError::NotFound)?;
        u.sock.connect((to, port)).map_err(io_err)
    }

    fn udp_sendto(&mut self, handle: u32, to: Ipv4Addr, port: u16, data: &[u8]) -> HostResult<()> {
        if !self.udp_rate.take(sys::now_us()) {
            return Err(HostError::Busy);
        }
        let u = self.udp.iter().find(|u| u.handle == handle).ok_or(HostError::NotFound)?;
        u.sock.send_to(data, (to, port)).map(|_| ()).map_err(io_err)
    }

    fn music_open(&mut self, rate: u32, channels: u8) -> HostResult<RawFd> {
        if !music::RATES.contains(&rate) || !(1..=2).contains(&channels) {
            return Err(HostError::Bad);
        }
        match &self.music {
            Some(m) if !m.closing => return Err(HostError::Busy),
            _ => self.music = None,
        }
        let lat = self.cfg.output_latency_us();
        let (m, child, theirs) =
            Music::open(&self.cfg.out, self.cfg.alsa_device.as_deref(), lat, rate, channels, sys::now_us())
                .map_err(|e| {
                    let _ = writeln!(io::stderr(), "music: cannot open {:?}: {e}", self.cfg.out);
                    io_err(e)
                })?;
        self.children.extend(child);
        self.music = Some(m);
        self.log(&format!("music: open {rate} Hz, {channels} ch -> {:?}", self.cfg.out));
        Ok(theirs.into_raw_fd())
    }

    fn music_state(&mut self, state: MusicState, title: &str, artist: &str) {
        if let Some(m) = self.music.as_mut() {
            m.playing = state == MusicState::Playing;
        }
        let now = (state, title.to_string(), artist.to_string());
        if self.last_music_state.as_ref() != Some(&now) {
            self.log(&format!("music: {state:?} {title:?} by {artist:?}"));
            self.last_music_state = Some(now);
        }
    }

    fn music_close(&mut self) {
        if let Some(m) = self.music.as_mut() {
            m.close();
            self.log("music: close");
        }
    }

    fn volume_set(&mut self, percent: u8) -> HostResult<()> {
        if percent > 100 {
            return Err(HostError::Bad);
        }
        if !self.volume_rate.take(sys::now_us()) {
            return Err(HostError::Busy);
        }
        self.log(&format!("volume {percent}%"));
        if let Some(mixer) = self.cfg.mixer.clone() {
            let c = Command::new("amixer")
                .args(["-q", "sset", &mixer, &format!("{percent}%")])
                .stdin(Stdio::null())
                .spawn()
                .map_err(io_err)?;
            self.children.push(c);
        }
        Ok(())
    }

    fn store_get(&mut self, key: &str) -> HostResult<Option<Vec<u8>>> {
        self.store.get(key).map_err(|e| if e.kind() == io::ErrorKind::InvalidInput { HostError::Bad } else { io_err(e) })
    }

    fn store_put(&mut self, key: &str, value: &[u8]) -> HostResult<()> {
        self.store.put(key, value).map_err(|e| if e.kind() == io::ErrorKind::InvalidInput { HostError::Bad } else { io_err(e) })
    }

    fn watch(&mut self, fd: RawFd) {
        if fd >= 0 && !self.watched.contains(&fd) {
            self.watched.push(fd);
        }
    }

    fn unwatch(&mut self, fd: RawFd) {
        self.watched.retain(|&w| w != fd);
    }
}

#[cfg(test)]
mod tests;
