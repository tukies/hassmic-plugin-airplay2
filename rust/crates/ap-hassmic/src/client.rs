//! A client of hassmic's plugin protocol, written from sdk/PROTOCOL.md alone: the framing, the start, PING, CONFIG,
//! STOP, TIME, storage, the log, CONNECT, music (audio.music, audio.volume), the buttons, and what an AirPlay 2
//! receiver needs: net.listen (LISTEN, ACCEPTED), net.announce (ANNOUNCE, WITHDRAW), net.ptp (PTP_OPEN, PTP_SEND),
//! net.udp (UDP_OPEN, UDP_PEER, SENDTO), NET; and descriptors of the plugin's own polled for reading (`watch`).
//! The messages themselves are `wire`'s.  Versions (PROTOCOL.md "Versions"): it offers hassmic the scopes it
//! implements (SCOPES) in HELLO, keeps to what WELCOME says is spoken, and takes nothing of a scope not spoken.  One
//! thread, one loop over the control socket (descriptor 3), as the C client: a request that waits for its answer
//! answers PING meanwhile and keeps what else arrives for afterwards, in order.
//!
//! The same rules as the C client of hassmic's sdk/hmplugin.c:
//! - what arrives while a request waits is kept, in order, up to KEPT_BYTES and KEPT_MAX; past that the plugin ends
//!   (exit 70) and says why, never drops a message silently; the loop hands on what was kept before anything newer;
//! - every LOG is answered OK with its id once `log` returned (flow control, PROTOCOL.md "The log");
//! - a STOP that comes while a request waits ends the wait, but a storage write's: the request fails with ERR_FAILED
//!   and `stop` runs as soon as the callback returns; from then on requests but storage writes fail at once;
//! - requests hassmic answers only once the plugin runs (CONNECT, LISTEN, ANNOUNCE, PTP_OPEN, UDP_OPEN, MUSIC_OPEN
//!   ...) are refused here (ERR_BAD) before READY went out: make them from `started`, `tick` or a later callback;
//! - requests that hassmic answers wait for the answer (LISTEN, ANNOUNCE, WITHDRAW, PTP_OPEN, UDP_OPEN, UDP_PEER,
//!   VOLUME_SET, MUSIC_OPEN, MUSIC_CLOSE, STORE_*, CONNECT); PTP_SEND, SENDTO and MUSIC_STATE go with id 0 and are not
//!   waited for, held here to hassmic's rates (PTP_SEND 20 a second, SENDTO 50, MUSIC_STATE 5: ERR_BUSY over them);
//! - after a tick the loop reads what waits, up to 64 messages, before the next tick: PING never waits behind ticks;
//! - a storage write the Echo is BUSY for is kept (the latest per key, 8 keys) and written later.
//!
//! 0BSD, as the rest of the template's own code it grew from; our additions MIT.
use crate::sys;
pub use crate::wire::*;
use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};

const CTL: i32 = 3;
const KEPT_BYTES: usize = 2 << 20;
const KEPT_MAX: usize = 1024;
const PENDING: usize = 8;
const RETRY: Duration = Duration::from_secs(10);
/// descriptors `watch` takes at most
pub const WATCH_MAX: usize = 64;
/// the plugin's own wakeups (`Plugin::next_wakeup`) come this far apart at least: one that keeps saying a time
/// gone by makes the loop busy, never spin
const WAKE_MIN: Duration = Duration::from_millis(2);

/// what a plugin does with what hassmic says; every callback runs on run()'s thread, and may call the client
pub trait Plugin {
    /// the settings, all of them: the first before `ready`, then whenever the owner changes one
    fn config(&mut self, _c: &mut Client, _settings: &[(String, String)]) {}
    /// the first CONFIG was handled; READY goes out after this returns (only storage may be asked here)
    fn ready(&mut self, _c: &mut Client) {}
    /// READY went out: the plugin runs, and may now ask what hassmic answers only then (LISTEN, PTP_OPEN ...)
    fn started(&mut self, _c: &mut Client) {}
    fn log(&mut self, _c: &mut Client, _cursor: &str, _gap: bool, _lines: &[String]) {}
    /// about once a second once it runs
    fn tick(&mut self, _c: &mut Client) {}
    fn time(&mut self, _c: &mut Client) {}
    fn stop(&mut self, _c: &mut Client) {}
    /// audio.music: the stream `music_open` gave (FD: the descriptor it returned) takes more (polled for writing while
    /// it is open and the last `music_state` said playing): write what it takes; it is non-blocking, "would block" is
    /// full.  Write something (silence will do) or say `music_state` paused: a writable stream that is not written
    /// to has the loop come back at once.  After the stream broke (another source took the speaker: its writes fail,
    /// EPIPE) this comes once more and the stream is polled no more: `music_close` it
    fn music_writable(&mut self, _c: &mut Client, _fd: RawFd) {}
    /// audio.music: do this (MCMD_*) to what plays, because of WHY (1 the button, 2 the stop word, 3 another source or
    /// a call, 4 Home Assistant's media player); say what the player does after it with `music_state`
    fn music_cmd(&mut self, _c: &mut Client, _cmd: u8, _why: u8) {}
    /// audio.music: FRAMES reached the speaker at AT_US (CLOCK_MONOTONIC), QUEUED_US written and not played yet
    fn music_pos(&mut self, _c: &mut Client, _frames: u64, _at_us: u64, _queued_us: u32) {}
    /// button: KEY (BUTTON_ACTION, _VOLUME_UP, _VOLUME_DOWN) pressed (BUTTON_PRESS) or held a second (BUTTON_HOLD)
    fn button(&mut self, _c: &mut Client, _key: u8, _how: u8) {}
    /// a descriptor `watch`ed has something to read (or an error, or its end): read until "would block"
    fn readable(&mut self, _c: &mut Client, _fd: RawFd) {}
    /// net.listen: a device on the network connected to the port of ENTRY from ADDR:PORT; FD is the connection,
    /// non-blocking, the plugin's to keep (`watch` it) and close
    fn accepted(&mut self, _c: &mut Client, _entry: u8, _fd: OwnedFd, _addr: Ipv4Addr, _port: u16) {}
    /// audio.volume: the Echo's volume, after READY and whenever it moves, from wherever
    fn volume(&mut self, _c: &mut Client, _percent: u8) {}
    /// a net capability: the Echo's address on its network (0.0.0.0 while it has none), after READY and on a change
    fn net(&mut self, _c: &mut Client, _addr: Ipv4Addr, _mask: Ipv4Addr, _up: bool) {}
    /// when the loop should call `wakeup` next, sooner than its second's tick (None: no need)
    fn next_wakeup(&self) -> Option<Instant> { None }
    /// the time `next_wakeup` named came
    fn wakeup(&mut self, _c: &mut Client) {}
}

/// old: a LOG of the place followed before, put aside while `log_follow` waits
struct Packet { data: Vec<u8>, fd: Option<OwnedFd>, old: bool }

/// so many in any second, then refused here (hassmic's own rate: past it, it drops them, and stops a plugin that sends
/// five times its 200 a second): the times of the last MAX sent, a sliding window
struct Rate { sent: VecDeque<Instant>, max: usize }
impl Rate {
    fn new(max: usize) -> Rate { Rate { sent: VecDeque::with_capacity(max), max } }
    /// when the next one may go
    fn free_at(&self) -> Instant {
        match self.sent.front() { Some(&t) if self.sent.len() >= self.max => t + Duration::from_secs(1), _ => Instant::now() }
    }
    fn take(&mut self) -> bool {
        let now = Instant::now();
        while self.sent.front().is_some_and(|&t| now.saturating_duration_since(t) >= Duration::from_secs(1)) { self.sent.pop_front(); }
        if self.sent.len() >= self.max { return false; }
        self.sent.push_back(now);
        true
    }
}

pub struct Client {
    pub info: Info,
    ctl: i32, // the control socket: descriptor 3 (run), another in the tests (run_on)
    next_id: u32,
    buf: Vec<u8>,
    kept: VecDeque<Packet>,
    kept_bytes: usize,
    follow_wait: bool,
    running: bool,
    /// a STOP came (kept for the loop, or handled): hassmic answers nothing but storage writes from here
    stop_heard: bool,
    pend: Vec<(String, Vec<u8>)>,
    pend_at: Option<Instant>,
    stopping: bool,
    gone: bool,
    /// the stream music_open gave (the client's own copy: the plugin has another, `music_user` its number), whether
    /// the player says it plays (polled for writing then), and whether it broke (polled no more)
    music: Option<OwnedFd>,
    music_user: RawFd,
    music_playing: bool,
    music_dead: bool,
    /// the plugin's descriptors polled for reading
    watched: Vec<RawFd>,
    ptp_rate: Rate,
    sendto_rate: Rate,
    state_rate: Rate,
    /// the player's latest state, said while over MUSIC_STATE's rate: sent once the rate allows (the state, title,
    /// artist), so the last word is always hassmic's
    state_pend: Option<Vec<u8>>,
}

/// what a request came back with: OK (and its descriptor), ERR, or a message of its own (STORE_VALUE, LISTENING,
/// UDP_OPENED, PTP_OPENED: its body and descriptor)
enum Answer { Ok(Option<OwnedFd>), Err(u16), Msg(u16, Vec<u8>, Option<OwnedFd>), Gone, Stopped }
/// the answers that are a message of their own
const ANSWERS: [u16; 4] = [STORE_VALUE, LISTENING, UDP_OPENED, PTP_OPENED];

/// a request's failure as its code: hassmic's ERR_*, ERR_FAILED once STOP came or hassmic went away, ERR_BAD for an
/// answer of another kind
fn failure(a: Answer) -> u16 {
    match a {
        Answer::Err(c) => c,
        Answer::Stopped | Answer::Gone => ERR_FAILED,
        _ => ERR_BAD,
    }
}

/// hm_log's equivalent: one line into hassmic's log, as "plugin <id>: ..."; 50 a minute are kept
pub fn log(line: &str) {
    let mut b = line.replace('\n', " ").into_bytes();
    b.truncate(398);
    b.push(b'\n');
    use std::io::Write;
    let _ = std::io::stderr().write_all(&b); // (unbuffered: one write)
}

/// CLOCK_MONOTONIC, microseconds (MUSIC_POS's clock; std's Instant is the same clock)
pub fn now_us() -> u64 { sys::now_us() }

impl Client {
    fn new(ctl: i32) -> Client {
        Client {
            ctl, info: Info::empty(), next_id: 0, buf: vec![0; MAX_PACKET], kept: VecDeque::new(), kept_bytes: 0,
            follow_wait: false, running: false, stop_heard: false, pend: Vec::new(), pend_at: None, stopping: false,
            gone: false, music: None, music_user: -1, music_playing: false, music_dead: false, watched: Vec::new(),
            ptp_rate: Rate::new(20), sendto_rate: Rate::new(50), state_rate: Rate::new(5), state_pend: None,
        }
    }

    fn new_id(&mut self) -> u32 {
        self.next_id = self.next_id.wrapping_add(1);
        if self.next_id == 0 { self.next_id = 1; }
        self.next_id
    }

    /// whether the plugin runs (READY went out, no STOP yet)
    pub fn running(&self) -> bool { self.running && !self.stop_heard }

    fn put(&mut self, msg: &[u8]) -> bool {
        msg.len() <= MAX_PACKET && sys::send_fd(self.ctl, msg, sys::MSG_NOSIGNAL).map(|n| n == msg.len()).unwrap_or(false)
    }

    /// one packet and its descriptor; None when hassmic went away
    fn get(&mut self) -> Option<Packet> {
        match sys::recv_packet(self.ctl, &mut self.buf) {
            Ok((0, fd)) => { drop(fd.map(|d| unsafe { OwnedFd::from_raw_fd(d) })); None }
            Ok((n, fd)) => Some(Packet { data: self.buf.get(..n)?.to_vec(), fd: fd.map(|d| unsafe { OwnedFd::from_raw_fd(d) }), old: false }),
            Err(_) => None,
        }
    }

    fn keep(&mut self, mut p: Packet) {
        p.old = self.follow_wait && head(&p.data).map(|h| h.0) == Some(LOG); // (the old place's: log_follow)
        if self.kept.len() == KEPT_MAX || self.kept_bytes.saturating_add(p.data.len()) > KEPT_BYTES {
            log("the plugin's client cannot keep what hassmic sends while a request waits: it ends (client.rs KEPT_BYTES)");
            std::process::exit(70); // (counted as a crash and started again: nothing of it is lost unsaid)
        }
        self.kept_bytes += p.data.len();
        self.kept.push_back(p);
    }

    /// waits for the answer to request ID: PINGs answered meanwhile, the rest kept for the loop.  WRITE: a storage
    /// write, which hassmic answers after STOP too; any other request ends its wait at a STOP (Answer::Stopped)
    fn answer(&mut self, id: u32, write: bool) -> Answer {
        loop {
            let Some(p) = self.get() else { self.gone = true; return Answer::Gone };
            let Some((kind, pid, body)) = head(&p.data) else { continue };
            // (an OK with a body is malformed: no answer this client takes, the request refused)
            if pid == id && kind == OK { return if body.is_empty() { Answer::Ok(p.fd) } else { Answer::Err(ERR_BAD) }; }
            if pid == id && kind == ERR { return Answer::Err(read_err(body).unwrap_or(ERR_UNKNOWN)); }
            if pid == id && ANSWERS.contains(&kind) { let body = body.to_vec(); return Answer::Msg(kind, body, p.fd); }
            if kind == PING {
                if read_empty(body).is_some() { let m = write_empty(PONG, pid); self.put(&m); }
                continue;
            }
            let stop = kind == STOP && read_empty(body).is_some();
            self.keep(p);
            if stop { self.stop_heard = true; if !write { return Answer::Stopped; } }
        }
    }

    /// MSG out and its answer waited for.  RUNNING: a request hassmic answers BAD before READY, never asked there
    fn request(&mut self, msg: Option<Vec<u8>>, write: bool) -> Answer {
        let Some(msg) = msg else { return Answer::Err(ERR_BAD) };
        let Some((kind, id, _)) = head(&msg) else { return Answer::Err(ERR_BAD) };
        if !self.info.sends(kind) { return Answer::Err(ERR_NOT_SPOKEN); }
        if self.stop_heard && !write { return Answer::Stopped; } // (hassmic would answer it FAILED)
        if !self.put(&msg) { return Answer::Err(ERR_BAD); }
        self.answer(id, write)
    }

    /// a request of a plugin that runs (after READY), its answer waited for
    fn ask(&mut self, msg: Option<Vec<u8>>) -> Answer {
        if self.stop_heard { return Answer::Stopped; }
        if !self.running { return Answer::Err(ERR_BAD); }
        self.request(msg, false)
    }

    /// a message with id 0, not waited for, held to RATE (ERR_BUSY past it)
    fn post(&mut self, msg: Option<Vec<u8>>, rate: fn(&mut Client) -> &mut Rate) -> Result<(), u16> {
        if self.stop_heard { return Err(ERR_FAILED); }
        if !self.running { return Err(ERR_BAD); }
        let msg = msg.ok_or(ERR_BAD)?;
        let kind = head(&msg).map(|h| h.0).ok_or(ERR_BAD)?;
        if !self.info.sends(kind) { return Err(ERR_NOT_SPOKEN); }
        if !rate(self).take() { return Err(ERR_BUSY); }
        if self.put(&msg) { Ok(()) } else { Err(ERR_FAILED) }
    }

    /// storage: Ok(Some(value)), Ok(None) no such key, Err(code)
    pub fn store_get(&mut self, key: &str) -> Result<Option<Vec<u8>>, u16> {
        if let Some((_, v)) = self.pend.iter().find(|(k, _)| k == key) { return Ok(Some(v.clone())); }
        let id = self.new_id();
        match self.request(write_store_get(id, key), false) {
            Answer::Msg(STORE_VALUE, b, _) => read_store_value(&b).map(Some).ok_or(ERR_BAD),
            Answer::Err(ERR_NOT_FOUND) => Ok(None),
            a => Err(failure(a)),
        }
    }

    fn store_put_now(&mut self, key: &str, v: &[u8]) -> Result<bool, u16> {
        if v.len() > 16384 { return Err(ERR_LIMIT); }
        let id = self.new_id();
        match self.request(write_store_put(id, key, v), true) {
            Answer::Ok(_) => Ok(true),
            Answer::Err(ERR_BUSY) => Ok(false),
            a => Err(failure(a)),
        }
    }

    /// storage: Ok(true) written, Ok(false) the Echo takes no write now and the client writes the latest value of
    /// the key when it does (10 writes, then one a minute: the flash), Err(ERR_BUSY) neither written nor kept (no
    /// room for another key), Err(code) refused
    pub fn store_put(&mut self, key: &str, v: &[u8]) -> Result<bool, u16> {
        // stopping: now or not at all; a value kept for the key before is this one's elder, and goes
        if self.stop_heard {
            self.pend.retain(|(k, _)| k != key);
            return if self.store_put_now(key, v)? { Ok(true) } else { Err(ERR_BUSY) };
        }
        if let Some(e) = self.pend.iter_mut().find(|(k, _)| k == key) { e.1 = v.to_vec(); return Ok(false); }
        let r = self.store_put_now(key, v)?;
        if !r {
            if self.pend.len() == PENDING { return Err(ERR_BUSY); }
            self.pend.push((key.to_string(), v.to_vec()));
            self.pend_at.get_or_insert(Instant::now() + RETRY);
        }
        Ok(r)
    }

    fn pend_try(&mut self) {
        let Some(at) = self.pend_at else { return };
        if Instant::now() < at { return; }
        while let Some((k, v)) = self.pend.first().cloned() {
            match self.store_put_now(&k, &v) {
                Ok(false) => { self.pend_at = Some(Instant::now() + RETRY); return; }
                Err(why) => log(&format!("storage: the value of \"{k}\" kept to be written later was refused (error {why}): not stored")),
                Ok(true) => {}
            }
            self.pend.remove(0);
        }
        self.pend_at = None;
    }

    /// run ends: what is kept for later tried once more, and what still does not go said in the log
    fn pend_flush(&mut self) {
        for (k, v) in std::mem::take(&mut self.pend) {
            match self.store_put_now(&k, &v) {
                Ok(true) => {}
                Ok(false) => log(&format!("storage: the value of \"{k}\" kept to be written later is not stored: the plugin ends (error {ERR_BUSY})")),
                Err(why) => log(&format!("storage: the value of \"{k}\" kept to be written later is not stored: the plugin ends (error {why})")),
            }
        }
        self.pend_at = None;
    }

    /// the log from FROM on (a cursor of a LOG before, "start", "" for now): Ok, or the code it was refused with.
    /// The LOGs that came before the answer were sent from the old place: dropped when hassmic took the new place,
    /// handed on when it did not
    pub fn log_follow(&mut self, from: &str) -> Result<(), u16> {
        let id = self.new_id();
        let w = write_log_follow(id, from);
        if w.is_none() { return Err(ERR_BAD); }
        if self.stop_heard { return Err(ERR_FAILED); }
        for p in self.kept.iter_mut() { p.old = head(&p.data).map(|h| h.0) == Some(LOG); }
        self.follow_wait = true;
        let a = self.request(w, false);
        self.follow_wait = false;
        let took = matches!(a, Answer::Ok(_));
        let kept = std::mem::take(&mut self.kept);
        self.kept = kept.into_iter().filter(|p| !(took && p.old)).map(|mut p| { p.old = false; p }).collect();
        self.kept_bytes = self.kept.iter().map(|p| p.data.len()).sum();
        match a { Answer::Ok(_) => Ok(()), a => Err(failure(a)) }
    }

    /// a socket to the server of the ENTRY'th net.server entry, at its port (0): connected, non-blocking, ours to
    /// close; or the code (ERR_UNSET, ERR_NOT_FOUND, ERR_FAILED, ERR_DENIED, ERR_BUSY)
    pub fn connect(&mut self, entry: u8, port: u16) -> Result<OwnedFd, u16> { self.connect_kind(CAP_NET_SERVER, entry, "", port) }
    /// net.lan: a socket to ADDRESS ("a.b.c.d", private or link-local) by the ENTRY'th net.lan entry, at PORT
    pub fn connect_lan(&mut self, entry: u8, address: &str, port: u16) -> Result<OwnedFd, u16> { self.connect_kind(CAP_NET_LAN, entry, address, port) }
    /// net.internet: a socket to HOST (a name or an IPv4 address) by the ENTRY'th net.internet entry, at PORT
    pub fn connect_internet(&mut self, entry: u8, host: &str, port: u16) -> Result<OwnedFd, u16> { self.connect_kind(CAP_NET_INTERNET, entry, host, port) }

    fn connect_kind(&mut self, kind: u8, entry: u8, host: &str, port: u16) -> Result<OwnedFd, u16> {
        let id = self.new_id();
        match self.ask(write_connect(id, kind, entry, host, port)) {
            Answer::Ok(Some(fd)) => Ok(fd),
            Answer::Ok(None) => Err(ERR_FAILED),
            a => Err(failure(a)),
        }
    }

    // ---- net.listen, net.announce

    /// net.listen: listen on the TCP port of the ENTRY'th of its count (hassmic keeps the listening socket); the port.
    /// Connections come as `Plugin::accepted`.  ERR_BUSY: it listens there already; ERR_LIMIT: no port left
    pub fn listen(&mut self, entry: u8) -> Result<u16, u16> {
        let id = self.new_id();
        match self.ask(Some(write_listen(id, entry))) {
            Answer::Msg(LISTENING, b, _) => read_listening(&b).map(|(_, port)| port).ok_or(ERR_BAD),
            a => Err(failure(a)),
        }
    }

    /// net.announce: announce the ENTRY'th of its services (the manifest's type, on the port the entry names, which
    /// must be open) as NAME with these TXT items ("key=value" or "key"); again: the announcement as now said.
    /// ERR_BAD: a name or item hassmic does not take (`announce_ok`), the entry's port not open; ERR_BUSY: over five
    /// at once, then one in ten seconds
    pub fn announce<S: AsRef<str>>(&mut self, entry: u8, name: &str, txt: &[S]) -> Result<(), u16> {
        if !announce_ok(name, txt) { return Err(ERR_BAD); }
        let id = self.new_id();
        match self.ask(write_announce(id, entry, name, txt)) { Answer::Ok(_) => Ok(()), a => Err(failure(a)) }
    }

    /// net.announce: the ENTRY'th announcement ends (ERR_NOT_FOUND: it was not announced)
    pub fn withdraw(&mut self, entry: u8) -> Result<(), u16> {
        let id = self.new_id();
        match self.ask(Some(write_withdraw(id, entry))) { Answer::Ok(_) => Ok(()), a => Err(failure(a)) }
    }

    // ---- net.ptp

    /// net.ptp: a UDP socket bound to PORT (319 or 320), hearing devices of the home network only; ours to close.
    /// ERR_BUSY: open already (by this plugin or another); ERR_DENIED: not 319 or 320
    pub fn ptp_open(&mut self, port: u16) -> Result<OwnedFd, u16> {
        let id = self.new_id();
        match self.ask(Some(write_ptp_open(id, port))) {
            Answer::Msg(PTP_OPENED, b, Some(fd)) if read_ptp_opened(&b).is_some() => Ok(fd),
            Answer::Msg(PTP_OPENED, _, None) => Err(ERR_FAILED),
            a => Err(failure(a)),
        }
    }

    /// net.ptp: one datagram out of the PTP socket of port FROM to TO:PORT (319 or 320); not waited for, 20 a second
    pub fn ptp_send(&mut self, from: u16, to: Ipv4Addr, port: u16, data: &[u8]) -> Result<(), u16> {
        self.post(write_ptp_send(0, from, u32::from(to), port, data), |c| &mut c.ptp_rate)
    }

    // ---- net.udp

    /// net.udp: a UDP socket of the ENTRY'th of its count, bound to a port of the plugin's own: (the socket, its
    /// handle for `udp_peer`/`udp_sendto`, its port).  ERR_BUSY: open already; ERR_LIMIT: no port left
    pub fn udp_open(&mut self, entry: u8) -> Result<(OwnedFd, u8, u16), u16> {
        let id = self.new_id();
        match self.ask(write_udp_open(id, CAP_NET_UDP, entry)) {
            Answer::Msg(UDP_OPENED, b, Some(fd)) => read_udp_opened(&b).map(|(h, port)| (fd, h, port)).ok_or(ERR_BAD),
            Answer::Msg(UDP_OPENED, _, None) => Err(ERR_FAILED),
            a => Err(failure(a)),
        }
    }

    /// net.udp: `send` on the socket of HANDLE reaches TO:PORT only, and only it is heard (ERR_DENIED: an address it
    /// may not reach; ERR_BUSY: a new peer once a second, two at once)
    pub fn udp_peer(&mut self, handle: u8, to: Ipv4Addr, port: u16) -> Result<(), u16> {
        let id = self.new_id();
        match self.ask(Some(write_udp_peer(id, handle, u32::from(to), port))) { Answer::Ok(_) => Ok(()), a => Err(failure(a)) }
    }

    /// net.udp: one datagram from the socket of HANDLE to TO:PORT; not waited for, 50 a second
    pub fn udp_sendto(&mut self, handle: u8, to: Ipv4Addr, port: u16, data: &[u8]) -> Result<(), u16> {
        self.post(write_sendto(0, handle, u32::from(to), port, data), |c| &mut c.sendto_rate)
    }

    // ---- audio.music, audio.volume

    /// audio.music: a stream to the Echo's speaker, s16le at RATE (8000 to 48000) and CHANNELS (1, 2): a descriptor of
    /// it, the caller's to keep and close (non-blocking).  The client keeps a copy of its own until `music_close`,
    /// which it polls (`Plugin::music_writable` names the caller's).  ERR_BUSY open already, ERR_LIMIT ten in a
    /// minute, ERR_BAD a format it does not take
    pub fn music_open(&mut self, rate: u32, channels: u8) -> Result<OwnedFd, u16> {
        let id = self.new_id();
        match self.ask(Some(write_music_open(id, rate, channels))) {
            Answer::Ok(Some(fd)) => {
                let theirs = fd.try_clone().map_err(|_| ERR_FAILED)?; // (fcntl F_DUPFD_CLOEXEC: the sandbox allows it)
                self.music_user = theirs.as_raw_fd();
                self.music = Some(fd);
                self.music_playing = true; // (hassmic takes an open stream as playing)
                self.music_dead = false;
                Ok(theirs)
            }
            Answer::Ok(None) => Err(ERR_FAILED),
            a => Err(failure(a)),
        }
    }

    /// audio.music: what the player does now (MUSIC_*), with a title and an artist for its card (128 bytes each); not
    /// waited for.  Over hassmic's five a second it is kept, the latest only, and sent once the rate allows.  Err:
    /// not sent, nothing changes (ERR_BAD a state MUSIC_* has not or a title too long, ERR_NOT_SPOKEN audio.music not
    /// spoken, ERR_FAILED after STOP)
    pub fn music_state(&mut self, state: u8, title: &str, artist: &str) -> Result<(), u16> {
        if !self.info.sends(MUSIC_STATE) { return Err(ERR_NOT_SPOKEN); }
        if self.stop_heard { return Err(ERR_FAILED); }
        let m = music_state_packet(&self.info, MUSIC_LATER, state, title, artist).ok_or(ERR_BAD)?;
        if self.state_pend.is_some() || !self.state_rate.take() {
            self.state_pend = Some(m);
        } else if !self.put(&m) {
            return Err(ERR_FAILED);
        }
        self.music_playing = state == MUSIC_PLAYING;
        Ok(())
    }

    /// the state kept over the rate, once it may go
    fn state_try(&mut self) {
        if self.state_pend.is_none() || self.stop_heard || !self.state_rate.take() { return; }
        if let Some(m) = self.state_pend.take() { self.put(&m); }
    }

    /// audio.music: the stream ends (what was written plays out); the client's copy is closed (the caller closes its
    /// own)
    pub fn music_close(&mut self) -> Result<(), u16> {
        if self.music.is_none() { return Err(ERR_BAD); }
        let r = if self.stop_heard { Answer::Stopped } else { let id = self.new_id(); self.request(Some(write_empty(MUSIC_CLOSE, id)), false) };
        self.music = None;
        self.music_user = -1;
        self.music_playing = false;
        self.music_dead = false;
        match r { Answer::Ok(_) => Ok(()), a => Err(failure(a)) }
    }

    /// audio.volume: the Echo's volume, 0..100 (more is 100), as its keys set it; ERR_BUSY over five a second or
    /// twenty a minute
    pub fn volume_set(&mut self, percent: u8) -> Result<(), u16> {
        let id = self.new_id();
        match self.ask(Some(write_volume_set(id, percent.min(100)))) { Answer::Ok(_) => Ok(()), a => Err(failure(a)) }
    }

    // ---- descriptors of the plugin's own

    /// poll FD for reading: `Plugin::readable` runs when it has something.  false: not taken (WATCH_MAX, or no
    /// descriptor).  `unwatch` before closing it
    pub fn watch(&mut self, fd: RawFd) -> bool {
        if fd < 0 { return false; }
        if self.watched.contains(&fd) { return true; }
        if self.watched.len() >= WATCH_MAX { return false; }
        self.watched.push(fd);
        true
    }
    pub fn unwatch(&mut self, fd: RawFd) { self.watched.retain(|&f| f != fd); }
    pub fn watched(&self) -> &[RawFd] { &self.watched }

    fn handle<P: Plugin>(&mut self, p: Packet, plugin: &mut P, ready_said: &mut bool) {
        let Packet { data, mut fd, .. } = p;
        let Some((kind, id, body)) = head(&data) else { return };
        // (of a scope not spoken with hassmic: as a type it does not know, never acted on)
        let kind = if self.info.speaks(kind) { kind } else { 0 };
        match kind {
            CONFIG => {
                let Some(s) = read_config(body) else { return };
                plugin.config(self, &s);
                if !*ready_said {
                    // the first one closes the start
                    *ready_said = true;
                    plugin.ready(self);
                    let m = write_empty(READY, 0);
                    self.put(&m);
                    if !self.stop_heard {
                        self.running = true;
                        plugin.started(self);
                    }
                }
            }
            PING => { if read_empty(body).is_some() { let m = write_empty(PONG, id); self.put(&m); } }
            LOG => {
                if let Some((c, g, l)) = read_log(body) { plugin.log(self, &c, g != 0, &l); }
                // handled: hassmic sends the next one after this OK (flow control)
                if id != 0 { let m = write_empty(OK, id); self.put(&m); }
            }
            STOP => { if read_empty(body).is_none() { return; } self.stopping = true; self.stop_heard = true; self.running = false; plugin.stop(self); }
            MUSIC_POS => { if let Some((f, at, q)) = read_music_pos(body) { plugin.music_pos(self, f, at, q); } }
            MUSIC_CMD => { if let Some((cmd, why)) = read_music_cmd(body) { plugin.music_cmd(self, cmd, why); } }
            BUTTON => { if let Some((key, how)) = read_button(body) { plugin.button(self, key, how); } }
            VOLUME => { if let Some(v) = read_volume(body) { plugin.volume(self, v); } }
            NET => { if let Some((a, m, up)) = read_net(body) { plugin.net(self, Ipv4Addr::from(a), Ipv4Addr::from(m), up != 0); } }
            ACCEPTED => {
                // (one without its socket, or malformed: nothing to hand on; its descriptor closed)
                if let (Some((entry, a, port)), Some(f)) = (read_accepted(body), fd.take()) {
                    plugin.accepted(self, entry, f, Ipv4Addr::from(a), port);
                }
            }
            TIME => {
                if let Some((c, z)) = read_time(body) { self.info.clock_set = c != 0; self.info.zone = z; plugin.time(self); }
            }
            OK | ERR | STORE_VALUE | LISTENING | UDP_OPENED | PTP_OPENED => {} // an answer nobody waits for any more
            _ => {
                // a type it does not read, or of a scope not spoken: said so, never a reason to end
                if id != 0 { if let Some(m) = write_err(id, fit(ERR_UNKNOWN, self.info.scope("core"), ERR_LATER)) { self.put(&m); } }
            }
        }
        drop(fd);
    }

    /// what came while a request waited, or a STOP, or hassmic gone: the loop goes round before anything else
    fn interrupted(&self) -> bool { !self.kept.is_empty() || self.stopping || self.gone }
}

/// the plugin's life: 0 when hassmic said to stop, 1 when it refused the plugin or went away
pub fn run<P: Plugin>(plugin: &mut P) -> i32 {
    sys::sigsys_handler();
    run_on(CTL, plugin)
}

fn pollfd(fd: RawFd, events: i16) -> sys::pollfd { sys::pollfd { fd, events, revents: 0 } }

/// the same over the control socket CTL (the tests' stand-in broker holds its other end)
fn run_on<P: Plugin>(ctl: i32, plugin: &mut P) -> i32 {
    let mut c = Client::new(ctl);
    let id = c.new_id();
    let Some(hello) = write_hello(id, CLIENT_VERSION, &SCOPES) else { return 1 };
    if !c.put(&hello) { return 1; }
    let Some(p) = c.get() else { return 1 };
    match head(&p.data) {
        Some((WELCOME, _, b)) => match read_welcome(b) {
            Some(w) => {
                let Some(scopes) = welcome_scopes(&w) else {
                    log("plugin client: hassmic speaks a scope this client does not have");
                    return 1;
                };
                c.info = Info { clock_set: w.clock_set != 0, model: w.model, node: w.node, name: w.name, zone: w.zone, scopes }
            }
            None => return 1,
        },
        _ => return 1,
    }
    let mut ready_said = false;
    let mut tick_at = Instant::now();
    let mut wake_floor = Instant::now();
    let mut pf: Vec<sys::pollfd> = Vec::with_capacity(2 + WATCH_MAX);
    let mut polled: Vec<RawFd> = Vec::with_capacity(WATCH_MAX);
    loop {
        // what came while a request waited, in its order, before anything newer; nothing after a STOP (its callback
        // was the last)
        while !c.stopping {
            let Some(p) = c.kept.pop_front() else { break };
            c.kept_bytes = c.kept_bytes.saturating_sub(p.data.len());
            c.handle(p, plugin, &mut ready_said);
        }
        if c.stopping { c.kept.clear(); c.kept_bytes = 0; c.pend_flush(); return 0; } // (what came after STOP is no one's)
        if c.gone { return 1; }
        c.pend_try();
        c.state_try();
        // the tick, then the socket in any case: a tick slower than its second must not keep PING and STOP unread
        let mut soon = false;
        if c.running && Instant::now() >= tick_at {
            tick_at = Instant::now() + Duration::from_secs(1);
            plugin.tick(&mut c);
            if c.interrupted() { continue; }
            soon = true;
        }
        // the plugin's own wakeup, when it named one that came (WAKE_MIN apart at least)
        let mut wake = if c.running { plugin.next_wakeup() } else { None };
        if let Some(w) = wake {
            let now = Instant::now();
            if w <= now && now >= wake_floor {
                wake_floor = now + WAKE_MIN;
                plugin.wakeup(&mut c);
                if c.interrupted() { continue; }
                wake = if c.running { plugin.next_wakeup() } else { None };
                soon = true;
            }
        }
        let mut next: Option<Instant> = if c.running { Some(tick_at) } else { None };
        if let Some(w) = wake { let w = w.max(wake_floor); next = Some(next.map_or(w, |n| n.min(w))); }
        if let Some(a) = c.pend_at { next = Some(next.map_or(a, |n| n.min(a))); }
        if c.state_pend.is_some() { let a = c.state_rate.free_at(); next = Some(next.map_or(a, |n| n.min(a))); }
        let now = Instant::now();
        if soon { next = Some(now); } // (after a tick: what came meanwhile, at once)
        // (rounded up: a timeout of 0 for a time 0.4 ms away would have the loop spin until it comes)
        let timeout = next.map_or(-1, |n| {
            let d = n.saturating_duration_since(now);
            let ms = d.as_micros().div_ceil(1000);
            i32::try_from(ms).unwrap_or(i32::MAX)
        });
        // the control socket; the stream while it is open, the player plays and it did not break; the watched
        // descriptors (a negative descriptor is left out by poll)
        let mfd = match (&c.music, c.music_playing && c.running && !c.music_dead) { (Some(f), true) => f.as_raw_fd(), _ => -1 };
        pf.clear();
        pf.push(pollfd(c.ctl, sys::POLLIN));
        pf.push(pollfd(mfd, sys::POLLOUT));
        polled.clear();
        polled.extend_from_slice(&c.watched);
        pf.extend(polled.iter().map(|&fd| pollfd(fd, sys::POLLIN)));
        match sys::poll_fds(&mut pf, timeout) {
            Err(sys::EINTR) => continue,
            Err(_) => return 1,
            Ok(_) => {}
        }
        let rev = |pf: &[sys::pollfd], i: usize| pf.get(i).map_or(0, |p| p.revents);
        // the control socket first: PING and STOP never wait behind the plugin's own descriptors
        let r0 = rev(&pf, 0);
        if r0 & sys::POLLIN != 0 {
            // everything that waits, up to a bound; never past what a callback's request kept meanwhile, which is older
            // and is handed on first
            for k in 0..64 {
                if c.interrupted() { break; }
                if k > 0 {
                    let mut q = [pollfd(c.ctl, sys::POLLIN)];
                    if sys::poll_fds(&mut q, 0) != Ok(1) || q[0].revents & sys::POLLIN == 0 { break; }
                }
                let Some(p) = c.get() else { return 1 };
                c.handle(p, plugin, &mut ready_said);
            }
        } else if r0 & (sys::POLLHUP | sys::POLLERR | sys::POLLNVAL) != 0 {
            return 1;
        }
        if c.interrupted() { continue; }
        let r1 = rev(&pf, 1);
        // (still the same stream: a callback above may have closed it)
        if mfd >= 0 && c.music.as_ref().map(|f| f.as_raw_fd()) == Some(mfd) && r1 & (sys::POLLOUT | sys::POLLERR | sys::POLLHUP | sys::POLLNVAL) != 0 {
            if r1 & (sys::POLLERR | sys::POLLHUP | sys::POLLNVAL) != 0 { c.music_dead = true; }
            let user = c.music_user;
            plugin.music_writable(&mut c, user);
            if c.interrupted() { continue; }
        }
        for (i, &fd) in polled.iter().enumerate() {
            let r = rev(&pf, i + 2);
            if r == 0 || !c.watched.contains(&fd) { continue; } // (unwatched by a callback meanwhile)
            if r & sys::POLLNVAL != 0 {
                // closed without unwatch: never polled again (a descriptor of that number later is another's)
                c.unwatch(fd);
                log(&format!("plugin client: descriptor {fd} was closed while watched; unwatched"));
                continue;
            }
            if r & (sys::POLLIN | sys::POLLERR | sys::POLLHUP) != 0 {
                plugin.readable(&mut c, fd);
                if c.interrupted() { break; }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    //! The client's behaviour against a stand-in broker on a socketpair (what a review of hassmic 0dabfa6 found in the
    //! C client, held here too: R2, R3, R4, R8, R9), and the AirPlay additions: LISTEN and ACCEPTED with its socket,
    //! a watched descriptor, PTP_OPEN with its socket, PTP_SEND and SENDTO not waited for, VOLUME, NET, the wakeup.
    //! The wire format itself is `wire`'s tests (any host).  These run on Linux only.
    use super::*;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    extern "C" {
        fn socketpair(d: i32, t: i32, p: i32, sv: *mut i32) -> i32;
        fn close(fd: i32) -> i32;
        fn sendmsg(fd: i32, msg: *const Msghdr, flags: i32) -> isize;
    }
    #[repr(C)] struct Iov { base: *const u8, len: usize }
    /// musl's msghdr, as sys.rs has it
    #[repr(C)] struct Msghdr { name: *mut u8, namelen: u32, iov: *const Iov, iovlen: usize, control: *mut u8, controllen: usize, flags: i32 }

    fn pair(kind: i32) -> (i32, i32) {
        let mut sv = [0i32; 2];
        assert_eq!(unsafe { socketpair(1, kind, 0, sv.as_mut_ptr()) }, 0); // AF_UNIX
        (sv[0], sv[1])
    }
    fn send(fd: i32, m: &[u8]) { sys::send_fd(fd, m, sys::MSG_NOSIGNAL).unwrap(); }
    /// M with descriptor FD (SCM_RIGHTS), as hassmic sends ACCEPTED, PTP_OPENED and the rest
    fn send_with_fd(sock: i32, m: &[u8], fd: i32) {
        let w = std::mem::size_of::<usize>();
        let hdr = (w + 8).next_multiple_of(w); // CMSG_LEN(0)
        let mut control = [0usize; 8];
        let bytes: &mut [u8] = unsafe { std::slice::from_raw_parts_mut(control.as_mut_ptr() as *mut u8, std::mem::size_of_val(&control)) };
        bytes[..w].copy_from_slice(&(hdr + 4).to_ne_bytes());
        bytes[w..w + 4].copy_from_slice(&1i32.to_ne_bytes()); // SOL_SOCKET
        bytes[w + 4..w + 8].copy_from_slice(&1i32.to_ne_bytes()); // SCM_RIGHTS
        bytes[hdr..hdr + 4].copy_from_slice(&fd.to_ne_bytes());
        let iov = Iov { base: m.as_ptr(), len: m.len() };
        let h = Msghdr { name: std::ptr::null_mut(), namelen: 0, iov: &iov, iovlen: 1, control: control.as_mut_ptr() as *mut u8,
                         controllen: (hdr + 4).next_multiple_of(w), flags: 0 };
        assert_eq!(unsafe { sendmsg(sock, &h, 0) }, m.len() as isize);
    }
    fn recv(fd: i32, ms: i32) -> Option<(u16, u32, Vec<u8>)> {
        let mut pf = [sys::pollfd { fd, events: sys::POLLIN, revents: 0 }];
        if sys::poll_fds(&mut pf, ms) != Ok(1) { return None; }
        let mut b = vec![0u8; MAX_PACKET];
        let (n, fd) = sys::recv_packet(fd, &mut b).ok()?;
        if let Some(d) = fd { unsafe { close(d); } }
        if n == 0 { return None; }
        let (k, id, body) = head(&b[..n])?;
        Some((k, id, body.to_vec()))
    }
    /// the next message of type KIND (others passed over, PINGs not expected here)
    fn recv_kind(fd: i32, kind: u16) -> (u32, Vec<u8>) {
        loop { let (k, id, b) = recv(fd, 3000).unwrap_or_else(|| panic!("no message {kind}")); if k == kind { return (id, b); } }
    }
    fn s(t: &str) -> Vec<u8> { let mut v = (t.len() as u16).to_le_bytes().to_vec(); v.extend_from_slice(t.as_bytes()); v }
    fn log_msg(id: u32, line: &str) -> Vec<u8> {
        let mut w = W::new(LOG, id); w.0.extend(s("0000000000000000:1")); w.0.push(0); w.0.extend(1u16.to_le_bytes()); w.0.extend(s(line)); w.0
    }

    type Said = Arc<Mutex<Vec<String>>>;
    struct Stand { said: Said, kind: &'static str, ticks: u32, wake: Option<Instant>, wakes: u32, fds: Vec<OwnedFd> }
    impl Stand {
        fn say(&self, l: String) { self.said.lock().unwrap().push(l); }
    }
    impl Plugin for Stand {
        fn log(&mut self, c: &mut Client, _cur: &str, _gap: bool, lines: &[String]) {
            for l in lines { self.say(format!("got {l}")); }
            if self.kind == "r3" && lines.first().map(|l| l == "L0").unwrap_or(false) { let _ = c.store_get("k"); }
        }
        fn started(&mut self, c: &mut Client) {
            match self.kind {
                "net" => {
                    let l = c.listen(0);
                    self.say(format!("listen {l:?}"));
                    let p = c.ptp_open(PTP_EVENT_PORT);
                    if let Ok(fd) = &p { assert!(c.watch(fd.as_raw_fd())); }
                    self.say(format!("ptp {:?}", p.as_ref().map(|_| ())));
                    if let Ok(fd) = p { self.fds.push(fd); }
                    let a = c.announce(0, "AABBCCDDEEFF@Kitchen", &["txtvers=1", "ch=2"]);
                    self.say(format!("announce {a:?} bad {:?}", c.announce(0, "", &["a=b"])));
                    let u = c.udp_open(1).map(|(fd, h, port)| { self.fds.push(fd); (h, port) });
                    self.say(format!("udp {u:?}"));
                    self.say(format!("peer {:?}", c.udp_peer(5, Ipv4Addr::new(192, 168, 1, 9), 6001)));
                    self.say(format!("ptpsend {:?}", c.ptp_send(PTP_EVENT_PORT, Ipv4Addr::new(192, 168, 1, 9), PTP_EVENT_PORT, b"sync")));
                    self.say(format!("sendto {:?}", c.udp_sendto(5, Ipv4Addr::new(192, 168, 1, 9), 6002, b"x")));
                    self.say(format!("volume {:?}", c.volume_set(250)));
                }
                "early" => {}
                _ => {}
            }
        }
        fn ready(&mut self, c: &mut Client) {
            if self.kind == "early" { self.say(format!("early listen {:?}", c.listen(0))); }
        }
        fn tick(&mut self, c: &mut Client) {
            self.ticks += 1;
            if self.ticks > 1 { return; }
            let r = match self.kind {
                "r2" => format!("connect {:?}", c.connect(0, 0).map(|_| ())),
                "r4" => { let _ = c.store_put("other", b"A"); format!("put {:?}", c.store_put("cursor", b"A")) }
                "r8" => format!("follow {:?}", c.log_follow("0000000000000000:999")),
                // (audio.music not spoken: start()'s WELCOME has no such scope)
                "ns" => format!("music {:?} state {:?}", c.music_open(16000, 1).map(|_| ()), c.music_state(MUSIC_PLAYING, "t", "a")),
                "states" => {
                    let r: Vec<_> = (0..8u8).map(|i| c.music_state(if i == 7 { MUSIC_PAUSED } else { MUSIC_PLAYING }, &format!("t{i}"), "a")).collect();
                    format!("states {}", r.iter().all(|x| x.is_ok()))
                }
                "rate" => {
                    let n = (0..30).filter(|_| c.ptp_send(PTP_EVENT_PORT, Ipv4Addr::new(10, 0, 0, 2), PTP_GENERAL_PORT, b"p").is_ok()).count();
                    format!("ptp sent {n}")
                }
                _ => return,
            };
            self.say(r);
        }
        fn button(&mut self, _c: &mut Client, key: u8, how: u8) { self.say(format!("button {key} {how}")); }
        fn accepted(&mut self, c: &mut Client, entry: u8, fd: OwnedFd, addr: Ipv4Addr, port: u16) {
            assert!(c.watch(fd.as_raw_fd()));
            self.say(format!("accepted {entry} {addr}:{port}"));
            self.fds.push(fd);
        }
        fn readable(&mut self, c: &mut Client, fd: RawFd) {
            let mut b = [0u8; 64];
            let n = sys::recv_fd(fd, &mut b, 0).unwrap_or(0);
            if n == 0 { c.unwatch(fd); self.say("end".into()); return; }
            self.say(format!("read {}", String::from_utf8_lossy(&b[..n])));
        }
        fn volume(&mut self, _c: &mut Client, p: u8) { self.say(format!("volume {p}")); }
        fn net(&mut self, _c: &mut Client, a: Ipv4Addr, m: Ipv4Addr, up: bool) { self.say(format!("net {a}/{m} {up}")); }
        fn next_wakeup(&self) -> Option<Instant> { self.wake }
        fn wakeup(&mut self, _c: &mut Client) {
            self.wakes += 1;
            self.wake = if self.wakes < 10 { Some(Instant::now() + Duration::from_millis(10)) } else { None };
            if self.wakes == 10 { self.say("woke 10".into()); }
        }
        fn stop(&mut self, c: &mut Client) {
            let r = if self.kind == "r4" { format!(" put {:?}", c.store_put("cursor", b"B-at-stop")) } else { String::new() };
            self.say(format!("stop{r}"));
        }
    }

    /// WELCOME for request ID, speaking SCOPES
    fn welcome(id: u32, scopes: &[(&str, u16)]) -> Vec<u8> {
        let mut w = W::new(WELCOME, id); w.u32(1); for t in ["pc", "n", "n", "UTC"] { w.0.extend(s(t)); }
        w.u16(scopes.len() as u16); for (n, v) in scopes { w.0.extend(s(n)); w.u16(*v); }
        w.0
    }
    const AIRPLAY: [(&str, u16); 8] = [("core", 1), ("storage", 1), ("net.listen", 1), ("net.announce", 1), ("net.ptp", 1), ("net.udp", 1), ("audio.music", 1), ("audio.volume", 1)];

    /// the plugin in a thread before its start: the broker's end, the plugin's result, what it said, HELLO's id and body
    fn begin_with(kind: &'static str, wake: Option<Instant>) -> (i32, std::thread::JoinHandle<i32>, Said, u32, Vec<u8>) {
        let (b, pfd) = pair(5); // SOCK_SEQPACKET
        let said: Said = Arc::new(Mutex::new(Vec::new()));
        let s2 = said.clone();
        let t = std::thread::spawn(move || {
            let mut p = Stand { said: s2, kind, ticks: 0, wake, wakes: 0, fds: Vec::new() };
            let r = run_on(pfd, &mut p);
            unsafe { close(pfd); }
            r
        });
        let (k, id, body) = recv(b, 3000).unwrap(); assert_eq!(k, HELLO);
        (b, t, said, id, body)
    }
    fn begin(kind: &'static str) -> (i32, std::thread::JoinHandle<i32>, Said, u32, Vec<u8>) { begin_with(kind, None) }
    /// the plugin in a thread, past its start
    fn start_speaking(kind: &'static str, scopes: &[(&str, u16)], wake: Option<Instant>) -> (i32, std::thread::JoinHandle<i32>, Said) {
        let (b, t, said, id, _) = begin_with(kind, wake);
        send(b, &welcome(id, scopes));
        send(b, &W::new(CONFIG, 0).u16(0).0);
        assert_eq!(recv(b, 3000).unwrap().0, READY);
        (b, t, said)
    }
    fn start(kind: &'static str) -> (i32, std::thread::JoinHandle<i32>, Said) {
        start_speaking(kind, &[("core", 1), ("storage", 1), ("log.read", 1), ("net.server", 1), ("button", 1)], None)
    }
    /// STOP, then what comes answered (a storage write OK), counted by type, until the plugin ended
    fn stop_and_wait(b: i32, t: std::thread::JoinHandle<i32>, ms: u64) -> (Option<i32>, HashMap<u16, u32>) {
        let mut seen = HashMap::new();
        send(b, &W::new(STOP, 0).0);
        let end = Instant::now() + Duration::from_millis(ms);
        while Instant::now() < end && !t.is_finished() {
            if let Some((k, id, _)) = recv(b, 20) {
                *seen.entry(k).or_insert(0) += 1;
                if k == STORE_PUT { send(b, &W::new(OK, id).0); }
            }
        }
        let r = if t.is_finished() { Some(t.join().unwrap()) } else { None };
        unsafe { close(b); }
        (r, seen)
    }
    /// the plugin's result once it ended within MS, None while it runs
    fn join_in(t: std::thread::JoinHandle<i32>, ms: u64) -> Option<i32> {
        let end = Instant::now() + Duration::from_millis(ms);
        while !t.is_finished() && Instant::now() < end { std::thread::sleep(Duration::from_millis(10)); }
        if t.is_finished() { Some(t.join().unwrap()) } else { None }
    }
    fn wait_said(said: &Said, what: &str, ms: u64) -> bool {
        let end = Instant::now() + Duration::from_millis(ms);
        while Instant::now() < end {
            if said.lock().unwrap().iter().any(|l| l == what) { return true; }
            std::thread::sleep(Duration::from_millis(10));
        }
        false
    }

    #[test]
    fn airplay_requests_events_and_descriptors() {
        let (b, t, said) = start_speaking("net", &AIRPLAY, None);
        // LISTEN: answered LISTENING with its id
        let (id, body) = recv_kind(b, LISTEN);
        assert_eq!(body, [0]);
        send(b, &W::new(LISTENING, id).u8(0).u16(28940).0);
        // PTP_OPEN: answered PTP_OPENED with a socket
        let (id, body) = recv_kind(b, PTP_OPEN);
        assert_eq!(body, 319u16.to_le_bytes());
        let (ptp_ours, ptp_theirs) = pair(2); // SOCK_DGRAM
        send_with_fd(b, &W::new(PTP_OPENED, id).u16(319).0, ptp_theirs);
        unsafe { close(ptp_theirs); }
        // ANNOUNCE: its fields as written; the empty name refused here, never sent
        let (id, body) = recv_kind(b, ANNOUNCE);
        assert_eq!(write_announce(id, 0, "AABBCCDDEEFF@Kitchen", &["txtvers=1", "ch=2"]).unwrap()[8..], body[..]);
        send(b, &W::new(OK, id).0);
        // UDP_OPEN of net.udp's entry 1
        let (id, body) = recv_kind(b, UDP_OPEN);
        assert_eq!(body, [CAP_NET_UDP, 1]);
        let (_u1, u2) = pair(2);
        send_with_fd(b, &W::new(UDP_OPENED, id).u8(5).u16(28941).0, u2);
        unsafe { close(u2); }
        // UDP_PEER: denied
        let (id, body) = recv_kind(b, UDP_PEER);
        assert_eq!(body[..], write_udp_peer(0, 5, 0xc0a8_0109, 6001)[8..]);
        send(b, &write_err(id, ERR_DENIED).unwrap());
        // PTP_SEND and SENDTO with id 0, not waited for; VOLUME_SET held to 100
        let (id, body) = recv_kind(b, PTP_SEND);
        assert_eq!((id, &body[..]), (0, &write_ptp_send(0, 319, 0xc0a8_0109, 319, b"sync").unwrap()[8..]));
        let (id, _) = recv_kind(b, SENDTO);
        assert_eq!(id, 0);
        let (id, body) = recv_kind(b, VOLUME_SET);
        assert_eq!(body, [100]);
        send(b, &W::new(OK, id).0);
        assert!(wait_said(&said, "volume Ok(())", 3000), "{:?}", said.lock().unwrap());
        // events: VOLUME, NET, ACCEPTED with its socket, then data on it and on the PTP socket
        send(b, &W::new(VOLUME, 0).u8(42).0);
        send(b, &W::new(NET, 0).u32(0xc0a8_0102).u32(0xffff_ff00).u8(1).0);
        let (conn_ours, conn_theirs) = pair(1); // SOCK_STREAM
        send_with_fd(b, &W::new(ACCEPTED, 0).u8(0).u32(0xc0a8_0109).u16(50123).0, conn_theirs);
        unsafe { close(conn_theirs); }
        assert!(wait_said(&said, "accepted 0 192.168.1.9:50123", 3000), "{:?}", said.lock().unwrap());
        sys::write_fd(conn_ours, b"OPTIONS").unwrap();
        assert!(wait_said(&said, "read OPTIONS", 3000), "{:?}", said.lock().unwrap());
        sys::write_fd(ptp_ours, b"ptp").unwrap();
        assert!(wait_said(&said, "read ptp", 3000), "{:?}", said.lock().unwrap());
        unsafe { close(conn_ours); }
        assert!(wait_said(&said, "end", 3000), "the connection's end: {:?}", said.lock().unwrap());
        // an ACCEPTED without a socket: nothing; one with an id of a scope spoken: still no answer needed
        send(b, &W::new(ACCEPTED, 0).u8(0).u32(1).u16(1).0);
        let (r, _) = stop_and_wait(b, t, 3000);
        assert_eq!(r, Some(0));
        unsafe { close(ptp_ours); }
        let said = said.lock().unwrap();
        let want = ["listen Ok(28940)", "ptp Ok(())", &format!("announce Ok(()) bad Err({ERR_BAD})"), "udp Ok((5, 28941))",
                    &format!("peer Err({ERR_DENIED})"), "ptpsend Ok(())", "sendto Ok(())", "volume Ok(())", "volume 42",
                    "net 192.168.1.2/255.255.255.0 true", "accepted 0 192.168.1.9:50123", "read OPTIONS", "read ptp", "end", "stop"];
        assert_eq!(said.iter().map(|s| s.as_str()).collect::<Vec<_>>(), want);
    }

    #[test]
    fn before_ready_refused_here() {
        // LISTEN from `ready` (before READY): refused here, ERR_BAD, nothing sent
        let (b, t, said) = start_speaking("early", &AIRPLAY, None);
        let mut seen = Vec::new();
        while let Some((k, _, _)) = recv(b, 300) { seen.push(k); }
        assert!(!seen.contains(&LISTEN), "{seen:?}");
        let (r, _) = stop_and_wait(b, t, 3000);
        assert_eq!(r, Some(0));
        assert_eq!(said.lock().unwrap().first(), Some(&format!("early listen Err({ERR_BAD})")));
    }

    #[test]
    fn ptp_send_held_to_its_rate() {
        let (b, t, said) = start_speaking("rate", &AIRPLAY, None);
        let mut n = 0;
        while let Some((k, id, _)) = recv(b, 300) { if k == PTP_SEND { assert_eq!(id, 0); n += 1; } }
        let (r, _) = stop_and_wait(b, t, 3000);
        assert_eq!(r, Some(0));
        assert_eq!(n, 20);
        assert!(said.lock().unwrap().contains(&"ptp sent 20".to_string()));
    }

    #[test]
    fn music_state_over_its_rate_kept_the_latest() {
        let (b, t, said) = start_speaking("states", &AIRPLAY, None);
        let t0 = Instant::now();
        let mut got = Vec::new();
        while let Some((k, id, body)) = recv(b, 1500) {
            if k == MUSIC_STATE { assert_eq!(id, 0); got.push((body[0], t0.elapsed())); }
            if got.len() == 6 { break; }
        }
        let (r, _) = stop_and_wait(b, t, 3000);
        assert_eq!(r, Some(0));
        assert!(said.lock().unwrap().contains(&"states true".to_string()));
        assert_eq!(got.iter().map(|g| g.0).collect::<Vec<_>>(), [1, 1, 1, 1, 1, MUSIC_PAUSED], "five at once, then the latest");
        assert!(got[5].1 >= Duration::from_millis(900), "the latest after the second: {:?}", got[5].1);
    }

    #[test]
    fn wakeups_sooner_than_the_tick() {
        // a wakeup every 10 ms: ten within half a second, where the tick comes once a second
        let (b, t, said) = start_speaking("wake", &AIRPLAY, Some(Instant::now()));
        assert!(wait_said(&said, "woke 10", 800), "{:?}", said.lock().unwrap());
        let (r, _) = stop_and_wait(b, t, 3000);
        assert_eq!(r, Some(0));
    }

    #[test]
    fn not_spoken_refused_here() {
        // a request of a scope its WELCOME does not speak (audio.music): refused by the client itself, ERR_NOT_SPOKEN
        let (b, t, said) = start("ns");
        let mut seen = Vec::new();
        while let Some((k, _, _)) = recv(b, 500) { seen.push(k); }
        let (r, _) = stop_and_wait(b, t, 3000);
        let got: Vec<String> = said.lock().unwrap().iter().filter(|l| l.starts_with("music")).cloned().collect();
        assert_eq!(got, [format!("music Err({ERR_NOT_SPOKEN}) state Err({ERR_NOT_SPOKEN})")]);
        assert!(!seen.contains(&MUSIC_OPEN) && !seen.contains(&MUSIC_STATE), "nothing of audio.music reached hassmic: {seen:?}");
        assert_eq!(r, Some(0));
    }

    #[test]
    fn r3_r9_kept_first_and_each_log_answered() {
        let (b, t, said) = start("r3");
        send(b, &log_msg(1000, "L0"));
        let gid = loop { let (k, id, _) = recv(b, 3000).unwrap(); if k == STORE_GET { break id; } };
        send(b, &log_msg(1001, "L1"));
        send(b, &W::new(STORE_VALUE, gid).bytes(b"x", 16384).unwrap().0);
        send(b, &log_msg(1002, "L2"));
        let mut oks = Vec::new();
        while let Some((k, id, _)) = recv(b, 500) { if k == OK { oks.push(id); } }
        let (r, _) = stop_and_wait(b, t, 3000);
        let got: Vec<String> = said.lock().unwrap().iter().filter(|l| l.starts_with("got")).cloned().collect();
        assert_eq!(got, ["got L0", "got L1", "got L2"], "R3: kept before newer");
        assert_eq!(oks, [1000, 1001, 1002], "R9: each LOG answered OK, its own id, in order");
        assert_eq!(r, Some(0));
    }

    #[test]
    fn scopes_at_the_start() {
        let (b, t, _, id, body) = begin("-");
        let mut r = R::new(&body);
        assert_eq!(r.u32(), Some(CLIENT_VERSION));
        let n = r.u16().unwrap() as usize;
        let offered: Vec<(String, u16)> = (0..n).map(|_| (r.str(24).unwrap(), r.u16().unwrap())).collect();
        assert!(r.end().is_some());
        assert_eq!(offered, SCOPES.iter().map(|(n, v)| (n.to_string(), *v)).collect::<Vec<_>>());
        send(b, &welcome(id, &[("core", 1), ("wake", 1)]));
        assert_eq!(join_in(t, 3000), Some(1), "a scope it does not have");
        unsafe { close(b); }
        for bad in [vec![("core", 2u16)], vec![("storage", 1)], vec![("core", 1), ("core", 1)]] {
            let (b, t, _, id, _) = begin("-");
            send(b, &welcome(id, &bad));
            assert_eq!(join_in(t, 3000), Some(1), "{bad:?}");
            unsafe { close(b); }
        }
        let (b, t, _, id, _) = begin("-");
        let mut w = welcome(id, &[("core", 1)]); w.push(0);
        send(b, &w);
        assert_eq!(join_in(t, 3000), Some(1), "trailing");
        unsafe { close(b); }
    }

    #[test]
    fn unspoken_and_malformed_not_acted_on() {
        let (b, t, said, id, _) = begin("-");
        send(b, &welcome(id, &[("core", 1), ("storage", 1)]));
        send(b, &W::new(CONFIG, 0).u16(0).0);
        assert_eq!(recv(b, 3000).unwrap().0, READY);
        send(b, &W::new(BUTTON, 5).u8(BUTTON_ACTION).u8(BUTTON_PRESS).0);
        assert_eq!(recv(b, 3000).map(|(k, i, body)| (k, i, read_err(&body))), Some((ERR, 5, Some(ERR_UNKNOWN))), "BUTTON of a scope not spoken");
        // VOLUME of audio.volume, not spoken here: answered as a type it does not read
        send(b, &W::new(VOLUME, 6).u8(1).0);
        assert_eq!(recv(b, 3000).map(|(k, i, body)| (k, i, read_err(&body))), Some((ERR, 6, Some(ERR_UNKNOWN))), "VOLUME of a scope not spoken");
        send(b, &W::new(PING, 6).u8(0).0);
        send(b, &W::new(PING, 7).0);
        assert_eq!(recv(b, 3000).map(|(k, i, _)| (k, i)), Some((PONG, 7)), "the malformed PING unanswered");
        send(b, &W::new(STOP, 0).u8(0).0);
        std::thread::sleep(Duration::from_millis(200));
        assert!(!t.is_finished(), "a malformed STOP ended it");
        let (r, _) = stop_and_wait(b, t, 3000);
        assert_eq!(r, Some(0));
        assert!(!said.lock().unwrap().iter().any(|l| l.starts_with("button") || l.starts_with("volume")), "{:?}", said.lock().unwrap());
        assert_eq!(said.lock().unwrap().iter().filter(|l| *l == "stop").count(), 1);
    }

    #[test]
    fn malformed_answers_and_stop_while_a_request_waits() {
        let (b, t, said) = start("r2");
        let cid = loop { let (k, id, _) = recv(b, 3000).unwrap(); if k == CONNECT { break id; } };
        send(b, &W::new(STOP, 0).u8(0).0);
        std::thread::sleep(Duration::from_millis(200));
        assert!(said.lock().unwrap().is_empty(), "the malformed STOP ended the wait: {:?}", said.lock().unwrap());
        send(b, &write_err(cid, ERR_BUSY).unwrap());
        let (r, _) = stop_and_wait(b, t, 3000);
        assert_eq!(r, Some(0));
        assert_eq!(*said.lock().unwrap(), [format!("connect Err({ERR_BUSY})"), "stop".to_string()]);
        let (b, t, said) = start("r2");
        let cid = loop { let (k, id, _) = recv(b, 3000).unwrap(); if k == CONNECT { break id; } };
        send(b, &W::new(OK, cid).u8(0).0);
        std::thread::sleep(Duration::from_millis(200));
        let (r, _) = stop_and_wait(b, t, 3000);
        assert_eq!(r, Some(0));
        assert_eq!(said.lock().unwrap().first(), Some(&format!("connect Err({ERR_BAD})")));
    }

    #[test]
    fn r2_stop_while_a_connect_waits() {
        let (b, t, said) = start("r2");
        loop { let (k, _, _) = recv(b, 3000).unwrap(); if k == CONNECT { break; } }
        let (r, _) = stop_and_wait(b, t, 1500);
        assert_eq!(r, Some(0), "R2: it ends by itself");
        assert_eq!(*said.lock().unwrap(), [format!("connect Err({ERR_FAILED})"), "stop".to_string()], "R2: FAILED, then its stop");
    }

    #[test]
    fn r4_writes_at_and_after_stop() {
        let (b, t, said) = start("r4");
        let mut n = 0;
        while n < 2 { let (k, id, _) = recv(b, 3000).unwrap(); if k == STORE_PUT { send(b, &write_err(id, ERR_BUSY).unwrap()); n += 1; } }
        std::thread::sleep(Duration::from_millis(200));
        let (r, seen) = stop_and_wait(b, t, 3000);
        assert_eq!(r, Some(0));
        assert_eq!(seen.get(&STORE_PUT), Some(&2), "R4: the stop's write and the one kept for later: both after STOP");
        assert!(said.lock().unwrap().contains(&"stop put Ok(true)".to_string()), "R4: the write in stop goes at once: {:?}", said.lock().unwrap());
    }

    #[test]
    fn r8_a_refused_follow_keeps_the_old_place() {
        let (b, t, said) = start("r8");
        let fid = loop { let (k, id, _) = recv(b, 3000).unwrap(); if k == LOG_FOLLOW { break id; } };
        send(b, &log_msg(7, "L7"));
        send(b, &write_err(fid, ERR_BAD).unwrap());
        send(b, &log_msg(8, "L8"));
        std::thread::sleep(Duration::from_millis(300));
        let (r, _) = stop_and_wait(b, t, 3000);
        assert_eq!(r, Some(0));
        let said = said.lock().unwrap();
        assert!(said.contains(&format!("follow Err({ERR_BAD})")), "{said:?}");
        let got: Vec<&String> = said.iter().filter(|l| l.starts_with("got")).collect();
        assert_eq!(got, ["got L7", "got L8"], "R8: the old place's LOG handed on, nothing lost");
    }

    #[test]
    fn clock() {
        let a = now_us();
        std::thread::sleep(Duration::from_millis(20));
        let b = now_us();
        assert!(a > 0 && b >= a + 19_000 && b < a + 2_000_000, "{a} {b}");
    }
}
