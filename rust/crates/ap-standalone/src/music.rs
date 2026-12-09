//! The speaker, as hassmic's audio.music offers it: a non-blocking stream socket taking s16le, MUSIC_POS five times
//! a second.
//!
//! The receiver writes into one end of a socketpair; the host reads the other end and relays to the output (aplay's
//! stdin through a non-blocking pipe, stdout, a file, or nowhere). Because every byte passes through the host it
//! knows what was written; where the speaker is cannot be asked of a pipe, so it is modelled from the wall clock:
//! the output starts consuming at `rate` frames a second when the first byte reaches it, and a frame is heard
//! `latency` after it was consumed. Outputs that do not pace themselves (null, stdout, file) are paced by the model:
//! the host relays no more than `lead` frames ahead of what the model says was consumed. As hassmic, what is written
//! while the stream says anything but PLAYING is read and dropped, not played nor counted (PROTOCOL.md "Music").
//!
//! A file output is emptied each time a stream opens: it holds the stream opened last.

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::process::{Child, ChildStdin, Command, Stdio};

use crate::args::Output;
use crate::sys;

/// the rates hassmic's MUSIC_OPEN takes
pub const RATES: [u32; 8] = [8000, 11025, 16000, 22050, 24000, 32000, 44100, 48000];
/// how far ahead of the modelled consumption a self-paced output may be fed, beyond the output latency
pub const LEAD_US: u64 = 50_000;
/// the socket buffer of the receiver's end (bounds what hides in the socket)
const SOCK_BUF: i32 = 32 * 1024;
const READ_CHUNK: usize = 16 * 1024;
/// what MUSIC_POS peeks at to count the bytes in the socket (more than the socket holds: its buffers are 32 KiB)
const PEEK_MAX: usize = 256 * 1024;
/// MUSIC_POS every 200 ms
pub const POS_INTERVAL_US: u64 = 200_000;

fn frames_in(us: u64, rate: u32) -> u64 {
    let f = u128::from(us) * u128::from(rate) / 1_000_000;
    u64::try_from(f).unwrap_or(u64::MAX)
}

fn us_in(frames: u64, rate: u32) -> u64 {
    if rate == 0 {
        return 0;
    }
    let u = u128::from(frames) * 1_000_000 / u128::from(rate);
    u64::try_from(u).unwrap_or(u64::MAX)
}

/// A wall-clock model of an output fed `relayed` frames.
#[derive(Debug, Clone)]
pub struct SpeakerModel {
    pub rate: u32,
    pub latency_us: u64,
    /// when the output (re)started consuming; None: not since the stream opened or since it ran dry
    start_us: Option<u64>,
    /// frames relayed when it (re)started
    base: u64,
    /// frames handed to the output
    relayed: u64,
}

impl SpeakerModel {
    pub fn new(rate: u32, latency_us: u64) -> Self {
        SpeakerModel { rate, latency_us, start_us: None, base: 0, relayed: 0 }
    }

    pub fn relayed(&self) -> u64 {
        self.relayed
    }

    fn elapsed_frames(&self, now_us: u64, delay_us: u64) -> u64 {
        match self.start_us {
            None => 0,
            Some(s) => frames_in(now_us.saturating_sub(s).saturating_sub(delay_us), self.rate),
        }
    }

    /// frames the output has taken from what was relayed
    pub fn consumed(&self, now_us: u64) -> u64 {
        let run = self.relayed.saturating_sub(self.base);
        self.base.saturating_add(self.elapsed_frames(now_us, 0).min(run))
    }

    /// frames that reached the speaker (consumed, less the output's latency)
    pub fn heard(&self, now_us: u64) -> u64 {
        let run = self.relayed.saturating_sub(self.base);
        self.base.saturating_add(self.elapsed_frames(now_us, self.latency_us).min(run))
    }

    /// FRAMES more handed to the output at NOW: an output that has played everything (or never started) starts anew
    pub fn on_relay(&mut self, now_us: u64, frames: u64) {
        if frames == 0 {
            return;
        }
        let run = self.relayed.saturating_sub(self.base);
        if self.start_us.is_none() || self.elapsed_frames(now_us, self.latency_us) >= run {
            self.start_us = Some(now_us);
            self.base = self.relayed;
        }
        self.relayed = self.relayed.saturating_add(frames);
    }

    /// frames a self-paced output may be given now
    pub fn allowance(&self, now_us: u64, lead_us: u64) -> u64 {
        let limit = self.consumed(now_us).saturating_add(frames_in(lead_us, self.rate));
        limit.saturating_sub(self.relayed)
    }
}

enum Sink {
    Aplay { stdin: ChildStdin },
    Fd(File),
    Null,
}

impl Sink {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        match self {
            Sink::Aplay { stdin } => stdin.write(b),
            Sink::Fd(f) => f.write(b),
            Sink::Null => Ok(b.len()),
        }
    }
    fn raw_fd(&self) -> Option<RawFd> {
        match self {
            Sink::Aplay { stdin } => Some(stdin.as_raw_fd()),
            Sink::Fd(f) => Some(f.as_raw_fd()),
            Sink::Null => None,
        }
    }
}

/// what a pump did that the loop needs
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Pumped {
    /// the next time pacing lets more through
    pub wake_us: Option<u64>,
    /// a log line is due (the output broke)
    pub broke: bool,
}

/// One open music stream.
pub struct Music {
    pub rate: u32,
    pub channels: u8,
    frame_bytes: u64,
    /// the receiver's end as the receiver knows it (its descriptor number)
    pub theirs_raw: RawFd,
    /// a duplicate of the receiver's end, polled for POLLOUT (None once closing)
    theirs_dup: Option<OwnedFd>,
    ours: UnixStream,
    sink: Sink,
    paced: bool,
    lead_us: u64,
    pending: Vec<u8>,
    eof: bool,
    sink_blocked: bool,
    relayed_bytes: u64,
    /// bytes read while not playing, dropped (hassmic's way)
    pub dropped_bytes: u64,
    pub model: SpeakerModel,
    /// the player said it plays (the loop polls for writing only then)
    pub playing: bool,
    pub closing: bool,
    pub next_pos_us: u64,
    /// no POLLOUT until then (after a MusicWritable that wrote less than 5 ms)
    pub quiet_until_us: u64,
    /// unread bytes in our end just before the last MusicWritable
    pub before_writable: usize,
    /// where `unrelayed_bytes` peeks (made on first use)
    peek: Vec<u8>,
}

impl Music {
    /// open a stream; returns it and the receiver's end (theirs to own)
    pub fn open(
        out: &Output,
        alsa_device: Option<&str>,
        latency_us: u64,
        rate: u32,
        channels: u8,
        now_us: u64,
    ) -> io::Result<(Music, Option<Child>, OwnedFd)> {
        let (theirs, ours) = UnixStream::pair()?;
        theirs.set_nonblocking(true)?;
        ours.set_nonblocking(true)?;
        sys::set_sock_buf(theirs.as_raw_fd(), sys::SO_SNDBUF, SOCK_BUF);
        sys::set_sock_buf(ours.as_raw_fd(), sys::SO_RCVBUF, SOCK_BUF);
        let theirs: OwnedFd = theirs.into();
        let theirs_dup = theirs.try_clone()?;

        let mut child = None;
        let (sink, paced) = match out {
            Output::Aplay => {
                let mut cmd = Command::new("aplay");
                cmd.args(["-q", "-t", "raw", "-f", "S16_LE", "-r", &rate.to_string(), "-c", &channels.to_string()]);
                if let Some(d) = alsa_device {
                    cmd.args(["-D", d]);
                }
                let mut c = cmd.stdin(Stdio::piped()).stdout(Stdio::null()).spawn()?;
                let stdin = c.stdin.take().ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))?;
                sys::set_nonblocking(stdin.as_raw_fd())?;
                child = Some(c);
                (Sink::Aplay { stdin }, false)
            }
            Output::Stdout => {
                use std::io::IsTerminal;
                // O_NONBLOCK lands on the open file, which a terminal shares with stderr: refuse that
                if io::stdout().is_terminal() {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, "stdout is a terminal; pipe it to a player"));
                }
                let fd = io::stdout().as_fd_owned()?;
                sys::set_nonblocking(fd.as_raw_fd())?;
                (Sink::Fd(File::from(fd)), true)
            }
            // emptied: the file holds this stream (appending, a stream of another rate would follow the last one's in
            // a file that has no header to say so)
            Output::File(p) => (Sink::Fd(File::options().create(true).write(true).truncate(true).open(p)?), true),
            Output::Null => (Sink::Null, true),
        };
        let m = Music {
            rate,
            channels,
            frame_bytes: u64::from(channels).saturating_mul(2).max(1),
            theirs_raw: theirs.as_raw_fd(),
            theirs_dup: Some(theirs_dup),
            ours,
            sink,
            paced,
            lead_us: latency_us.saturating_add(LEAD_US),
            pending: Vec::new(),
            eof: false,
            sink_blocked: false,
            relayed_bytes: 0,
            dropped_bytes: 0,
            model: SpeakerModel::new(rate, latency_us),
            playing: true,
            closing: false,
            next_pos_us: now_us.saturating_add(POS_INTERVAL_US),
            quiet_until_us: 0,
            before_writable: 0,
            peek: Vec::new(),
        };
        Ok((m, child, theirs))
    }

    /// the descriptor to poll for the receiver's MusicWritable
    pub fn writable_fd(&self) -> Option<RawFd> {
        self.theirs_dup.as_ref().map(|f| f.as_raw_fd())
    }
    /// our end: poll for reading when not even a frame waits to go out
    pub fn read_fd(&self) -> Option<RawFd> {
        let short = u64::try_from(self.pending.len()).unwrap_or(u64::MAX) < self.frame_bytes;
        (short && !self.eof).then(|| self.ours.as_raw_fd())
    }
    /// the output: poll for writing when it refused the last write
    pub fn sink_fd(&self) -> Option<RawFd> {
        if self.sink_blocked && !self.pending.is_empty() {
            self.sink.raw_fd()
        } else {
            None
        }
    }

    /// bytes the receiver wrote that the output has not had yet: what we read and hold, and what waits in the
    /// socket. The socket's are counted by peeking at them, not with FIONREAD. On a Raspberry Pi (Linux 6.x, aarch64)
    /// MUSIC_POS's `queued_us` came out longer than everything written less what was heard, which only an
    /// overcount of the socket's bytes can do; the likely cause is a FIONREAD that counts a queued buffer (one write
    /// of the receiver's) whole after we read part of it (we read in chunks that end anywhere): up to a write too
    /// much. A peek returns exactly the bytes still unread, on Linux and macOS alike.
    pub fn unrelayed_bytes(&mut self) -> usize {
        if self.peek.is_empty() {
            self.peek = vec![0u8; PEEK_MAX];
        }
        let fd = self.ours.as_raw_fd();
        let waiting = match sys::peek_len(fd, &mut self.peek) {
            // (more than the peek holds: FIONREAD's count is the better then)
            Some(n) if n >= self.peek.len() => n.max(sys::fionread(fd)),
            Some(n) => n,
            None => sys::fionread(fd),
        };
        self.pending.len().saturating_add(waiting)
    }

    /// bytes sitting in the socket, not read by us yet
    pub fn in_socket(&self) -> usize {
        sys::fionread(self.ours.as_raw_fd())
    }

    pub fn bytes_for_us(&self, us: u64) -> usize {
        usize::try_from(frames_in(us, self.rate).saturating_mul(self.frame_bytes)).unwrap_or(usize::MAX)
    }

    /// MUSIC_POS now: frames heard, queued µs
    pub fn pos(&mut self, now_us: u64) -> (u64, u32) {
        let heard = self.model.heard(now_us);
        let unrelayed = u64::try_from(self.unrelayed_bytes()).unwrap_or(0) / self.frame_bytes;
        let written = self.model.relayed().saturating_add(unrelayed);
        let q = us_in(written.saturating_sub(heard), self.rate);
        (heard, u32::try_from(q).unwrap_or(u32::MAX))
    }

    /// the receiver's music_close: what was written plays out, then the stream ends
    pub fn close(&mut self) {
        self.closing = true;
        self.theirs_dup = None;
    }

    /// everything relayed and the receiver's end gone
    pub fn finished(&self) -> bool {
        self.closing && self.eof && self.pending.is_empty()
    }

    /// move what can go from the socket to the output
    pub fn pump(&mut self, now_us: u64) -> Pumped {
        let mut r = Pumped::default();
        let mut buf = [0u8; READ_CHUNK];
        let mut input_dry = false;
        self.sink_blocked = false;
        for _ in 0..64 {
            // take in what the receiver wrote (up to a chunk ahead)
            let room = READ_CHUNK.saturating_sub(self.pending.len());
            if !self.eof && !input_dry && room > 0 {
                match self.ours.read(buf.get_mut(..room).unwrap_or(&mut [])) {
                    Ok(0) => self.eof = true,
                    Ok(k) => self.pending.extend_from_slice(buf.get(..k).unwrap_or(&[])),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => input_dry = true,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => self.eof = true,
                }
                continue;
            }
            if self.pending.is_empty() {
                break;
            }
            if !self.playing {
                // as hassmic: what is written while the stream says anything but PLAYING is read and dropped (and
                // MUSIC_POS does not count it); a partial frame waits for the rest
                let whole = self.pending.len() / usize::try_from(self.frame_bytes).unwrap_or(1).max(1)
                    * usize::try_from(self.frame_bytes).unwrap_or(1).max(1);
                if whole == 0 {
                    if self.eof {
                        self.pending.clear();
                    }
                    break;
                }
                self.dropped_bytes = self.dropped_bytes.saturating_add(u64::try_from(whole).unwrap_or(0));
                self.pending.drain(..whole);
                continue;
            }
            // hand the output what it may have
            let mut n = self.pending.len();
            if self.paced {
                // whole frames only, so the model counts what was relayed exactly
                let have = u64::try_from(n).unwrap_or(0) / self.frame_bytes * self.frame_bytes;
                let allow = self.model.allowance(now_us, self.lead_us).saturating_mul(self.frame_bytes);
                if have == 0 {
                    if !self.eof {
                        break; // less than a frame: wait for the rest (read_fd polls for it)
                    }
                    // a stray partial frame at the very end: let it go
                } else if allow == 0 {
                    r.wake_us = Some(now_us.saturating_add(5_000));
                    break;
                } else {
                    n = usize::try_from(allow.min(have)).unwrap_or(0);
                }
            }
            let Some(chunk) = self.pending.get(..n) else { break };
            match self.sink.write(chunk) {
                Ok(0) => break,
                Ok(k) => {
                    let before = self.relayed_bytes / self.frame_bytes;
                    self.relayed_bytes = self.relayed_bytes.saturating_add(u64::try_from(k).unwrap_or(0));
                    let after = self.relayed_bytes / self.frame_bytes;
                    self.model.on_relay(now_us, after.saturating_sub(before));
                    self.pending.drain(..k.min(self.pending.len()));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.sink_blocked = true;
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => {
                    // aplay died or stdout closed: go on as a paced null output
                    self.sink = Sink::Null;
                    self.paced = true;
                    r.broke = true;
                }
            }
        }
        r
    }
}

trait AsFdOwned {
    fn as_fd_owned(&self) -> io::Result<OwnedFd>;
}
impl AsFdOwned for io::Stdout {
    fn as_fd_owned(&self) -> io::Result<OwnedFd> {
        use std::os::fd::AsFd;
        self.as_fd().try_clone_to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_runs_by_the_clock() {
        let mut m = SpeakerModel::new(48000, 10_000);
        assert_eq!(m.heard(0), 0);
        assert_eq!(m.allowance(0, 50_000), 2400);
        m.on_relay(1_000_000, 4800); // 100 ms at t = 1 s
        assert_eq!(m.consumed(1_000_000), 0);
        assert_eq!(m.consumed(1_050_000), 2400);
        assert_eq!(m.heard(1_005_000), 0); // inside the output latency
        assert_eq!(m.heard(1_050_000), 1920);
        assert_eq!(m.heard(1_500_000), 4800); // never more than was given
        assert_eq!(m.allowance(1_050_000, 50_000), 0);
        assert_eq!(m.allowance(1_100_000, 50_000), 2400);
    }

    #[test]
    fn model_restarts_after_running_dry() {
        let mut m = SpeakerModel::new(1000, 0);
        m.on_relay(0, 100); // 100 ms
        assert_eq!(m.heard(50_000), 50);
        m.on_relay(50_000, 100); // fed in time: no restart
        assert_eq!(m.heard(150_000), 150);
        assert_eq!(m.heard(1_000_000), 200); // ran dry at 200 ms
        m.on_relay(1_000_000, 100); // restarts here
        assert_eq!(m.heard(1_000_000), 200);
        assert_eq!(m.heard(1_050_000), 250);
    }

    #[test]
    fn partial_frames_wait_for_the_rest() {
        let (mut m, child, theirs) = Music::open(&Output::Null, None, 0, 8000, 2, 0).unwrap();
        assert!(child.is_none());
        let mut w = File::from(theirs);
        w.write_all(&[1, 2, 3, 4, 5, 6]).unwrap();
        m.pump(1000);
        assert_eq!(m.model.relayed(), 1);
        assert!(m.read_fd().is_some(), "half a frame left: poll for the rest");
        w.write_all(&[7, 8]).unwrap();
        m.pump(2000);
        assert_eq!(m.model.relayed(), 2);
        assert_eq!(m.unrelayed_bytes(), 0);
        // the end: a stray byte goes too, then it is finished
        w.write_all(&[9]).unwrap();
        drop(w);
        m.close();
        m.pump(3000);
        assert!(m.finished());
    }

    #[test]
    fn what_waits_is_counted_exactly_after_a_partial_read() {
        let (mut m, _, theirs) = Music::open(&Output::Null, None, 0, 8000, 1, 0).unwrap();
        m.playing = false;
        let mut w = File::from(theirs);
        // three writes (three buffers in the socket), then a read that ends inside the first
        for _ in 0..3 {
            w.write_all(&[1u8; 1000]).unwrap();
        }
        let mut part = [0u8; 300];
        assert_eq!(m.ours.read(&mut part).unwrap(), 300);
        assert_eq!(m.unrelayed_bytes(), 2700);
        assert!(m.in_socket() >= 2700, "FIONREAD may count more, never less");
        // and with some held as pending
        m.pending.extend_from_slice(&[0u8; 10]);
        assert_eq!(m.unrelayed_bytes(), 2710);
    }

    #[test]
    fn a_file_holds_the_stream_opened_last() {
        let dir = std::env::temp_dir().join(format!("ap-standalone-music-file-{}-{}", std::process::id(), sys::now_us()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("out.raw");
        std::fs::write(&path, [9u8; 100]).unwrap();
        let out = Output::File(path.clone());
        for (n, rate) in [(400usize, 8000u32), (200, 8000), (300, 16000)] {
            let (mut m, _, theirs) = Music::open(&out, None, 0, rate, 1, 0).unwrap();
            assert_eq!(std::fs::metadata(&path).unwrap().len(), 0, "emptied at the open");
            let mut w = File::from(theirs);
            w.write_all(&vec![1u8; n]).unwrap();
            drop(w);
            m.close();
            for t in 0..100 {
                m.pump(t * 100_000);
            }
            assert!(m.finished());
            assert_eq!(std::fs::read(&path).unwrap(), vec![1u8; n]);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pacing_holds_back_a_null_output() {
        let (mut m, _, theirs) = Music::open(&Output::Null, None, 0, 8000, 1, 0).unwrap();
        let mut w = File::from(theirs);
        w.write_all(&[0u8; 8000]).unwrap(); // 4000 frames = 500 ms; fits the socket
        let p = m.pump(0);
        // the lead (50 ms = 400 frames) only
        assert_eq!(m.model.relayed(), 400);
        assert_eq!(p.wake_us, Some(5_000));
        for t in (5_000..=100_000).step_by(5_000) {
            m.pump(t); // as the loop does, every 5 ms
        }
        // 100 ms on: 800 consumed + 400 lead
        assert_eq!(m.model.relayed(), 1200);
        let (heard, queued) = m.pos(100_000);
        assert_eq!(heard, 800);
        assert_eq!(queued, 400_000); // 3200 frames written and not heard
    }

    #[test]
    fn conversions() {
        assert_eq!(frames_in(1_000_000, 44100), 44100);
        assert_eq!(us_in(44100, 44100), 1_000_000);
        assert_eq!(us_in(1, 0), 0);
        assert_eq!(frames_in(u64::MAX, u32::MAX), u64::MAX);
    }
}
