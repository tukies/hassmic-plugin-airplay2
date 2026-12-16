//! The audio of the playing session: the packets in (a buffered stream's TCP data connection, or a realtime
//! stream's UDP datagrams), decrypted with the SETUP's `shk`, decoded and handed to the [`Player`] by RTP timestamp.
//!
//! Buffered (type 103), as shairport-sync's ap2_buffered_audio_processor.c reads it:
//! - the connection carries `[u16 BE length, counting itself][packet]`; the packet's first word holds a 23-bit
//!   sequence number, then the timestamp and the SSRC, which names the encoding of that packet (player.h:152-160:
//!   0x15000000 ALAC 48 kHz/24, 0x16000000 AAC-LC 44.1 kHz, 0x17000000 AAC-LC 48 kHz; unrecognised SSRCs are not
//!   played, ap2_buffered_audio_processor.c:307-360, 598);
//! - an immediate flush (FLUSHBUFFERED without `flushFromSeq`) drops packets until `flushUntilSeq`, compared modulo
//!   2^23; a `flushUntilSeq` of 0 ends it at once (:403-450);
//! - a packet whose time has passed is not deciphered (:602, `lead_time >= 0`);
//! - the first AAC block of a sequence, and the first after a gap in the timestamps, is muted (:659-695), after it
//!   went through the decoder (player.c:1724); the decoder itself is not reset by a flush or a pause (`reset_buffer`,
//!   player.c:350-361, empties the buffers and re-initialises only the resampler, `avflush` :1384-1395), and is made
//!   again only when the SSRC changes (`prepare_decoding_chain`, player.c:1058-1082). AAC-LC frames carry no state
//!   but the overlap of the transform, which the muted block absorbs; so it is here.
//! - a block with SSRC 0 (`SSRC_NONE`) is not audio: senders put one between the blocks of a sequence, and after the
//!   end of an immediate flush (:288 "ignore intervening SSRC blocks", :411-415); it is skipped (and still ends a
//!   flush, as there), counted on its own, not as an error;
//! - a block that deciphers to nothing is not decoded (:636 `new_payload_length > 0`), nor one too short for the
//!   decoder: shairport-sync's ffmpeg is given only more than 8 bytes, the 7-byte ADTS header it puts before AAC
//!   included (player.c:1318, ap2_buffered_audio_processor.c:642); counted as `empty`, not as an error.
//!
//! The first packet of a stream that does not decipher, does not decode or names an unknown SSRC is logged with its
//! sequence number, timestamp, SSRC, length and what failed (one line of each kind a stream, through the receiver's
//! log budget), so that a field log tells which packets fail and right after what (a flush, a pause, a play).
//!
//! What the player holds is bounded: past [`HIGH_WATER_PERCENT`] of [`Player::max_buffer_frames`] the data
//! connection is not read (the sender's TCP stream waits), below [`LOW_WATER_PERCENT`] it is read again. shairport-
//! sync instead keeps 8 MB of the raw stream; an Echo's plugin has less to spare.
//!
//! Realtime (type 96): one sealed RTP packet per datagram on our data port (rtp.c:1880, more than 36 bytes);
//! the control port brings the timing anchors (0xD7, rtp.c:1745-1803) and resent packets (0xD6). Gaps are asked
//! for again with a resend request to the sender's control port (rtp.c:1173), at most [`RESEND_PER_S`] a second.

use std::net::{Ipv4Addr, SocketAddrV4, TcpStream};
use std::os::fd::RawFd;

use ap_audio::rtp::buffered_seq;
use ap_audio::{
    buffered_frame, decrypt_buffered, decrypt_realtime, format_from_setup, Anchor, AudioFormat,
    BufferedFrame, CodecKind, Decoder, Player,
};

use crate::io::read_available;

/// The data connection is not read while the player holds more than this share of its buffer.
pub const HIGH_WATER_PERCENT: usize = 80;
/// ... and read again once it holds less than this.
pub const LOW_WATER_PERCENT: usize = 60;
/// Bytes read from the data connection per read (several per readable event).
const DATA_READ_CHUNK: usize = 16 * 1024;
/// Reads per readable event (bounds the work one event does: the loop stays responsive).
const DATA_READS_PER_EVENT: usize = 4;
/// Resend requests at most this many a second (hassmic's SENDTO allows 50).
pub const RESEND_PER_S: u32 = 10;
/// A gap this large (packets) is not asked for again: the sender restarted.
const RESEND_MAX_GAP: u16 = 64;
const NS: i128 = 1_000_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Buffered,
    Realtime,
}

/// The buffered stream's TCP data connection.
pub struct DataConn {
    pub sock: TcpStream,
    pub fd: RawFd,
    pub peer: Ipv4Addr,
    pub inbuf: Vec<u8>,
    pub watched: bool,
}

/// Counters, for the log line at the end of a stream.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StreamStats {
    pub packets: u64,
    pub decoded: u64,
    pub flushed: u64,
    pub late: u64,
    pub unknown_ssrc: u64,
    pub decrypt_errors: u64,
    pub decode_errors: u64,
    /// blocks with SSRC 0 (`SSRC_NONE`): markers between sequences, not audio
    pub no_ssrc: u64,
    /// deciphered to nothing, or too short to decode (as shairport-sync skips them)
    pub empty: u64,
    pub resend_requests: u64,
}

impl StreamStats {
    /// Packets that could not be played though they were meant to: not deciphered, not decoded, or of an SSRC we
    /// do not know (SSRC 0 markers and empty blocks are not counted: they carry no audio).
    pub fn undecodable(&self) -> u64 {
        self.decrypt_errors.saturating_add(self.decode_errors).saturating_add(self.unknown_ssrc)
    }

    /// The end-of-stream line's account of the packets that did not play, each kind on its own.
    pub fn failures(&self) -> String {
        format!(
            "{} undecodable ({} not deciphered, {} not decoded, {} of an unknown SSRC), {} with SSRC 0, {} empty",
            self.undecodable(),
            self.decrypt_errors,
            self.decode_errors,
            self.unknown_ssrc,
            self.no_ssrc,
            self.empty
        )
    }
}

/// The first of each kind of failure is logged (bits of `Stream::reported`).
const REPORT_DECRYPT: u8 = 1;
const REPORT_DECODE: u8 = 2;
const REPORT_UNKNOWN_SSRC: u8 = 4;
/// SSRC 0: player.h:153 `SSRC_NONE`
const SSRC_NONE: u32 = 0;
/// shairport-sync decodes only more than 8 bytes, ADTS header included (player.c:1318): an AAC block of 1 byte or
/// none, an ALAC block of 8 or less, is not decoded
const DECODE_MIN_BYTES: usize = 9;
const ADTS_HEADER_LEN: usize = 7;

/// What a pump of the data connection found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pump {
    /// read all there was (or the per-event share): keep watching
    Idle,
    /// the player holds enough: stop watching until it drains
    Full,
    /// the connection closed or broke, or sent something that is not the framing
    Closed,
}

/// A resend request to send: `count` packets from `first`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resend {
    pub to: SocketAddrV4,
    pub first: u16,
    pub count: u16,
    pub our_seq: u16,
}

/// Maps a master-clock time on timeline `clock_id` to local CLOCK_MONOTONIC ns.
pub type MasterToLocal<'a> = &'a dyn Fn(u64, u64) -> Option<u64>;

pub struct Stream {
    pub kind: Kind,
    /// what SETUP said (realtime streams decode it; buffered ones go by each packet's SSRC)
    pub setup_format: Option<AudioFormat>,
    key: Option<[u8; 32]>,
    decoder: Option<Decoder>,
    decoder_format: Option<AudioFormat>,
    decoder_ssrc: Option<u32>,
    /// a decoder could not be made for this SSRC (logged once)
    bad_ssrc: Option<u32>,
    pub player: Player,
    pub data: Option<DataConn>,
    /// an immediate flush in progress: packets before this sequence number (23 bits) are dropped
    pub flush_seq: Option<u32>,
    /// the timestamp the next packet should have (a gap mutes the first AAC block after it)
    expect_ts: Option<u32>,
    /// the sender's rate (SETRATEANCHORTIME bit 0; a realtime stream plays from its SETUP)
    pub play_enabled: bool,
    /// the sender said rate 0, or flushed at once (FLUSHBUFFERED without `flushFromSeq`): silence until it plays
    /// again (rate 1; for a realtime stream also its audio going on, as shairport-sync never stops one on rate 0).
    /// The output says PAUSED a moment later (the receiver's `SENDER_PAUSE_GRACE_US`), unless play came back first
    pub paused_by_sender: bool,
    /// when the sender paused (`paused_by_sender` set), CLOCK_MONOTONIC µs
    pub paused_at_us: Option<u64>,
    /// when the sender last started to play (a realtime stream's SETUP, rate 0 to 1), for the no-sound line
    pub play_since_us: Option<u64>,
    /// the player's `played_frames` then: none more after a while is no sound
    pub played_at_play: u64,
    /// the no-sound line was written for this play
    pub no_sound_logged: bool,
    /// the realtime stream's first sync packet was logged
    pub sync_logged: bool,
    pub anchor: Option<Anchor>,
    /// the player is not attached to the output yet: the stream is new, or its player was replaced at another rate
    /// or channel count (the receiver opens the output again, or goes on in the one open at that format)
    pub output_changed: bool,
    /// realtime: the sender's control port, where resend requests go
    pub sender_control: Option<SocketAddrV4>,
    rt_next_seq: Option<u16>,
    resend_seq: u16,
    resend_window_us: u64,
    resend_count: u32,
    pub stats: StreamStats,
    /// kinds of failure logged already (REPORT_*)
    reported: u8,
    /// the last thing that changed how packets are taken (a flush, a play, a pause), and `stats.packets` then: the
    /// failure lines say how long after it a packet failed
    last_event: &'static str,
    packets_at_event: u64,
    latency_us: i64,
    gain: f32,
    pcm: Vec<i16>,
    /// log lines waiting for the receiver (state changes only)
    pub log: Vec<String>,
}

/// The encoding a buffered packet's SSRC names (player.h:152-160; `ALAC_44100_S16_2` is shairport-sync's own
/// made-up value), as an `audioFormat` bit for [`format_from_setup`]. 5.1 and 7.1 AAC are not decoded.
pub fn ssrc_format(ssrc: u32) -> Option<AudioFormat> {
    let bit: u32 = match ssrc {
        0x0000_FACE => 18,
        0x1500_0000 => 21,
        0x1600_0000 => 22,
        0x1700_0000 => 23,
        _ => return None,
    };
    format_from_setup(0, Some(1u64 << bit), None, None)
}

/// a - b for 23-bit sequence numbers, in -2^22 .. 2^22 (utilities/mod23.c)
pub fn mod23_diff(a: u32, b: u32) -> i32 {
    let d = a.wrapping_sub(b) & 0x7F_FFFF;
    if d >= 0x40_0000 {
        d as i32 - 0x80_0000
    } else {
        d as i32
    }
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    let x = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes([*x.first()?, *x.get(1)?, *x.get(2)?, *x.get(3)?]))
}

/// Why a sealed packet of LEN bytes did not decipher (ap_audio::rtp: header, tag, nonce; at most 16 KiB buffered).
fn decrypt_failure(len: usize, max: usize) -> &'static str {
    if len < ap_audio::rtp::MIN_SEALED_LEN {
        "shorter than header, tag and nonce (36 bytes)"
    } else if len > max {
        "longer than the largest packet taken"
    } else {
        "authentication failed (not sealed with this stream's key)"
    }
}

/// The first bytes of B in hex (at most 8), for a log line.
fn head_hex(b: &[u8]) -> String {
    let mut s = String::new();
    for x in b.iter().take(8) {
        if !s.is_empty() {
            s.push(' ');
        }
        s.push_str(&format!("{x:02x}"));
    }
    if b.len() > 8 {
        s.push_str(" ..");
    }
    s
}

impl Stream {
    fn new(kind: Kind, setup_format: Option<AudioFormat>, key: Option<[u8; 32]>, latency_us: i64, gain: f32) -> Self {
        let (rate, ch) = setup_format.map_or((44100, 2), |f| (f.sample_rate, f.channels));
        let mut player = Player::new(rate, ch);
        player.set_latency_offset_us(latency_us);
        player.set_gain(gain);
        Stream {
            kind,
            setup_format,
            key,
            decoder: None,
            decoder_format: None,
            decoder_ssrc: None,
            bad_ssrc: None,
            player,
            data: None,
            flush_seq: None,
            expect_ts: None,
            play_enabled: kind == Kind::Realtime,
            paused_by_sender: false,
            paused_at_us: None,
            play_since_us: None,
            played_at_play: 0,
            no_sound_logged: false,
            sync_logged: false,
            anchor: None,
            output_changed: true,
            sender_control: None,
            rt_next_seq: None,
            resend_seq: 0,
            resend_window_us: 0,
            resend_count: 0,
            stats: StreamStats::default(),
            reported: 0,
            last_event: "the stream's start",
            packets_at_event: 0,
            latency_us,
            gain,
            pcm: Vec::new(),
            log: Vec::new(),
        }
    }

    /// A buffered (type 103) stream: SETUP's format sizes the output until the first packet names its own.
    pub fn buffered(setup_format: Option<AudioFormat>, key: Option<[u8; 32]>, latency_us: i64, gain: f32) -> Self {
        Self::new(Kind::Buffered, setup_format, key, latency_us, gain)
    }

    /// A realtime (type 96) stream, decoded as SETUP said.
    pub fn realtime(
        format: Option<AudioFormat>,
        key: Option<[u8; 32]>,
        sender_control: Option<SocketAddrV4>,
        latency_us: i64,
        gain: f32,
    ) -> Self {
        let mut s = Self::new(Kind::Realtime, format, key, latency_us, gain);
        s.sender_control = sender_control;
        if let Some(f) = format {
            s.make_decoder(f, None);
        }
        s
    }

    /// The output's rate and channels (the player's).
    pub fn output_format(&self) -> (u32, u8) {
        (self.player.sample_rate(), self.player.channels())
    }

    pub fn set_latency_us(&mut self, us: i64) {
        self.latency_us = us;
        self.player.set_latency_offset_us(us);
    }

    pub fn set_gain(&mut self, g: f32) {
        self.gain = g;
        self.player.set_gain(g);
    }

    /// SETRATEANCHORTIME, a realtime sync packet, a pause or a flush: the anchor and whether to play.
    pub fn set_anchor(&mut self, anchor: Option<Anchor>, playing: bool) {
        if playing != self.play_enabled {
            self.note_event(if playing { "play" } else { "a pause" });
        } else if playing && anchor != self.anchor {
            self.note_event("a new anchor");
        }
        self.anchor = anchor;
        self.play_enabled = playing;
        self.player.set_anchor(anchor, playing);
    }

    /// The sender paused (rate 0, an immediate flush): silence from now, keeping when it began.
    pub fn sender_paused(&mut self, now_us: u64) {
        self.paused_by_sender = true;
        self.paused_at_us.get_or_insert(now_us);
        self.set_anchor(None, false);
    }

    /// The sender plays (again) from now: the pause is over, and the no-sound line watches this play.
    pub fn sender_plays(&mut self, now_us: u64) {
        self.paused_by_sender = false;
        self.paused_at_us = None;
        self.play_since_us = Some(now_us);
        self.played_at_play = self.player.stats().played_frames;
        self.no_sound_logged = false;
    }

    /// The format being decoded, if a decoder was made.
    pub fn decoder_format(&self) -> Option<AudioFormat> {
        self.decoder_format
    }

    /// WHAT changed how packets are taken (for the failure lines).
    fn note_event(&mut self, what: &'static str) {
        self.last_event = what;
        self.packets_at_event = self.stats.packets;
    }

    /// Log LINE if no failure of KIND was logged in this stream yet.
    fn report_first(&mut self, kind: u8, line: impl FnOnce() -> String) {
        if self.reported & kind != 0 {
            return;
        }
        self.reported |= kind;
        let since = self.stats.packets.saturating_sub(self.packets_at_event);
        let l = format!("{} (the first of this stream; packet {since} after {})", line(), self.last_event);
        self.log.push(l);
    }

    /// Local ns at which frame `rtp` is due, while playing on a known anchor and clock. The anchor is the player's:
    /// the player moves its copy by whole seconds as it plays ([`Player::anchor`]), so the signed 32-bit difference
    /// below never wraps however long one anchor lasts (shairport-sync extends timestamps to 64 bits instead,
    /// rtp.c:1395-1414). This one, set by SETRATEANCHORTIME, would wrap after 2^31 frames (12.4 h at 48 kHz).
    fn due_ns(&self, rtp: u32, m2l: MasterToLocal<'_>) -> Option<i64> {
        if !self.play_enabled {
            return None;
        }
        let a = self.player.anchor()?;
        let rate = i128::from(self.player.sample_rate().max(1));
        let d = i128::from(rtp.wrapping_sub(a.rtp) as i32);
        let master = u64::try_from(i128::from(a.network_ns) + (d * NS).div_euclid(rate)).ok()?;
        let local = i128::from(m2l(a.clock_id, master)?) + i128::from(self.latency_us) * 1000;
        i64::try_from(local).ok()
    }

    fn make_decoder(&mut self, f: AudioFormat, ssrc: Option<u32>) -> bool {
        match Decoder::new(&f) {
            Ok(d) => {
                self.decoder = Some(d);
                self.decoder_format = Some(f);
                self.decoder_ssrc = ssrc;
                self.expect_ts = None;
                if self.output_format() != (f.sample_rate, f.channels) {
                    // another rate or channel count: a new player (the output opens again at its rate)
                    let mut p = Player::new(f.sample_rate, f.channels);
                    p.set_latency_offset_us(self.latency_us);
                    p.set_gain(self.gain);
                    p.set_anchor(self.anchor, self.play_enabled);
                    self.player = p;
                    self.played_at_play = 0;
                    self.output_changed = true;
                }
                self.log.push(format!(
                    "stream: {:?} {} Hz, {} ch, {} bit",
                    f.codec, f.sample_rate, f.channels, f.bit_depth
                ));
                true
            }
            Err(e) => {
                self.decoder = None;
                self.decoder_format = None;
                self.decoder_ssrc = None;
                self.log.push(format!("stream: cannot decode {:?} {} Hz {} ch: {e}", f.codec, f.sample_rate, f.channels));
                false
            }
        }
    }

    /// Decode one access unit and hand it to the player at `ts`. WHAT names the packet in a failure line.
    fn decode_push(&mut self, ts: u32, au: &[u8], mute_first_aac: bool, what: impl FnOnce() -> String) {
        let Some(f) = self.decoder_format else { return };
        // what shairport-sync does not give its decoder (player.c:1318, ap2_buffered_audio_processor.c:636)
        let short = match f.codec {
            CodecKind::AacLc => au.len().saturating_add(ADTS_HEADER_LEN) < DECODE_MIN_BYTES,
            CodecKind::Alac => au.len() < DECODE_MIN_BYTES,
            _ => au.is_empty(),
        };
        if short {
            self.stats.empty = self.stats.empty.saturating_add(1);
            return;
        }
        let Some(dec) = self.decoder.as_mut() else { return };
        self.pcm.clear();
        match dec.decode(au, &mut self.pcm) {
            Ok(frames) if frames > 0 => {
                self.stats.decoded = self.stats.decoded.saturating_add(1);
                let gap = self.expect_ts != Some(ts);
                if gap && mute_first_aac && f.codec == CodecKind::AacLc {
                    self.pcm.iter_mut().for_each(|s| *s = 0);
                }
                self.expect_ts = Some(ts.wrapping_add(frames as u32));
                let pcm = std::mem::take(&mut self.pcm);
                self.player.push(ts, pcm);
            }
            Ok(_) => {}
            Err(e) => {
                self.stats.decode_errors = self.stats.decode_errors.saturating_add(1);
                self.expect_ts = None;
                let codec = f.codec;
                self.report_first(REPORT_DECODE, || {
                    format!(
                        "stream: {} not decoded ({codec:?}, {} bytes deciphered: {}): {}",
                        what(),
                        au.len(),
                        head_hex(au),
                        crate::session::clip(&e, 120)
                    )
                });
            }
        }
    }

    /// One packet of the buffered data connection (without its length prefix).
    pub fn buffered_packet(&mut self, packet: &[u8], now_ns: i64, m2l: MasterToLocal<'_>) {
        self.stats.packets = self.stats.packets.saturating_add(1);
        let (Some(seq), Some(ts), Some(ssrc)) = (buffered_seq(packet), be32(packet, 4), be32(packet, 8)) else {
            return;
        };
        if let Some(until) = self.flush_seq {
            if until != 0 && mod23_diff(seq, until) < 0 {
                self.stats.flushed = self.stats.flushed.saturating_add(1);
                return;
            }
            self.flush_seq = None;
        }
        if ssrc == SSRC_NONE {
            // not audio (ap2_buffered_audio_processor.c:288, :411-415)
            self.stats.no_ssrc = self.stats.no_ssrc.saturating_add(1);
            return;
        }
        let what = || format!("packet seq {seq} ts {ts} SSRC {ssrc:#010x} of {} bytes", packet.len());
        let Some(fmt) = ssrc_format(ssrc) else {
            self.stats.unknown_ssrc = self.stats.unknown_ssrc.saturating_add(1);
            self.report_first(REPORT_UNKNOWN_SSRC, || format!("stream: {} not played: SSRC unknown", what()));
            return;
        };
        // not deciphered once its time has passed (its last frame due before now)
        if let Some(due) = self.due_ns(ts.wrapping_add(fmt.frames_per_packet), m2l) {
            if due < now_ns {
                self.stats.late = self.stats.late.saturating_add(1);
                self.expect_ts = None;
                return;
            }
        }
        let Some(key) = self.key else { return };
        let Some((hdr, au)) = decrypt_buffered(&key, packet) else {
            self.stats.decrypt_errors = self.stats.decrypt_errors.saturating_add(1);
            let why = decrypt_failure(packet.len(), ap_audio::rtp::MAX_BUFFERED_PACKET);
            self.report_first(REPORT_DECRYPT, || format!("stream: {} not deciphered: {why}", what()));
            return;
        };
        // A damaged packet must not change the output rate and discard the audio already queued.
        if self.decoder_ssrc != Some(ssrc) {
            if self.bad_ssrc == Some(ssrc) {
                return;
            }
            if !self.make_decoder(fmt, Some(ssrc)) {
                self.bad_ssrc = Some(ssrc);
                return;
            }
        }
        self.decode_push(hdr.timestamp, &au, true, what);
    }

    /// Whether the player holds enough that the data connection should wait.
    pub fn is_full(&self) -> bool {
        let max = self.player.max_buffer_frames();
        self.player.buffered_frames() >= max / 100 * HIGH_WATER_PERCENT
    }

    /// Whether the player has room again for a waiting data connection.
    pub fn has_room(&self) -> bool {
        let max = self.player.max_buffer_frames();
        self.player.buffered_frames() < max / 100 * LOW_WATER_PERCENT
    }

    /// Handle the complete packets already read, while there is room.
    fn drain_inbuf(&mut self, now_ns: i64, m2l: MasterToLocal<'_>) -> Result<(), ()> {
        let Some(mut data) = self.data.take() else { return Ok(()) };
        let mut off = 0usize;
        let mut res = Ok(());
        while !self.is_full() {
            let Some(rest) = data.inbuf.get(off..) else { break };
            match buffered_frame(rest) {
                BufferedFrame::Incomplete => break,
                BufferedFrame::Invalid => {
                    res = Err(());
                    break;
                }
                BufferedFrame::Packet { packet, consumed } => {
                    self.buffered_packet(packet, now_ns, m2l);
                    off = off.saturating_add(consumed);
                }
            }
        }
        data.inbuf.drain(..off.min(data.inbuf.len()));
        self.data = Some(data);
        res
    }

    /// Read the data connection and hand what it brings to the player (a bounded amount per call).
    pub fn pump_data(&mut self, now_ns: i64, m2l: MasterToLocal<'_>) -> Pump {
        for _ in 0..DATA_READS_PER_EVENT {
            if self.drain_inbuf(now_ns, m2l).is_err() {
                return Pump::Closed;
            }
            if self.is_full() {
                return Pump::Full;
            }
            let Some(data) = self.data.as_mut() else { return Pump::Closed };
            let (n, closed) = read_available(&mut data.sock, &mut data.inbuf, DATA_READ_CHUNK);
            if closed {
                // FIN and a final burst can arrive in the same read. Keep the connection
                // until all complete packets have made it past the high-water mark.
                if self.drain_inbuf(now_ns, m2l).is_ok() && self.is_full()
                    && self.data.as_ref().is_some_and(|d| !d.inbuf.is_empty())
                {
                    return Pump::Full;
                }
                return Pump::Closed;
            }
            if n == 0 {
                return Pump::Idle;
            }
        }
        if self.drain_inbuf(now_ns, m2l).is_err() {
            return Pump::Closed;
        }
        if self.is_full() {
            Pump::Full
        } else {
            Pump::Idle
        }
    }

    /// One datagram from our realtime data port (or a resent packet from the control port). Returns a resend
    /// request to send, if packets went missing.
    pub fn realtime_packet(&mut self, datagram: &[u8], resent: bool, now_ns: i64, now_us: u64, m2l: MasterToLocal<'_>) -> Option<Resend> {
        self.stats.packets = self.stats.packets.saturating_add(1);
        let key = self.key?;
        let Some((hdr, au)) = decrypt_realtime(&key, datagram) else {
            self.stats.decrypt_errors = self.stats.decrypt_errors.saturating_add(1);
            let n = datagram.len();
            let why = if n == ap_audio::rtp::MIN_SEALED_LEN { "no payload" } else { decrypt_failure(n, 0xffff) };
            let seq = datagram.get(2..4).map_or(0, |b| u16::from_be_bytes([b[0], b[1]]));
            let (ts, ssrc) = (be32(datagram, 4).unwrap_or(0), be32(datagram, 8).unwrap_or(0));
            let src = if resent { "resent " } else { "" };
            self.report_first(REPORT_DECRYPT, || {
                format!("stream: {src}packet seq {seq} ts {ts} SSRC {ssrc:#010x} of {n} bytes not deciphered: {why}")
            });
            return None;
        };
        let mut resend = None;
        if !resent {
            if let Some(expected) = self.rt_next_seq {
                let gap = hdr.seq.wrapping_sub(expected);
                if gap > 0 && gap <= RESEND_MAX_GAP {
                    resend = self.resend(expected, gap, now_us);
                }
                // a packet from before `expected` (late, or a duplicate) does not move it back
                if gap < 0x8000 {
                    self.rt_next_seq = Some(hdr.seq.wrapping_add(1));
                }
            } else {
                self.rt_next_seq = Some(hdr.seq.wrapping_add(1));
            }
        }
        let frames = self.decoder_format.map_or(352, |f| f.frames_per_packet);
        if let Some(due) = self.due_ns(hdr.timestamp.wrapping_add(frames), m2l) {
            if due < now_ns {
                self.stats.late = self.stats.late.saturating_add(1);
                return resend;
            }
        }
        // realtime ALAC has no inter-packet state; out-of-order and resent packets are placed by the player
        self.expect_ts = Some(hdr.timestamp);
        let src = if resent { "resent " } else { "" };
        let what = || format!("{src}packet seq {} ts {} SSRC {:#010x} of {} bytes", hdr.seq, hdr.timestamp, hdr.ssrc, datagram.len());
        self.decode_push(hdr.timestamp, &au, false, what);
        resend
    }

    fn resend(&mut self, first: u16, count: u16, now_us: u64) -> Option<Resend> {
        let to = self.sender_control?;
        if now_us.saturating_sub(self.resend_window_us) >= 1_000_000 {
            self.resend_window_us = now_us;
            self.resend_count = 0;
        }
        if self.resend_count >= RESEND_PER_S {
            return None;
        }
        self.resend_count = self.resend_count.saturating_add(1);
        self.resend_seq = self.resend_seq.wrapping_add(1);
        self.stats.resend_requests = self.stats.resend_requests.saturating_add(1);
        Some(Resend { to, first, count, our_seq: self.resend_seq })
    }

    /// FLUSHBUFFERED (rtsp.c:1378-1482). Without `from`: an immediate flush, play stops until the next
    /// SETRATEANCHORTIME, and packets before `until_seq` are dropped as they arrive (a `until_seq` of 0 is
    /// HomePod's "flush to block 0": nothing to wait for). With `from`: play up to `from_ts`, then skip to `until_ts`.
    pub fn flush_buffered(&mut self, from: Option<(u32, u32)>, until_seq: u32, until_ts: Option<u32>) {
        let event = if from.is_some() { "a deferred flush" } else { "an immediate flush" };
        match from {
            None => {
                // as shairport-sync's reset_buffer (player.c:350-361 after ap2_buffered_audio_processor.c:227-238):
                // everything decoded goes, and the output is silenced until play resumes (PAUSED: hassmic drops
                // what is queued), whatever `until_ts` says about what is buffered
                self.set_anchor(None, false);
                self.paused_by_sender = true;
                self.player.flush(None);
                if until_seq != 0 {
                    self.flush_seq = Some(until_seq & 0x7F_FFFF);
                    // what still comes from before the flush point is trimmed as it arrives
                    if let Some(u) = until_ts {
                        self.player.flush(Some(u));
                    }
                } else {
                    self.flush_seq = None;
                }
                self.expect_ts = None;
            }
            Some((_from_seq, from_ts)) => {
                if let Some(u) = until_ts {
                    self.player.flush_range(from_ts, u);
                }
            }
        }
        self.note_event(event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ap_audio::{encode_buffered_frame, seal};

    const KEY: [u8; 32] = [9; 32];

    fn packet(seq: u32, ts: u32, ssrc: u32, payload: &[u8]) -> Vec<u8> {
        let mut h = [0u8; 12];
        h[..4].copy_from_slice(&(0x8000_0000u32 | (seq & 0x7F_FFFF)).to_be_bytes());
        h[4..8].copy_from_slice(&ts.to_be_bytes());
        h[8..12].copy_from_slice(&ssrc.to_be_bytes());
        seal(&KEY, &h, payload, (u64::from(seq)).to_le_bytes())
    }

    #[test]
    fn ssrcs_and_seq_arithmetic() {
        let f = ssrc_format(0x1600_0000).unwrap();
        assert_eq!((f.codec, f.sample_rate, f.channels, f.frames_per_packet), (CodecKind::AacLc, 44100, 2, 1024));
        let f = ssrc_format(0x1500_0000).unwrap();
        assert_eq!((f.codec, f.sample_rate, f.bit_depth, f.frames_per_packet), (CodecKind::Alac, 48000, 24, 352));
        assert_eq!(ssrc_format(0x1700_0000).unwrap().sample_rate, 48000);
        assert!(ssrc_format(0x2700_0000).is_none());
        assert!(ssrc_format(0).is_none());
        assert_eq!(mod23_diff(5, 3), 2);
        assert_eq!(mod23_diff(3, 5), -2);
        assert_eq!(mod23_diff(1, 0x7F_FFFF), 2);
        assert_eq!(mod23_diff(0x7F_FFFF, 1), -2);
    }

    #[test]
    fn unknown_ssrc_and_flush_skip_without_decoding() {
        let mut s = Stream::buffered(ssrc_format(0x1600_0000), Some(KEY), 0, 1.0);
        let m2l = |_c: u64, m: u64| Some(m);
        s.buffered_packet(&packet(1, 1000, 0x2700_0000, &[1, 2, 3]), 0, &m2l);
        assert_eq!(s.stats.unknown_ssrc, 1);
        s.flush_buffered(None, 10, Some(5000));
        s.buffered_packet(&packet(9, 1000, 0x1600_0000, &[1, 2, 3]), 0, &m2l);
        assert_eq!(s.stats.flushed, 1);
        assert_eq!(s.flush_seq, Some(10));
        // from 10 on the flush is over (the payload is no AAC: a decode error, not a panic)
        s.buffered_packet(&packet(10, 5000, 0x1600_0000, &[0xff; 40]), 0, &m2l);
        assert_eq!(s.flush_seq, None);
        assert_eq!(s.stats.decoded + s.stats.decode_errors, 1);
        // garbage of every length
        for n in 0..40 {
            s.buffered_packet(&vec![0x80; n], 0, &m2l);
        }
    }

    #[test]
    fn late_packets_are_not_deciphered() {
        let mut s = Stream::buffered(ssrc_format(0x1600_0000), Some(KEY), 0, 1.0);
        let m2l = |_c: u64, m: u64| Some(m);
        s.set_anchor(Some(Anchor { rtp: 0, network_ns: 1_000_000_000, clock_id: 1 }), true);
        // frame 1024 is due at 1.0232 s; now is 2 s
        s.buffered_packet(&packet(1, 0, 0x1600_0000, &[0xff; 40]), 2_000_000_000, &m2l);
        assert_eq!(s.stats.late, 1);
        assert_eq!(s.stats.decrypt_errors + s.stats.decoded + s.stats.decode_errors, 0);
    }

    #[test]
    fn an_immediate_flush_drops_everything_and_pauses() {
        let mut s = Stream::buffered(ssrc_format(0x1600_0000), Some(KEY), 0, 1.0);
        s.set_anchor(Some(Anchor { rtp: 0, network_ns: 1_000_000_000, clock_id: 1 }), true);
        s.player.push(10_000, vec![1; 2 * 4096]);
        // a flushUntilTS behind what is buffered: shairport-sync drops it all the same
        s.flush_buffered(None, 50, Some(5_000));
        assert_eq!(s.player.buffered_frames(), 0);
        assert!(s.paused_by_sender && !s.play_enabled);
        assert_eq!(s.flush_seq, Some(50));
        // a deferred flush (flushFromSeq) neither pauses nor drops what plays before it
        let mut s = Stream::buffered(ssrc_format(0x1600_0000), Some(KEY), 0, 1.0);
        s.set_anchor(Some(Anchor { rtp: 0, network_ns: 1_000_000_000, clock_id: 1 }), true);
        s.player.push(10_000, vec![1; 2 * 4096]);
        s.flush_buffered(Some((40, 20_000)), 50, Some(30_000));
        assert_eq!(s.player.buffered_frames(), 4096);
        assert!(!s.paused_by_sender && s.play_enabled);
    }

    #[test]
    fn one_anchor_lasts_past_2_31_frames() {
        // 48 kHz from rtp 0, PTP time 10^6 s; 2^31 + 48 000 frames later (12.4 h) packets are still on time
        let fmt = ssrc_format(0x1500_0000).unwrap();
        let mut s = Stream::buffered(Some(fmt), Some(KEY), 0, 1.0);
        let net0: u64 = 1_000_000 * 1_000_000_000;
        s.set_anchor(Some(Anchor { rtp: 0, network_ns: net0, clock_id: 1 }), true);
        let ts: u32 = (1u32 << 31) + 48_000;
        let due_master = net0 as u128 + u128::from(ts) * 1_000_000_000 / 48_000;
        let now_ns = (due_master - 1_000_000_000) as i64; // one second before that frame is due
        let m2l = |_c: u64, m: u64| Some(m);
        // the player has been playing all along: its anchor moved with it (as `fill` does once 2^30 frames on)
        let ts1: u32 = (1u32 << 30) + 4_800;
        let at1 = (net0 as u128 + u128::from(ts1) * 1_000_000_000 / 48_000) as u64 / 1000;
        s.player.push(ts1, vec![0; 2 * 352]);
        s.player.on_pos(1, at1, 0);
        let mut out = Vec::new();
        s.player.fill(at1, &|m| Some(m), &mut out, 352);
        let rebased = s.player.anchor().unwrap();
        assert!(rebased.rtp > 1 << 29, "the player rebased its anchor: {rebased:?}");
        assert_eq!(s.anchor.map(|a| a.rtp), Some(0), "SETRATEANCHORTIME's stays as it came");
        s.buffered_packet(&packet(1, ts.wrapping_add(352), 0x1500_0000, &[0xff; 40]), now_ns, &m2l);
        assert_eq!(s.stats.late, 0, "not late: due in a second");
        assert_eq!(s.stats.decrypt_errors + s.stats.decoded + s.stats.decode_errors, 1, "deciphered");
        // and one that is late still is
        s.buffered_packet(&packet(2, ts.wrapping_sub(96_000), 0x1500_0000, &[0xff; 40]), now_ns, &m2l);
        assert_eq!(s.stats.late, 1);
    }

    #[test]
    fn a_fin_with_the_last_aac_packets_respects_backpressure() {
        use std::io::Write;
        use std::os::fd::OwnedFd;
        let (_, aus) = ap_testsender::aac::split_adts(ap_testsender::aac::FIXTURE_ADTS).unwrap();
        let (mut tx, rx) = std::os::unix::net::UnixStream::pair().unwrap();
        rx.set_nonblocking(true).unwrap();
        let mut s = Stream::buffered(ssrc_format(0x1600_0000), Some(KEY), 0, 1.0);
        s.player.set_max_buffer_frames(5000);
        s.data = Some(DataConn {
            fd: -1, sock: OwnedFd::from(rx).into(), peer: Ipv4Addr::LOCALHOST, inbuf: Vec::new(), watched: true,
        });
        for (seq, au) in aus.iter().take(6).enumerate() {
            tx.write_all(&encode_buffered_frame(&aac_packet(seq as u32, au)).unwrap()).unwrap();
        }
        drop(tx);
        let m2l = |_c: u64, m: u64| Some(m);
        assert_eq!(s.pump_data(0, &m2l), Pump::Full);
        assert_eq!(s.stats.decoded, 4);
        s.player.flush(Some(4096));
        assert_eq!(s.pump_data(0, &m2l), Pump::Closed);
        assert_eq!(s.stats.decoded, 6);
    }

    #[test]
    fn a_damaged_format_change_preserves_the_queued_audio() {
        let (_, aus) = ap_testsender::aac::split_adts(ap_testsender::aac::FIXTURE_ADTS).unwrap();
        let mut s = Stream::buffered(ssrc_format(0x1600_0000), Some(KEY), 0, 1.0);
        let m2l = |_c: u64, m: u64| Some(m);
        for (seq, au) in aus.iter().take(4).enumerate() {
            s.buffered_packet(&aac_packet(seq as u32, au), 0, &m2l);
        }
        let before = s.player.buffered_frames();
        assert!(before > 0);
        let mut damaged = aac_packet(4, &aus[4]);
        damaged[8] = 0x17;
        s.buffered_packet(&damaged, 0, &m2l);
        assert_eq!(s.stats.decrypt_errors, 1);
        assert_eq!(s.player.buffered_frames(), before);
        assert_eq!(s.output_format(), (44100, 2));
        s.buffered_packet(&aac_packet(4, &aus[4]), 0, &m2l);
        assert_eq!(s.stats.decoded, 5);
    }

    #[test]
    fn framing_errors_close_the_data_connection() {
        let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
        drop(a);
        // a TcpStream over a unix socket only to have a DataConn; reads see the end at once
        let sock: TcpStream = std::os::fd::OwnedFd::from(b).into();
        let mut s = Stream::buffered(ssrc_format(0x1600_0000), Some(KEY), 0, 1.0);
        let mut inbuf = encode_buffered_frame(&packet(1, 0, 0x1600_0000, &[0xff; 40])).unwrap();
        inbuf.extend_from_slice(&[0, 1]); // a length below 2: not the framing
        s.data = Some(DataConn { fd: -1, sock, peer: Ipv4Addr::LOCALHOST, inbuf, watched: true });
        let m2l = |_c: u64, m: u64| Some(m);
        assert_eq!(s.pump_data(0, &m2l), Pump::Closed);
        assert_eq!(s.stats.packets, 1);
    }

    /// The fixture's AAC-LC access units (44.1 kHz stereo), sealed as a sender seals them (ap-testsender).
    fn aac_packet(seq: u32, au: &[u8]) -> Vec<u8> {
        use ap_testsender::rtp::{encrypt_buffered, BufferedHeader};
        let hdr = BufferedHeader { seq, timestamp: seq.wrapping_mul(1024), ssrc: 0x1600_0000 };
        encrypt_buffered(&KEY, hdr, u64::from(seq).to_le_bytes(), au).unwrap()
    }

    fn failure_lines(s: &Stream) -> Vec<&String> {
        s.log.iter().filter(|l| l.contains("not deciphered") || l.contains("not decoded") || l.contains("not played")).collect()
    }

    #[test]
    fn valid_aac_never_fails_around_pauses_flushes_and_a_new_clock() {
        // the field run's order: play, pause (rate 0) and an immediate flush, a new grandmaster's anchor, play, a
        // deferred flush, a pause; every packet a real AAC-LC access unit. The decoder is never reset (as
        // shairport-sync never resets its own): it is fed blocks after gaps, out of order and again.
        let (_, aus) = ap_testsender::aac::split_adts(ap_testsender::aac::FIXTURE_ADTS).unwrap();
        let au = |seq: u32| aus[seq as usize % aus.len()].clone();
        let mut s = Stream::buffered(ssrc_format(0x1600_0000), Some(KEY), 0, 1.0);
        let m2l = |_c: u64, m: u64| Some(m);
        let net0: u64 = 1_000_000 * 1_000_000_000;
        s.set_anchor(Some(Anchor { rtp: 0, network_ns: net0, clock_id: 1 }), true);
        let send = |s: &mut Stream, seqs: &mut dyn Iterator<Item = u32>| {
            for q in seqs {
                s.buffered_packet(&aac_packet(q, &au(q)), 0, &m2l);
            }
        };
        send(&mut s, &mut (0..40));
        // pause, then FLUSHBUFFERED without flushFromSeq: until seq 60
        s.set_anchor(None, false);
        s.flush_buffered(None, 60, Some(60 * 1024));
        send(&mut s, &mut (40..60)); // still in the pipe: dropped unread
        assert_eq!(s.stats.flushed, 20);
        // the flush's end, a block with SSRC 0 after it (ap2_buffered_audio_processor.c:411-415), more audio
        send(&mut s, &mut (60..61));
        let mut marker = packet(61, 61 * 1024, 0, &[]);
        marker.truncate(20);
        s.buffered_packet(&marker, 0, &m2l);
        send(&mut s, &mut (62..120));
        // regrouped: play again on another grandmaster's timeline
        s.set_anchor(Some(Anchor { rtp: 62 * 1024, network_ns: net0 * 2, clock_id: 2 }), true);
        send(&mut s, &mut (120..140));
        // a deferred flush (a skip): its range is decoded and trimmed in the player
        s.flush_buffered(Some((150, 150 * 1024)), 170, Some(170 * 1024));
        send(&mut s, &mut (140..200));
        // a jump, blocks again, blocks out of order
        send(&mut s, &mut (300..310));
        send(&mut s, &mut (305..308));
        send(&mut s, &mut [320, 318, 319, 400, 2].into_iter());
        s.set_anchor(None, false);
        send(&mut s, &mut (401..420));
        let st = s.stats;
        assert_eq!((st.decrypt_errors, st.decode_errors, st.unknown_ssrc, st.empty), (0, 0, 0, 0), "{st:?}: {:?}", s.log);
        assert_eq!(st.no_ssrc, 1);
        assert_eq!(st.undecodable(), 0);
        assert_eq!(st.decoded, st.packets - st.flushed - st.no_ssrc);
        assert!(failure_lines(&s).is_empty(), "{:?}", s.log);
    }

    #[test]
    fn ssrc_0_blocks_and_empty_blocks_are_skipped_not_counted_as_failures() {
        let m2l = |_c: u64, m: u64| Some(m);
        let mut s = Stream::buffered(ssrc_format(0x1600_0000), Some(KEY), 0, 1.0);
        // SSRC 0, sealed or not, any length: not audio
        s.buffered_packet(&packet(1, 1024, 0, &[1, 2, 3]), 0, &m2l);
        s.buffered_packet(&packet(2, 2048, 0, &[]), 0, &m2l);
        s.buffered_packet(&packet(3, 3072, 0, &[])[..14], 0, &m2l);
        assert_eq!((s.stats.no_ssrc, s.stats.unknown_ssrc), (3, 0));
        // an SSRC 0 block still ends an immediate flush (shairport-sync compares every block's sequence number)
        s.flush_buffered(None, 10, None);
        s.buffered_packet(&packet(10, 10 * 1024, 0, &[]), 0, &m2l);
        assert_eq!(s.flush_seq, None);
        // AAC that deciphers to nothing or one byte: not given to the decoder (player.c:1318 wants more than 8
        // bytes with the 7-byte ADTS header), as with ALAC of 8 bytes or less
        s.buffered_packet(&packet(11, 11 * 1024, 0x1600_0000, &[]), 0, &m2l);
        s.buffered_packet(&packet(12, 12 * 1024, 0x1600_0000, &[0]), 0, &m2l);
        assert_eq!(s.stats.empty, 2);
        // two bytes are decoded (here an error: not AAC)
        s.buffered_packet(&packet(13, 13 * 1024, 0x1600_0000, &[0, 0]), 0, &m2l);
        assert_eq!(s.stats.decode_errors, 1);
        let mut a = Stream::buffered(ssrc_format(0x1500_0000), Some(KEY), 0, 1.0);
        a.buffered_packet(&packet(1, 0, 0x1500_0000, &[0x20; 8]), 0, &m2l);
        assert_eq!((a.stats.empty, a.stats.decode_errors), (1, 0));
        assert_eq!(
            s.stats.failures(),
            "1 undecodable (0 not deciphered, 1 not decoded, 0 of an unknown SSRC), 4 with SSRC 0, 2 empty"
        );
    }

    #[test]
    fn the_first_failure_of_each_kind_is_logged_with_the_packet() {
        let m2l = |_c: u64, m: u64| Some(m);
        let mut s = Stream::buffered(ssrc_format(0x1600_0000), Some(KEY), 0, 1.0);
        s.flush_buffered(None, 5, None);
        // sealed with another key
        let mut other = packet(7, 7168, 0x1600_0000, &[1; 30]);
        other[20] ^= 1;
        s.buffered_packet(&other, 0, &m2l);
        s.buffered_packet(&packet(8, 8192, 0x1600_0000, &[1; 30])[..30], 0, &m2l);
        s.buffered_packet(&packet(9, 9216, 0x1600_0000, &[0; 40]), 0, &m2l);
        s.buffered_packet(&packet(10, 10240, 0x1600_0000, &[0; 40]), 0, &m2l);
        s.buffered_packet(&packet(11, 11264, 0x3100_0000, &[0xff; 40]), 0, &m2l);
        assert_eq!((s.stats.decrypt_errors, s.stats.decode_errors, s.stats.unknown_ssrc), (2, 2, 1));
        let lines = failure_lines(&s);
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert_eq!(
            lines[0],
            "stream: packet seq 7 ts 7168 SSRC 0x16000000 of 66 bytes not deciphered: authentication failed (not sealed \
             with this stream's key) (the first of this stream; packet 1 after an immediate flush)"
        );
        assert!(lines[1].starts_with("stream: packet seq 9 ts 9216 SSRC 0x16000000 of 76 bytes not decoded (AacLc, 40 bytes deciphered: 00 00 00 00 00 00 00 00 ..): malformed stream: aac: invalid data "), "{}", lines[1]);
        assert!(lines[1].ends_with("(the first of this stream; packet 3 after an immediate flush)"), "{}", lines[1]);
        assert!(lines[2].starts_with("stream: packet seq 11 ts 11264 SSRC 0x31000000 of 76 bytes not played: SSRC unknown"), "{}", lines[2]);
        // realtime: the datagram's header
        let mut r = Stream::realtime(format_from_setup(2, None, Some(352), Some(44100)), Some(KEY), None, 0, 1.0);
        let mut d = packet(300, 4000, 0x1234, &[1; 20]);
        d[2..4].copy_from_slice(&300u16.to_be_bytes());
        let n = d.len();
        d[n - 1] ^= 1;
        r.realtime_packet(&d, false, 0, 0, &m2l);
        assert_eq!(r.stats.decrypt_errors, 1);
        assert!(r.log.iter().any(|l| l.starts_with("stream: packet seq 300 ts 4000 SSRC 0x00001234 of 56 bytes not deciphered: authentication failed")), "{:?}", r.log);
    }
}
