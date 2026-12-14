//! Decoded audio by RTP timestamp, and the output scheduler that plays each frame at its time.
//!
//! Frame `rtp` is due at local time `m2l(anchor.network_ns + (rtp - anchor.rtp) * 1e9 / rate) + latency_offset`
//! (`rtp - anchor.rtp` as a signed 32-bit difference, so the timestamp may wrap). The output (hassmic's music
//! stream) says with MUSIC_POS that `frames` of what was written reached the speaker at `at`; so the next frame
//! [`Player::fill`] writes plays at `at + (written - frames) / rate`. Every [`DECISION_FRAMES`] output frames the
//! scheduler compares the two:
//!
//! - not started (after an anchor, a flush, a resync): silence until the first buffered frame is due, or skip
//!   what is already late, then play;
//! - more than [`RESYNC_NS`] off: start again that way (silence or skip);
//! - more than [`DRIFT_TOLERANCE_NS`] off (filtered): insert (repeat) or drop one frame in the next block, so at
//!   most one frame in [`DECISION_FRAMES`] (about 2800 ppm of correction), four times that beyond
//!   [`FAST_CORRECTION_NS`];
//! - before the anchor time, without an anchor, while paused, or with nothing buffered: silence.
//!
//! The output is continuous: `fill` always writes what it is asked for (silence where there is nothing to play),
//! so the speaker's clock and `written` stay in step. Decoded audio is capped at [`Player::max_buffer_frames`];
//! the receiver keeps [`Player::buffered_frames`] below it by not reading the stream (back-pressure).

use std::collections::VecDeque;

/// SETRATEANCHORTIME: frame `rtp` is played at `network_ns` on the PTP master clock `clock_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Anchor {
    pub rtp: u32,
    pub network_ns: u64,
    pub clock_id: u64,
}

/// Output frames between two decisions (and the most frames between two single-frame corrections).
pub const DECISION_FRAMES: u32 = 352;
/// A filtered error beyond this is corrected four times as fast (one frame in `DECISION_FRAMES / 4`).
pub const FAST_CORRECTION_NS: f64 = 5_000_000.0;
/// An error beyond this restarts alignment (silence or skip), as shairport-sync's default resync threshold.
pub const RESYNC_NS: i64 = 50_000_000;
/// A filtered error beyond this is corrected one frame at a time.
pub const DRIFT_TOLERANCE_NS: f64 = 500_000.0;
/// Without a useful MUSIC_POS (frames > 0) for this long after the first fill, assume the output plays what is
/// written immediately at the stream's rate.
pub const NO_POS_FALLBACK_NS: i64 = 1_000_000_000;
/// Seconds of decoded audio kept at most (by default).
pub const DEFAULT_MAX_BUFFER_SECONDS: u32 = 10;
/// A gap in the timestamps of more than this many seconds is a new stream, not lost packets.
pub const MAX_GAP_SECONDS: u32 = 2;
/// MUSIC_POS is a noisy observation of a line (hassmic's Android boards report it in 20 ms slots: a sawtooth of
/// +-8 ms, audio_android.c:685-691): the origin is a least-squares line over the positions of the last
/// [`POS_WINDOW_NS`] (at most [`POS_WINDOW`] of them), evaluated at the newest one.
pub const POS_WINDOW: usize = 300;
pub const POS_WINDOW_NS: i128 = 60_000_000_000;
/// Positions needed (and the span they cover) before the line's slope is fitted; before that, their mean.
const POS_FIT_MIN: usize = 8;
const POS_FIT_MIN_SPAN_NS: f64 = 10_000_000_000.0;
/// The slope the fit may take (the output's clock against ours): 500 ppm.
const POS_MAX_SLOPE: f64 = 500e-6;
/// A position more than [`POS_STEP_NS`] off the line that the next one confirms is a step (the output stalled or
/// skipped): the line starts again from them. Once [`POS_FIT_MIN`] positions say what the noise is, a smaller step
/// is taken too: [`POS_STEP_CONFIRM`] positions in a row on the same side, each more than this many standard
/// deviations of the positions about the line off it (at least [`POS_MIN_STEP_NS`]). Fewer are ignored: hassmic's
/// +-8 ms is noise, not a step.
const POS_STEP_SIGMAS: f64 = 4.0;
pub const POS_MIN_STEP_NS: f64 = 3_000_000.0;
pub const POS_STEP_NS: f64 = 25_000_000.0;
pub const POS_STEP_CONFIRM: usize = 3;
/// The filter of the measured error: new = old + ALPHA * (measured - old), once per decision.
const ERR_FILTER_ALPHA: f64 = 0.05;
/// Software gain changes ramp over this long.
const GAIN_RAMP_SECONDS: f32 = 0.02;

const NS: i128 = 1_000_000_000;
const MAX_RATE: u32 = 384_000;

/// Where the output is, from MUSIC_POS: the local ns at which output frame 0 played (or would have, at the
/// nominal rate), as a line fitted to the positions.
#[derive(Debug, Clone, PartialEq)]
struct Pos {
    /// (at, origin) of the positions on the line, ns, oldest first
    samples: VecDeque<(i128, i128)>,
    /// positions off the line in a row (a step once [`POS_STEP_CONFIRM`] agree)
    off: Vec<(i128, i128)>,
    /// the line at the newest position: the origin then, and its slope (origin ns per ns)
    origin_ns: i128,
    at_ns: i128,
    slope: f64,
    /// the positions' standard deviation about the line, ns
    sigma_ns: f64,
}

impl Pos {
    fn new(at: i128, origin: i128) -> Self {
        let mut samples = VecDeque::new();
        samples.push_back((at, origin));
        Pos { samples, off: Vec::new(), origin_ns: origin, at_ns: at, slope: 0.0, sigma_ns: 0.0 }
    }

    fn predict(&self, at: i128) -> i128 {
        let dt = (at - self.at_ns) as f64;
        self.origin_ns.saturating_add((self.slope * dt) as i128)
    }

    /// How far off the line a position may be before it counts as off it, and how many in a row (agreeing) make a
    /// step: past [`POS_STEP_NS`] two; past [`POS_STEP_SIGMAS`] times the noise (at least [`POS_MIN_STEP_NS`])
    /// [`POS_STEP_CONFIRM`], once enough positions say what the noise is.
    fn threshold(&self, r: f64) -> Option<(f64, usize)> {
        if r.abs() > POS_STEP_NS {
            return Some((POS_STEP_NS, 2));
        }
        if self.samples.len() < POS_FIT_MIN {
            return None;
        }
        let t = (POS_STEP_SIGMAS * self.sigma_ns).clamp(POS_MIN_STEP_NS, POS_STEP_NS);
        (r.abs() > t).then_some((t, POS_STEP_CONFIRM))
    }

    /// Fit the line again to the samples.
    fn refit(&mut self) {
        let Some(&(x_last, y_ref)) = self.samples.back() else { return };
        let n = self.samples.len() as f64;
        let pts: Vec<(f64, f64)> = self.samples.iter().map(|&(x, y)| ((x - x_last) as f64, (y - y_ref) as f64)).collect();
        let mx = pts.iter().map(|p| p.0).sum::<f64>() / n;
        let my = pts.iter().map(|p| p.1).sum::<f64>() / n;
        let span = pts.first().map_or(0.0, |p| -p.0);
        let mut slope = 0.0;
        if self.samples.len() >= POS_FIT_MIN && span >= POS_FIT_MIN_SPAN_NS {
            let sxx: f64 = pts.iter().map(|p| (p.0 - mx) * (p.0 - mx)).sum();
            let sxy: f64 = pts.iter().map(|p| (p.0 - mx) * (p.1 - my)).sum();
            if sxx > 0.0 {
                slope = (sxy / sxx).clamp(-POS_MAX_SLOPE, POS_MAX_SLOPE);
            }
        }
        if !slope.is_finite() {
            slope = 0.0;
        }
        // the line through the means, at the newest position (x = 0)
        let at_last = my - slope * mx;
        let var = pts.iter().map(|p| (p.1 - (at_last + slope * p.0)).powi(2)).sum::<f64>() / n;
        self.slope = slope;
        self.at_ns = x_last;
        self.origin_ns = y_ref.saturating_add(if at_last.is_finite() { at_last as i128 } else { 0 });
        self.sigma_ns = if var.is_finite() { var.sqrt() } else { 0.0 };
    }

    fn add(&mut self, at: i128, origin: i128) {
        let r = (origin - self.predict(at)) as f64;
        if let Some((t, needed)) = self.threshold(r) {
            let agrees = self.off.first().is_none_or(|&(a0, o0)| {
                let r0 = (o0 - self.predict(a0)) as f64;
                r0.signum() == r.signum() && ((origin - o0) as f64).abs() <= t
            });
            if !agrees {
                self.off.clear();
            }
            self.off.push((at, origin));
            if self.off.len() >= needed {
                self.samples = self.off.drain(..).collect();
                self.refit();
            }
            return;
        }
        self.off.clear();
        self.samples.push_back((at, origin));
        while self.samples.len() > POS_WINDOW || self.samples.front().is_some_and(|&(a, _)| at - a > POS_WINDOW_NS) {
            self.samples.pop_front();
        }
        self.refit();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Correction {
    None,
    Insert,
    Drop,
}

/// Counters, for logs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PlayerStats {
    /// frames repeated to slow down
    pub inserted: u64,
    /// frames dropped to catch up
    pub dropped: u64,
    /// alignments (each start, and again after a flush, a pause or a large error)
    pub resyncs: u64,
    /// frames of silence written while playing because nothing was buffered for them
    pub underrun_frames: u64,
    /// frames refused by `push` because the buffer was full
    pub overflow_frames: u64,
    /// frames refused by `push` because their time had passed
    pub late_frames: u64,
    /// decoded frames written to the output (audio, not the silence of alignment, a pause or an underrun)
    pub played_frames: u64,
}

pub struct Player {
    rate: u32,
    ch: usize,
    max_frames: usize,

    /// decoded samples, interleaved; the first frame's timestamp is `base`
    buf: VecDeque<i16>,
    base: Option<u32>,
    /// playing: `base` is the next frame to write (the buffer may be empty)
    running: bool,
    flush_until: Option<u32>,
    skip_range: Option<(u32, u32)>,

    anchor: Option<Anchor>,
    playing: bool,
    latency_ns: i64,
    gain_target: f32,
    gain: f32,

    written: u64,
    pos: Option<Pos>,
    first_fill_ns: Option<i64>,
    /// `written` at `first_fill_ns` (the no-position fallback counts from there)
    fallback_written: u64,

    since_decision: u32,
    decision_period: u32,
    err_filt_ns: f64,
    last_err_ns: Option<i64>,
    last_frame: Vec<i16>,
    stats: PlayerStats,
}

impl std::fmt::Debug for Player {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Player")
            .field("rate", &self.rate)
            .field("channels", &self.ch)
            .field("buffered", &self.buffered_frames())
            .field("base", &self.base)
            .field("running", &self.running)
            .field("anchor", &self.anchor)
            .field("playing", &self.playing)
            .field("written", &self.written)
            .field("stats", &self.stats)
            .finish()
    }
}

fn ns_to_frames_round(ns: i128, rate: u32) -> i128 {
    let num = ns * i128::from(rate);
    if num >= 0 {
        (num + NS / 2) / NS
    } else {
        -((-num + NS / 2) / NS)
    }
}

fn clamp_i64(v: i128) -> i64 {
    v.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

impl Player {
    /// A player for RATE (Hz, 1 ..= 384000) and CHANNELS (at least 1) interleaved s16.
    pub fn new(sample_rate: u32, channels: u8) -> Self {
        let rate = sample_rate.clamp(1, MAX_RATE);
        let ch = usize::from(channels.max(1));
        Player {
            rate,
            ch,
            max_frames: (rate as usize).saturating_mul(DEFAULT_MAX_BUFFER_SECONDS as usize),
            buf: VecDeque::new(),
            base: None,
            running: false,
            flush_until: None,
            skip_range: None,
            anchor: None,
            playing: false,
            latency_ns: 0,
            gain_target: 1.0,
            gain: 1.0,
            written: 0,
            pos: None,
            first_fill_ns: None,
            fallback_written: 0,
            since_decision: 0,
            decision_period: DECISION_FRAMES,
            err_filt_ns: 0.0,
            last_err_ns: None,
            last_frame: vec![0; ch],
            stats: PlayerStats::default(),
        }
    }

    pub fn sample_rate(&self) -> u32 {
        self.rate
    }

    pub fn channels(&self) -> u8 {
        self.ch as u8
    }

    // ---------------------------------------------------------------------------------------------- input

    fn buf_frames(&self) -> usize {
        self.buf.len() / self.ch
    }

    /// Decoded frames buffered (not yet written to the output).
    pub fn buffered_frames(&self) -> usize {
        self.buf_frames()
    }

    /// The most decoded frames kept; `push` refuses what goes beyond.
    pub fn max_buffer_frames(&self) -> usize {
        self.max_frames
    }

    pub fn set_max_buffer_frames(&mut self, frames: usize) {
        self.max_frames = frames.max(self.rate as usize / 10);
    }

    /// The timestamp after the last buffered frame (where the next packet is expected), if any.
    pub fn buffered_end_rtp(&self) -> Option<u32> {
        self.base.map(|b| b.wrapping_add(self.buf_frames() as u32))
    }

    fn stop_running(&mut self) {
        self.running = false;
    }

    fn reset_buffer(&mut self, base: Option<u32>) {
        self.buf.clear();
        self.base = base;
        self.stop_running();
    }

    /// Drop N frames from the front, moving `base` by N even past what is buffered.
    fn drop_front(&mut self, n: u64) {
        let have = self.buf_frames() as u64;
        let k = n.min(have) as usize;
        self.buf.drain(..k * self.ch);
        if let Some(b) = self.base {
            self.base = Some(b.wrapping_add(n as u32));
        }
    }

    fn append(&mut self, pcm: &[i16]) {
        let room = self.max_frames.saturating_sub(self.buf_frames());
        let frames = pcm.len() / self.ch;
        let take = frames.min(room);
        self.stats.overflow_frames = self.stats.overflow_frames.saturating_add((frames - take) as u64);
        self.buf.extend(pcm.iter().take(take * self.ch).copied());
    }

    /// Decoded frames (interleaved, the player's channel count) for timestamp RTP. Packets may come out of
    /// order or again (realtime resends): what overlaps what is buffered replaces it, a small gap is filled
    /// with silence (and filled in if the packet comes later), frames whose time has passed are dropped, and a
    /// jump of more than [`MAX_GAP_SECONDS`] starts the buffer again.
    pub fn push(&mut self, rtp: u32, pcm: Vec<i16>) {
        let mut frames = pcm.len() / self.ch;
        if frames == 0 {
            return;
        }
        let mut rtp = rtp;
        let mut pcm: &[i16] = pcm.get(..frames * self.ch).unwrap_or(&[]);

        if let Some(u) = self.flush_until {
            let before = u.wrapping_sub(rtp) as i32;
            if before > 0 {
                let before = before as usize;
                if before >= frames {
                    return;
                }
                pcm = pcm.get(before * self.ch..).unwrap_or(&[]);
                frames -= before;
                rtp = u;
            }
            self.flush_until = None;
        }

        let gap_max = i64::from(self.rate).saturating_mul(i64::from(MAX_GAP_SECONDS));
        let Some(base) = self.base else {
            self.base = Some(rtp);
            self.append(pcm);
            return;
        };
        let len = self.buf_frames() as i64;
        let end = base.wrapping_add(len as u32);
        let d = i64::from(rtp.wrapping_sub(end) as i32);
        if d == 0 {
            self.append(pcm);
        } else if d > 0 {
            if d > gap_max {
                self.reset_buffer(Some(rtp));
                self.append(pcm);
            } else {
                let room = self.max_frames.saturating_sub(self.buf_frames()) as i64;
                if d >= room {
                    self.stats.overflow_frames = self.stats.overflow_frames.saturating_add(frames as u64);
                    return;
                }
                self.buf.extend(std::iter::repeat_n(0i16, d as usize * self.ch));
                self.append(pcm);
            }
        } else {
            // starts inside or before the buffer
            let o = i64::from(rtp.wrapping_sub(base) as i32);
            let n = frames as i64;
            if o + n <= 0 {
                if -o > gap_max && !self.running {
                    // far behind a buffer that is not playing: a new stream
                    self.reset_buffer(Some(rtp));
                    self.append(pcm);
                } else {
                    self.stats.late_frames = self.stats.late_frames.saturating_add(frames as u64);
                }
                return;
            }
            let skip = (-o).max(0);
            self.stats.late_frames = self.stats.late_frames.saturating_add(skip as u64);
            let start = o.max(0);
            let overlap = (len - start).min(n - skip).max(0);
            let src = pcm.get(skip as usize * self.ch..).unwrap_or(&[]);
            let dst0 = start as usize * self.ch;
            for (i, s) in src.iter().take(overlap as usize * self.ch).enumerate() {
                if let Some(d) = self.buf.get_mut(dst0 + i) {
                    *d = *s;
                }
            }
            let rest = src.get(overlap as usize * self.ch..).unwrap_or(&[]);
            self.append(rest);
        }
    }

    /// FLUSH / FLUSHBUFFERED: with `None` everything; with `Some(until)` the frames before `until` (also those
    /// still to come). Playback aligns again on what follows.
    pub fn flush(&mut self, until_rtp: Option<u32>) {
        self.skip_range = None;
        match until_rtp {
            None => {
                self.reset_buffer(None);
                self.flush_until = None;
            }
            Some(u) => {
                if let Some(b) = self.base {
                    let o = i64::from(u.wrapping_sub(b) as i32);
                    if o > 0 {
                        self.drop_front(o as u64);
                    }
                    if self.buf.is_empty() {
                        self.base = None;
                    }
                }
                self.flush_until = Some(u);
                self.stop_running();
            }
        }
    }

    /// FLUSHBUFFERED with a `flushFromTS`: play up to `from`, then skip to `until` and align again. Replaces an
    /// earlier pending range. If `from` has been reached already, it is `flush(Some(until))`.
    pub fn flush_range(&mut self, from: u32, until: u32) {
        if let Some(b) = self.base {
            if self.running && from.wrapping_sub(b) as i32 <= 0 {
                self.flush(Some(until));
                return;
            }
        }
        self.skip_range = Some((from, until));
    }

    // --------------------------------------------------------------------------------------------- timing

    /// SETRATEANCHORTIME (or a realtime sync packet): the anchor, and whether to play (rate 1). `None` or not
    /// playing: silence, keeping what is buffered.
    pub fn set_anchor(&mut self, a: Option<Anchor>, playing: bool) {
        let was = self.anchor;
        self.anchor = a;
        self.playing = playing && a.is_some();
        if !self.playing {
            self.running = false;
        } else if was.map(|w| w.clock_id) != a.map(|n| n.clock_id) {
            // another timeline: nothing measured on the old one holds
            self.err_filt_ns = 0.0;
        }
    }

    pub fn anchor(&self) -> Option<Anchor> {
        self.anchor
    }

    pub fn is_playing(&self) -> bool {
        self.playing
    }

    /// Whether audio (not alignment silence) is being written.
    pub fn is_running(&self) -> bool {
        self.running
    }

    /// MUSIC_POS: FRAMES written frames reached the speaker at AT_US (CLOCK_MONOTONIC µs), QUEUED_US are queued.
    /// A position of 0 frames (nothing reached the speaker yet) says nothing about later frames and is ignored.
    /// Each position is an observation of where the output is, noisy (hassmic's own reckoning): the origin is a
    /// least-squares line through the positions of the last [`POS_WINDOW_NS`], and a jump away from it is taken
    /// only once [`POS_STEP_CONFIRM`] positions in a row agree (the output stalled or skipped); fewer are ignored.
    pub fn on_pos(&mut self, frames: u64, at_us: u64, queued_us: u32) {
        let _ = queued_us;
        if frames == 0 {
            return;
        }
        let at = i128::from(at_us) * 1000;
        let origin = at - i128::from(frames) * NS / i128::from(self.rate);
        match self.pos.as_mut() {
            None => self.pos = Some(Pos::new(at, origin)),
            Some(p) => p.add(at, origin),
        }
    }

    /// How far the positions scatter about the line they are fitted to (µs, one standard deviation), once a few
    /// came: the output's own jitter, for the log.
    pub fn pos_jitter_us(&self) -> Option<u32> {
        let p = self.pos.as_ref().filter(|p| p.samples.len() >= POS_FIT_MIN)?;
        u32::try_from((p.sigma_ns / 1000.0).round() as i64).ok()
    }

    /// The output stream was (re)opened: nothing written yet, no position.
    pub fn reset_output(&mut self) {
        self.written = 0;
        self.pos = None;
        self.first_fill_ns = None;
        self.fallback_written = 0;
        self.running = false;
    }

    /// The output stalled (nothing was written for a while, e.g. while paused) and is written again: where it is
    /// must be learnt anew from the next MUSIC_POS (or the no-position fallback), but what was written before still
    /// counts (`written_frames` and MUSIC_POS keep counting from the stream's open).
    pub fn forget_position(&mut self) {
        self.pos = None;
        self.first_fill_ns = None;
        self.running = false;
    }

    /// Frames written by `fill` since the output was opened.
    pub fn written_frames(&self) -> u64 {
        self.written
    }

    /// Positive: play later (the speaker's delay the output does not report, or the user's offset).
    pub fn set_latency_offset_us(&mut self, us: i64) {
        self.latency_ns = us.saturating_mul(1000);
    }

    /// Software volume, 0.0 ..= 1.0 (up to 4.0 taken; NaN is 0). Changes ramp over 20 ms.
    pub fn set_gain(&mut self, g: f32) {
        self.gain_target = if g.is_finite() { g.clamp(0.0, 4.0) } else { 0.0 };
    }

    pub fn stats(&self) -> PlayerStats {
        self.stats
    }

    /// The last measured error, µs (positive: the output is early), while running.
    pub fn last_error_us(&self) -> Option<i64> {
        self.last_err_ns.map(|e| e / 1000)
    }

    /// Local ns at which frame RTP is due.
    fn due_ns(&self, rtp: u32, m2l: &dyn Fn(u64) -> Option<u64>) -> Option<i64> {
        let a = self.anchor?;
        let d = i128::from(rtp.wrapping_sub(a.rtp) as i32);
        let master = i128::from(a.network_ns) + (d * NS).div_euclid(i128::from(self.rate));
        let master = u64::try_from(master).ok()?;
        let local = i128::from(m2l(master)?) + i128::from(self.latency_ns);
        i64::try_from(local).ok()
    }

    /// Move the anchor by whole seconds towards RTP, so the signed 32-bit difference never wraps (13.5 h at
    /// 44.1 kHz of continuous play on one anchor).
    fn rebase_anchor(&mut self, rtp: u32) {
        let Some(a) = self.anchor.as_mut() else { return };
        let d = i64::from(rtp.wrapping_sub(a.rtp) as i32);
        if d.abs() < (1 << 30) {
            return;
        }
        let secs = d / i64::from(self.rate);
        let frames = secs * i64::from(self.rate);
        let ns = i128::from(secs) * NS;
        if let Ok(n) = u64::try_from(i128::from(a.network_ns) + ns) {
            a.network_ns = n;
            a.rtp = a.rtp.wrapping_add(frames as u32);
        }
    }

    /// Local ns at which the next written frame will play, if known.
    fn next_play_ns(&self, now_ns: i64) -> Option<i64> {
        let rate = i128::from(self.rate);
        if let Some(p) = self.pos.as_ref() {
            let t = p.predict(i128::from(now_ns)) + i128::from(self.written) * NS / rate;
            return Some(clamp_i64(t).max(now_ns));
        }
        let first = self.first_fill_ns?;
        let written = self.written.saturating_sub(self.fallback_written);
        if now_ns.saturating_sub(first) < NO_POS_FALLBACK_NS {
            return None;
        }
        let t = i128::from(first) + i128::from(written) * NS / rate;
        Some(clamp_i64(t).max(now_ns))
    }

    // --------------------------------------------------------------------------------------------- output

    fn emit_silence(&mut self, out: &mut Vec<i16>, n: usize) {
        out.extend(std::iter::repeat_n(0i16, n * self.ch));
        self.written += n as u64;
        for s in self.last_frame.iter_mut() {
            *s = 0;
        }
    }

    /// N frames from the buffer at `base` (silence where nothing is buffered), with one correction first.
    fn emit_audio(&mut self, out: &mut Vec<i16>, n: usize, corr: Correction) {
        if n == 0 {
            return;
        }
        let mut n = n;
        match corr {
            Correction::None => {}
            Correction::Insert => {
                // repeat the frame before the next one: fill the gap with what is heard
                let f: Vec<i16> = if self.last_frame.iter().all(|&s| s == 0) {
                    self.buf.iter().take(self.ch).copied().collect()
                } else {
                    self.last_frame.clone()
                };
                for c in 0..self.ch {
                    out.push(f.get(c).copied().unwrap_or(0));
                }
                self.written += 1;
                self.stats.inserted = self.stats.inserted.saturating_add(1);
                n -= 1;
            }
            Correction::Drop => {
                self.drop_front(1);
                self.stats.dropped = self.stats.dropped.saturating_add(1);
            }
        }
        let have = self.buf_frames().min(n);
        out.extend(self.buf.drain(..have * self.ch));
        self.stats.played_frames = self.stats.played_frames.saturating_add(have as u64);
        let missing = n - have;
        if missing > 0 {
            out.extend(std::iter::repeat_n(0i16, missing * self.ch));
            self.stats.underrun_frames = self.stats.underrun_frames.saturating_add(missing as u64);
        }
        if let Some(b) = self.base {
            self.base = Some(b.wrapping_add(n as u32));
        }
        self.written += n as u64;
        if out.len() >= self.ch {
            let last = out.len() - self.ch;
            for (c, s) in self.last_frame.iter_mut().enumerate() {
                *s = out.get(last + c).copied().unwrap_or(0);
            }
        }
    }

    /// Frames until the pending skip range starts (None: no range ahead).
    fn frames_to_skip_range(&self) -> Option<u32> {
        let (from, _) = self.skip_range?;
        let b = self.base?;
        let d = from.wrapping_sub(b) as i32;
        Some(d.max(0) as u32)
    }

    /// Write up to MAX_FRAMES frames (interleaved s16, appended to OUT) so that every frame plays at its time.
    /// NOW is CLOCK_MONOTONIC µs, M2L maps PTP master ns to CLOCK_MONOTONIC ns. Always writes MAX_FRAMES
    /// (at most two seconds' worth per call): silence where nothing is due. Everything written must reach the
    /// output, in order: `written_frames` and MUSIC_POS count the same frames.
    pub fn fill(&mut self, now_local_us: u64, m2l: &dyn Fn(u64) -> Option<u64>, out: &mut Vec<i16>, max_frames: usize) -> usize {
        let max = max_frames.min((self.rate as usize).saturating_mul(2));
        if max == 0 {
            return 0;
        }
        let now_ns = clamp_i64(i128::from(now_local_us) * 1000);
        if self.first_fill_ns.is_none() {
            self.first_fill_ns = Some(now_ns);
            self.fallback_written = self.written;
        }
        let start_len = out.len();
        out.reserve(max * self.ch);
        let mut produced = 0usize;
        let frame_ns = 1e9 / f64::from(self.rate);

        // turns of the loop that wrote nothing (alignment steps); a clock that cannot be aligned to ends in silence
        let mut idle_turns = 0u32;
        let mut last_produced = usize::MAX;
        while produced < max {
            let remaining = max - produced;
            if produced == last_produced {
                idle_turns += 1;
                if idle_turns > 4 {
                    self.running = false;
                    self.emit_silence(out, remaining);
                    produced += remaining;
                    break;
                }
            } else {
                idle_turns = 0;
                last_produced = produced;
            }
            let t = match (self.playing, self.next_play_ns(now_ns)) {
                (true, Some(t)) => t,
                _ => {
                    self.running = false;
                    self.emit_silence(out, remaining);
                    produced += remaining;
                    break;
                }
            };

            // a pending flushFromTS reached: skip to its end and align again
            if self.running && self.frames_to_skip_range() == Some(0) {
                if let Some((_, until)) = self.skip_range.take() {
                    self.flush(Some(until));
                    continue;
                }
            }

            if !self.running {
                let Some(base) = self.base else {
                    self.emit_silence(out, remaining);
                    produced += remaining;
                    break;
                };
                self.rebase_anchor(base);
                let Some(due) = self.due_ns(base, m2l) else {
                    self.emit_silence(out, remaining);
                    produced += remaining;
                    break;
                };
                let ahead = ns_to_frames_round(i128::from(due) - i128::from(t), self.rate);
                if ahead > 0 {
                    let n = (ahead.min(remaining as i128)) as usize;
                    self.emit_silence(out, n);
                    produced += n;
                    continue;
                }
                // late (or exactly due): skip what has passed, then play
                self.drop_front((-ahead) as u64);
                if ahead < 0 {
                    self.stats.late_frames = self.stats.late_frames.saturating_add((-ahead) as u64);
                }
                self.running = true;
                self.stats.resyncs = self.stats.resyncs.saturating_add(1);
                self.since_decision = 0;
                self.err_filt_ns = 0.0;
                continue;
            }

            let mut corr = Correction::None;
            if self.since_decision >= self.decision_period || self.since_decision == 0 {
                self.since_decision = 0;
                let Some(base) = self.base else {
                    self.running = false;
                    continue;
                };
                self.rebase_anchor(base);
                let Some(due) = self.due_ns(base, m2l) else {
                    self.running = false;
                    self.emit_silence(out, remaining);
                    produced += remaining;
                    break;
                };
                let err = due.saturating_sub(t);
                self.last_err_ns = Some(err);
                if err.saturating_abs() > RESYNC_NS {
                    self.running = false;
                    continue;
                }
                self.err_filt_ns += ERR_FILTER_ALPHA * (err as f64 - self.err_filt_ns);
                self.decision_period =
                    if self.err_filt_ns.abs() > FAST_CORRECTION_NS { DECISION_FRAMES / 4 } else { DECISION_FRAMES };
                if self.err_filt_ns > DRIFT_TOLERANCE_NS {
                    corr = Correction::Insert;
                    self.err_filt_ns -= frame_ns;
                } else if self.err_filt_ns < -DRIFT_TOLERANCE_NS {
                    corr = Correction::Drop;
                    self.err_filt_ns += frame_ns;
                }
            }
            let mut n = remaining.min(self.decision_period.saturating_sub(self.since_decision).max(1) as usize);
            if let Some(k) = self.frames_to_skip_range() {
                n = n.min((k as usize).max(1));
            }
            self.emit_audio(out, n, corr);
            produced += n;
            self.since_decision += n as u32;
        }

        self.apply_gain(out.get_mut(start_len..).unwrap_or(&mut []));
        produced
    }

    fn apply_gain(&mut self, samples: &mut [i16]) {
        if self.gain == 1.0 && self.gain_target == 1.0 {
            return;
        }
        let step = 1.0 / (GAIN_RAMP_SECONDS * self.rate as f32);
        for frame in samples.chunks_mut(self.ch) {
            if self.gain != self.gain_target {
                if (self.gain - self.gain_target).abs() <= step {
                    self.gain = self.gain_target;
                } else if self.gain < self.gain_target {
                    self.gain += step;
                } else {
                    self.gain -= step;
                }
            }
            for s in frame.iter_mut() {
                let v = (f32::from(*s) * self.gain).round();
                *s = v.clamp(f32::from(i16::MIN), f32::from(i16::MAX)) as i16;
            }
        }
    }
}

#[cfg(test)]
mod tests;
