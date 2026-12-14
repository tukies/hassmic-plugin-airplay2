//! The scheduler against a simulated PTP master clock and a simulated speaker (hassmic's music stream: a socket
//! buffer, a fixed output latency, its own crystal, MUSIC_POS five times a second).

use super::*;

const R: u32 = 44100;
const MS: f64 = 1e6;

/// Frame identity: the frame `base + rel - 1` carries rel in its two samples (silence is rel 0).
fn encode(base: u32, rtp: u32) -> [i16; 2] {
    let rel = rtp.wrapping_sub(base).wrapping_add(1);
    [(rel & 0x7fff) as i16, ((rel >> 15) & 0x7fff) as i16]
}

fn decode(base: u32, l: i16, r: i16) -> Option<u32> {
    let rel = (l as u32 & 0x7fff) | ((r as u32 & 0x7fff) << 15);
    (rel != 0).then(|| base.wrapping_add(rel - 1))
}

struct Played {
    at_ns: f64,
    rtp: u32,
    err_ns: f64,
}

struct Sim {
    now_ns: f64,
    // master = offset + local * (1 + master_ppm)
    master_offset: f64,
    master_ppm: f64,
    // speaker
    spk_ppm: f64,
    out_latency_ns: f64,
    capacity: u64,
    next_play_ns: f64,
    pts: Vec<f64>,
    played_idx: usize,
    pulled_idx: usize,
    next_pos_ns: f64,
    pos_enabled: bool,
    /// MUSIC_POS's `at` is off by up to this much, uniformly (the output's own measurement noise)
    pos_jitter_ns: f64,
    rng: u32,
    // source
    id_base: u32,
    next_push: u32,
    pushing: bool,
    anchor: Anchor,
    played: Vec<Played>,
    silence_after_audio: u64,
}

impl Sim {
    fn new(id_base: u32) -> Self {
        Sim {
            now_ns: 5e9,
            master_offset: 1.7e12,
            master_ppm: 0.0,
            spk_ppm: 0.0,
            out_latency_ns: 70.0 * MS,
            capacity: 8192, // 32 kB of s16 stereo
            next_play_ns: 0.0,
            pts: Vec::new(),
            played_idx: 0,
            pulled_idx: 0,
            next_pos_ns: 5e9 + 100.0 * MS,
            pos_enabled: true,
            pos_jitter_ns: 0.0,
            rng: 0x9e37_79b9,
            id_base,
            next_push: id_base,
            pushing: true,
            anchor: Anchor { rtp: id_base, network_ns: 0, clock_id: 1 },
            played: Vec::new(),
            silence_after_audio: 0,
        }
    }

    fn master_at(&self, local_ns: f64) -> f64 {
        self.master_offset + local_ns * (1.0 + self.master_ppm * 1e-6)
    }

    fn m2l(&self) -> impl Fn(u64) -> Option<u64> {
        let (o, p) = (self.master_offset, self.master_ppm);
        move |m: u64| {
            let l = (m as f64 - o) / (1.0 + p * 1e-6);
            (l >= 0.0).then_some(l as u64)
        }
    }

    /// Local ns at which RTP is due (the reference the player is judged by).
    fn due(&self, rtp: u32) -> f64 {
        let d = rtp.wrapping_sub(self.anchor.rtp) as i32 as f64;
        let master = self.anchor.network_ns as f64 + d * 1e9 / R as f64;
        (master - self.master_offset) / (1.0 + self.master_ppm * 1e-6)
    }

    /// An anchor putting RTP at local time LOCAL_NS.
    fn anchor_at(&mut self, rtp: u32, local_ns: f64) -> Anchor {
        self.anchor = Anchor { rtp, network_ns: self.master_at(local_ns) as u64, clock_id: 1 };
        self.anchor
    }

    fn write(&mut self, out: &[i16]) {
        let period = 1e9 / (R as f64 * (1.0 + self.spk_ppm * 1e-6));
        for f in out.chunks(2) {
            let pt = self.next_play_ns.max(self.now_ns + self.out_latency_ns);
            self.next_play_ns = pt + period;
            self.pts.push(pt);
            match decode(self.id_base, f[0], f[1]) {
                Some(rtp) => {
                    let err = pt - self.due(rtp);
                    self.played.push(Played { at_ns: pt, rtp, err_ns: err });
                }
                None => {
                    if !self.played.is_empty() {
                        self.silence_after_audio += 1;
                    }
                }
            }
        }
    }

    fn push_source(&mut self, p: &mut Player) {
        while self.pushing && p.buffered_frames() < R as usize {
            let mut pcm = Vec::with_capacity(352 * 2);
            for i in 0..352u32 {
                pcm.extend_from_slice(&encode(self.id_base, self.next_push.wrapping_add(i)));
            }
            p.push(self.next_push, pcm);
            self.next_push = self.next_push.wrapping_add(352);
        }
    }

    fn step(&mut self, p: &mut Player, dt_ns: f64) {
        self.now_ns += dt_ns;
        let now = self.now_ns;
        while self.played_idx < self.pts.len() && self.pts[self.played_idx] <= now {
            self.played_idx += 1;
        }
        while self.pulled_idx < self.pts.len() && self.pts[self.pulled_idx] - self.out_latency_ns <= now {
            self.pulled_idx += 1;
        }
        if self.pos_enabled && now >= self.next_pos_ns {
            self.next_pos_ns += 200.0 * MS;
            let queued = (self.pts.len() - self.pulled_idx) as f64 * 1e6 / R as f64;
            self.rng ^= self.rng << 13;
            self.rng ^= self.rng >> 17;
            self.rng ^= self.rng << 5;
            let noise = (self.rng as f64 / u32::MAX as f64 * 2.0 - 1.0) * self.pos_jitter_ns;
            p.on_pos(self.played_idx as u64, ((now + noise) / 1000.0) as u64, queued as u32);
        }
        self.push_source(p);
        let in_buffer = (self.pts.len() - self.pulled_idx) as u64;
        let space = self.capacity.saturating_sub(in_buffer) as usize;
        if space >= 220 {
            let mut out = Vec::new();
            let m2l = self.m2l();
            let n = p.fill((now / 1000.0) as u64, &m2l, &mut out, space);
            assert_eq!(n, space);
            assert_eq!(out.len(), 2 * n);
            assert_eq!(p.written_frames(), self.pts.len() as u64 + n as u64);
            self.write(&out);
        }
    }

    fn run(&mut self, p: &mut Player, secs: f64) {
        let steps = (secs * 1000.0 / 5.0) as usize;
        for _ in 0..steps {
            self.step(p, 5.0 * MS);
        }
    }

    fn max_abs_err_after(&self, local_ns: f64) -> f64 {
        self.played.iter().filter(|f| f.at_ns >= local_ns).map(|f| f.err_ns.abs()).fold(0.0, f64::max)
    }
}

fn start(id_base: u32, anchor_in_ns: f64) -> (Sim, Player) {
    let mut sim = Sim::new(id_base);
    let mut p = Player::new(R, 2);
    let a = sim.anchor_at(id_base, sim.now_ns + anchor_in_ns);
    p.set_anchor(Some(a), true);
    (sim, p)
}

#[test]
fn start_is_aligned_and_silent_before_the_anchor() {
    let (mut sim, mut p) = start(1000, 1000.0 * MS);
    let anchor_local = sim.now_ns + 1000.0 * MS;
    sim.run(&mut p, 3.0);
    let first = sim.played.first().expect("audio played");
    assert_eq!(first.rtp, 1000, "nothing skipped");
    assert!(first.err_ns.abs() < 0.05 * MS, "first frame {} ns off", first.err_ns);
    assert!((first.at_ns - anchor_local).abs() < 0.05 * MS);
    // everything before it was silence, everything after is in time and continuous
    assert!(sim.max_abs_err_after(0.0) < 0.1 * MS, "{}", sim.max_abs_err_after(0.0));
    assert_eq!(sim.silence_after_audio, 0);
    for w in sim.played.windows(2) {
        assert_eq!(w[1].rtp, w[0].rtp.wrapping_add(1));
    }
    let s = p.stats();
    assert_eq!((s.resyncs, s.inserted, s.dropped, s.underrun_frames), (1, 0, 0, 0));
    assert!(p.buffered_frames() <= R as usize + 352);
}

#[test]
fn late_start_skips_what_has_passed() {
    // the anchor says frame 1000 played half a second ago
    let (mut sim, mut p) = start(1000, -500.0 * MS);
    sim.run(&mut p, 2.0);
    let first = sim.played.first().unwrap();
    assert!(first.rtp > 1000 + R / 2, "skipped to {}", first.rtp);
    assert!(sim.max_abs_err_after(0.0) < 0.1 * MS);
    assert!(p.stats().late_frames > 0);
}

fn drift(spk_ppm: f64, master_ppm: f64) -> (Sim, Player) {
    drift_jitter(spk_ppm, master_ppm, 0.0)
}

fn drift_jitter(spk_ppm: f64, master_ppm: f64, jitter_ns: f64) -> (Sim, Player) {
    let (mut sim, mut p) = start(77, 500.0 * MS);
    sim.pos_jitter_ns = jitter_ns;
    sim.spk_ppm = spk_ppm;
    sim.master_ppm = master_ppm;
    let a = sim.anchor_at(77, sim.now_ns + 500.0 * MS);
    p.set_anchor(Some(a), true);
    let t0 = sim.now_ns;
    sim.run(&mut p, 30.0);
    let err = sim.max_abs_err_after(t0 + 1500.0 * MS);
    assert!(err < 2.0 * MS, "spk {spk_ppm} master {master_ppm}: max error {} ms", err / MS);
    println!("spk {spk_ppm} master {master_ppm}: max error {:.3} ms, {:?}", err / MS, p.stats());
    assert_eq!(p.stats().resyncs, 1, "{:?}", p.stats());
    (sim, p)
}

#[test]
fn drift_fast_speaker() {
    let (_, p) = drift(200.0, 0.0);
    // 200 ppm of 30 s at 44.1 kHz: ~265 frames to make up by repeating
    let s = p.stats();
    assert!(s.inserted > 150 && s.dropped < 20, "{s:?}");
}

#[test]
fn drift_slow_speaker() {
    let (_, p) = drift(-200.0, 0.0);
    let s = p.stats();
    assert!(s.dropped > 150 && s.inserted < 20, "{s:?}");
}

#[test]
fn drift_master_and_speaker_apart() {
    drift(200.0, -200.0);
    drift(-200.0, 200.0);
    drift(0.0, 200.0);
}

#[test]
fn drift_with_noisy_music_pos() {
    // MUSIC_POS times off by up to +-1.5 ms each
    let (_, p) = drift_jitter(200.0, -200.0, 1.5 * MS);
    let s = p.stats();
    // corrections go one way, with little back and forth from the noise
    assert!(s.inserted > 400 && s.dropped < s.inserted / 4, "{s:?}");
}

#[test]
fn flush_and_new_anchor() {
    let (mut sim, mut p) = start(5000, 300.0 * MS);
    sim.run(&mut p, 2.0);
    // skip: drop everything before U, the sender restarts there with a new anchor 400 ms from now
    let u = sim.next_push.wrapping_add(10 * R);
    let flush_at = sim.now_ns;
    p.flush(Some(u));
    assert_eq!(p.buffered_frames(), 0);
    // a packet from before U arriving late is refused
    p.push(u.wrapping_sub(352), vec![1; 704]);
    assert_eq!(p.buffered_frames(), 0);
    sim.next_push = u;
    let a = sim.anchor_at(u, flush_at + 400.0 * MS);
    p.set_anchor(Some(a), true);
    sim.run(&mut p, 2.0);
    // what was already written plays out (the socket and the output latency), nothing from before U after that
    let drain = 8192.0 / R as f64 * 1e9 + sim.out_latency_ns + 5.0 * MS;
    for f in &sim.played {
        if f.rtp.wrapping_sub(u) as i32 >= 0 {
            assert!(f.err_ns.abs() < 0.1 * MS, "after the flush {} ms", f.err_ns / MS);
        } else {
            assert!(f.at_ns < flush_at + drain, "old frame {} played {} ms after the flush", f.rtp, (f.at_ns - flush_at) / MS);
        }
    }
    let first_new = sim.played.iter().find(|f| f.rtp == u).expect("U played");
    assert!((first_new.at_ns - (flush_at + 400.0 * MS)).abs() < 0.1 * MS);
}

#[test]
fn flush_everything() {
    let (mut sim, mut p) = start(5000, 300.0 * MS);
    sim.run(&mut p, 1.0);
    p.flush(None);
    sim.pushing = false;
    assert_eq!(p.buffered_frames(), 0);
    let n = sim.played.len();
    sim.run(&mut p, 1.0);
    // only what was already in the speaker's queue
    assert!(sim.played.len() - n <= 8192, "{}", sim.played.len() - n);
}

#[test]
fn flush_range_plays_up_to_from() {
    let (mut sim, mut p) = start(0, 300.0 * MS);
    sim.run(&mut p, 0.2);
    let from = R; // one second in
    let until = 3 * R;
    p.flush_range(from, until);
    sim.run(&mut p, 1.2);
    let a = sim.anchor_at(until, sim.now_ns + 300.0 * MS);
    p.set_anchor(Some(a), true);
    sim.run(&mut p, 1.0);
    assert!(sim.played.iter().any(|f| f.rtp == from - 1), "played up to from");
    assert!(!sim.played.iter().any(|f| f.rtp >= from && f.rtp < until), "skipped the range");
    assert!(sim.played.iter().any(|f| f.rtp == until));
}

#[test]
fn rtp_wraparound() {
    let base = u32::MAX - R; // wraps one second in
    let (mut sim, mut p) = start(base, 300.0 * MS);
    sim.run(&mut p, 4.0);
    assert!(sim.played.iter().any(|f| f.rtp < 1000), "crossed the wrap");
    assert!(sim.max_abs_err_after(0.0) < 0.1 * MS, "{}", sim.max_abs_err_after(0.0));
    for w in sim.played.windows(2) {
        assert_eq!(w[1].rtp, w[0].rtp.wrapping_add(1));
    }
    assert_eq!(p.stats().resyncs, 1);
}

#[test]
fn pause_and_resume() {
    let (mut sim, mut p) = start(9, 300.0 * MS);
    sim.run(&mut p, 1.0);
    p.set_anchor(None, false);
    let paused_at = sim.now_ns;
    let resume_rtp = sim.played.last().unwrap().rtp;
    sim.run(&mut p, 1.0);
    // silence after the queue drains
    let drain = 8192.0 / R as f64 * 1e9 + sim.out_latency_ns + 5.0 * MS;
    assert!(sim.played.iter().all(|f| f.at_ns < paused_at + drain));
    let a = sim.anchor_at(resume_rtp, sim.now_ns + 300.0 * MS);
    p.set_anchor(Some(a), true);
    let resumed_at = sim.now_ns;
    sim.run(&mut p, 1.0);
    let after: Vec<&Played> = sim.played.iter().filter(|f| f.at_ns > resumed_at).collect();
    assert!(!after.is_empty());
    assert!(after.iter().all(|f| f.err_ns.abs() < 0.1 * MS));
}

#[test]
fn speaker_glitch_is_corrected() {
    let (mut sim, mut p) = start(3, 300.0 * MS);
    sim.run(&mut p, 1.0);
    // the output stalls for 120 ms (everything queued plays late from here)
    sim.next_play_ns += 120.0 * MS;
    let glitch_at = sim.now_ns;
    sim.run(&mut p, 3.0);
    assert!(p.stats().resyncs >= 2);
    let err = sim.max_abs_err_after(glitch_at + 1000.0 * MS);
    assert!(err < 2.0 * MS, "{} ms", err / MS);
}

#[test]
fn small_offset_corrected_by_drift() {
    let (mut sim, mut p) = start(3, 300.0 * MS);
    // (a step smaller than POS_STEP_NS is told from noise once a few seconds of positions say what the noise is)
    sim.run(&mut p, 3.0);
    // a 10 ms step (below the resync threshold): frames are dropped until it is gone
    sim.next_play_ns += 10.0 * MS;
    let t = sim.now_ns;
    sim.run(&mut p, 5.0);
    assert_eq!(p.stats().resyncs, 1);
    assert!(p.stats().dropped >= 400, "{:?}", p.stats());
    // confirmed by three positions, corrected at one frame in 88 down to 5 ms, then one in 352
    assert!(sim.max_abs_err_after(t + 3500.0 * MS) < 1.0 * MS, "{}", sim.max_abs_err_after(t + 3500.0 * MS) / MS);
}

#[test]
fn latency_offset_plays_later() {
    let (mut sim, mut p) = start(1, 500.0 * MS);
    p.set_latency_offset_us(25_000);
    sim.run(&mut p, 2.0);
    let f = sim.played.first().unwrap();
    assert!((f.err_ns - 25.0 * MS).abs() < 0.1 * MS, "{}", f.err_ns / MS);
}

#[test]
fn without_music_pos_it_plays_after_a_second() {
    let (mut sim, mut p) = start(1, 0.0);
    sim.pos_enabled = false;
    sim.run(&mut p, 0.9);
    assert!(sim.played.is_empty());
    sim.run(&mut p, 1.0);
    assert!(!sim.played.is_empty());
}

#[test]
fn nothing_before_music_pos_or_without_anchor() {
    let mut p = Player::new(R, 2);
    p.push(0, vec![5; 2 * 1000]);
    let m2l = |m: u64| Some(m);
    let mut out = Vec::new();
    // no anchor
    assert_eq!(p.fill(1_000_000, &m2l, &mut out, 500), 500);
    assert!(out.iter().all(|&s| s == 0));
    // anchor but no position yet
    p.set_anchor(Some(Anchor { rtp: 0, network_ns: 1_000_000_000, clock_id: 1 }), true);
    out.clear();
    p.fill(1_000_000, &m2l, &mut out, 500);
    assert!(out.iter().all(|&s| s == 0));
    assert_eq!(p.fill(1_000_000, &m2l, &mut out, 0), 0);
    assert_eq!(p.buffered_frames(), 1000);
}

#[test]
fn gain() {
    let mut p = Player::new(R, 2);
    p.set_gain(0.5);
    p.push(0, vec![10000; 2 * 4410]);
    p.set_anchor(Some(Anchor { rtp: 0, network_ns: 0, clock_id: 1 }), true);
    p.on_pos(1, 0, 0);
    let m2l = |m: u64| Some(m);
    let mut out = Vec::new();
    p.fill(0, &m2l, &mut out, 4000);
    // starts at 1.0, ramps to 0.5 within 20 ms (882 frames)
    assert!(out[0] > 9900 && out[0] < 10000, "{}", out[0]);
    assert!(out[2 * 1000..].iter().all(|&s| s == 5000), "{}", out[2000]);
    p.set_gain(f32::NAN);
    out.clear();
    p.fill(0, &m2l, &mut out, 1000);
    assert_eq!(*out.last().unwrap(), 0);
}

#[test]
fn push_gaps_resends_and_bounds() {
    let mut p = Player::new(R, 2);
    let pk = |v: i16, n: usize| vec![v; 2 * n];
    p.push(1000, pk(1, 352));
    // a lost packet: the next one leaves a gap filled with silence
    p.push(1000 + 704, pk(3, 352));
    assert_eq!(p.buffered_frames(), 3 * 352);
    assert_eq!(p.buffered_end_rtp(), Some(1000 + 3 * 352));
    // the resend fills the gap in
    p.push(1000 + 352, pk(2, 352));
    assert_eq!(p.buffered_frames(), 3 * 352);
    let v: Vec<i16> = p.buf.iter().step_by(2 * 352).copied().collect();
    assert_eq!(v, vec![1, 2, 3]);
    // overlapping the end: the new part is appended
    p.push(1000 + 3 * 352 - 10, pk(4, 20));
    assert_eq!(p.buffered_frames(), 3 * 352 + 10);
    // odd lengths are cut to whole frames, empty ones ignored
    p.push(1000 + 3 * 352 + 10, vec![5; 3]);
    assert_eq!(p.buffered_frames(), 3 * 352 + 11);
    p.push(0, vec![]);
    // a jump of more than two seconds is a new stream
    p.push(1000 + 10 * R, pk(6, 352));
    assert_eq!(p.buffered_frames(), 352);
    assert_eq!(p.buffered_end_rtp(), Some(1000 + 10 * R + 352));
    // the cap
    let mut q = Player::new(R, 2);
    q.set_max_buffer_frames(R as usize);
    for i in 0..200u32 {
        q.push(i * 352, pk(1, 352));
    }
    assert_eq!(q.buffered_frames(), R as usize);
    assert!(q.stats().overflow_frames > 0);
    // a gap the cap cannot hold is refused
    q.flush(None);
    q.push(0, pk(1, 352));
    q.push(352 + R, pk(1, 352));
    assert_eq!(q.buffered_frames(), 352);
}

#[test]
fn flush_until_trims_the_packet_across_it() {
    let mut p = Player::new(R, 2);
    p.push(0, vec![1; 2 * 352]);
    p.flush(Some(500));
    assert_eq!(p.buffered_frames(), 0);
    p.push(352, vec![2; 2 * 352]); // 352..704: 500..704 kept
    assert_eq!(p.buffered_frames(), 204);
    assert_eq!(p.buffered_end_rtp(), Some(704));
    // flush inside the buffer keeps what follows
    p.flush(Some(600));
    assert_eq!(p.buffered_frames(), 104);
}

#[test]
fn mono_player() {
    let mut p = Player::new(16000, 1);
    p.push(0, vec![7; 160]);
    assert_eq!(p.buffered_frames(), 160);
    p.set_anchor(Some(Anchor { rtp: 0, network_ns: 0, clock_id: 1 }), true);
    p.on_pos(1, 0, 0);
    let mut out = Vec::new();
    assert_eq!(p.fill(0, &|m| Some(m), &mut out, 200), 200);
    assert_eq!(out.len(), 200);
    assert_eq!(out.iter().filter(|&&s| s == 7).count(), 160);
}

#[test]
fn hostile_clock_values_do_not_panic() {
    let mut p = Player::new(R, 2);
    p.push(u32::MAX - 10, vec![1; 2 * 1000]);
    for (rtp, net) in [(0u32, 0u64), (u32::MAX, u64::MAX), (1 << 31, u64::MAX / 2), (5, 1)] {
        p.set_anchor(Some(Anchor { rtp, network_ns: net, clock_id: 9 }), true);
        for pos in [(1u64, 0u64), (u64::MAX, u64::MAX), (1, u64::MAX), (u64::MAX, 0)] {
            p.on_pos(pos.0, pos.1, u32::MAX);
            for now in [0u64, u64::MAX, 1 << 40] {
                let mut out = Vec::new();
                let m2ls: [&dyn Fn(u64) -> Option<u64>; 3] = [&|m| Some(m), &|_| Some(u64::MAX), &|_| None];
                for m2l in m2ls {
                    out.clear();
                    assert_eq!(p.fill(now, m2l, &mut out, 1000), 1000);
                }
            }
        }
    }
    p.set_latency_offset_us(i64::MIN);
    p.set_latency_offset_us(i64::MAX);
    let mut out = Vec::new();
    assert_eq!(p.fill(u64::MAX, &|m| Some(m), &mut out, usize::MAX), 2 * R as usize);
}

#[test]
fn forget_position_relearns_after_a_stall() {
    // a stream that plays, stalls (nothing written for 2 s, as while paused), then is written again: after
    // forget_position the next frame is placed by the next MUSIC_POS, not by the old origin
    let mut p = Player::new(1000, 1);
    let m2l = |m: u64| Some(m);
    p.push(0, vec![1i16; 10_000]);
    p.set_anchor(Some(Anchor { rtp: 0, network_ns: 1_000_000_000, clock_id: 1 }), true);
    let mut out = Vec::new();
    // the speaker plays frame 0 at 0.5 s
    p.on_pos(100, 600_000, 0);
    p.fill(600_000, &m2l, &mut out, 1000);
    assert_eq!(p.written_frames(), 1000);
    // (the output's frame 0 plays at 0.5 s, the anchor's at 1.0 s: the 500 frames of silence before it are not
    // audio played)
    assert_eq!(p.stats().played_frames, 500);
    // the output stalled for 2 s: the next written frame (1000) plays at 4.0 s, not at 1.5 s
    p.forget_position();
    out.clear();
    p.fill(3_400_000, &m2l, &mut out, 10);
    assert!(out.iter().all(|&s| s == 0), "silence until a position says where the output is");
    p.on_pos(1005, 4_005_000, 0);
    out.clear();
    // frame 1010 is written next and plays at 4.010 s; the audio due then is rtp 3010
    p.fill(4_005_000, &m2l, &mut out, 100);
    assert_eq!(out.len(), 100);
    assert!(out.iter().all(|&s| s == 1), "audio once the new position is known: {:?}", &out[..10]);
    assert!(p.is_running());
    assert_eq!(p.stats().played_frames, 600);
}

/// MUSIC_POS from one of hassmic's Android boards: counted in 20 ms slots, read when a slot came back, so +-8 ms of
/// sawtooth about where the output really is (audio_android.c:685-691). The output stays where it should be: no
/// steps taken from the noise, few corrections beyond what the speaker's drift needs, and the error small.
fn noisy_positions(jitter_ms: f64, secs: f64) -> (f64, PlayerStats, PlayerStats, Option<u32>) {
    let (mut sim, mut p) = start(77, 500.0 * MS);
    sim.pos_jitter_ns = jitter_ms * MS;
    sim.spk_ppm = 50.0;
    let t0 = sim.now_ns;
    sim.run(&mut p, 20.0);
    let warm = p.stats();
    sim.run(&mut p, secs);
    let err = sim.max_abs_err_after(t0 + 5000.0 * MS);
    (err, warm, p.stats(), p.pos_jitter_us())
}

#[test]
fn music_pos_jitter_of_an_android_board_does_not_move_the_output() {
    let (err, warm, s, jitter) = noisy_positions(8.0, 120.0);
    let (ins, drop) = (s.inserted - warm.inserted, s.dropped - warm.dropped);
    println!("+-8 ms: max error {:.3} ms, {warm:?} then {ins} inserted {drop} dropped, jitter {jitter:?} µs", err / MS);
    assert_eq!(s.resyncs, 1, "no step taken from the noise: {s:?}");
    assert!(err < 3.0 * MS, "max error {} ms", err / MS);
    // 50 ppm of 120 s at 44.1 kHz: ~265 frames repeated; the noise adds little back and forth
    assert!(ins > 150 && ins < 600 && drop < ins / 4, "{ins} inserted, {drop} dropped");
    // uniform +-8 ms: a standard deviation of 4.6 ms, which the player reports for the log
    let j = jitter.expect("jitter known");
    assert!((3500..6000).contains(&j), "{j} µs");
    // a smooth output (the mixer boards): sub-millisecond
    let (err, _, s, jitter) = noisy_positions(0.3, 60.0);
    println!("+-0.3 ms: max error {:.3} ms, {s:?}, jitter {jitter:?} µs", err / MS);
    assert_eq!(s.resyncs, 1);
    assert!(err < 1.0 * MS, "max error {} ms", err / MS);
}
