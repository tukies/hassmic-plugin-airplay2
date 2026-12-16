//! Offset and drift of one remote clock against ours, from one-way (master → us) samples.
//!
//! A sample is `(x, y)`: `x` our CLOCK_MONOTONIC receive time of a Sync (taken in userspace after poll woke us),
//! `y = master_time − x`. With `θ(x)` the true offset (master − local) and `d ≥ 0` the delay from the master's
//! timestamping to our clock read (network + kernel + scheduler), `y = θ(x) − d`. Delays are never negative, so
//! every sample lies on or below the line `θ(x)`, and the samples with the smallest delay touch it: the best
//! estimate is the *upper envelope* of the samples, not their mean (a mean is biased low by the mean delay, here
//! milliseconds; the envelope only by the smallest delay, typically a few hundred µs on Wi-Fi).
//!
//! How:
//! 1. Samples are grouped by second (Apple sends 8 Syncs a second); each second keeps only its highest `y`
//!    (smallest delay). Late packets, retransmissions and scheduler stalls are discarded right there.
//! 2. The seconds of the last few minutes (at most [`WINDOW_NS`], [`MAX_POINTS`]) are fitted with least squares;
//!    the slope is blended with a prior (0 ppm ± 100 ppm, or the rate measured before a step/pause, ± 2 ppm) by
//!    their variances, so a few seconds of data cannot produce a wild drift.
//! 3. The fitted line is lifted to the envelope: by the k-th largest residual (k = 1 + n/32, so a single
//!    impossible-early sample cannot drag it up); seconds far below the envelope (a stall that hit a whole second)
//!    are dropped and the fit is repeated once without them.
//! 4. Steps of the master's clock: three good seconds in a row more than [`STEP_ABOVE_NS`] above the line, or five
//!    in a row more than [`STEP_BELOW_NS`] below it and consistent with each other, restart the fit from them (the
//!    rate is kept). After [`HOLD_NS`] without samples the phase is measured again (the rate is kept).
//!
//! The line is ready after the first closed second (about one second after the first sample).

use std::collections::VecDeque;

pub const NS_PER_S: u64 = 1_000_000_000;
/// one point per this much local time
pub const BUCKET_NS: u64 = NS_PER_S;
/// seconds kept for the fit
pub const WINDOW_NS: u64 = 240 * NS_PER_S;
pub const MAX_POINTS: usize = 256;
/// a run of seconds this far above the line is a forward step of the master's clock
pub const STEP_ABOVE_NS: f64 = 5_000_000.0;
pub const STEP_ABOVE_RUN: usize = 3;
/// a run of seconds this far below the line (and within [`STEP_BELOW_SPREAD_NS`] of each other) is a backward step
pub const STEP_BELOW_NS: f64 = 50_000_000.0;
pub const STEP_BELOW_RUN: usize = 5;
pub const STEP_BELOW_SPREAD_NS: f64 = 5_000_000.0;
/// without a sample this long the phase is measured again
pub const HOLD_NS: u64 = 60 * NS_PER_S;
/// prior on the drift of a new clock: two crystals, tens of ppm each
pub const PRIOR_SIGMA_PPB: f64 = 100_000.0;
/// prior after a step or a pause: the rate was just measured
pub const KNOWN_SIGMA_PPB: f64 = 2_000.0;
/// a second below the envelope by more than this (and by more than 4 × the median gap) is left out of the fit
const FAR_BELOW_MIN_NS: f64 = 2_000_000.0;
/// residual scatter assumed at least this large when weighing the fitted slope
const MIN_SCATTER_NS: f64 = 50_000.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Point {
    pub x: u64,
    pub y: i64,
}

/// `offset(x) = y0 + ppb · (x − x0) / 1e9`, in ns.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Line {
    pub x0: u64,
    pub y0: f64,
    pub ppb: f64,
}

impl Line {
    pub fn offset_at(&self, x: u64) -> f64 {
        let dx = (i128::from(x) - i128::from(self.x0)) as f64;
        self.y0 + self.ppb * dx / 1e9
    }
}

#[derive(Debug, Clone)]
struct Open {
    start: u64,
    best: Point,
    provisional: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct Estimator {
    open: Option<Open>,
    pts: VecDeque<Point>,
    line: Option<Line>,
    prior_ppb: f64,
    prior_sigma_ppb: f64,
    above: Vec<Point>,
    below: Vec<Point>,
    last_x: Option<u64>,
    first_x: Option<u64>,
    samples: u64,
    steps: u32,
}

fn secs(dx: i128) -> f64 {
    dx as f64 / 1e9
}

/// k-th largest (1-based) of `v`, `None` if empty; k is clamped to the length.
fn kth_largest(v: &mut [f64], k: usize) -> Option<f64> {
    if v.is_empty() {
        return None;
    }
    v.sort_by(|a, b| b.total_cmp(a));
    let i = k.clamp(1, v.len()) - 1;
    v.get(i).copied()
}

fn median(v: &mut [f64]) -> Option<f64> {
    if v.is_empty() {
        return None;
    }
    v.sort_by(|a, b| a.total_cmp(b));
    v.get(v.len() / 2).copied()
}

impl Estimator {
    pub fn new(prior_ppb: f64, prior_sigma_ppb: f64) -> Self {
        Estimator {
            open: None,
            pts: VecDeque::new(),
            line: None,
            prior_ppb,
            prior_sigma_ppb: if prior_sigma_ppb > 0.0 { prior_sigma_ppb } else { PRIOR_SIGMA_PPB },
            above: Vec::new(),
            below: Vec::new(),
            last_x: None,
            first_x: None,
            samples: 0,
            steps: 0,
        }
    }

    pub fn line(&self) -> Option<Line> {
        self.line
    }

    pub(crate) fn startup_offset(&self, now: u64) -> Option<i64> {
        let first = self.open.as_ref()?;
        if self.line.is_some() || now.saturating_sub(first.start) >= BUCKET_NS {
            return None;
        }
        first.provisional
    }

    pub fn ready(&self) -> bool {
        self.line.is_some()
    }

    pub fn offset_at(&self, x: u64) -> Option<f64> {
        self.line.map(|l| l.offset_at(x))
    }

    pub fn ppb(&self) -> Option<f64> {
        self.line.map(|l| l.ppb)
    }

    pub fn last_x(&self) -> Option<u64> {
        self.last_x
    }

    pub fn first_x(&self) -> Option<u64> {
        self.first_x
    }

    pub fn samples(&self) -> u64 {
        self.samples
    }

    pub fn points(&self) -> usize {
        self.pts.len()
    }

    pub fn steps(&self) -> u32 {
        self.steps
    }

    /// Local time span of the points in the fit.
    pub fn span_ns(&self) -> u64 {
        match (self.pts.front(), self.pts.back()) {
            (Some(a), Some(b)) => b.x.saturating_sub(a.x),
            _ => 0,
        }
    }

    /// Add one sample: received at local `x`, `y` = master − local.
    pub fn add(&mut self, x: u64, y: i64) {
        if let Some(last) = self.last_x {
            if x > last.saturating_add(HOLD_NS) {
                self.hold();
            }
        }
        self.samples = self.samples.saturating_add(1);
        self.last_x = Some(self.last_x.map_or(x, |l| l.max(x)));
        if self.first_x.is_none() {
            self.first_x = Some(x);
        }
        let p = Point { x, y };
        match &mut self.open {
            Some(o) if x < o.start.saturating_add(BUCKET_NS) => {
                // The first second only. Two independent Syncs must agree within
                // 1 ms and be at least 100 ms apart. Freeze this initial phase
                // until the regular estimator takes over, even through outliers.
                if self.line.is_none() && o.provisional.is_none()
                    && x.saturating_sub(o.best.x) >= 100_000_000 && y.abs_diff(o.best.y) <= 1_000_000
                {
                    o.provisional = Some(y.max(o.best.y));
                }
                if y > o.best.y {
                    o.best = p;
                }
            }
            Some(_) => {
                self.close();
                self.open = Some(Open { start: x, best: p, provisional: None });
            }
            None => self.open = Some(Open { start: x, best: p, provisional: None }),
        }
    }

    /// Close the current second if it is over by `now` (call now and then when samples may have stopped).
    pub fn flush(&mut self, now: u64) {
        if let Some(o) = &self.open {
            if now >= o.start.saturating_add(BUCKET_NS) {
                self.close();
            }
        }
    }

    /// Forget the points but keep the rate (no samples for a long while: measure the phase again).
    fn hold(&mut self) {
        if let Some(l) = self.line {
            self.prior_ppb = l.ppb;
            self.prior_sigma_ppb = KNOWN_SIGMA_PPB;
        }
        self.open = None;
        self.pts.clear();
        self.above.clear();
        self.below.clear();
        self.line = None;
        self.first_x = None;
    }

    fn close(&mut self) {
        let Some(o) = self.open.take() else { return };
        let p = o.best;
        if let (Some(line), true) = (self.line, self.pts.len() >= 3) {
            let r = p.y as f64 - line.offset_at(p.x);
            if r > STEP_ABOVE_NS {
                self.below.clear();
                self.above.push(p);
                if self.above.len() >= STEP_ABOVE_RUN {
                    let run = std::mem::take(&mut self.above);
                    self.restart_from(&run);
                }
                return;
            }
            if r < -STEP_BELOW_NS {
                self.above.clear();
                if self.below.len() >= 8 {
                    self.below.remove(0);
                }
                self.below.push(p);
                if self.below.len() >= STEP_BELOW_RUN {
                    let rs: Vec<f64> = self.below.iter().map(|q| q.y as f64 - line.offset_at(q.x)).collect();
                    let hi = rs.iter().copied().fold(f64::MIN, f64::max);
                    let lo = rs.iter().copied().fold(f64::MAX, f64::min);
                    if hi - lo < STEP_BELOW_SPREAD_NS {
                        let run = std::mem::take(&mut self.below);
                        self.restart_from(&run);
                    }
                }
                return;
            }
            self.above.clear();
            self.below.clear();
        }
        self.push(p);
        self.refit();
    }

    fn restart_from(&mut self, run: &[Point]) {
        if let Some(l) = self.line {
            self.prior_ppb = l.ppb;
            self.prior_sigma_ppb = KNOWN_SIGMA_PPB;
        }
        self.pts.clear();
        self.above.clear();
        self.below.clear();
        for p in run {
            self.push(*p);
        }
        self.steps = self.steps.saturating_add(1);
        self.refit();
    }

    fn push(&mut self, p: Point) {
        while self.pts.len() >= MAX_POINTS {
            self.pts.pop_front();
        }
        self.pts.push_back(p);
        let newest = p.x;
        while let Some(f) = self.pts.front() {
            if newest.saturating_sub(f.x) > WINDOW_NS {
                self.pts.pop_front();
            } else {
                break;
            }
        }
    }

    /// Least squares through `pts` (relative to `x_ref`, `y_ref`), slope blended with the prior.
    /// Returns (mean x in s, mean y in ns, slope in ppb).
    fn fit(&self, pts: &[Point], x_ref: u64, y_ref: i64) -> (f64, f64, f64) {
        let n = pts.len() as f64;
        let xs = |p: &Point| secs(i128::from(p.x) - i128::from(x_ref));
        let ys = |p: &Point| (i128::from(p.y) - i128::from(y_ref)) as f64;
        let mx = pts.iter().map(xs).sum::<f64>() / n;
        let my = pts.iter().map(ys).sum::<f64>() / n;
        let mut sxx = 0.0;
        let mut sxy = 0.0;
        for p in pts {
            let dx = xs(p) - mx;
            sxx += dx * dx;
            sxy += dx * (ys(p) - my);
        }
        let mut slope = self.prior_ppb;
        if pts.len() >= 3 && sxx > 1e-6 {
            let ls = sxy / sxx;
            let mut ss = 0.0;
            for p in pts {
                let r = ys(p) - my - ls * (xs(p) - mx);
                ss += r * r;
            }
            let s2 = (ss / (n - 2.0)).max(MIN_SCATTER_NS * MIN_SCATTER_NS);
            let w_ls = sxx / s2; // 1 / var(ls)
            let w_pr = 1.0 / (self.prior_sigma_ppb * self.prior_sigma_ppb);
            slope = (self.prior_ppb * w_pr + ls * w_ls) / (w_pr + w_ls);
        }
        (mx, my, slope)
    }

    fn refit(&mut self) {
        let Some(newest) = self.pts.back().copied() else {
            self.line = None;
            return;
        };
        let (x_ref, y_ref) = (newest.x, newest.y);
        let all: Vec<Point> = self.pts.iter().copied().collect();
        let resid = |pts: &[Point], mx: f64, my: f64, b: f64| -> Vec<f64> {
            pts.iter()
                .map(|p| {
                    let x = secs(i128::from(p.x) - i128::from(x_ref));
                    let y = (i128::from(p.y) - i128::from(y_ref)) as f64;
                    y - (my + b * (x - mx))
                })
                .collect()
        };
        let k = |n: usize| 1 + n / 32;

        let (mx, my, b) = self.fit(&all, x_ref, y_ref);
        let r = resid(&all, mx, my, b);
        let env = kth_largest(&mut r.clone(), k(all.len())).unwrap_or(0.0);
        let mut gaps: Vec<f64> = r.iter().map(|v| env - v).filter(|g| *g > 0.0).collect();
        let cut = (4.0 * median(&mut gaps).unwrap_or(0.0)).max(FAR_BELOW_MIN_NS);
        let kept: Vec<Point> = all.iter().zip(r.iter()).filter(|(_, v)| env - **v <= cut).map(|(p, _)| *p).collect();

        let (mx, my, b, env) = if kept.len() >= 2 && kept.len() < all.len() {
            let (mx, my, b) = self.fit(&kept, x_ref, y_ref);
            let mut r = resid(&kept, mx, my, b);
            let env = kth_largest(&mut r, k(kept.len())).unwrap_or(0.0);
            (mx, my, b, env)
        } else {
            (mx, my, b, env)
        };
        // line value at x_ref (x = 0 s)
        let y0 = y_ref as f64 + my - b * mx + env;
        self.line = Some(Line { x0: x_ref, y0, ppb: b });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    /// θ(x) = base + ppb·x; delays 0.2 ms + U(0, 5 ms), 3% outliers of 20–300 ms; 8 samples a second.
    fn run(ppb: f64, seconds: u64, seed: u64) -> (Estimator, f64) {
        let mut e = Estimator::new(0.0, PRIOR_SIGMA_PPB);
        let mut rng = Rng(seed);
        let start = 5_000 * NS_PER_S;
        let base: i64 = 123_456_789_012;
        let theta = |x: u64| base as f64 + ppb * (x - start) as f64 / 1e9;
        let mut worst_late: f64 = 0.0;
        for i in 0..seconds * 8 {
            let x = start + i * NS_PER_S / 8 + (rng.unit() * 2e6) as u64;
            let mut d = 200_000.0 + rng.unit() * 5e6;
            if rng.unit() < 0.03 {
                d += 20e6 + rng.unit() * 280e6;
            }
            let y = (theta(x) - d) as i64;
            e.add(x, y);
            if i > 30 * 8 {
                let err = e.offset_at(x).unwrap() - theta(x);
                worst_late = worst_late.max(err.abs());
            }
        }
        (e, worst_late)
    }

    #[test]
    fn provisional_offset_needs_separated_samples_and_expires_before_flush() {
        let mut e = Estimator::new(0.0, PRIOR_SIGMA_PPB);
        let start = 10 * NS_PER_S;
        e.add(start, 4_000_000);
        e.add(start + 99_999_999, 4_000_000);
        assert_eq!(e.startup_offset(start + 99_999_999), None);
        e.add(start + 100_000_000, 3_000_000);
        assert_eq!(e.startup_offset(start + 100_000_000), Some(4_000_000));
        e.add(start + 250_000_000, 4_500_000);
        assert_eq!(e.startup_offset(start + 250_000_000), Some(4_000_000));
        assert!(!e.ready());
        assert_eq!(e.startup_offset(start + NS_PER_S), None);
        e.flush(start + NS_PER_S);
        assert!(e.ready());
        assert_eq!(e.startup_offset(start + NS_PER_S), None);
    }

    #[test]
    fn converges_with_drift_and_jitter() {
        for (ppb, seed) in [(50_000.0, 1), (-50_000.0, 2), (0.0, 3), (120_000.0, 4)] {
            let (e, worst) = run(ppb, 300, seed);
            assert!(worst < 1_000_000.0, "ppb {ppb}: worst error {worst} ns");
            let got = e.ppb().unwrap();
            assert!((got - ppb).abs() < 2_000.0, "ppb {ppb}: drift {got}");
        }
    }

    #[test]
    fn ready_after_one_second() {
        let mut e = Estimator::new(0.0, PRIOR_SIGMA_PPB);
        for i in 0..8u64 {
            e.add(NS_PER_S + i * 125_000_000, 1000 - i as i64);
        }
        assert!(!e.ready());
        e.add(2 * NS_PER_S + 1, 1000);
        assert!(e.ready());
        assert_eq!(e.offset_at(NS_PER_S).unwrap().round() as i64, 1000);
    }

    #[test]
    fn forward_and_backward_steps() {
        let mut e = Estimator::new(0.0, PRIOR_SIGMA_PPB);
        let mut x = NS_PER_S;
        let mut y = 1_000_000_000i64;
        for _ in 0..30 * 8 {
            e.add(x, y);
            x += 125_000_000;
        }
        y += 40_000_000; // master jumps 40 ms forward
        for _ in 0..6 * 8 {
            e.add(x, y);
            x += 125_000_000;
        }
        assert!((e.offset_at(x).unwrap() - y as f64).abs() < 100_000.0);
        assert_eq!(e.steps(), 1);
        y -= 500_000_000; // and 500 ms back
        for _ in 0..10 * 8 {
            e.add(x, y);
            x += 125_000_000;
        }
        assert!((e.offset_at(x).unwrap() - y as f64).abs() < 100_000.0);
        assert_eq!(e.steps(), 2);
    }

    #[test]
    fn hold_keeps_rate() {
        let (mut e, _) = run(50_000.0, 120, 9);
        let last = e.last_x().unwrap();
        let ppb = e.ppb().unwrap();
        e.add(last + 100 * NS_PER_S, 0);
        assert!(!e.ready());
        assert_eq!(e.points(), 0);
        e.flush(last + 102 * NS_PER_S);
        assert!(e.ready());
        assert!((e.ppb().unwrap() - ppb).abs() < 1.0);
    }

    #[test]
    fn extreme_values_do_not_panic() {
        let mut e = Estimator::new(0.0, PRIOR_SIGMA_PPB);
        for (x, y) in [(0, i64::MIN), (1, i64::MAX), (u64::MAX, 0), (u64::MAX / 2, i64::MIN), (2 * NS_PER_S, i64::MAX)] {
            e.add(x, y);
            e.flush(x);
            let _ = e.offset_at(0);
            let _ = e.offset_at(u64::MAX);
        }
    }
}
