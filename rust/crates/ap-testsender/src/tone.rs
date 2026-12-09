//! Check that captured PCM (what the receiver played) is the test tone: used by the integrator
//! on the file `standalone --out file:...` writes (raw interleaved s16le).

#[derive(Clone, Debug, PartialEq)]
pub struct ToneReport {
    pub frames: usize,
    /// Frames from the first to the last sample louder than the silence threshold (channel 0).
    pub audible_frames: usize,
    /// Offset of the first audible frame.
    pub first_audible_frame: Option<usize>,
    /// RMS of channel 0 over the audible span, full scale = 1.0.
    pub rms: f64,
    /// Frequency estimated from zero crossings of channel 0 over the audible span.
    pub zero_crossing_hz: f64,
    /// Share of the audible span's energy (channel 0) at the target frequency (Goertzel), 0..1.
    pub target_energy_ratio: f64,
}

impl ToneReport {
    /// A plausible "the tone played": enough audible audio, near the frequency, mostly that tone.
    pub fn looks_like(&self, freq_hz: f64, min_audible_frames: usize) -> bool {
        self.audible_frames >= min_audible_frames
            && (self.zero_crossing_hz - freq_hz).abs() < freq_hz * 0.02
            && self.target_energy_ratio > 0.5
            && self.rms > 0.01
    }
}

pub fn s16le_to_i16(bytes: &[u8]) -> Vec<i16> {
    bytes.as_chunks::<2>().0.iter().map(|&c| i16::from_le_bytes(c)).collect()
}

/// Analyse interleaved samples; `channels` >= 1.
pub fn analyze(samples: &[i16], channels: usize, sample_rate: u32, freq_hz: f64) -> ToneReport {
    let ch = channels.max(1);
    let x: Vec<f64> = samples.iter().step_by(ch).map(|&s| s as f64 / 32768.0).collect();
    let frames = x.len();
    let thr = 300.0 / 32768.0;
    let first = x.iter().position(|v| v.abs() > thr);
    let last = x.iter().rposition(|v| v.abs() > thr);
    let (first, span) = match (first, last) {
        (Some(f), Some(l)) if l >= f => (Some(f), x.get(f..=l).unwrap_or(&[])),
        _ => (None, &[][..]),
    };
    let n = span.len();
    if n < 2 || sample_rate == 0 {
        return ToneReport { frames, audible_frames: n, first_audible_frame: first, rms: 0.0, zero_crossing_hz: 0.0, target_energy_ratio: 0.0 };
    }
    let energy: f64 = span.iter().map(|v| v * v).sum();
    let rms = (energy / n as f64).sqrt();
    let crossings = span.windows(2).filter(|w| (w[0] < 0.0) != (w[1] < 0.0)).count();
    let zero_crossing_hz = crossings as f64 / 2.0 / (n as f64 / sample_rate as f64);
    // Goertzel: |X(f)|^2 * 2 / N relates to the energy of a sinusoid at f. Measured over 100 ms blocks and summed,
    // so a tone whose phase jumps (a looped fixture, a dropped or repeated frame) still counts as the tone; a span
    // shorter than a block is measured whole.
    let w = 2.0 * std::f64::consts::PI * freq_hz / sample_rate as f64;
    let coeff = 2.0 * w.cos();
    let goertzel = |part: &[f64]| -> f64 {
        let (mut s1, mut s2) = (0.0f64, 0.0f64);
        for v in part {
            let s0 = v + coeff * s1 - s2;
            s2 = s1;
            s1 = s0;
        }
        let power = s1 * s1 + s2 * s2 - coeff * s1 * s2;
        2.0 * power / part.len().max(1) as f64
    };
    let block = (sample_rate as usize / 10).max(1);
    let (tone_energy, measured_energy) = if n >= block {
        span.chunks_exact(block).fold((0.0, 0.0), |(t, e), c| (t + goertzel(c), e + c.iter().map(|v| v * v).sum::<f64>()))
    } else {
        (goertzel(span), energy)
    };
    let target_energy_ratio = if measured_energy > 0.0 { (tone_energy / measured_energy).min(1.0) } else { 0.0 };
    ToneReport { frames, audible_frames: n, first_audible_frame: first, rms, zero_crossing_hz, target_energy_ratio }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sine(freq: f64, rate: u32, frames: usize, lead_silence: usize) -> Vec<i16> {
        let mut v = vec![0i16; lead_silence * 2];
        for i in 0..frames {
            let s = (0.5 * (2.0 * std::f64::consts::PI * freq * i as f64 / rate as f64).sin() * 32767.0) as i16;
            v.push(s);
            v.push(s);
        }
        v
    }

    #[test]
    fn detects_the_tone_and_its_start() {
        let pcm = sine(1000.0, 44100, 44100, 1000);
        let r = analyze(&pcm, 2, 44100, 1000.0);
        assert_eq!(r.first_audible_frame.map(|f| f.abs_diff(1000) < 3), Some(true));
        assert!((r.zero_crossing_hz - 1000.0).abs() < 5.0, "{r:?}");
        assert!(r.target_energy_ratio > 0.95, "{r:?}");
        assert!(r.looks_like(1000.0, 40000));
        let wrong = analyze(&sine(1500.0, 44100, 44100, 0), 2, 44100, 1000.0);
        assert!(!wrong.looks_like(1000.0, 40000), "{wrong:?}");
        assert!(!analyze(&vec![0i16; 1000], 2, 44100, 1000.0).looks_like(1000.0, 1));
        let bytes: Vec<u8> = pcm.iter().flat_map(|s| s.to_le_bytes()).collect();
        assert_eq!(s16le_to_i16(&bytes), pcm);
    }

    #[test]
    fn a_looped_tone_is_still_the_tone() {
        // the built-in fixture is 2.04 s of 1 kHz and loops: its phase jumps where it starts again
        let mut pcm = sine(1000.0, 44100, 90_112, 0);
        pcm.extend(sine(1000.0, 44100, 44_100, 0));
        let r = analyze(&pcm, 2, 44100, 1000.0);
        assert!(r.target_energy_ratio > 0.9, "{r:?}");
        assert!(r.looks_like(1000.0, 130_000));
    }
}
