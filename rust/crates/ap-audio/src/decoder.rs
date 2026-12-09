//! What a SETUP's stream asks for, and decoding its access units to interleaved s16 (symphonia's ALAC and AAC-LC).
//!
//! SETUP's stream dict carries `ct` (compression type: 1 LPCM, 2 ALAC, 4 AAC-LC, 8 AAC-ELD, 32 Opus), and for
//! buffered streams `audioFormat` (one bit of AirPlay's format table), for realtime streams `sr` and `spf`
//! (shairport-sync `rtsp.c` handle_setup_2, around lines 2788-2900; the table as listed by
//! emanuelecozzi.net/docs/airplay2/audio and airplay-esp32 `docs/rtsp-spec.md`). Buffered AAC frames are 1024
//! samples and ALAC 352 (`player.c` `get_ssrc_block_length`).
//!
//! The ALAC decoder needs Apple's 24-byte `ALACSpecificConfig` ("magic cookie"); AirPlay never sends one, so it is
//! made from the format as shairport-sync does (`player.c` prepare_decoding_chain: frameLength 352, bitDepth 16 or
//! 24, pb 40, mb 10, kb 14, numChannels 2, maxRun 255, sample rate). The AAC decoder gets the 2-byte MPEG-4
//! AudioSpecificConfig of AAC-LC at the stream's rate and channels (shairport-sync gives ffmpeg a 7-byte ADTS header
//! of the same profile/rate/channels in front of every frame instead, `ap2_buffered_audio_processor.c:42`).

use symphonia::core::audio::GenericAudioBufferRef;
use symphonia::core::codecs::audio::well_known::{CODEC_ID_AAC, CODEC_ID_ALAC};
use symphonia::core::codecs::audio::{AudioCodecParameters, AudioDecoder, AudioDecoderOptions};
use symphonia::core::packet::PacketRef;
use symphonia::core::units::{Duration, Timestamp};
use symphonia::default::codecs::{AacDecoder, AlacDecoder};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecKind {
    Alac,
    AacLc,
    AacEld,
    /// big-endian linear PCM ("L16"/"L24")
    Pcm,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AudioFormat {
    pub codec: CodecKind,
    pub sample_rate: u32,
    pub channels: u8,
    pub frames_per_packet: u32,
    /// bits per sample of the source (16 or 24; ALAC's magic cookie and PCM need it; 16 for AAC)
    pub bit_depth: u8,
}

/// SETUP `ct` values
pub const CT_PCM: u64 = 1;
pub const CT_ALAC: u64 = 2;
pub const CT_AAC_LC: u64 = 4;
pub const CT_AAC_ELD: u64 = 8;
pub const CT_OPUS: u64 = 32;

/// The largest `spf` taken from a SETUP for ALAC/PCM (ALAC's own encoder default is 4096)
pub const MAX_FRAMES_PER_PACKET: u32 = 8192;

/// One bit of the `audioFormat` table: (bit, codec, rate, channels, bits).
const AUDIO_FORMATS: &[(u32, CodecKind, u32, u8, u8)] = &[
    (2, CodecKind::Pcm, 8000, 1, 16),
    (3, CodecKind::Pcm, 8000, 2, 16),
    (4, CodecKind::Pcm, 16000, 1, 16),
    (5, CodecKind::Pcm, 16000, 2, 16),
    (6, CodecKind::Pcm, 24000, 1, 16),
    (7, CodecKind::Pcm, 24000, 2, 16),
    (8, CodecKind::Pcm, 32000, 1, 16),
    (9, CodecKind::Pcm, 32000, 2, 16),
    (10, CodecKind::Pcm, 44100, 1, 16),
    (11, CodecKind::Pcm, 44100, 2, 16),
    (12, CodecKind::Pcm, 44100, 1, 24),
    (13, CodecKind::Pcm, 44100, 2, 24),
    (14, CodecKind::Pcm, 48000, 1, 16),
    (15, CodecKind::Pcm, 48000, 2, 16),
    (16, CodecKind::Pcm, 48000, 1, 24),
    (17, CodecKind::Pcm, 48000, 2, 24),
    (18, CodecKind::Alac, 44100, 2, 16),
    (19, CodecKind::Alac, 44100, 2, 24),
    (20, CodecKind::Alac, 48000, 2, 16),
    (21, CodecKind::Alac, 48000, 2, 24),
    (22, CodecKind::AacLc, 44100, 2, 16),
    (23, CodecKind::AacLc, 48000, 2, 16),
    (24, CodecKind::AacEld, 44100, 2, 16),
    (25, CodecKind::AacEld, 48000, 2, 16),
    (26, CodecKind::AacEld, 16000, 1, 16),
    (27, CodecKind::AacEld, 24000, 1, 16),
    // 28..30: Opus 16000/24000/48000 mono: not decoded
    (31, CodecKind::AacEld, 44100, 1, 16),
    (32, CodecKind::AacEld, 48000, 1, 16),
    // shairport-sync's AAC_48000_F24_5P1 / 7P1 (airplay-esp32 rtsp-spec.md: bits 39, 40)
    (39, CodecKind::AacLc, 48000, 6, 16),
    (40, CodecKind::AacLc, 48000, 8, 16),
];

/// The `audioFormat` bit for a format (to advertise `supportedFormats`), if the table has it.
pub fn audio_format_bit(codec: CodecKind, sample_rate: u32, channels: u8, bit_depth: u8) -> Option<u64> {
    AUDIO_FORMATS
        .iter()
        .find(|e| e.1 == codec && e.2 == sample_rate && e.3 == channels && e.4 == bit_depth)
        .map(|e| 1u64 << e.0)
}

fn default_spf(codec: CodecKind) -> u32 {
    match codec {
        CodecKind::Alac | CodecKind::Pcm => 352,
        CodecKind::AacLc => 1024,
        CodecKind::AacEld => 480,
    }
}

fn rate_ok(sr: u64) -> Option<u32> {
    matches!(sr, 8000 | 11025 | 16000 | 22050 | 24000 | 32000 | 44100 | 48000 | 88200 | 96000)
        .then_some(sr as u32)
}

/// The stream's format from SETUP's `ct`, `audioFormat`, `spf` and `sr`. `audioFormat` (one known bit) wins;
/// without it, `ct` with `sr` (default 44100) and 2 channels, 16 bits. `spf` sets ALAC's and PCM's frames per
/// packet (1..=8192); AAC-LC is always 1024 and AAC-ELD 480 unless `spf` says 512.
pub fn format_from_setup(ct: u64, audio_format: Option<u64>, spf: Option<u64>, sr: Option<u64>) -> Option<AudioFormat> {
    let from_bit = audio_format.and_then(|af| {
        if af.count_ones() != 1 {
            return None;
        }
        let bit = af.trailing_zeros();
        AUDIO_FORMATS.iter().find(|e| e.0 == bit)
    });
    let (codec, sample_rate, channels, bit_depth) = match from_bit {
        Some(&(_, c, r, ch, b)) => (c, r, ch, b),
        None => {
            let codec = match ct {
                CT_PCM => CodecKind::Pcm,
                CT_ALAC => CodecKind::Alac,
                CT_AAC_LC => CodecKind::AacLc,
                CT_AAC_ELD => CodecKind::AacEld,
                _ => return None,
            };
            let rate = match sr {
                Some(r) => rate_ok(r)?,
                None => 44100,
            };
            (codec, rate, 2, 16)
        }
    };
    let frames_per_packet = match (codec, spf) {
        (CodecKind::Alac | CodecKind::Pcm, Some(s)) if (1..=u64::from(MAX_FRAMES_PER_PACKET)).contains(&s) => s as u32,
        (CodecKind::AacEld, Some(512)) => 512,
        _ => default_spf(codec),
    };
    Some(AudioFormat { codec, sample_rate, channels, frames_per_packet, bit_depth })
}

/// Apple's 24-byte ALACSpecificConfig for an AirPlay ALAC stream (shairport-sync `player.c` prepare_decoding_chain).
pub fn alac_magic_cookie(f: &AudioFormat) -> [u8; 24] {
    let mut c = [0u8; 24];
    c[0..4].copy_from_slice(&f.frames_per_packet.to_be_bytes()); // frameLength
    c[4] = 0; // compatibleVersion
    c[5] = f.bit_depth;
    c[6] = 40; // pb
    c[7] = 10; // mb
    c[8] = 14; // kb
    c[9] = f.channels;
    c[10..12].copy_from_slice(&255u16.to_be_bytes()); // maxRun
    // maxFrameBytes, avgBitRate: 0 (unknown)
    c[20..24].copy_from_slice(&f.sample_rate.to_be_bytes());
    c
}

fn sampling_frequency_index(rate: u32) -> Option<u8> {
    const RATES: [u32; 13] = [96000, 88200, 64000, 48000, 44100, 32000, 24000, 22050, 16000, 12000, 11025, 8000, 7350];
    RATES.iter().position(|&r| r == rate).map(|i| i as u8)
}

/// The MPEG-4 AudioSpecificConfig of AAC-LC (object type 2) at RATE with CHANNELS (1..=7):
/// 5 bits object type, 4 bits sampling frequency index, 4 bits channel configuration, 3 zero bits (GASpecificConfig).
/// 44100 Hz stereo is `12 10`, 48000 Hz stereo `11 90`.
pub fn aac_lc_audio_specific_config(rate: u32, channels: u8) -> Option<[u8; 2]> {
    let fi = sampling_frequency_index(rate)?;
    let cc = match channels {
        1..=6 => channels,
        8 => 7,
        _ => return None,
    };
    Some([(2 << 3) | (fi >> 1), ((fi & 1) << 7) | (cc << 3)])
}

enum Inner {
    Symphonia(Box<dyn AudioDecoder>),
    /// symphonia's ALAC decoder, behind [`alac_precheck`]
    Alac(Box<dyn AudioDecoder>),
    Pcm { bytes: usize },
}

/// MSB-first bits of a byte slice.
struct Bits<'a> {
    b: &'a [u8],
    pos: usize,
}

impl Bits<'_> {
    fn read(&mut self, n: u32) -> Option<u32> {
        let mut v = 0u32;
        for _ in 0..n {
            let byte = *self.b.get(self.pos / 8)?;
            let bit = (byte >> (7 - (self.pos % 8) as u32)) & 1;
            v = (v << 1) | u32::from(bit);
            self.pos += 1;
        }
        Some(v)
    }
}

/// Check what symphonia's ALAC decoder would index out of bounds on (it panics, and a panic aborts the
/// plugin): the packet must start with the one element of the format (a CPE for stereo, an SCE for mono; the
/// decoder stops after it), a partial frame's sample count must be 1 ..= the frame length, and each channel's
/// predictor order must be below the sample count (its warm-up indexes that far).
fn alac_precheck(au: &[u8], channels: usize, frame_length: u32) -> Result<(), String> {
    const SCE: u32 = 0;
    const CPE: u32 = 1;
    let bad = || "ALAC: truncated".to_string();
    let mut bs = Bits { b: au, pos: 0 };
    let tag = bs.read(3).ok_or_else(bad)?;
    let want = if channels == 2 { CPE } else { SCE };
    if tag != want {
        return Err(format!("ALAC: element {tag} where {want} was expected"));
    }
    bs.read(4 + 12).ok_or_else(bad)?; // instance tag, unused
    let partial = bs.read(1).ok_or_else(bad)? == 1;
    bs.read(2).ok_or_else(bad)?; // shift
    let uncompressed = bs.read(1).ok_or_else(bad)? == 1;
    let samples = if partial { bs.read(32).ok_or_else(bad)? } else { frame_length };
    if samples == 0 || samples > frame_length {
        return Err(format!("ALAC: {samples} samples in a frame of {frame_length}"));
    }
    if !uncompressed {
        bs.read(16).ok_or_else(bad)?; // mid-side shift and weight
        for _ in 0..channels {
            bs.read(4 + 4 + 3).ok_or_else(bad)?; // mode, shift, pb factor
            let order = bs.read(5).ok_or_else(bad)?;
            if order >= samples {
                return Err(format!("ALAC: predictor order {order} for {samples} samples"));
            }
            for _ in 0..order {
                bs.read(16).ok_or_else(bad)?;
            }
        }
    }
    Ok(())
}

pub struct Decoder {
    inner: Inner,
    channels: usize,
    max_frames: usize,
    scratch: Vec<i16>,
}

impl std::fmt::Debug for Decoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Decoder").field("channels", &self.channels).field("max_frames", &self.max_frames).finish()
    }
}

impl Decoder {
    /// A decoder for the format. AAC-ELD (symphonia has no decoder for it) and AAC with more than 2 channels are
    /// refused, as are ALAC and PCM with other than 1 or 2 channels.
    pub fn new(f: &AudioFormat) -> Result<Self, String> {
        let channels = usize::from(f.channels);
        let max_frames = usize::try_from(f.frames_per_packet).map_err(|_| "frames per packet".to_string())?;
        let inner = match f.codec {
            CodecKind::AacEld => return Err("AAC-ELD is not supported (no pure-Rust decoder)".into()),
            CodecKind::Pcm => {
                if !(1..=2).contains(&channels) {
                    return Err(format!("PCM with {channels} channels"));
                }
                let bytes = match f.bit_depth {
                    16 => 2,
                    24 => 3,
                    b => return Err(format!("PCM of {b} bits")),
                };
                Inner::Pcm { bytes }
            }
            CodecKind::Alac => {
                if !(1..=2).contains(&channels) {
                    return Err(format!("ALAC with {channels} channels"));
                }
                if !(1..=MAX_FRAMES_PER_PACKET).contains(&f.frames_per_packet) {
                    return Err(format!("ALAC with {} frames per packet", f.frames_per_packet));
                }
                if !matches!(f.bit_depth, 16 | 20 | 24 | 32) {
                    return Err(format!("ALAC of {} bits", f.bit_depth));
                }
                let mut p = AudioCodecParameters::new();
                p.for_codec(CODEC_ID_ALAC)
                    .with_sample_rate(f.sample_rate)
                    .with_max_frames_per_packet(u64::from(f.frames_per_packet))
                    .with_extra_data(Box::new(alac_magic_cookie(f)));
                let d = AlacDecoder::try_new(&p, &AudioDecoderOptions::default())
                    .map_err(|e| format!("ALAC decoder: {e}"))?;
                Inner::Alac(Box::new(d))
            }
            CodecKind::AacLc => {
                if !(1..=2).contains(&channels) {
                    return Err(format!("AAC with {channels} channels is not supported"));
                }
                let asc = aac_lc_audio_specific_config(f.sample_rate, f.channels)
                    .ok_or_else(|| format!("AAC at {} Hz", f.sample_rate))?;
                let mut p = AudioCodecParameters::new();
                p.for_codec(CODEC_ID_AAC).with_sample_rate(f.sample_rate).with_extra_data(Box::new(asc));
                let d = AacDecoder::try_new(&p, &AudioDecoderOptions::default())
                    .map_err(|e| format!("AAC decoder: {e}"))?;
                Inner::Symphonia(Box::new(d))
            }
        };
        Ok(Decoder { inner, channels, max_frames: max_frames.max(1), scratch: Vec::new() })
    }

    /// Channels of what `decode` appends (the format's).
    pub fn channels(&self) -> u8 {
        self.channels as u8
    }

    /// Decode one access unit, APPENDING its frames to `out` as interleaved s16 of the format's channel count.
    /// Returns the number of frames appended. An error leaves `out` as it was; the decoder stays usable.
    pub fn decode(&mut self, au: &[u8], out: &mut Vec<i16>) -> Result<usize, String> {
        let is_alac = matches!(self.inner, Inner::Alac(_));
        match &mut self.inner {
            Inner::Pcm { bytes } => {
                let frame_bytes = *bytes * self.channels;
                let frames = (au.len() / frame_bytes).min(self.max_frames);
                out.reserve(frames * self.channels);
                for s in au.chunks_exact(*bytes).take(frames * self.channels) {
                    // big-endian; 24-bit keeps its top 16 bits
                    out.push(i16::from_be_bytes([s[0], s[1]]));
                }
                Ok(frames)
            }
            Inner::Alac(d) | Inner::Symphonia(d) => {
                if au.is_empty() {
                    return Err("empty access unit".into());
                }
                if is_alac {
                    alac_precheck(au, self.channels, self.max_frames as u32)?;
                }
                let packet = PacketRef::new(0, Timestamp::new(0), Duration::new(self.max_frames as u64), au);
                let buf = d.decode_ref(&packet).map_err(|e| e.to_string())?;
                Ok(append_interleaved(&buf, self.channels, &mut self.scratch, out))
            }
        }
    }

    /// Forget the state between access units (after a flush or a gap).
    pub fn reset(&mut self) {
        match &mut self.inner {
            Inner::Symphonia(d) | Inner::Alac(d) => d.reset(),
            Inner::Pcm { .. } => {}
        }
    }
}

/// Interleave into CHANNELS channels: a decoded mono stream is copied to both of a stereo format, extra decoded
/// channels are dropped.
fn append_interleaved(buf: &GenericAudioBufferRef<'_>, channels: usize, scratch: &mut Vec<i16>, out: &mut Vec<i16>) -> usize {
    let frames = buf.frames();
    let have = buf.num_planes();
    if have == 0 || frames == 0 {
        return 0;
    }
    buf.copy_to_vec_interleaved(scratch);
    out.reserve(frames.saturating_mul(channels));
    if have == channels {
        out.extend_from_slice(scratch.get(..frames * channels).unwrap_or(&[]));
    } else {
        for f in 0..frames {
            for c in 0..channels {
                out.push(scratch.get(f * have + c.min(have - 1)).copied().unwrap_or(0));
            }
        }
    }
    frames
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setup_mapping() {
        // buffered AAC-LC 44.1k (audioFormat bit 22), ct 4
        let f = format_from_setup(4, Some(0x40_0000), Some(1024), None).unwrap();
        assert_eq!(f, AudioFormat { codec: CodecKind::AacLc, sample_rate: 44100, channels: 2, frames_per_packet: 1024, bit_depth: 16 });
        let f = format_from_setup(4, Some(0x80_0000), None, None).unwrap();
        assert_eq!((f.codec, f.sample_rate), (CodecKind::AacLc, 48000));
        // buffered ALAC 48k/24 (bit 21)
        let f = format_from_setup(2, Some(0x20_0000), None, None).unwrap();
        assert_eq!(f, AudioFormat { codec: CodecKind::Alac, sample_rate: 48000, channels: 2, frames_per_packet: 352, bit_depth: 24 });
        // ALAC 44.1k/16 (bit 18)
        let f = format_from_setup(2, Some(0x4_0000), Some(352), None).unwrap();
        assert_eq!((f.codec, f.sample_rate, f.bit_depth, f.frames_per_packet), (CodecKind::Alac, 44100, 16, 352));
        // realtime: ct 2, sr 44100, spf 352, no audioFormat
        let f = format_from_setup(2, None, Some(352), Some(44100)).unwrap();
        assert_eq!(f, AudioFormat { codec: CodecKind::Alac, sample_rate: 44100, channels: 2, frames_per_packet: 352, bit_depth: 16 });
        // AAC-ELD
        let f = format_from_setup(8, None, Some(480), Some(44100)).unwrap();
        assert_eq!((f.codec, f.frames_per_packet), (CodecKind::AacEld, 480));
        assert_eq!(format_from_setup(0, Some(1 << 24), None, None).unwrap().codec, CodecKind::AacEld);
        // 5.1 AAC
        assert_eq!(format_from_setup(4, Some(1 << 39), None, None).unwrap().channels, 6);
        // unknown / several bits / opus / silly values
        assert!(format_from_setup(32, None, None, None).is_none());
        assert!(format_from_setup(0, Some(1 << 28), None, None).is_none());
        assert_eq!(format_from_setup(4, Some(0x40_0000 | 0x80_0000), None, None).unwrap().sample_rate, 44100); // falls back to ct
        assert!(format_from_setup(2, None, None, Some(12345)).is_none());
        assert_eq!(format_from_setup(2, None, Some(u64::MAX), None).unwrap().frames_per_packet, 352);
        assert_eq!(format_from_setup(2, None, Some(0), None).unwrap().frames_per_packet, 352);
        assert_eq!(audio_format_bit(CodecKind::AacLc, 48000, 2, 16), Some(0x80_0000));
        assert_eq!(audio_format_bit(CodecKind::Alac, 44100, 2, 16), Some(0x4_0000));
    }

    #[test]
    fn known_configs() {
        assert_eq!(aac_lc_audio_specific_config(44100, 2), Some([0x12, 0x10]));
        assert_eq!(aac_lc_audio_specific_config(48000, 2), Some([0x11, 0x90]));
        assert_eq!(aac_lc_audio_specific_config(44100, 1), Some([0x12, 0x08]));
        assert_eq!(aac_lc_audio_specific_config(12345, 2), None);
        let f = format_from_setup(2, None, Some(352), Some(44100)).unwrap();
        assert_eq!(
            alac_magic_cookie(&f),
            [0, 0, 1, 0x60, 0, 16, 40, 10, 14, 2, 0, 255, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xac, 0x44]
        );
    }

    #[test]
    fn refused_formats() {
        let eld = format_from_setup(8, None, None, None).unwrap();
        assert!(Decoder::new(&eld).unwrap_err().contains("ELD"));
        let six = format_from_setup(4, Some(1 << 39), None, None).unwrap();
        assert!(Decoder::new(&six).is_err());
    }

    #[test]
    fn pcm_big_endian() {
        let f = format_from_setup(1, None, Some(352), Some(44100)).unwrap();
        let mut d = Decoder::new(&f).unwrap();
        let mut out = vec![7];
        let n = d.decode(&[0x12, 0x34, 0xff, 0xfe, 0x00, 0x01, 0x80, 0x00, 0x55], &mut out).unwrap();
        assert_eq!(n, 2);
        assert_eq!(out, vec![7, 0x1234, -2, 1, i16::MIN]);
    }

    #[test]
    fn garbage_is_an_error_not_a_panic() {
        // deterministic pseudo-random access units
        let mut x: u32 = 0x1234_5678;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x
        };
        for fmt in [format_from_setup(2, Some(0x4_0000), None, None), format_from_setup(4, Some(0x40_0000), None, None)] {
            let mut d = Decoder::new(&fmt.unwrap()).unwrap();
            for len in [0usize, 1, 2, 3, 7, 16, 100, 400, 1500] {
                for _ in 0..20 {
                    let au: Vec<u8> = (0..len).map(|_| next() as u8).collect();
                    let mut out = Vec::new();
                    let _ = d.decode(&au, &mut out);
                }
            }
        }
    }
}
