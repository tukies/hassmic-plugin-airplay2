//! Decoding real ALAC and AAC-LC access units (a 1 kHz sine made with ffmpeg, see fixtures/README.md), and the
//! whole buffered path: frame, decrypt, decode, schedule.

use ap_audio::{
    buffered_frame, decrypt_buffered, encode_buffered_frame, format_from_setup, seal, Anchor, BufferedFrame, Decoder,
    Player,
};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

/// A fixture's bytes, read at run time from the source tree (the path is compiled in). None, with a note, when the
/// fixtures directory is not there: a test binary copied to another machine (a Raspberry Pi) has no source tree,
/// and its tests that need one skip ([`fixture!`]). With the directory there, a file missing from it (or named
/// wrong) fails the test, as does any other error: a test never passes without what it checks.
fn fixture(name: &str) -> Option<Vec<u8>> {
    match std::fs::metadata(FIXTURES) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("skipped: the fixtures {FIXTURES} are not here (a test binary away from its source tree)");
            return None;
        }
        Err(e) => panic!("{FIXTURES}: {e}"),
    }
    let p = format!("{FIXTURES}/{name}");
    match std::fs::read(&p) {
        Ok(b) => Some(b),
        Err(e) => panic!("{p}: {e} (the fixtures directory is here: every fixture a test names must be in it)"),
    }
}

#[test]
fn a_fixture_missing_from_the_fixtures_directory_fails() {
    if std::fs::metadata(FIXTURES).is_err() {
        eprintln!("skipped: the fixtures {FIXTURES} are not here (a test binary away from its source tree)");
        return;
    }
    assert!(std::panic::catch_unwind(|| fixture("no-such-fixture.s16le")).is_err(), "a missing file is no skip");
    assert!(fixture("sine1k_44100_aaclc.aac").is_some_and(|b| !b.is_empty()));
}

/// The fixture's bytes, or return from the test (skipped) when it is not there.
macro_rules! fixture {
    ($name:expr) => {
        match fixture($name) {
            Some(b) => b,
            None => return,
        }
    };
}

fn be_u32(b: &[u8]) -> u32 {
    u32::from_be_bytes(b[..4].try_into().unwrap())
}

fn be_u64(b: &[u8]) -> u64 {
    u64::from_be_bytes(b[..8].try_into().unwrap())
}

struct Caf {
    sample_rate: f64,
    frames_per_packet: u32,
    channels: u32,
    bits: u32,
    cookie: [u8; 24],
    packets: Vec<Vec<u8>>,
}

/// Apple's Core Audio Format: `desc`, `pakt` (packet sizes as big-endian base-128 varints), `data`.
fn parse_caf(b: &[u8]) -> Caf {
    assert_eq!(&b[..4], b"caff");
    let mut off = 8;
    let (mut desc, mut sizes, mut data, mut kuki) = (None, Vec::new(), None, None);
    while off + 12 <= b.len() {
        let kind = &b[off..off + 4];
        let size = be_u64(&b[off + 4..]) as i64;
        let body_at = off + 12;
        let end = if size < 0 { b.len() } else { body_at + size as usize };
        let body = &b[body_at..end];
        match kind {
            b"desc" => desc = Some(body.to_vec()),
            b"kuki" => kuki = Some(body.to_vec()),
            b"pakt" => {
                let n = be_u64(body) as usize;
                let mut p = 24;
                for _ in 0..n {
                    let mut v = 0u64;
                    loop {
                        let byte = body[p];
                        p += 1;
                        v = (v << 7) | u64::from(byte & 0x7f);
                        if byte & 0x80 == 0 {
                            break;
                        }
                    }
                    sizes.push(v as usize);
                }
            }
            b"data" => data = Some(body[4..].to_vec()), // after the edit count
            _ => {}
        }
        off = end;
    }
    let desc = desc.unwrap();
    // the 24-byte ALACSpecificConfig, alone or after 'frma' and 'alac' atom headers (12 bytes each)
    let kuki = kuki.unwrap();
    let cookie: [u8; 24] = if kuki.len() == 24 { kuki[..].try_into().unwrap() } else { kuki[24..48].try_into().unwrap() };
    assert_eq!(&desc[8..12], b"alac");
    let data = data.unwrap();
    let mut packets = Vec::new();
    let mut p = 0;
    for s in sizes {
        packets.push(data[p..p + s].to_vec());
        p += s;
    }
    Caf {
        sample_rate: f64::from_bits(be_u64(&desc)),
        frames_per_packet: be_u32(&desc[20..]),
        channels: be_u32(&desc[24..]),
        // ALAC's depth is in its magic cookie (ffmpeg leaves desc's flags and bitsPerChannel 0)
        bits: u32::from(cookie[5]),
        cookie,
        packets,
    }
}

/// The raw access units of an ADTS stream (7-byte header, or 9 with a CRC).
fn parse_adts(b: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut off = 0;
    while off + 7 <= b.len() {
        let h = &b[off..];
        assert_eq!((h[0], h[1] & 0xf0), (0xff, 0xf0), "ADTS sync at {off}");
        let crc_absent = h[1] & 1 == 1;
        let len = ((usize::from(h[3]) & 3) << 11) | (usize::from(h[4]) << 3) | (usize::from(h[5]) >> 5);
        let hdr = if crc_absent { 7 } else { 9 };
        out.push(b[off + hdr..off + len].to_vec());
        off += len;
    }
    out
}

fn s16le(b: &[u8]) -> Vec<i16> {
    b.as_chunks::<2>().0.iter().map(|&c| i16::from_le_bytes(c)).collect()
}

fn channel(pcm: &[i16], ch: usize, channels: usize) -> Vec<f64> {
    pcm.iter().skip(ch).step_by(channels).map(|&s| f64::from(s)).collect()
}

fn rms(x: &[f64]) -> f64 {
    (x.iter().map(|v| v * v).sum::<f64>() / x.len() as f64).sqrt()
}

/// Power at FREQ (Goertzel), normalised to an amplitude.
fn tone_amplitude(x: &[f64], freq: f64, rate: f64) -> f64 {
    let w = 2.0 * std::f64::consts::PI * freq / rate;
    let (mut s1, mut s2) = (0.0, 0.0);
    for &v in x {
        let s = v + 2.0 * w.cos() * s1 - s2;
        s2 = s1;
        s1 = s;
    }
    let p = s1 * s1 + s2 * s2 - 2.0 * w.cos() * s1 * s2;
    2.0 * p.sqrt() / x.len() as f64
}

/// The sine is there and nothing else: its amplitude is all of the signal, and it is not at 900 or 1100 Hz.
fn assert_sine(x: &[f64], rate: f64, peak: f64) {
    let a = tone_amplitude(x, 1000.0, rate);
    assert!((a - peak).abs() < peak * 0.03, "1 kHz amplitude {a}, expected {peak}");
    assert!((rms(x) - peak / 2f64.sqrt()).abs() < peak * 0.03, "rms {}", rms(x));
    assert!(tone_amplitude(x, 900.0, rate) < peak * 0.05);
    assert!(tone_amplitude(x, 1100.0, rate) < peak * 0.05);
}

#[test]
fn alac_16_bit_is_bit_exact() {
    let caf = parse_caf(&fixture!("sine1k_44100_alac16.caf"));
    assert_eq!((caf.sample_rate, caf.channels, caf.bits), (44100.0, 2, 16));
    // the magic cookie made from SETUP-style parameters (ffmpeg's encoder uses 4096 frames per packet)
    let fmt = format_from_setup(2, None, Some(u64::from(caf.frames_per_packet)), Some(44100)).unwrap();
    // ours agrees with the encoder's cookie (frameLength, version, bitDepth, pb, mb, kb, channels; sampleRate)
    let ours = ap_audio::alac_magic_cookie(&fmt);
    assert_eq!(ours[..10], caf.cookie[..10]);
    assert_eq!(ours[20..], caf.cookie[20..]);
    let mut d = Decoder::new(&fmt).unwrap();
    let mut pcm = Vec::new();
    for p in &caf.packets {
        d.decode(p, &mut pcm).unwrap();
    }
    let reference = s16le(&fixture!("sine1k_44100_alac16.s16le"));
    assert_eq!(pcm.len(), reference.len());
    assert!(pcm == reference, "ALAC is lossless: identical to ffmpeg's decode");
    let left = channel(&pcm, 0, 2);
    assert_sine(&left[441..], 44100.0, 1448.0);
}

#[test]
fn alac_24_bit_48k() {
    let caf = parse_caf(&fixture!("sine1k_48000_alac24.caf"));
    assert_eq!((caf.sample_rate, caf.bits), (48000.0, 24));
    // audioFormat bit 21: ALAC 48000/24/2 (352 frames per packet); this file has 4096
    let mut fmt = format_from_setup(2, Some(0x20_0000), None, None).unwrap();
    assert_eq!(fmt.bit_depth, 24);
    fmt.frames_per_packet = caf.frames_per_packet;
    let ours = ap_audio::alac_magic_cookie(&fmt);
    assert_eq!(ours[..10], caf.cookie[..10]);
    assert_eq!(ours[20..], caf.cookie[20..]);
    let mut d = Decoder::new(&fmt).unwrap();
    let mut pcm = Vec::new();
    let mut frames = 0;
    for p in &caf.packets {
        frames += d.decode(p, &mut pcm).unwrap();
    }
    assert_eq!(frames, 24000);
    assert_eq!(pcm.len(), 2 * frames);
    let right = channel(&pcm, 1, 2);
    assert_sine(&right[480..], 48000.0, 1448.0);
}

#[test]
fn aac_lc_from_adts() {
    let aus = parse_adts(&fixture!("sine1k_44100_aaclc.aac"));
    assert!(aus.len() >= 22);
    // audioFormat bit 22: AAC-LC 44100/2
    let fmt = format_from_setup(4, Some(0x40_0000), Some(1024), None).unwrap();
    let mut d = Decoder::new(&fmt).unwrap();
    let mut pcm = Vec::new();
    for au in &aus {
        assert_eq!(d.decode(au, &mut pcm).unwrap(), 1024);
    }
    assert_eq!(pcm.len(), aus.len() * 1024 * 2);
    // past the encoder's priming (1024 frames) and before the tail
    for ch in 0..2 {
        let x = channel(&pcm, ch, 2);
        assert_sine(&x[2048..20000], 44100.0, 1448.0);
    }
    // close to ffmpeg's own decode of the same stream
    let reference = s16le(&fixture!("sine1k_44100_aaclc.ffmpeg.s16le"));
    let n = pcm.len().min(reference.len());
    let diff: Vec<f64> = (4096..n).map(|i| f64::from(pcm[i]) - f64::from(reference[i])).collect();
    let snr = 20.0 * (rms(&channel(&reference[4096..n], 0, 2)) / rms(&diff)).log10();
    assert!(snr > 40.0, "SNR against ffmpeg {snr} dB");
}

/// The buffered stream end to end: AAC access units sealed as an Apple sender does, written to the TCP stream
/// with their length prefixes, read back in odd pieces, decrypted, decoded and scheduled.
#[test]
fn buffered_stream_end_to_end() {
    let key = [0x5a; 32];
    let aus = parse_adts(&fixture!("sine1k_44100_aaclc.aac"));
    let ssrc = 0x1600_0000u32; // shairport-sync's AAC_44100_F24_2
    let first_rtp = 0xffff_f000u32; // wraps after four packets
    let mut stream = Vec::new();
    for (i, au) in aus.iter().enumerate() {
        let seq = i as u32;
        let rtp = first_rtp.wrapping_add(1024 * i as u32);
        let mut h = [0u8; 12];
        h[..4].copy_from_slice(&(0x8000_0000 | 0x0080_0000 | seq).to_be_bytes());
        h[4..8].copy_from_slice(&rtp.to_be_bytes());
        h[8..12].copy_from_slice(&ssrc.to_be_bytes());
        let nonce = (i as u64 + 1).to_le_bytes();
        stream.extend_from_slice(&encode_buffered_frame(&seal(&key, &h, au, nonce)).unwrap());
    }

    let fmt = format_from_setup(4, Some(0x40_0000), Some(1024), None).unwrap();
    let mut dec = Decoder::new(&fmt).unwrap();
    let mut player = Player::new(fmt.sample_rate, fmt.channels);
    let mut all = Vec::new();
    let mut input = Vec::new();
    for piece in stream.chunks(333) {
        input.extend_from_slice(piece);
        loop {
            let consumed = match buffered_frame(&input) {
                BufferedFrame::Incomplete => break,
                BufferedFrame::Invalid => panic!("framing"),
                BufferedFrame::Packet { packet, consumed } => {
                    let (h, au) = decrypt_buffered(&key, packet).expect("authentic");
                    assert_eq!(h.ssrc, ssrc);
                    let mut pcm = Vec::new();
                    assert_eq!(dec.decode(&au, &mut pcm).unwrap(), 1024);
                    all.extend_from_slice(&pcm);
                    player.push(h.timestamp, pcm);
                    consumed
                }
            };
            input.drain(..consumed);
        }
    }
    assert!(input.is_empty());
    assert_eq!(player.buffered_frames(), aus.len() * 1024);

    // the master clock is the local clock + 1 s; frame first_rtp is due at local 2 s; the output plays what is
    // written at once (position: everything written so far reached the speaker now)
    let m2l = |m: u64| m.checked_sub(1_000_000_000);
    player.set_anchor(Some(Anchor { rtp: first_rtp, network_ns: 3_000_000_000, clock_id: 7 }), true);
    let mut out = Vec::new();
    let mut now_us = 1_000_000u64;
    let mut written = 0u64;
    while out.len() < all.len() + 2 * 44100 { // one more second (stereo samples)
        player.on_pos(written.max(1), now_us, 0);
        let n = player.fill(now_us, &m2l, &mut out, 441);
        written += n as u64;
        now_us += 10_000;
    }
    // one second of silence before the anchor, then the decoded audio exactly
    let lead = 2 * 44100;
    assert!(out[..lead].iter().all(|&s| s == 0));
    assert_eq!(&out[lead..lead + all.len()], &all[..]);
    assert_eq!(player.stats().inserted + player.stats().dropped, 0);
}

/// Damaged access units (bit flips, truncation) give errors or noise, never a panic: a panic aborts the plugin.
/// (They can only come from the paired sender: everything is authenticated before it is decoded.)
#[test]
fn damaged_access_units_do_not_panic() {
    let mut x: u32 = 0xdead_beef;
    let mut rnd = move || {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        x
    };
    let caf = parse_caf(&fixture!("sine1k_44100_alac16.caf"));
    let alac = format_from_setup(2, None, Some(u64::from(caf.frames_per_packet)), Some(44100)).unwrap();
    let aac = format_from_setup(4, Some(0x40_0000), None, None).unwrap();
    let adts = parse_adts(&fixture!("sine1k_44100_aaclc.aac"));
    for (fmt, aus) in [(alac, &caf.packets), (aac, &adts)] {
        let mut d = Decoder::new(&fmt).unwrap();
        // AP_AUDIO_FUZZ_ROUNDS=100000 for a longer run
        let rounds = std::env::var("AP_AUDIO_FUZZ_ROUNDS").ok().and_then(|v| v.parse().ok()).unwrap_or(400usize);
        for round in 0..rounds {
            let src = &aus[round % aus.len()];
            let mut au = src.clone();
            match round % 4 {
                0 => {
                    for _ in 0..1 + rnd() % 4 {
                        let i = rnd() as usize % au.len();
                        au[i] ^= 1 << (rnd() % 8);
                    }
                }
                1 => au.truncate(rnd() as usize % au.len()),
                2 => {
                    let i = rnd() as usize % au.len();
                    au[i] = rnd() as u8;
                    au.truncate(i + 1 + rnd() as usize % (au.len() - i));
                }
                _ => {}
            }
            let mut out = Vec::new();
            if let Ok(n) = d.decode(&au, &mut out) {
                assert_eq!(out.len(), 2 * n);
            }
        }
    }
}
