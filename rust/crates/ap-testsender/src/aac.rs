//! AAC access units from an ADTS stream (ISO 14496-3 1.A.2), and the built-in fixture.
//!
//! The fixture `fixtures/sine1k_44100_stereo.aac` is a 2 s, 1 kHz sine, AAC-LC, 44100 Hz, stereo,
//! made with:
//! `ffmpeg -f lavfi -i "sine=frequency=1000:sample_rate=44100:duration=2" -ac 2 -ar 44100 -c:a aac -profile:a aac_low -b:a 128k -f adts sine1k_44100_stereo.aac`
//! (88 access units of 1024 frames). AirPlay sends raw AUs: shairport-sync adds an ADTS header
//! itself before decoding (ap2_buffered_audio_processor.c `addADTStoPacket`).

pub const FIXTURE_ADTS: &[u8] = include_bytes!("../fixtures/sine1k_44100_stereo.aac");
pub const FIXTURE_TONE_HZ: f64 = 1000.0;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdtsInfo {
    /// 1 = AAC Main, 2 = AAC-LC, ...
    pub object_type: u8,
    pub sample_rate: u32,
    pub channels: u8,
}

const RATES: [u32; 13] = [96000, 88200, 64000, 48000, 44100, 32000, 24000, 22050, 16000, 12000, 11025, 8000, 7350];

/// Split an ADTS stream into raw access units. Every frame must carry exactly one raw data block
/// and the same format as the first.
pub fn split_adts(mut b: &[u8]) -> Result<(AdtsInfo, Vec<Vec<u8>>), String> {
    let mut info: Option<AdtsInfo> = None;
    let mut aus = Vec::new();
    while !b.is_empty() {
        let h: [u8; 7] = b.get(..7).and_then(|s| s.try_into().ok()).ok_or("ADTS: truncated header")?;
        if h[0] != 0xFF || (h[1] & 0xF0) != 0xF0 {
            return Err(format!("ADTS: no syncword at offset {}", aus.len()));
        }
        let protection_absent = h[1] & 1 == 1;
        let object_type = ((h[2] >> 6) & 3) + 1;
        let sf = ((h[2] >> 2) & 0xF) as usize;
        let channels = ((h[2] & 1) << 2) | (h[3] >> 6);
        let frame_len = (((h[3] & 3) as usize) << 11) | ((h[4] as usize) << 3) | ((h[5] >> 5) as usize);
        let blocks = (h[6] & 3) + 1;
        let hdr_len = if protection_absent { 7 } else { 9 };
        if blocks != 1 {
            return Err("ADTS: more than one raw data block per frame is not supported".into());
        }
        let sample_rate = *RATES.get(sf).ok_or("ADTS: bad sampling frequency index")?;
        let this = AdtsInfo { object_type, sample_rate, channels };
        match &info {
            None => info = Some(this),
            Some(i) if *i != this => return Err("ADTS: format changes mid-stream".into()),
            _ => {}
        }
        let au = b.get(hdr_len..frame_len).ok_or("ADTS: truncated frame")?;
        if au.is_empty() {
            return Err("ADTS: empty frame".into());
        }
        aus.push(au.to_vec());
        b = b.get(frame_len..).unwrap_or(&[]);
    }
    let info = info.ok_or("ADTS: empty stream")?;
    Ok((info, aus))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixture_is_aac_lc_44100_stereo() {
        let (info, aus) = split_adts(FIXTURE_ADTS).unwrap();
        assert_eq!(info, AdtsInfo { object_type: 2, sample_rate: 44100, channels: 2 });
        assert_eq!(aus.len(), 88); // ffprobe -count_packets
        let total: usize = aus.iter().map(|a| a.len() + 7).sum();
        assert_eq!(total, FIXTURE_ADTS.len());
    }

    #[test]
    fn garbage_is_rejected() {
        assert!(split_adts(&[0xFF, 0xF1, 0x50]).is_err());
        assert!(split_adts(&[0u8; 20]).is_err());
        assert!(split_adts(&[]).is_err());
        let mut short = FIXTURE_ADTS[..200].to_vec();
        short[4] = 0xFF; // frame length beyond the data
        assert!(split_adts(&short).is_err());
    }
}
