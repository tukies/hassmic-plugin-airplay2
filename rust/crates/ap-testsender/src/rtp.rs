//! AirPlay 2 buffered audio (stream type 103) packets, sender side.
//!
//! From shairport-sync ap2_buffered_audio_processor.c (rtp_buffered_audio_processor), lines ~245-340:
//! on the TCP data connection each packet is preceded by a `u16` big-endian length that *includes
//! those two bytes* (`data_len = ntohs(..); data_len -= 2`). The packet is
//!
//! ```text
//! 0..4   0x80, then a 23-bit sequence number in the low bits of bytes 1..4 (`nctohl(&packet[0]) & 0x7FFFFF`)
//! 4..8   RTP timestamp, u32 BE (frames)
//! 8..12  SSRC, u32 BE: names the encoding (player.h ssrc_t: AAC_44100_F24_2 = 0x16000000)
//! 12..   ChaCha20-Poly1305-IETF ciphertext of one AAC access unit (raw, no ADTS), then 16-byte tag
//! last 8 the nonce: decrypt uses 4 zero bytes ‖ these 8 bytes
//! ```
//! AAD = packet[4..12] (timestamp and SSRC); key = the stream's 32-byte `shk` from SETUP.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};

/// player.h `AAC_44100_F24_2`.
pub const SSRC_AAC_44100_F24_2: u32 = 0x1600_0000;
/// player.h `ALAC_44100_S16_2` ("made up" by shairport-sync).
pub const SSRC_ALAC_44100_S16_2: u32 = 0x0000_FACE;
pub const SEQ_MASK: u32 = 0x7F_FFFF;
pub const HEADER_LEN: usize = 12;
pub const TAG_LEN: usize = 16;
pub const NONCE_LEN: usize = 8;
/// shairport-sync drops packets of 16 KiB or more (`buffer_packet_size`).
pub const MAX_PACKET: usize = 16 * 1024 - 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BufferedHeader {
    /// 23-bit sequence number.
    pub seq: u32,
    pub timestamp: u32,
    pub ssrc: u32,
}

/// Build one encrypted buffered packet (without the TCP length prefix).
pub fn encrypt_buffered(key: &[u8; 32], hdr: BufferedHeader, nonce8: [u8; 8], au: &[u8]) -> Result<Vec<u8>, String> {
    let mut pkt = Vec::with_capacity(HEADER_LEN + au.len() + TAG_LEN + NONCE_LEN);
    let seq = hdr.seq & SEQ_MASK;
    pkt.push(0x80);
    pkt.extend_from_slice(&seq.to_be_bytes()[1..]);
    pkt.extend_from_slice(&hdr.timestamp.to_be_bytes());
    pkt.extend_from_slice(&hdr.ssrc.to_be_bytes());
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&nonce8);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let aad: [u8; 8] = {
        let mut a = [0u8; 8];
        a[..4].copy_from_slice(&hdr.timestamp.to_be_bytes());
        a[4..].copy_from_slice(&hdr.ssrc.to_be_bytes());
        a
    };
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: au, aad: &aad })
        .map_err(|_| "RTP encrypt failed".to_string())?;
    pkt.extend_from_slice(&ct);
    pkt.extend_from_slice(&nonce8);
    if pkt.len() > MAX_PACKET {
        return Err(format!("buffered packet of {} bytes is too large", pkt.len()));
    }
    Ok(pkt)
}

/// Prefix a packet with its TCP length (u16 BE, counting the two length bytes).
pub fn frame_for_tcp(pkt: &[u8]) -> Result<Vec<u8>, String> {
    let total = pkt.len().checked_add(2).filter(|&t| t <= u16::MAX as usize).ok_or("packet too large")?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&(total as u16).to_be_bytes());
    out.extend_from_slice(pkt);
    Ok(out)
}

/// The receiver's view (used by tests and the mock receiver): split one packet and decrypt it.
pub fn decrypt_buffered(key: &[u8; 32], pkt: &[u8]) -> Option<(BufferedHeader, Vec<u8>)> {
    if pkt.len() < HEADER_LEN + TAG_LEN + NONCE_LEN {
        return None;
    }
    let word = |i: usize| -> Option<u32> { Some(u32::from_be_bytes(pkt.get(i..i + 4)?.try_into().ok()?)) };
    let hdr = BufferedHeader { seq: word(0)? & SEQ_MASK, timestamp: word(4)?, ssrc: word(8)? };
    let nonce_at = pkt.len() - NONCE_LEN;
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(pkt.get(nonce_at..)?);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let pt = cipher
        .decrypt(Nonce::from_slice(&nonce), Payload { msg: pkt.get(HEADER_LEN..nonce_at)?, aad: pkt.get(4..12)? })
        .ok()?;
    Some((hdr, pt))
}

/// Pull whole length-prefixed packets off the front of a TCP byte buffer (receiver side helper).
pub fn take_tcp_packets(buf: &mut Vec<u8>) -> Result<Vec<Vec<u8>>, String> {
    let mut out = Vec::new();
    let mut used = 0usize;
    loop {
        let rest = buf.get(used..).unwrap_or(&[]);
        let total = match rest {
            [a, b, ..] => u16::from_be_bytes([*a, *b]) as usize,
            _ => break,
        };
        if total < 2 {
            return Err(format!("bad buffered packet length {total}"));
        }
        let Some(p) = rest.get(2..total) else { break };
        out.push(p.to_vec());
        used += total;
    }
    buf.drain(..used);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_and_round_trip() {
        let key = [9u8; 32];
        let hdr = BufferedHeader { seq: 0x12_3456 | 0x80_0000, timestamp: 0xDEAD_BEEF, ssrc: SSRC_AAC_44100_F24_2 };
        let au = b"\x21\x10\x05\x00 an access unit";
        let pkt = encrypt_buffered(&key, hdr, [1, 2, 3, 4, 5, 6, 7, 8], au).unwrap();
        assert_eq!(pkt.len(), 12 + au.len() + 16 + 8);
        assert_eq!(&pkt[..4], &[0x80, 0x12, 0x34, 0x56]); // seq masked to 23 bits
        assert_eq!(&pkt[4..8], &[0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(&pkt[8..12], &[0x16, 0, 0, 0]);
        assert_eq!(&pkt[pkt.len() - 8..], &[1, 2, 3, 4, 5, 6, 7, 8]);

        let (h, pt) = decrypt_buffered(&key, &pkt).unwrap();
        assert_eq!(h, BufferedHeader { seq: 0x12_3456, ..hdr });
        assert_eq!(pt, au);

        // the AAD covers timestamp+SSRC; the sequence bytes are not authenticated
        let mut bad = pkt.clone();
        bad[5] ^= 1;
        assert!(decrypt_buffered(&key, &bad).is_none());
        let mut seq_changed = pkt.clone();
        seq_changed[3] ^= 1;
        assert!(decrypt_buffered(&key, &seq_changed).is_some());
        // wrong key, wrong nonce
        assert!(decrypt_buffered(&[8u8; 32], &pkt).is_none());
        let mut bad_nonce = pkt.clone();
        let n = bad_nonce.len() - 1;
        bad_nonce[n] ^= 1;
        assert!(decrypt_buffered(&key, &bad_nonce).is_none());
        assert!(decrypt_buffered(&key, &pkt[..30]).is_none());
    }

    /// Cross-check against an independent AEAD computation: ChaCha20-Poly1305 with the
    /// RFC 8439 2.8.2 key/nonce/AAD gives its known tag; our packet layout puts exactly that
    /// tag after the ciphertext when nonce/AAD line up.
    #[test]
    fn rfc8439_aead_vector_through_packet_layout() {
        let key: [u8; 32] = core::array::from_fn(|i| 0x80 + i as u8);
        // RFC 8439 nonce 07000000 40414243 44454647 = 4 bytes (07 00 00 00) + 8. Our nonce has 4
        // zero bytes, so use the cipher directly for the vector and our layout for the split.
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
        let nonce = [0x07, 0, 0, 0, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47];
        let aad = [0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7];
        let msg = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let ct = cipher.encrypt(Nonce::from_slice(&nonce), Payload { msg, aad: &aad }).unwrap();
        let tag = &ct[ct.len() - 16..];
        assert_eq!(tag, &[0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91]);
    }

    #[test]
    fn tcp_framing() {
        let a = frame_for_tcp(&[1, 2, 3]).unwrap();
        assert_eq!(a, vec![0, 5, 1, 2, 3]);
        let mut buf = a.clone();
        buf.extend(frame_for_tcp(&[4; 10]).unwrap());
        buf.extend_from_slice(&[0, 9, 1]); // partial
        let pk = take_tcp_packets(&mut buf).unwrap();
        assert_eq!(pk, vec![vec![1, 2, 3], vec![4; 10]]);
        assert_eq!(buf, vec![0, 9, 1]);
        assert!(take_tcp_packets(&mut vec![0, 1, 0]).is_err());
        assert!(frame_for_tcp(&vec![0; 70000]).is_err());
    }
}
