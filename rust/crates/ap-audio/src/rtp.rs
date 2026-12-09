//! RTP packets of AirPlay 2 audio streams, and their ChaCha20-Poly1305 encryption.
//!
//! Both stream types seal the audio the same way (shairport-sync `rtp.c` `decipher_player_put_packet`,
//! `ap2_buffered_audio_processor.c` around line 326), with the stream's 32-byte `shk` from SETUP as the key:
//!
//! ```text
//! 0      4          8      12                        n-24        n-8        n
//! | hdr  | timestamp | ssrc | ciphertext            | tag (16)  | nonce (8) |
//!        |<-- AAD (8) --->|
//! ```
//!
//! - the 12-byte RTP header stays in clear; bytes 4..12 (timestamp and SSRC) are the AEAD's associated data;
//! - the ciphertext runs from byte 12 to 24 bytes before the end, followed by the 16-byte Poly1305 tag;
//! - the last 8 bytes are the nonce, front-padded with four zero bytes to the 12 bytes of ChaCha20-Poly1305-IETF.
//!
//! Buffered (type 103) packets arrive on a TCP connection, each preceded by a big-endian u16 length that counts
//! the two length bytes too (`ap2_buffered_audio_processor.c:247-265`). Their first u32 is `0x80` and a 23-bit
//! sequence number (`& 0x7FFFFF`, line 287). Realtime (type 96) packets are single UDP datagrams with a standard
//! RTP header (16-bit sequence number at bytes 2..4).

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, Tag};

pub const RTP_HEADER_LEN: usize = 12;
pub const TAG_LEN: usize = 16;
pub const NONCE_LEN: usize = 8;
/// the smallest sealed packet: header, tag and nonce around an empty payload
pub const MIN_SEALED_LEN: usize = RTP_HEADER_LEN + TAG_LEN + NONCE_LEN;
/// the largest buffered packet taken (shairport-sync reads blocks into 16 KiB, `buffer_packet_size`)
pub const MAX_BUFFERED_PACKET: usize = 16 * 1024;
/// RTP payload type of a realtime control "resend reply" (0xD6 with the marker bit)
pub const CONTROL_RESEND_REPLY: u8 = 0xD6;
/// RTP payload type of a realtime control "resend request" (0xD5 with the marker bit)
pub const CONTROL_RESEND_REQUEST: u8 = 0xD5;
/// RTP payload type of a realtime control "sync" (anchoring announcement, 0xD7 = 215)
pub const CONTROL_SYNC: u8 = 0xD7;
/// shairport-sync's realtime anchor correction: the anchor frame is `frame_1 - 11025` (`rtp.c`
/// `ap2_realttime_stream_latency_fudge_factor`, "seems to bring everything into sync")
pub const REALTIME_LATENCY_FUDGE: u32 = 11025;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtpHeader {
    pub seq: u16,
    pub timestamp: u32,
    pub ssrc: u32,
    pub payload_type: u8,
    pub marker: bool,
}

fn be16(b: &[u8], at: usize) -> Option<u16> {
    let s = b.get(at..at.checked_add(2)?)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn be64(b: &[u8], at: usize) -> Option<u64> {
    let s = b.get(at..at.checked_add(8)?)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(s);
    Some(u64::from_be_bytes(a))
}

/// The fixed 12 bytes, read without judging the version bits (AirPlay's encrypted packets are taken as they come).
fn fixed_header(b: &[u8]) -> Option<RtpHeader> {
    let b1 = *b.get(1)?;
    Some(RtpHeader {
        seq: be16(b, 2)?,
        timestamp: be32(b, 4)?,
        ssrc: be32(b, 8)?,
        payload_type: b1 & 0x7f,
        marker: b1 & 0x80 != 0,
    })
}

/// A standard RTP packet (version 2): the header and the payload after any CSRCs, header extension and padding.
pub fn parse_rtp(b: &[u8]) -> Option<(RtpHeader, &[u8])> {
    let b0 = *b.first()?;
    if b0 >> 6 != 2 {
        return None;
    }
    let h = fixed_header(b)?;
    let csrc = usize::from(b0 & 0x0f);
    let mut off = RTP_HEADER_LEN.checked_add(csrc.checked_mul(4)?)?;
    if b0 & 0x10 != 0 {
        let words = usize::from(be16(b, off.checked_add(2)?)?);
        off = off.checked_add(4)?.checked_add(words.checked_mul(4)?)?;
    }
    let mut payload = b.get(off..)?;
    if b0 & 0x20 != 0 {
        let pad = usize::from(*payload.last()?);
        if pad == 0 || pad > payload.len() {
            return None;
        }
        payload = payload.get(..payload.len() - pad)?;
    }
    Some((h, payload))
}

/// The 23-bit sequence number of a buffered (type 103) packet (`ap2_buffered_audio_processor.c:287`).
pub fn buffered_seq(packet: &[u8]) -> Option<u32> {
    Some(be32(packet, 0)? & 0x7F_FFFF)
}

fn open_sealed(key: &[u8; 32], packet: &[u8]) -> Option<(RtpHeader, Vec<u8>)> {
    let n = packet.len();
    if n < MIN_SEALED_LEN {
        return None;
    }
    let h = fixed_header(packet)?;
    let nonce_at = n - NONCE_LEN;
    let tag_at = nonce_at - TAG_LEN;
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(packet.get(nonce_at..)?);
    let aad = packet.get(4..RTP_HEADER_LEN)?;
    let tag = Tag::clone_from_slice(packet.get(tag_at..nonce_at)?);
    let mut buf = packet.get(RTP_HEADER_LEN..tag_at)?.to_vec();
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    cipher.decrypt_in_place_detached(Nonce::from_slice(&nonce), aad, &mut buf, &tag).ok()?;
    Some((h, buf))
}

/// A buffered (type 103) packet, without its 2-byte length prefix: its header and the decrypted payload (the
/// AAC or ALAC access unit). `None` if it is too short or fails authentication.
pub fn decrypt_buffered(key: &[u8; 32], packet: &[u8]) -> Option<(RtpHeader, Vec<u8>)> {
    if packet.len() > MAX_BUFFERED_PACKET {
        return None;
    }
    open_sealed(key, packet)
}

/// A realtime (type 96) datagram from the data port (or the RTP packet inside a resend reply, see
/// [`realtime_resent`]): its header and the decrypted ALAC payload. shairport-sync takes only datagrams longer
/// than 36 bytes (`rtp.c:1880`); an empty payload is refused here as well.
pub fn decrypt_realtime(key: &[u8; 32], packet: &[u8]) -> Option<(RtpHeader, Vec<u8>)> {
    if packet.len() <= MIN_SEALED_LEN || packet.len() > 0xffff {
        return None;
    }
    open_sealed(key, packet)
}

/// Seal a payload as the sender does (the inverse of the two decrypt functions): `header` stays in clear, its
/// bytes 4..12 are authenticated, and `nonce` goes at the end. For tests and the fake sender.
pub fn seal(key: &[u8; 32], header: &[u8; RTP_HEADER_LEN], payload: &[u8], nonce: [u8; NONCE_LEN]) -> Vec<u8> {
    let mut full_nonce = [0u8; 12];
    full_nonce[4..].copy_from_slice(&nonce);
    let mut buf = payload.to_vec();
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    // only fails for payloads longer than ChaCha20's 256 GiB
    let tag = match cipher.encrypt_in_place_detached(Nonce::from_slice(&full_nonce), &header[4..], &mut buf) {
        Ok(t) => t,
        Err(_) => return Vec::new(),
    };
    let mut out = Vec::with_capacity(RTP_HEADER_LEN + buf.len() + TAG_LEN + NONCE_LEN);
    out.extend_from_slice(header);
    out.extend_from_slice(&buf);
    out.extend_from_slice(&tag);
    out.extend_from_slice(&nonce);
    out
}

/// One step of reading the buffered data connection.
#[derive(Debug, PartialEq, Eq)]
pub enum BufferedFrame<'a> {
    /// not a whole packet yet: read more
    Incomplete,
    /// one packet (without the length prefix); drop `consumed` bytes from the input
    Packet { packet: &'a [u8], consumed: usize },
    /// a length below 2 (no packet) or above [`MAX_BUFFERED_PACKET`]: the stream cannot be trusted any more
    Invalid,
}

/// Split the next packet off the buffered data connection's bytes: u16 BE length (counting itself), packet.
pub fn buffered_frame(input: &[u8]) -> BufferedFrame<'_> {
    let len = match be16(input, 0) {
        Some(l) => usize::from(l),
        None => return BufferedFrame::Incomplete,
    };
    if len < 2 || len - 2 > MAX_BUFFERED_PACKET {
        return BufferedFrame::Invalid;
    }
    match input.get(2..len) {
        Some(packet) => BufferedFrame::Packet { packet, consumed: len },
        None => BufferedFrame::Incomplete,
    }
}

/// The length prefix and the packet, as the sender writes them on the buffered data connection.
pub fn encode_buffered_frame(packet: &[u8]) -> Option<Vec<u8>> {
    let len = u16::try_from(packet.len().checked_add(2)?).ok()?;
    let mut out = Vec::with_capacity(usize::from(len));
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(packet);
    Some(out)
}

/// The realtime control port's resend reply (`0x80 0xD6`, our request's sequence number, …) carries the original
/// sealed RTP packet from byte 4 (`rtp.c:1816` hands `packet + 6` to a function that skips two bytes itself).
pub fn realtime_resent(control: &[u8]) -> Option<&[u8]> {
    if *control.get(1)? != CONTROL_RESEND_REPLY {
        return None;
    }
    control.get(4..)
}

/// The 8-byte resend request for COUNT packets from FIRST, to the sender's control port (`rtp.c:1173`
/// `rtp_request_resend`: `0x80 0xD5`, our sequence number, first, count; all big-endian).
pub fn resend_request(our_seq: u16, first: u16, count: u16) -> [u8; 8] {
    let mut r = [0u8; 8];
    r[0] = 0x80;
    r[1] = CONTROL_RESEND_REQUEST;
    r[2..4].copy_from_slice(&our_seq.to_be_bytes());
    r[4..6].copy_from_slice(&first.to_be_bytes());
    r[6..8].copy_from_slice(&count.to_be_bytes());
    r
}

/// A realtime control port "sync" packet (`0x?0 0xD7`, `rtp.c:1745-1803`): the realtime stream's anchor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RealtimeSync {
    /// the first packet after a (re)start sets bit 0x10 of byte 0
    pub sentinel: bool,
    /// bytes 4..8: "the frame with latency of 77175 included"
    pub frame_1: u32,
    /// bytes 8..16: the network (PTP master) time, ns
    pub network_ns: u64,
    /// bytes 16..20: "the frame the time refers to"; frame_2 - frame_1 is normally 77175
    pub frame_2: u32,
    /// bytes 20..28: the PTP clock the time is on
    pub clock_id: u64,
}

impl RealtimeSync {
    /// The anchor as shairport-sync sets it: frame `frame_1 - 11025` plays at `network_ns` (`rtp.c:1803`).
    pub fn anchor(&self) -> crate::player::Anchor {
        crate::player::Anchor {
            rtp: self.frame_1.wrapping_sub(REALTIME_LATENCY_FUDGE),
            network_ns: self.network_ns,
            clock_id: self.clock_id,
        }
    }
}

/// A sync packet from the realtime control port (at least 28 bytes, byte 1 = 0xD7).
pub fn parse_realtime_sync(control: &[u8]) -> Option<RealtimeSync> {
    if *control.get(1)? != CONTROL_SYNC || control.len() < 28 {
        return None;
    }
    Some(RealtimeSync {
        sentinel: control.first()? & 0x10 != 0,
        frame_1: be32(control, 4)?,
        network_ns: be64(control, 8)?,
        frame_2: be32(control, 16)?,
        clock_id: be64(control, 20)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f, 0x90,
        0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f,
    ];

    fn header(b1: u8, seq: u16, ts: u32, ssrc: u32) -> [u8; 12] {
        let mut h = [0u8; 12];
        h[0] = 0x80;
        h[1] = b1;
        h[2..4].copy_from_slice(&seq.to_be_bytes());
        h[4..8].copy_from_slice(&ts.to_be_bytes());
        h[8..12].copy_from_slice(&ssrc.to_be_bytes());
        h
    }

    /// The cipher is ChaCha20-Poly1305-IETF: RFC 8439 2.8.2's known-answer vector.
    #[test]
    fn cipher_is_rfc8439() {
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&KEY));
        let nonce = [0x07, 0, 0, 0, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47];
        let aad = [0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7];
        let mut buf = plaintext.to_vec();
        let tag = cipher.encrypt_in_place_detached(Nonce::from_slice(&nonce), &aad, &mut buf).unwrap();
        assert_eq!(&buf[..16], &[0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef, 0x7e, 0xc2]);
        assert_eq!(
            tag.as_slice(),
            &[0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06, 0x91]
        );
    }

    /// A packet sealed by hand with the cipher, byte by byte in the documented layout, opens with ours.
    #[test]
    fn buffered_packet_layout() {
        let h = header(0x80 | 0x60, 0x1234, 0xdead_beef, 0x1600_0000);
        let payload = b"an AAC access unit".to_vec();
        let nonce8 = [1, 2, 3, 4, 5, 6, 7, 8];
        // build independently of `seal`
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&KEY));
        let mut n12 = [0u8; 12];
        n12[4..].copy_from_slice(&nonce8);
        let mut ct = payload.clone();
        let tag = cipher.encrypt_in_place_detached(Nonce::from_slice(&n12), &h[4..12], &mut ct).unwrap();
        let mut packet = h.to_vec();
        packet.extend_from_slice(&ct);
        packet.extend_from_slice(&tag);
        packet.extend_from_slice(&nonce8);
        assert_eq!(packet, seal(&KEY, &h, &payload, nonce8));

        let (hdr, plain) = decrypt_buffered(&KEY, &packet).unwrap();
        assert_eq!(plain, payload);
        assert_eq!(hdr.timestamp, 0xdead_beef);
        assert_eq!(hdr.ssrc, 0x1600_0000);
        assert_eq!(hdr.seq, 0x1234);
        assert!(hdr.marker);
        assert_eq!(hdr.payload_type, 0x60);

        // through the TCP framing
        let mut stream = encode_buffered_frame(&packet).unwrap();
        assert_eq!(u16::from_be_bytes([stream[0], stream[1]]) as usize, packet.len() + 2);
        stream.extend_from_slice(&encode_buffered_frame(&packet).unwrap()[..5]);
        match buffered_frame(&stream) {
            BufferedFrame::Packet { packet: p, consumed } => {
                assert_eq!(p, &packet[..]);
                assert_eq!(consumed, packet.len() + 2);
                assert_eq!(buffered_frame(&stream[consumed..]), BufferedFrame::Incomplete);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(buffered_frame(&[0]), BufferedFrame::Incomplete);
        assert_eq!(buffered_frame(&[0, 1, 9]), BufferedFrame::Invalid);
        assert_eq!(buffered_frame(&[0xff, 0xff]), BufferedFrame::Invalid);
        assert_eq!(buffered_frame(&[0, 2]), BufferedFrame::Packet { packet: &[], consumed: 2 });
    }

    #[test]
    fn tampering_fails() {
        let h = header(0xe0, 7, 352, 0x1500_0000);
        let packet = seal(&KEY, &h, &[9u8; 100], [8; 8]);
        // the AAD (timestamp, ssrc), the ciphertext, the tag and the nonce are all covered
        for i in [4usize, 8, 11, 12, 60, packet.len() - 20, packet.len() - 1] {
            let mut p = packet.clone();
            p[i] ^= 1;
            assert!(decrypt_buffered(&KEY, &p).is_none(), "byte {i}");
        }
        // bytes 0..4 are not authenticated (shairport-sync's AAD starts at 4)
        let mut p = packet.clone();
        p[3] ^= 1;
        assert!(decrypt_buffered(&KEY, &p).is_some());
        let mut k = KEY;
        k[0] ^= 1;
        assert!(decrypt_buffered(&k, &packet).is_none());
        // short packets never panic
        for n in 0..MIN_SEALED_LEN + 2 {
            let _ = decrypt_buffered(&KEY, &packet[..n.min(packet.len())]);
            let _ = decrypt_realtime(&KEY, &packet[..n.min(packet.len())]);
        }
    }

    #[test]
    fn realtime_and_resend() {
        let h = header(0x60, 0xfffe, 123_456, 0x0000_face);
        let alac = vec![0x20u8; 300];
        let packet = seal(&KEY, &h, &alac, 42u64.to_le_bytes());
        let (hdr, plain) = decrypt_realtime(&KEY, &packet).unwrap();
        assert_eq!((hdr.seq, hdr.timestamp, hdr.payload_type, hdr.marker), (0xfffe, 123_456, 0x60, false));
        assert_eq!(plain, alac);
        // the same packet resent through the control port
        let mut reply = vec![0x80, 0xD6, 0x00, 0x01];
        reply.extend_from_slice(&packet);
        let inner = realtime_resent(&reply).unwrap();
        assert_eq!(decrypt_realtime(&KEY, inner).unwrap().1, alac);
        assert!(realtime_resent(&[0x80, 0xD7, 0, 0, 1]).is_none());
        assert_eq!(resend_request(1, 0xfff0, 3), [0x80, 0xD5, 0, 1, 0xff, 0xf0, 0, 3]);
        // shairport-sync drops realtime datagrams of 36 bytes or less
        let empty = seal(&KEY, &h, &[], [0; 8]);
        assert_eq!(empty.len(), 36);
        assert!(decrypt_realtime(&KEY, &empty).is_none());
        assert_eq!(decrypt_buffered(&KEY, &empty).unwrap().1, Vec::<u8>::new());
    }

    #[test]
    fn sync_packet() {
        let mut p = vec![0x90, 0xD7, 0x00, 0x04];
        p.extend_from_slice(&1000u32.to_be_bytes());
        p.extend_from_slice(&5_000_000_123u64.to_be_bytes());
        p.extend_from_slice(&(1000u32 + 77175).to_be_bytes());
        p.extend_from_slice(&0x1122_3344_5566_7788u64.to_be_bytes());
        let s = parse_realtime_sync(&p).unwrap();
        assert!(s.sentinel);
        assert_eq!((s.frame_1, s.network_ns, s.frame_2, s.clock_id), (1000, 5_000_000_123, 78175, 0x1122_3344_5566_7788));
        let a = s.anchor();
        assert_eq!(a.rtp, 1000u32.wrapping_sub(11025));
        assert_eq!(a.network_ns, 5_000_000_123);
        assert!(parse_realtime_sync(&p[..27]).is_none());
    }

    #[test]
    fn plain_rtp() {
        let mut p = header(0x60, 5, 6, 7).to_vec();
        p.extend_from_slice(&[1, 2, 3]);
        let (h, pl) = parse_rtp(&p).unwrap();
        assert_eq!((h.seq, h.timestamp, h.ssrc), (5, 6, 7));
        assert_eq!(pl, &[1, 2, 3]);
        // CSRC + extension + padding
        let mut q = header(0x60, 5, 6, 7).to_vec();
        q[0] = 0x80 | 0x20 | 0x10 | 1;
        q.extend_from_slice(&[0xaa; 4]); // csrc
        q.extend_from_slice(&[0xbe, 0xde, 0, 1, 1, 2, 3, 4]); // extension, one word
        q.extend_from_slice(&[9, 9, 0, 2]); // payload 9 9, padding 2
        assert_eq!(parse_rtp(&q).unwrap().1, &[9, 9]);
        q[0] = 0x40;
        assert!(parse_rtp(&q).is_none());
        for n in 0..q.len() {
            let mut r = q[..n].to_vec();
            if !r.is_empty() {
                r[0] = 0x80 | 0x20 | 0x10 | 0x0f;
            }
            let _ = parse_rtp(&r);
        }
        assert_eq!(buffered_seq(&[0x80, 0xff, 0x12, 0x34]), Some(0x7f_1234));
    }
}
