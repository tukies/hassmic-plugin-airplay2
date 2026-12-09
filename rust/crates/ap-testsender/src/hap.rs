//! The HAP-encrypted RTSP channel, client side (pair_homekit.c `cipher_new`, `encrypt`, `decrypt`).
//!
//! Frame: `u16 LE plain length` | ChaCha20-Poly1305(ciphertext) | 16-byte tag. The two length bytes
//! are the AAD; at most 0x400 plain bytes per frame (ENCRYPTED_LEN_MAX); nonce = 4 zero bytes then
//! a per-direction u64 LE frame counter starting at 0.
//!
//! Keys = HKDF-SHA512(ikm = shared secret, salt, info), 32 bytes:
//! - control (RTSP): salt "Control-Salt"; the client encrypts with "Control-Write-Encryption-Key"
//!   and decrypts with "Control-Read-Encryption-Key".
//! - events (the eventPort connection the sender opens): salt "Events-Salt"; reversed: the client
//!   encrypts with "Events-Read-Encryption-Key" and decrypts with "Events-Write-Encryption-Key"
//!   (pair_homekit.c cipher_new: "events is opposite, probably because it is a reverse connection").

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};

pub const MAX_FRAME_PLAIN: usize = 0x400;
pub const TAG_LEN: usize = 16;

pub fn hkdf_sha512(ikm: &[u8], salt: &[u8], info: &[u8]) -> [u8; 32] {
    let hk = hkdf::Hkdf::<sha2::Sha512>::new(Some(salt), ikm);
    let mut okm = [0u8; 32];
    // 32 bytes is far below HKDF-SHA512's 255*64 limit, so expand cannot fail.
    let _ = hk.expand(info, &mut okm);
    okm
}

/// Which HAP connection a channel is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelKind {
    Control,
    Events,
}

/// (encrypt key, decrypt key) for the *client* (sender) side.
pub fn client_keys(shared: &[u8], kind: ChannelKind) -> ([u8; 32], [u8; 32]) {
    match kind {
        ChannelKind::Control => (
            hkdf_sha512(shared, b"Control-Salt", b"Control-Write-Encryption-Key"),
            hkdf_sha512(shared, b"Control-Salt", b"Control-Read-Encryption-Key"),
        ),
        ChannelKind::Events => (
            hkdf_sha512(shared, b"Events-Salt", b"Events-Read-Encryption-Key"),
            hkdf_sha512(shared, b"Events-Salt", b"Events-Write-Encryption-Key"),
        ),
    }
}

/// (encrypt key, decrypt key) for the *server* (receiver) side: the client's pair swapped.
pub fn server_keys(shared: &[u8], kind: ChannelKind) -> ([u8; 32], [u8; 32]) {
    let (e, d) = client_keys(shared, kind);
    (d, e)
}

pub struct HapChannel {
    enc: ChaCha20Poly1305,
    dec: ChaCha20Poly1305,
    enc_counter: u64,
    dec_counter: u64,
}

fn nonce(counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&counter.to_le_bytes());
    n
}

impl HapChannel {
    pub fn new(enc_key: [u8; 32], dec_key: [u8; 32]) -> Self {
        HapChannel {
            enc: ChaCha20Poly1305::new(Key::from_slice(&enc_key)),
            dec: ChaCha20Poly1305::new(Key::from_slice(&dec_key)),
            enc_counter: 0,
            dec_counter: 0,
        }
    }

    pub fn client(shared: &[u8], kind: ChannelKind) -> Self {
        let (e, d) = client_keys(shared, kind);
        Self::new(e, d)
    }

    pub fn server(shared: &[u8], kind: ChannelKind) -> Self {
        let (e, d) = server_keys(shared, kind);
        Self::new(e, d)
    }

    /// Encrypt `plain` into one or more frames.
    pub fn encrypt(&mut self, plain: &[u8]) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(plain.len() + (plain.len() / MAX_FRAME_PLAIN + 1) * (2 + TAG_LEN));
        for chunk in plain.chunks(MAX_FRAME_PLAIN) {
            let len = (chunk.len() as u16).to_le_bytes(); // chunk.len() <= 0x400
            let n = nonce(self.enc_counter);
            let ct = self
                .enc
                .encrypt(Nonce::from_slice(&n), Payload { msg: chunk, aad: &len })
                .map_err(|_| "HAP encrypt failed".to_string())?;
            out.extend_from_slice(&len);
            out.extend_from_slice(&ct);
            self.enc_counter = self.enc_counter.wrapping_add(1);
        }
        Ok(out)
    }

    /// Decrypt every whole frame at the front of `input`, removing them; a partial frame stays.
    pub fn decrypt(&mut self, input: &mut Vec<u8>) -> Result<Vec<u8>, String> {
        let mut plain = Vec::new();
        let mut used = 0usize;
        loop {
            let rest = input.get(used..).unwrap_or(&[]);
            let len = match rest {
                [a, b, ..] => u16::from_le_bytes([*a, *b]) as usize,
                _ => break,
            };
            if len > MAX_FRAME_PLAIN {
                return Err(format!("HAP frame length {len} > {MAX_FRAME_PLAIN}"));
            }
            let total = 2 + len + TAG_LEN;
            let Some(frame) = rest.get(..total) else { break };
            let n = nonce(self.dec_counter);
            let pt = self
                .dec
                .decrypt(Nonce::from_slice(&n), Payload { msg: frame.get(2..).unwrap_or(&[]), aad: frame.get(..2).unwrap_or(&[]) })
                .map_err(|_| format!("HAP decrypt failed (frame {})", self.dec_counter))?;
            plain.extend_from_slice(&pt);
            self.dec_counter = self.dec_counter.wrapping_add(1);
            used += total;
        }
        input.drain(..used);
        Ok(plain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 5869 has no SHA-512 vector; check our wrapper against the HMAC definition instead:
    /// HKDF-Expand for one block is HMAC(PRK, info | 0x01) and PRK = HMAC(salt, IKM).
    #[test]
    fn hkdf_matches_hmac_definition() {
        use sha2::{Digest, Sha512};
        fn hmac(key: &[u8], msg: &[u8]) -> Vec<u8> {
            let mut k = [0u8; 128];
            if key.len() > 128 {
                k[..64].copy_from_slice(&Sha512::digest(key));
            } else {
                k[..key.len()].copy_from_slice(key);
            }
            let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
            let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
            let inner = Sha512::new().chain_update(&ipad).chain_update(msg).finalize();
            Sha512::new().chain_update(&opad).chain_update(inner).finalize().to_vec()
        }
        let ikm = [0x0bu8; 64];
        let prk = hmac(b"Control-Salt", &ikm);
        let mut msg = b"Control-Write-Encryption-Key".to_vec();
        msg.push(1);
        let t1 = hmac(&prk, &msg);
        assert_eq!(&hkdf_sha512(&ikm, b"Control-Salt", b"Control-Write-Encryption-Key")[..], &t1[..32]);
    }

    #[test]
    fn client_server_round_trip_multi_frame() {
        let shared = [0x42u8; 64];
        for kind in [ChannelKind::Control, ChannelKind::Events] {
            let mut c = HapChannel::client(&shared, kind);
            let mut s = HapChannel::server(&shared, kind);
            let msg: Vec<u8> = (0..2500u32).map(|i| (i * 7) as u8).collect();
            let mut wire = c.encrypt(&msg).unwrap();
            assert_eq!(wire.len(), msg.len() + 3 * (2 + TAG_LEN));
            assert_eq!(&wire[..2], &[0x00, 0x04]); // 0x400 LE
            // deliver in two pieces: a partial frame stays buffered
            let mut tail = wire.split_off(1500);
            let mut part1 = s.decrypt(&mut wire).unwrap();
            assert_eq!(part1.len(), 1024);
            wire.append(&mut tail);
            part1.extend(s.decrypt(&mut wire).unwrap());
            assert!(wire.is_empty());
            assert_eq!(part1, msg);
            // and back
            let mut back = s.encrypt(b"RTSP/1.0 200 OK\r\n\r\n").unwrap();
            assert_eq!(c.decrypt(&mut back).unwrap(), b"RTSP/1.0 200 OK\r\n\r\n");
        }
    }

    #[test]
    fn tamper_and_wrong_direction_fail() {
        let shared = [1u8; 64];
        let mut c = HapChannel::client(&shared, ChannelKind::Control);
        let mut wire = c.encrypt(b"hello").unwrap();
        // a second client cannot read the first one's frames (wrong direction key)
        let mut c2 = HapChannel::client(&shared, ChannelKind::Control);
        assert!(c2.decrypt(&mut wire.clone()).is_err());
        wire[3] ^= 1;
        let mut s = HapChannel::server(&shared, ChannelKind::Control);
        assert!(s.decrypt(&mut wire).is_err());
        let mut huge = vec![0xff, 0xff, 0, 0];
        assert!(s.decrypt(&mut huge).is_err());
    }
}
