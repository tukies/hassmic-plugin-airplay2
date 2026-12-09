//! The encrypted RTSP / event framing after pairing (pair_ap `encrypt` / `decrypt`, pair_homekit.c):
//!
//! `u16 LE length n (also the AAD) | n bytes ChaCha20-Poly1305 ciphertext | 16-byte tag`, at most 1024
//! plaintext bytes per frame, nonce = 4 zero bytes ‖ u64 LE frame counter, one counter per direction
//! starting at 0.
//!
//! Keys are HKDF-SHA512(shared secret, salt, info). Which info is read and which written is taken from
//! shairport-sync's bundled pair_ap (`cipher_new`, channels 3 and 4 as rtsp.c `handle_pair_setup` creates
//! them) and agrees with upstream pair_ap's server side:
//!
//! | connection | salt | receiver decrypts with | receiver encrypts with |
//! |---|---|---|---|
//! | RTSP control | `Control-Salt` | `Control-Write-Encryption-Key` | `Control-Read-Encryption-Key` |
//! | event (port from SETUP) | `Events-Salt` | `Events-Read-Encryption-Key` | `Events-Write-Encryption-Key` |
//! | data stream (remote control) | `DataStream-Salt<seed>` | `DataStream-Output-Encryption-Key` | `DataStream-Input-Encryption-Key` |
//!
//! "Write"/"Read" in the control labels are from the sender's point of view; the events labels are the
//! other way round ("probably because it is a reverse connection", pair_ap). `<seed>` is the SETUP
//! `seed` printed as an unsigned 64-bit decimal.

use std::fmt;

use chacha20poly1305::aead::KeyInit;
use chacha20poly1305::{ChaCha20Poly1305, Key};

use crate::aead::{self, TAG_LEN};
use crate::hkdf::hkdf_sha512;

pub const CONTROL_SALT: &str = "Control-Salt";
pub const CONTROL_WRITE_INFO: &str = "Control-Write-Encryption-Key";
pub const CONTROL_READ_INFO: &str = "Control-Read-Encryption-Key";
pub const EVENTS_SALT: &str = "Events-Salt";
pub const EVENTS_WRITE_INFO: &str = "Events-Write-Encryption-Key";
pub const EVENTS_READ_INFO: &str = "Events-Read-Encryption-Key";
pub const DATASTREAM_SALT: &str = "DataStream-Salt";
pub const DATASTREAM_OUTPUT_INFO: &str = "DataStream-Output-Encryption-Key";
pub const DATASTREAM_INPUT_INFO: &str = "DataStream-Input-Encryption-Key";

/// Most plaintext bytes in one frame (pair_ap `ENCRYPTED_LEN_MAX`).
pub const MAX_FRAME_PLAIN: usize = 0x400;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelError {
    /// A frame failed authentication: wrong key, wrong counter, or tampering. Close the connection.
    Auth,
}

impl fmt::Display for ChannelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("encrypted channel: frame failed authentication")
    }
}

impl std::error::Error for ChannelError {}

/// One direction-pair of the encrypted framing.
pub struct SecureChannel {
    read: ChaCha20Poly1305,
    write: ChaCha20Poly1305,
    read_counter: u64,
    write_counter: u64,
}

impl SecureChannel {
    /// The receiver's side of the RTSP control connection.
    pub fn new(shared_secret: &[u8]) -> Self {
        Self::with_labels(shared_secret, CONTROL_SALT, CONTROL_WRITE_INFO, CONTROL_READ_INFO)
    }

    /// The receiver's side of the event connection.
    pub fn events(shared_secret: &[u8]) -> Self {
        Self::with_labels(shared_secret, EVENTS_SALT, EVENTS_READ_INFO, EVENTS_WRITE_INFO)
    }

    /// The receiver's side of a data-stream connection; `seed` is the SETUP `seed` (as u64).
    pub fn data_stream(shared_secret: &[u8], seed: u64) -> Self {
        let salt = format!("{DATASTREAM_SALT}{seed}");
        Self::with_labels(shared_secret, &salt, DATASTREAM_OUTPUT_INFO, DATASTREAM_INPUT_INFO)
    }

    /// The sender's (controller's) side of the RTSP control connection: the mirror of [`SecureChannel::new`].
    pub fn control_sender(shared_secret: &[u8]) -> Self {
        Self::with_labels(shared_secret, CONTROL_SALT, CONTROL_READ_INFO, CONTROL_WRITE_INFO)
    }

    /// The sender's side of the event connection: the mirror of [`SecureChannel::events`].
    pub fn events_sender(shared_secret: &[u8]) -> Self {
        Self::with_labels(shared_secret, EVENTS_SALT, EVENTS_WRITE_INFO, EVENTS_READ_INFO)
    }

    /// Keys from HKDF-SHA512(shared, salt, read_info) for decrypting and (shared, salt, write_info) for
    /// encrypting.
    pub fn with_labels(shared: &[u8], salt: &str, read_info: &str, write_info: &str) -> Self {
        let rk = hkdf_sha512(shared, salt.as_bytes(), read_info.as_bytes());
        let wk = hkdf_sha512(shared, salt.as_bytes(), write_info.as_bytes());
        Self::from_keys(&rk, &wk)
    }

    /// From raw 32-byte keys.
    pub fn from_keys(read_key: &[u8; 32], write_key: &[u8; 32]) -> Self {
        SecureChannel {
            read: ChaCha20Poly1305::new(Key::from_slice(read_key)),
            write: ChaCha20Poly1305::new(Key::from_slice(write_key)),
            read_counter: 0,
            write_counter: 0,
        }
    }

    /// Decrypts every complete frame at the front of `input`, removes them from it and returns their
    /// plaintext (empty if no frame is complete yet). A partial frame stays in `input`.
    /// On error the frames before the bad one are consumed and dropped; close the connection.
    pub fn decrypt(&mut self, input: &mut Vec<u8>) -> Result<Vec<u8>, ChannelError> {
        let mut plain = Vec::new();
        let mut pos = 0usize;
        let res = loop {
            let Some(rest) = input.get(pos..) else { break Ok(()) };
            let Some(&[lo, hi]) = rest.get(..2) else { break Ok(()) };
            let n = usize::from(u16::from_le_bytes([lo, hi]));
            let total = 2 + n + TAG_LEN;
            let Some(frame) = rest.get(..total) else { break Ok(()) };
            let (aad, sealed) = frame.split_at(2);
            let nonce = aead::counter_nonce(self.read_counter);
            match aead::open_with(&self.read, &nonce, aad, sealed) {
                Some(p) => plain.extend_from_slice(&p),
                None => break Err(ChannelError::Auth),
            }
            self.read_counter = self.read_counter.wrapping_add(1);
            pos += total;
        };
        input.drain(..pos.min(input.len()));
        res.map(|()| plain)
    }

    /// Encrypts `plain` into frames of at most 1024 plaintext bytes. Empty input gives empty output.
    pub fn encrypt(&mut self, plain: &[u8]) -> Vec<u8> {
        let frames = plain.len().div_ceil(MAX_FRAME_PLAIN);
        let mut out = Vec::with_capacity(plain.len() + frames * (2 + TAG_LEN));
        for chunk in plain.chunks(MAX_FRAME_PLAIN) {
            // chunk.len() <= 1024 fits in u16
            let len = u16::try_from(chunk.len()).unwrap_or(u16::MAX).to_le_bytes();
            let nonce = aead::counter_nonce(self.write_counter);
            out.extend_from_slice(&len);
            out.extend_from_slice(&aead::seal_with(&self.write, &nonce, &len, chunk));
            self.write_counter = self.write_counter.wrapping_add(1);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::hex;

    #[test]
    fn roundtrip_control_and_events() {
        let shared = [7u8; 64];
        let mut rx = SecureChannel::new(&shared);
        let mut tx = SecureChannel::control_sender(&shared);
        for msg in [&b"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n"[..], &[0x55; 3000][..], b"x"] {
            let mut wire = tx.encrypt(msg);
            assert_eq!(rx.decrypt(&mut wire).unwrap(), msg);
            assert!(wire.is_empty());
            let mut back = rx.encrypt(msg);
            assert_eq!(tx.decrypt(&mut back).unwrap(), msg);
        }
        let mut ev_rx = SecureChannel::events(&shared);
        let mut ev_tx = SecureChannel::events_sender(&shared);
        let mut wire = ev_rx.encrypt(b"POST /command RTSP/1.0\r\n\r\n");
        assert_eq!(ev_tx.decrypt(&mut wire).unwrap(), b"POST /command RTSP/1.0\r\n\r\n");
        // control keys do not open event frames
        let mut wire = ev_rx.encrypt(b"x");
        assert_eq!(SecureChannel::control_sender(&shared).decrypt(&mut wire), Err(ChannelError::Auth));
    }

    #[test]
    fn frame_layout_and_known_answer() {
        // Keys and counter layout pinned against an independent computation: key from HKDF-SHA512
        // (Python hmac) and the RFC 8439 AEAD with nonce 00000000 ‖ LE counter and the length as AAD.
        let shared: Vec<u8> = (0..32).collect();
        let mut tx = SecureChannel::control_sender(&shared);
        let wire = tx.encrypt(&[0xAA; 1500]);
        // two frames: 1024 and 476 bytes
        assert_eq!(wire.len(), 1500 + 2 * 18);
        assert_eq!(&wire[..2], &[0x00, 0x04]);
        assert_eq!(&wire[1042..1044], &476u16.to_le_bytes());
        // the first frame opens with the Control-Write key, nonce counter 0
        let key: [u8; 32] = hex("c3ca130c7033dbe5e7ff7f91d117ead869bac476994c7a48ca170c111136ed96").try_into().unwrap();
        let p = aead::open(&key, &aead::counter_nonce(0), &wire[..2], &wire[2..1042]).unwrap();
        assert_eq!(p, vec![0xAA; 1024]);
        let p = aead::open(&key, &aead::counter_nonce(1), &wire[1042..1044], &wire[1044..]).unwrap();
        assert_eq!(p, vec![0xAA; 476]);
    }

    #[test]
    fn partial_frames_wait() {
        let shared = [1u8; 32];
        let mut tx = SecureChannel::control_sender(&shared);
        let mut rx = SecureChannel::new(&shared);
        let wire = [tx.encrypt(b"hello"), tx.encrypt(b" world")].concat();
        let mut buf = Vec::new();
        let mut got = Vec::new();
        for b in wire {
            buf.push(b);
            got.extend(rx.decrypt(&mut buf).unwrap());
        }
        assert_eq!(got, b"hello world");
        assert!(buf.is_empty());
    }

    #[test]
    fn tamper_and_garbage() {
        let shared = [1u8; 32];
        let mut tx = SecureChannel::control_sender(&shared);
        let mut rx = SecureChannel::new(&shared);
        let mut wire = tx.encrypt(b"hello");
        wire[4] ^= 0x80;
        assert_eq!(rx.decrypt(&mut wire), Err(ChannelError::Auth));
        // a huge declared length just waits for more bytes
        let mut junk = vec![0xff, 0xff, 1, 2, 3];
        assert_eq!(SecureChannel::new(&shared).decrypt(&mut junk).unwrap(), Vec::<u8>::new());
        assert_eq!(junk.len(), 5);
        // replay (counter mismatch) fails
        let mut tx = SecureChannel::control_sender(&shared);
        let mut rx = SecureChannel::new(&shared);
        let f = tx.encrypt(b"a");
        assert!(rx.decrypt(&mut f.clone()).is_ok());
        assert_eq!(rx.decrypt(&mut f.clone()), Err(ChannelError::Auth));
        assert!(SecureChannel::new(&shared).encrypt(&[]).is_empty());
    }

    #[test]
    fn data_stream_salt() {
        let shared = [3u8; 32];
        let mut rx = SecureChannel::data_stream(&shared, 15014746994705656022);
        let mut tx = SecureChannel::with_labels(
            &shared,
            "DataStream-Salt15014746994705656022",
            DATASTREAM_INPUT_INFO,
            DATASTREAM_OUTPUT_INFO,
        );
        let mut w = tx.encrypt(b"abc");
        assert_eq!(rx.decrypt(&mut w).unwrap(), b"abc");
    }
}
