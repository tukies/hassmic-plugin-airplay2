//! ChaCha20-Poly1305 (RFC 8439) helpers. Output layout is `ciphertext ‖ 16-byte tag`, as pair_ap's
//! `encrypt_chacha` callers lay it out (pair_homekit.c).

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, Tag};

pub const TAG_LEN: usize = 16;

/// The 12-byte nonce pair_ap builds for pairing messages: 4 zero bytes, then the 8-byte label
/// (e.g. `b"PS-Msg05"`).
pub fn label_nonce(label: &[u8; 8]) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(label);
    n
}

/// The 12-byte nonce of the encrypted RTSP channel: 4 zero bytes, then the frame counter as u64
/// little-endian (pair_ap `encrypt`/`decrypt` memcpy the host-order counter; every supported host is LE).
pub fn counter_nonce(counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&counter.to_le_bytes());
    n
}

/// Encrypts `plain`, returning `ciphertext ‖ tag`.
pub fn seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plain: &[u8]) -> Vec<u8> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    seal_with(&cipher, nonce, aad, plain)
}

/// Decrypts `ciphertext ‖ tag`. `None` if it is shorter than a tag or does not authenticate.
pub fn open(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    open_with(&cipher, nonce, aad, sealed)
}

pub(crate) fn seal_with(cipher: &ChaCha20Poly1305, nonce: &[u8; 12], aad: &[u8], plain: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(plain.len().saturating_add(TAG_LEN));
    buf.extend_from_slice(plain);
    match cipher.encrypt_in_place_detached(Nonce::from_slice(nonce), aad, &mut buf) {
        Ok(tag) => buf.extend_from_slice(&tag),
        // Only fails for messages over 256 GiB.
        Err(_) => buf.clear(),
    }
    buf
}

pub(crate) fn open_with(cipher: &ChaCha20Poly1305, nonce: &[u8; 12], aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    let split = sealed.len().checked_sub(TAG_LEN)?;
    let (ct, tag) = sealed.split_at(split);
    let mut buf = ct.to_vec();
    cipher
        .decrypt_in_place_detached(Nonce::from_slice(nonce), aad, &mut buf, Tag::from_slice(tag))
        .ok()?;
    Some(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::hex;

    // RFC 8439 section 2.8.2
    #[test]
    fn rfc8439_aead_vector() {
        let plain = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let aad = hex("50515253c0c1c2c3c4c5c6c7");
        let key: [u8; 32] = hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
            .try_into()
            .unwrap();
        let nonce: [u8; 12] = hex("070000004041424344454647").try_into().unwrap();
        let expect_ct = hex(concat!(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6",
            "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36",
            "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc",
            "3ff4def08e4b7a9de576d26586cec64b6116"
        ));
        let expect_tag = hex("1ae10b594f09e26a7e902ecbd0600691");
        let sealed = seal(&key, &nonce, &aad, plain);
        assert_eq!(&sealed[..plain.len()], &expect_ct[..]);
        assert_eq!(&sealed[plain.len()..], &expect_tag[..]);
        assert_eq!(open(&key, &nonce, &aad, &sealed).unwrap(), plain.to_vec());

        let mut bad = sealed.clone();
        bad[3] ^= 1;
        assert!(open(&key, &nonce, &aad, &bad).is_none());
        assert!(open(&key, &nonce, b"other", &sealed).is_none());
        assert!(open(&key, &nonce, &aad, &sealed[..10]).is_none());
    }

    #[test]
    fn nonces() {
        assert_eq!(label_nonce(b"PS-Msg05"), *b"\0\0\0\0PS-Msg05");
        assert_eq!(counter_nonce(0x0102), [0, 0, 0, 0, 2, 1, 0, 0, 0, 0, 0, 0]);
    }
}
