//! HKDF-SHA512 (RFC 5869 extract + expand), as pair_ap's `hkdf_extract_expand` (pair_homekit.c) uses it:
//! the salt and info are the ASCII labels, without a terminating NUL.

use hkdf::{Hkdf, InvalidLength};
use sha2::Sha512;

/// Derives a 32-byte key: HKDF-SHA512(ikm, salt, info).
pub fn hkdf_sha512(ikm: &[u8], salt: &[u8], info: &[u8]) -> [u8; 32] {
    let mut okm = [0u8; 32];
    // 32 bytes is far below the 255 * 64 byte limit, so expand cannot fail.
    let _ = hkdf_sha512_into(ikm, salt, info, &mut okm);
    okm
}

/// HKDF-SHA512 into a caller-sized buffer. Fails only if `out` is longer than 255 * 64 bytes.
pub fn hkdf_sha512_into(
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), InvalidLength> {
    Hkdf::<Sha512>::new(Some(salt), ikm).expand(info, out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::hex;

    // RFC 5869 only publishes SHA-256 and SHA-1 vectors. These are its test cases 1, 2 and 3 inputs run
    // through HKDF-SHA512; the expected values were computed independently with Python's hmac/hashlib.
    #[test]
    fn rfc5869_case1_inputs_sha512() {
        let ikm = [0x0bu8; 22];
        let salt: Vec<u8> = (0x00..=0x0c).collect();
        let info: Vec<u8> = (0xf0..=0xf9).collect();
        let mut okm = [0u8; 42];
        hkdf_sha512_into(&ikm, &salt, &info, &mut okm).unwrap();
        assert_eq!(
            okm.to_vec(),
            hex("832390086cda71fb47625bb5ceb168e4c8e26a1a16ed34d9fc7fe92c1481579338da362cb8d9f925d7cb")
        );
    }

    #[test]
    fn rfc5869_case2_inputs_sha512() {
        let ikm: Vec<u8> = (0x00..=0x4f).collect();
        let salt: Vec<u8> = (0x60..=0xaf).collect();
        let info: Vec<u8> = (0xb0..=0xff).collect();
        let mut okm = [0u8; 82];
        hkdf_sha512_into(&ikm, &salt, &info, &mut okm).unwrap();
        assert_eq!(
            okm.to_vec(),
            hex("ce6c97192805b346e6161e821ed165673b84f400a2b514b2fe23d84cd189ddf1b695b48cbd1c8388441137b3ce28f16aa64ba33ba466b24df6cfcb021ecff235f6a2056ce3af1de44d572097a8505d9e7a93")
        );
    }

    #[test]
    fn rfc5869_case3_inputs_sha512() {
        let mut okm = [0u8; 42];
        hkdf_sha512_into(&[0x0b; 22], &[], &[], &mut okm).unwrap();
        assert_eq!(
            okm.to_vec(),
            hex("f5fa02b18298a72a8c23898a8703472c6eb179dc204c03425c970e3b164bf90fff22d04836d0e2343bac")
        );
    }

    #[test]
    fn control_channel_labels() {
        let shared: Vec<u8> = (0..32).collect();
        assert_eq!(
            hkdf_sha512(&shared, b"Control-Salt", b"Control-Write-Encryption-Key").to_vec(),
            hex("c3ca130c7033dbe5e7ff7f91d117ead869bac476994c7a48ca170c111136ed96")
        );
        assert_eq!(
            hkdf_sha512(&shared, b"Control-Salt", b"Control-Read-Encryption-Key").to_vec(),
            hex("c09403ef8aa6c5045cbd8cf9bf3e665b2caed623af2be0e87c8f80f519914d3d")
        );
    }
}
