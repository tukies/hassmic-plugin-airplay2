//! HAP pairing and session crypto for an AirPlay 2 receiver (see docs/DESIGN.md, module B).
//!
//! - [`tlv8`]: TLV8 encode/decode with fragmentation.
//! - [`srp`]: SRP-6a with pair_ap / csrp's encodings (3072-bit group, SHA-512 for AirPlay).
//! - [`pairing`]: the `/pair-setup` (transient and PIN) and `/pair-verify` servers, [`Identity`].
//! - [`channel`]: [`SecureChannel`], the encrypted RTSP / event framing.
//! - [`hkdf`], [`aead`]: HKDF-SHA512 and ChaCha20-Poly1305 helpers.
//! - [`client`]: the controller side, for tests and a fake sender.
//!
//! Nothing here does I/O; everything reachable from network input is panic-free.

pub mod aead;
pub mod channel;
pub mod client;
pub mod hkdf;
pub mod pairing;
pub mod srp;
pub mod tlv8;

pub use channel::{ChannelError, SecureChannel};
pub use hkdf::hkdf_sha512;
pub use pairing::{Controller, Identity, PairError, PairOutcome, PairSetup, PairVerify};
pub use tlv8::Tlv8Error;

#[cfg(test)]
pub(crate) mod test_util {
    /// Hex to bytes; ignores whitespace. Test-only.
    pub fn hex(s: &str) -> Vec<u8> {
        let digits: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        digits
            .chunks(2)
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect()
    }
}
