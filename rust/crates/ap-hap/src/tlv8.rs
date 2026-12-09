//! TLV8 as HAP uses it: `type u8 | length u8 | value`, values longer than 255 bytes are split into
//! consecutive items of the same type, all but the last exactly 255 bytes long.
//!
//! Joining follows pair_ap's `pair_tlv_parse` (pair-tlv.c): a fragment of 255 bytes followed by an item
//! of the same type continues the value. Two short consecutive items of the same type stay separate.

use std::fmt;

/// Item types (pair_ap pair-tlv.h `TLVType`).
pub mod types {
    pub const METHOD: u8 = 0;
    pub const IDENTIFIER: u8 = 1;
    pub const SALT: u8 = 2;
    pub const PUBLIC_KEY: u8 = 3;
    pub const PROOF: u8 = 4;
    pub const ENCRYPTED_DATA: u8 = 5;
    pub const STATE: u8 = 6;
    pub const ERROR: u8 = 7;
    pub const RETRY_DELAY: u8 = 8;
    pub const CERTIFICATE: u8 = 9;
    pub const SIGNATURE: u8 = 10;
    pub const PERMISSIONS: u8 = 11;
    pub const FRAGMENT_DATA: u8 = 13;
    pub const FRAGMENT_LAST: u8 = 14;
    pub const FLAGS: u8 = 19;
    pub const SEPARATOR: u8 = 0xff;
}

/// Error codes carried in a [`types::ERROR`] item (pair_ap pair-tlv.h `TLVError`).
pub mod errors {
    pub const UNKNOWN: u8 = 1;
    pub const AUTHENTICATION: u8 = 2;
    pub const BACKOFF: u8 = 3;
    pub const MAX_PEERS: u8 = 4;
    pub const MAX_TRIES: u8 = 5;
    pub const UNAVAILABLE: u8 = 6;
    pub const BUSY: u8 = 7;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tlv8Error {
    /// The input ends inside an item header or value.
    Truncated,
}

impl fmt::Display for Tlv8Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Tlv8Error::Truncated => f.write_str("TLV8 input is truncated"),
        }
    }
}

impl std::error::Error for Tlv8Error {}

/// Decodes a TLV8 buffer, joining fragmented items. Allocation is bounded by `b.len()`.
pub fn decode(b: &[u8]) -> Result<Vec<(u8, Vec<u8>)>, Tlv8Error> {
    let mut out: Vec<(u8, Vec<u8>)> = Vec::new();
    let mut rest = b;
    // Whether the previous item was a 255-byte fragment that the next item of the same type continues.
    let mut continues = false;
    while !rest.is_empty() {
        let (&t, after_t) = rest.split_first().ok_or(Tlv8Error::Truncated)?;
        let (&len, after_len) = after_t.split_first().ok_or(Tlv8Error::Truncated)?;
        let len = usize::from(len);
        if after_len.len() < len {
            return Err(Tlv8Error::Truncated);
        }
        let (value, next) = after_len.split_at(len);
        match out.last_mut() {
            Some((last_t, last_v)) if continues && *last_t == t => last_v.extend_from_slice(value),
            _ => out.push((t, value.to_vec())),
        }
        continues = len == 255;
        rest = next;
    }
    Ok(out)
}

/// Encodes items, splitting values longer than 255 bytes into fragments. An empty value is encoded
/// as a zero-length item.
pub fn encode(items: &[(u8, &[u8])]) -> Vec<u8> {
    let size: usize = items
        .iter()
        .map(|(_, v)| v.len().saturating_add(2usize.saturating_mul(v.len() / 255 + 1)))
        .fold(0usize, usize::saturating_add);
    let mut out = Vec::with_capacity(size);
    for &(t, v) in items {
        if v.is_empty() {
            out.push(t);
            out.push(0);
            continue;
        }
        for chunk in v.chunks(255) {
            out.push(t);
            // chunks(255) guarantees chunk.len() <= 255
            out.push(u8::try_from(chunk.len()).unwrap_or(u8::MAX));
            out.extend_from_slice(chunk);
        }
    }
    out
}

/// The value of the first item of type `t`.
pub fn get(items: &[(u8, Vec<u8>)], t: u8) -> Option<&[u8]> {
    items.iter().find(|(it, _)| *it == t).map(|(_, v)| v.as_slice())
}

/// Reads a HAP integer item (little-endian, 1 to 8 bytes).
pub fn get_uint(items: &[(u8, Vec<u8>)], t: u8) -> Option<u64> {
    let v = get(items, t)?;
    if v.is_empty() || v.len() > 8 {
        return None;
    }
    Some(v.iter().rev().fold(0u64, |acc, &b| (acc << 8) | u64::from(b)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_simple() {
        let enc = encode(&[(types::STATE, &[1]), (types::METHOD, &[0]), (types::FLAGS, &[0x10])]);
        assert_eq!(enc, vec![6, 1, 1, 0, 1, 0, 19, 1, 0x10]);
        let dec = decode(&enc).unwrap();
        assert_eq!(get(&dec, types::STATE), Some(&[1u8][..]));
        assert_eq!(get_uint(&dec, types::FLAGS), Some(0x10));
        assert_eq!(get(&dec, types::PROOF), None);
    }

    #[test]
    fn fragments_long_values() {
        let long: Vec<u8> = (0..600u32).map(|i| i as u8).collect();
        let enc = encode(&[(types::PUBLIC_KEY, &long), (types::STATE, &[2])]);
        // 255 + 255 + 90 bytes, each with a 2 byte header, then the state item
        assert_eq!(enc.len(), 600 + 3 * 2 + 3);
        assert_eq!(&enc[0..2], &[3, 255]);
        assert_eq!(&enc[257..259], &[3, 255]);
        assert_eq!(&enc[514..516], &[3, 90]);
        let dec = decode(&enc).unwrap();
        assert_eq!(dec.len(), 2);
        assert_eq!(get(&dec, types::PUBLIC_KEY), Some(&long[..]));
    }

    #[test]
    fn exact_255_value_then_other_type() {
        let v = [7u8; 255];
        let enc = encode(&[(types::SALT, &v), (types::PROOF, &[1, 2])]);
        let dec = decode(&enc).unwrap();
        assert_eq!(dec, vec![(types::SALT, v.to_vec()), (types::PROOF, vec![1, 2])]);
    }

    #[test]
    fn short_items_of_same_type_stay_separate() {
        let enc = [1, 1, b'a', 1, 1, b'b'];
        let dec = decode(&enc).unwrap();
        assert_eq!(dec.len(), 2);
    }

    #[test]
    fn empty_value() {
        let enc = encode(&[(types::SEPARATOR, &[])]);
        assert_eq!(enc, vec![0xff, 0]);
        assert_eq!(decode(&enc).unwrap(), vec![(0xff, vec![])]);
        assert_eq!(decode(&[]).unwrap(), vec![]);
    }

    #[test]
    fn truncated_inputs_are_errors() {
        assert_eq!(decode(&[6]), Err(Tlv8Error::Truncated));
        assert_eq!(decode(&[6, 2, 1]), Err(Tlv8Error::Truncated));
        let mut frag = vec![3, 255];
        frag.extend_from_slice(&[0; 255]);
        frag.extend_from_slice(&[3, 10, 1]);
        assert_eq!(decode(&frag), Err(Tlv8Error::Truncated));
    }

    #[test]
    fn garbage_never_panics() {
        let mut x: u32 = 12345;
        for len in 0..300usize {
            let buf: Vec<u8> = (0..len)
                .map(|_| {
                    x = x.wrapping_mul(1103515245).wrapping_add(12345);
                    (x >> 16) as u8
                })
                .collect();
            let _ = decode(&buf);
        }
    }
}
