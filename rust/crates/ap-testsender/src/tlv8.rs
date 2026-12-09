//! TLV8 as HAP pairing uses it (type, length <= 255, value; longer values are split into
//! consecutive items of the same type). Types from pair_ap `pair-tlv.h` (TLVType_*).

pub const T_METHOD: u8 = 0x00;
pub const T_IDENTIFIER: u8 = 0x01;
pub const T_SALT: u8 = 0x02;
pub const T_PUBLIC_KEY: u8 = 0x03;
pub const T_PROOF: u8 = 0x04;
pub const T_ENCRYPTED_DATA: u8 = 0x05;
pub const T_STATE: u8 = 0x06;
pub const T_ERROR: u8 = 0x07;
pub const T_FLAGS: u8 = 0x13;

/// Encode items, fragmenting values longer than 255 bytes. An empty value is one item of length 0.
pub fn encode(items: &[(u8, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for &(t, v) in items {
        if v.is_empty() {
            out.push(t);
            out.push(0);
            continue;
        }
        for chunk in v.chunks(255) {
            out.push(t);
            out.push(chunk.len() as u8); // chunks(255) => len <= 255
            out.extend_from_slice(chunk);
        }
    }
    out
}

/// Decode, joining a run of same-type items whose earlier members are 255 bytes long.
pub fn decode(b: &[u8]) -> Result<Vec<(u8, Vec<u8>)>, String> {
    let mut items: Vec<(u8, Vec<u8>)> = Vec::new();
    let mut rest = b;
    let mut prev_full = false; // the previous item had length 255 (so the next same type continues it)
    while !rest.is_empty() {
        let (t, len) = match rest {
            [t, len, ..] => (*t, *len as usize),
            _ => return Err("TLV8: truncated header".into()),
        };
        let value = rest.get(2..2 + len).ok_or("TLV8: truncated value")?;
        rest = rest.get(2 + len..).unwrap_or(&[]);
        match items.last_mut() {
            Some((lt, lv)) if prev_full && *lt == t => lv.extend_from_slice(value),
            _ => items.push((t, value.to_vec())),
        }
        prev_full = len == 255;
    }
    Ok(items)
}

pub fn get(items: &[(u8, Vec<u8>)], t: u8) -> Option<&[u8]> {
    items.iter().find(|(it, _)| *it == t).map(|(_, v)| v.as_slice())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_fragmentation() {
        let big: Vec<u8> = (0..600u32).map(|i| i as u8).collect();
        let enc = encode(&[(T_STATE, &[3]), (T_PUBLIC_KEY, &big), (T_PROOF, &[]), (T_FLAGS, &[0x10])]);
        // 3 + (2+255) + (2+255) + (2+90) + 2 + 3
        assert_eq!(enc.len(), 3 + 257 + 257 + 92 + 2 + 3);
        assert_eq!(&enc[..3], &[6, 1, 3]);
        assert_eq!(enc[3], T_PUBLIC_KEY);
        assert_eq!(enc[4], 255);
        let dec = decode(&enc).unwrap();
        assert_eq!(dec.len(), 4);
        assert_eq!(get(&dec, T_PUBLIC_KEY).unwrap(), &big[..]);
        assert_eq!(get(&dec, T_PROOF).unwrap(), &[] as &[u8]);
        assert_eq!(get(&dec, T_FLAGS).unwrap(), &[0x10]);
    }

    #[test]
    fn exactly_255_then_new_item_of_other_type() {
        let v = [7u8; 255];
        let enc = encode(&[(T_SALT, &v), (T_STATE, &[2])]);
        let dec = decode(&enc).unwrap();
        assert_eq!(dec.len(), 2);
        assert_eq!(get(&dec, T_SALT).unwrap().len(), 255);
    }

    #[test]
    fn truncated_input_is_an_error() {
        assert!(decode(&[6]).is_err());
        assert!(decode(&[6, 2, 1]).is_err());
        assert!(decode(&[]).unwrap().is_empty());
    }
}
