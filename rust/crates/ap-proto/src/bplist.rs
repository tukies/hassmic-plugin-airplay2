//! A reader of binary plists ("bplist00") that looks things up where they lie in the body, without building a
//! `plist::Value`: a dictionary's key is found by walking its key references, a string is decoded only when asked
//! for (and only as far as asked), and a data object is never copied (its length is all one can ask of it).
//!
//! It exists for `POST /command` bodies (AirPlay 2 now-playing metadata, feature bit 50): their
//! `kMRMediaRemoteNowPlayingInfoArtworkData` holds the cover art, hundreds of kilobytes that a `plist::Value` would
//! copy for nothing (shairport-sync parses the whole plist, metadata_hub_handle_command_plist.c, and keeps the
//! picture; we only want the text). Layout as in Apple's CFBinaryPList.c: an 8-byte header, objects, an offset
//! table, and a 32-byte trailer (offset size, reference size, object count, top object, table offset).
//!
//! Everything is total: any input, however damaged, gives `None` or a bounded result, never a panic, and every walk
//! is bounded ([`MAX_COUNT`] entries a container, no recursion).
#![forbid(unsafe_code)]

/// The most entries of one dictionary or array looked at.
pub const MAX_COUNT: u64 = 4096;

/// Object kinds (the marker's high nibble).
const KIND_INT: u8 = 0x1;
const KIND_REAL: u8 = 0x2;
const KIND_DATA: u8 = 0x4;
const KIND_ASCII: u8 = 0x5;
const KIND_UTF16: u8 = 0x6;
const KIND_ARRAY: u8 = 0xA;
const KIND_DICT: u8 = 0xD;

/// An object of the plist (its index in the offset table).
pub type Obj = u64;

/// A binary plist, read in place.
#[derive(Debug, Clone, Copy)]
pub struct Bplist<'a> {
    b: &'a [u8],
    off_size: usize,
    ref_size: usize,
    num: u64,
    top: u64,
    table: usize,
}

fn be_uint(b: &[u8], at: usize, len: usize) -> Option<u64> {
    if len == 0 || len > 8 {
        return None;
    }
    let bytes = b.get(at..at.checked_add(len)?)?;
    Some(bytes.iter().fold(0u64, |acc, &x| (acc << 8) | u64::from(x)))
}

/// What an object's marker says: its kind, its count (bytes, units or entries) and where its content starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Head {
    kind: u8,
    nibble: u8,
    count: u64,
    at: usize,
}

impl<'a> Bplist<'a> {
    /// The plist in B, if B is one (its header, trailer and offset table in bounds).
    pub fn new(b: &'a [u8]) -> Option<Self> {
        if !b.starts_with(b"bplist00") {
            return None;
        }
        let trailer = b.len().checked_sub(32)?;
        let off_size = usize::from(*b.get(trailer.checked_add(6)?)?);
        let ref_size = usize::from(*b.get(trailer.checked_add(7)?)?);
        if !(1..=8).contains(&off_size) || !(1..=8).contains(&ref_size) {
            return None;
        }
        let num = be_uint(b, trailer.checked_add(8)?, 8)?;
        let top = be_uint(b, trailer.checked_add(16)?, 8)?;
        let table = usize::try_from(be_uint(b, trailer.checked_add(24)?, 8)?).ok()?;
        // the whole table lies before the trailer
        let table_len = usize::try_from(num).ok()?.checked_mul(off_size)?;
        if top >= num || table < 8 || table.checked_add(table_len)? > trailer {
            return None;
        }
        Some(Bplist { b, off_size, ref_size, num, top, table })
    }

    /// The top object.
    pub fn top(&self) -> Obj {
        self.top
    }

    fn offset(&self, obj: Obj) -> Option<usize> {
        if obj >= self.num {
            return None;
        }
        let at = self.table.checked_add(usize::try_from(obj).ok()?.checked_mul(self.off_size)?)?;
        let off = usize::try_from(be_uint(self.b, at, self.off_size)?).ok()?;
        // objects lie between the header and the offset table
        (off >= 8 && off < self.table).then_some(off)
    }

    fn head(&self, obj: Obj) -> Option<Head> {
        let at = self.offset(obj)?;
        let marker = *self.b.get(at)?;
        let kind = marker >> 4;
        let nibble = marker & 0x0F;
        let after = at.checked_add(1)?;
        // ints and reals carry their size in the nibble; the others a count, 0xF: an int object follows with it
        if kind == KIND_INT || kind == KIND_REAL || nibble != 0x0F || kind == 0 {
            return Some(Head { kind, nibble, count: u64::from(nibble), at: after });
        }
        let int_marker = *self.b.get(after)?;
        if int_marker >> 4 != KIND_INT {
            return None;
        }
        let len = 1usize << (int_marker & 0x03);
        let count = be_uint(self.b, after.checked_add(1)?, len)?;
        Some(Head { kind, nibble, count, at: after.checked_add(1)?.checked_add(len)? })
    }

    fn reference(&self, at: usize, i: u64) -> Option<Obj> {
        let pos = at.checked_add(usize::try_from(i).ok()?.checked_mul(self.ref_size)?)?;
        be_uint(self.b, pos, self.ref_size)
    }

    /// Whether string object OBJ is KEY (ASCII or UTF-16, compared without decoding into a new string).
    fn string_is(&self, obj: Obj, key: &str) -> bool {
        let Some(h) = self.head(obj) else { return false };
        match h.kind {
            KIND_ASCII => {
                let Ok(n) = usize::try_from(h.count) else { return false };
                h.at.checked_add(n).and_then(|end| self.b.get(h.at..end)) == Some(key.as_bytes())
            }
            KIND_UTF16 => {
                let mut units = key.encode_utf16();
                for i in 0..h.count {
                    let Some(pos) = usize::try_from(i).ok().and_then(|i| i.checked_mul(2)).and_then(|o| o.checked_add(h.at)) else {
                        return false;
                    };
                    let (Some(u), Some(k)) = (be_uint(self.b, pos, 2), units.next()) else { return false };
                    if u != u64::from(k) {
                        return false;
                    }
                }
                units.next().is_none()
            }
            _ => false,
        }
    }

    /// The value of KEY in dictionary OBJ.
    pub fn dict_get(&self, obj: Obj, key: &str) -> Option<Obj> {
        let h = self.head(obj)?;
        if h.kind != KIND_DICT {
            return None;
        }
        let n = h.count.min(MAX_COUNT);
        for i in 0..n {
            let k = self.reference(h.at, i)?;
            if self.string_is(k, key) {
                return self.reference(h.at, h.count.checked_add(i)?);
            }
        }
        None
    }

    /// The keys of dictionary OBJ that are strings, the first MAX of them, each cut to MAX_BYTES (for a trace line).
    pub fn dict_keys(&self, obj: Obj, max: usize, max_bytes: usize) -> Vec<String> {
        let mut out = Vec::new();
        let Some(h) = self.head(obj).filter(|h| h.kind == KIND_DICT) else { return out };
        for i in 0..h.count.min(MAX_COUNT) {
            if out.len() >= max {
                break;
            }
            let Some(k) = self.reference(h.at, i) else { break };
            if let Some(s) = self.string(k, max_bytes) {
                out.push(s);
            }
        }
        out
    }

    /// How many entries dictionary or array OBJ has.
    pub fn len(&self, obj: Obj) -> Option<u64> {
        self.head(obj).filter(|h| h.kind == KIND_DICT || h.kind == KIND_ARRAY).map(|h| h.count)
    }

    /// String object OBJ (ASCII, or UTF-16 with unpaired surrogates replaced), cut to MAX_BYTES of UTF-8 at a
    /// character boundary; no more of it is read than that.
    pub fn string(&self, obj: Obj, max_bytes: usize) -> Option<String> {
        let h = self.head(obj)?;
        let mut out = String::new();
        match h.kind {
            KIND_ASCII => {
                let n = usize::try_from(h.count).ok()?;
                let bytes = self.b.get(h.at..h.at.checked_add(n)?)?;
                // (every byte read gives at least one byte of UTF-8: MAX_BYTES of them are enough)
                for ch in String::from_utf8_lossy(bytes.get(..n.min(max_bytes)).unwrap_or(&[])).chars() {
                    if out.len() + ch.len_utf8() > max_bytes {
                        break;
                    }
                    out.push(ch);
                }
            }
            KIND_UTF16 => {
                let n = usize::try_from(h.count).ok()?;
                let end = h.at.checked_add(n.checked_mul(2)?)?;
                let bytes = self.b.get(h.at..end)?;
                let units = bytes.as_chunks::<2>().0.iter().map(|&p| u16::from_be_bytes(p));
                for ch in char::decode_utf16(units).map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER)) {
                    if out.len() + ch.len_utf8() > max_bytes {
                        break;
                    }
                    out.push(ch);
                }
            }
            _ => return None,
        }
        Some(out)
    }

    /// Integer object OBJ, its bits as an unsigned 64-bit value (an 8-byte integer is signed in a binary plist; a
    /// 16-byte one is taken when it fits in 64 bits).
    pub fn uint(&self, obj: Obj) -> Option<u64> {
        let h = self.head(obj)?;
        if h.kind != KIND_INT {
            return None;
        }
        match h.nibble {
            0..=3 => be_uint(self.b, h.at, 1usize << h.nibble),
            4 => {
                let hi = be_uint(self.b, h.at, 8)?;
                let lo = be_uint(self.b, h.at.checked_add(8)?, 8)?;
                (hi == 0).then_some(lo)
            }
            _ => None,
        }
    }

    /// Real object OBJ (4 or 8 bytes).
    pub fn real(&self, obj: Obj) -> Option<f64> {
        let h = self.head(obj)?;
        if h.kind != KIND_REAL {
            return None;
        }
        match h.nibble {
            2 => be_uint(self.b, h.at, 4).and_then(|v| u32::try_from(v).ok()).map(|v| f64::from(f32::from_bits(v))),
            3 => be_uint(self.b, h.at, 8).map(f64::from_bits),
            _ => None,
        }
    }

    /// The length of data object OBJ (its bytes are not looked at).
    pub fn data_len(&self, obj: Obj) -> Option<u64> {
        self.head(obj).filter(|h| h.kind == KIND_DATA).map(|h| h.count)
    }

    /// Whether OBJ is a dictionary.
    pub fn is_dict(&self, obj: Obj) -> bool {
        self.head(obj).is_some_and(|h| h.kind == KIND_DICT)
    }

    /// Whether OBJ is an array.
    pub fn is_array(&self, obj: Obj) -> bool {
        self.head(obj).is_some_and(|h| h.kind == KIND_ARRAY)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plist::{Dictionary, Value};

    fn bplist(v: &Value) -> Vec<u8> {
        let mut out = Vec::new();
        v.to_writer_binary(&mut out).unwrap();
        out
    }

    fn npi() -> Value {
        let mut inner = Dictionary::new();
        inner.insert("kMRMediaRemoteNowPlayingInfoTitle".into(), Value::String("Hyperballad".into()));
        inner.insert("kMRMediaRemoteNowPlayingInfoArtist".into(), Value::String("Bj\u{f6}rk \u{1F3B5}".into()));
        inner.insert("kMRMediaRemoteNowPlayingInfoUniqueIdentifier".into(), Value::Integer(u64::MAX.into()));
        inner.insert("kMRMediaRemoteNowPlayingInfoDuration".into(), Value::Real(301.5));
        inner.insert("kMRMediaRemoteNowPlayingInfoArtworkData".into(), Value::Data(vec![0xFF; 70_000]));
        let mut params = Dictionary::new();
        params.insert("type".into(), Value::String("npi-text".into()));
        params.insert("mergePolicy".into(), Value::String("replace".into()));
        params.insert("params".into(), Value::Dictionary(inner));
        let mut top = Dictionary::new();
        top.insert("type".into(), Value::String("updateMRNowPlayingInfo".into()));
        top.insert("params".into(), Value::Dictionary(params));
        Value::Dictionary(top)
    }

    #[test]
    fn reads_what_the_plist_crate_wrote() {
        let b = bplist(&npi());
        let p = Bplist::new(&b).unwrap();
        let top = p.top();
        assert!(p.is_dict(top));
        assert_eq!(p.dict_get(top, "type").and_then(|o| p.string(o, 64)).as_deref(), Some("updateMRNowPlayingInfo"));
        let params = p.dict_get(top, "params").unwrap();
        assert_eq!(p.dict_get(params, "mergePolicy").and_then(|o| p.string(o, 64)).as_deref(), Some("replace"));
        let inner = p.dict_get(params, "params").unwrap();
        let s = |k: &str| p.dict_get(inner, k).and_then(|o| p.string(o, 256));
        assert_eq!(s("kMRMediaRemoteNowPlayingInfoTitle").as_deref(), Some("Hyperballad"));
        assert_eq!(s("kMRMediaRemoteNowPlayingInfoArtist").as_deref(), Some("Bj\u{f6}rk \u{1F3B5}"));
        // cut at a character boundary
        assert_eq!(p.dict_get(inner, "kMRMediaRemoteNowPlayingInfoArtist").and_then(|o| p.string(o, 8)).as_deref(), Some("Bj\u{f6}rk "));
        assert_eq!(p.dict_get(inner, "kMRMediaRemoteNowPlayingInfoUniqueIdentifier").and_then(|o| p.uint(o)), Some(u64::MAX));
        assert_eq!(p.dict_get(inner, "kMRMediaRemoteNowPlayingInfoDuration").and_then(|o| p.real(o)), Some(301.5));
        assert_eq!(p.dict_get(inner, "kMRMediaRemoteNowPlayingInfoArtworkData").and_then(|o| p.data_len(o)), Some(70_000));
        assert_eq!(p.dict_get(inner, "nope"), None);
        assert_eq!(p.len(inner), Some(5));
        let mut keys = p.dict_keys(top, 16, 24);
        keys.sort();
        assert_eq!(keys, vec!["params".to_string(), "type".to_string()]);
        // a value of the wrong kind is None
        assert_eq!(p.dict_get(top, "type").and_then(|o| p.uint(o)), None);
        assert_eq!(p.dict_get(top, "params").and_then(|o| p.string(o, 10)), None);
        let arr = bplist(&Value::Array(vec![Value::String("a".into())]));
        let a = Bplist::new(&arr).unwrap();
        assert!(a.is_array(a.top()) && !a.is_dict(a.top()));
        assert_eq!(a.len(a.top()), Some(1));
    }

    #[test]
    fn small_ints_and_floats() {
        let mut d = Dictionary::new();
        d.insert("a".into(), Value::Integer(7.into()));
        d.insert("b".into(), Value::Integer(70_000.into()));
        d.insert("c".into(), Value::Integer((-1i64).into()));
        d.insert("d".into(), Value::Real(0.25));
        let b = bplist(&Value::Dictionary(d));
        let p = Bplist::new(&b).unwrap();
        let g = |k| p.dict_get(p.top(), k);
        assert_eq!(g("a").and_then(|o| p.uint(o)), Some(7));
        assert_eq!(g("b").and_then(|o| p.uint(o)), Some(70_000));
        assert_eq!(g("c").and_then(|o| p.uint(o)), Some(u64::MAX));
        assert_eq!(g("d").and_then(|o| p.real(o)), Some(0.25));
    }

    #[test]
    fn damaged_input_never_panics() {
        let b = bplist(&npi());
        assert!(Bplist::new(b"bplist00").is_none());
        assert!(Bplist::new(b"").is_none());
        assert!(Bplist::new(&b[1..]).is_none());
        let mut x: u64 = 0x2545_F491_4F6C_DD1D;
        let mut rnd = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let walk = |b: &[u8]| {
            if let Some(p) = Bplist::new(b) {
                let top = p.top();
                let _ = p.dict_keys(top, 16, 24);
                for k in ["type", "params", "mergePolicy"] {
                    if let Some(o) = p.dict_get(top, k) {
                        let _ = (p.string(o, 64), p.uint(o), p.real(o), p.data_len(o), p.len(o));
                        if let Some(i) = p.dict_get(o, "params") {
                            let _ = p.dict_keys(i, 64, 64);
                            for obj in 0..64 {
                                let _ = (p.string(obj, 300), p.uint(obj), p.real(obj), p.data_len(obj));
                            }
                        }
                    }
                }
            }
        };
        // truncations, bit flips, random trailers
        for n in (0..b.len()).step_by(97) {
            walk(&b[..n]);
        }
        for _ in 0..3000 {
            let mut m = b.clone();
            for _ in 0..1 + rnd() % 6 {
                let i = (rnd() as usize) % m.len();
                m[i] ^= 1 << (rnd() % 8);
            }
            // the trailer and the offset table more often
            if rnd() % 2 == 0 {
                let i = m.len() - 1 - (rnd() as usize) % 40;
                m[i] = rnd() as u8;
            }
            walk(&m);
        }
        for _ in 0..2000 {
            let n = (rnd() % 200) as usize;
            let mut m = b"bplist00".to_vec();
            m.extend((0..n).map(|_| rnd() as u8));
            walk(&m);
        }
    }
}
