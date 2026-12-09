//! Track metadata from a `SET_PARAMETER` with `Content-Type: application/x-dmap-tagged`: a DMAP listing item
//! (`mlit`) holding items of a 4-byte tag, a 4-byte big-endian length and the value. shairport-sync starts reading at
//! byte 8 (past the container's own tag and length) and stops at the first item that runs past the end
//! (rtsp.c:3298-3331, `handle_set_parameter_metadata`). We keep the title (`minm`), artist (`asar`) and album (`asal`).

/// The most bytes kept of one text value.
const TEXT_MAX: usize = 256;
/// The most items read from one body.
const ITEMS_MAX: usize = 256;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Track {
    pub title: Option<String>,
    pub artist: Option<String>,
    pub album: Option<String>,
}

fn text(v: &[u8]) -> String {
    let v = v.get(..v.len().min(TEXT_MAX)).unwrap_or(&[]);
    let s = String::from_utf8_lossy(v);
    s.chars().filter(|c| !c.is_control()).collect::<String>().trim().to_string()
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    let x = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes([*x.first()?, *x.get(1)?, *x.get(2)?, *x.get(3)?]))
}

/// The items of a DMAP-tagged body, in order, as shairport-sync walks them (from byte 8, stopping at the first that
/// runs past the end): (tag, value).
fn items(body: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
    let mut off: usize = 8;
    std::iter::from_fn(move || {
        let end_of_head = off.checked_add(8)?;
        if end_of_head > body.len() {
            return None;
        }
        let tag = body.get(off..off.checked_add(4)?)?;
        let len = usize::try_from(be32(body, off.checked_add(4)?)?).ok()?;
        let end = end_of_head.checked_add(len)?;
        let value = body.get(end_of_head..end)?;
        off = end;
        Some((tag, value))
    })
    .take(ITEMS_MAX)
}

/// The track named by a DMAP-tagged body (anything malformed is skipped, never a panic).
pub fn parse(body: &[u8]) -> Track {
    let mut t = Track::default();
    for (tag, value) in items(body) {
        match tag {
            b"minm" => t.title = Some(text(value)),
            b"asar" => t.artist = Some(text(value)),
            b"asal" => t.album = Some(text(value)),
            _ => {}
        }
    }
    t
}

/// The items' tags (only those of four printable ASCII characters), for a trace line: never their values.
pub fn tags(body: &[u8]) -> Vec<[u8; 4]> {
    items(body)
        .filter_map(|(tag, _)| <[u8; 4]>::try_from(tag).ok())
        .filter(|t| t.iter().all(u8::is_ascii_graphic))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(tag: &[u8; 4], v: &[u8]) -> Vec<u8> {
        let mut o = tag.to_vec();
        o.extend_from_slice(&(v.len() as u32).to_be_bytes());
        o.extend_from_slice(v);
        o
    }

    #[test]
    fn reads_title_artist_album() {
        let mut inner = Vec::new();
        inner.extend(item(b"mper", &[0, 0, 0, 0, 0, 0, 0, 7]));
        inner.extend(item(b"asal", b"Album"));
        inner.extend(item(b"asar", "Bj\u{f6}rk".as_bytes()));
        inner.extend(item(b"minm", b"Hyper\nballad"));
        let body = item(b"mlit", &inner);
        let t = parse(&body);
        assert_eq!(t.title.as_deref(), Some("Hyperballad"));
        assert_eq!(t.artist.as_deref(), Some("Bj\u{f6}rk"));
        assert_eq!(t.album.as_deref(), Some("Album"));
    }

    #[test]
    fn malformed_never_panics() {
        let mut inner = Vec::new();
        inner.extend(item(b"minm", b"Title"));
        let mut body = item(b"mlit", &inner);
        // an item that runs past the end
        body.extend_from_slice(b"asar\xff\xff\xff\xffxx");
        let t = parse(&body);
        assert_eq!(t.title.as_deref(), Some("Title"));
        assert_eq!(t.artist, None);
        for n in 0..body.len() {
            let _ = parse(&body[..n]);
        }
        let _ = parse(&[0xff; 64]);
        let long = item(b"mlit", &item(b"minm", &[b'a'; 5000]));
        assert_eq!(parse(&long).title.map(|s| s.len()), Some(TEXT_MAX));
        for n in 0..body.len() {
            let _ = tags(&body[..n]);
        }
    }

    #[test]
    fn tags_only() {
        let mut inner = item(b"minm", b"Title");
        inner.extend(item(b"\x01bad", b"x"));
        inner.extend(item(b"asar", b"Who"));
        assert_eq!(tags(&item(b"mlit", &inner)), vec![*b"minm", *b"asar"]);
    }
}
