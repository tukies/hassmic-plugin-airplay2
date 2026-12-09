//! What plays, as the sender says it: the title and artist for hassmic's MUSIC_STATE.
//!
//! With feature bit 50 (ap_proto::info::FEATURES) an AirPlay 2 sender sends it as a binary plist in `POST /command`
//! on its RTSP connection (shairport.c:2019-2026; rtsp.c:2128-2163 `handle_command`, which answers 200 whatever the
//! body):
//!
//! ```text
//! {type: "updateMRNowPlayingInfo",
//!  params: {type: "npi-text", mergePolicy: "replace" | ...,
//!           params: {kMRMediaRemoteNowPlayingInfoTitle, ...Artist, ...Album, ...UniqueIdentifier, ...ArtworkData, ...}}}
//! ```
//!
//! read as shairport-sync reads it (metadata/metadata_hub_handle_command_plist.c:74-126): only
//! `updateMRNowPlayingInfo` with `params.type` "npi-text"; "replace" starts over, any other policy merges the keys
//! present into what was said before (an update without a title keeps the title). One addition: an update naming
//! another track (`UniqueIdentifier`, shairport-sync's `mper`, :214-232) starts over too, so a merge that brings the
//! new track's id before its title never shows the old track's title. The plist is read in place
//! ([`ap_proto::bplist`]): the cover art it carries (it cannot be turned off, shairport.c:2021) is never copied.
//! Other types (`updateMRSupportedCommands`, `updateMRPlaybackState`, ...) are answered 200 and otherwise ignored:
//! the play state comes from SETRATEANCHORTIME.
//!
//! Each connection keeps what its sender said ([`NowPlaying`]); the principal's is what MUSIC_STATE shows (a sender
//! may send it between its session SETUP and its stream SETUP, airplay-esp32 docs/rtsp-spec.md:179-181). An update
//! on another connection from the principal's address (its remote-control connection) goes into the principal's
//! too, and that connection then holds the principal's merged store (session.rs `now_playing_update`); a connection
//! that becomes the principal starts with the newest of what the connections from its address took, its own
//! included (receiver.rs `acquire_principal`), so what the sender said on its remote-control connection before it
//! played is shown when it plays. When the session ends, what its sender's connections hold is forgotten
//! (receiver.rs `release_principal`): a later session never starts with an earlier one's track.

use ap_proto::bplist::Bplist;

/// The most bytes kept of a title, artist or album (what `dmap` keeps; hassmic's MUSIC_STATE takes 128).
pub(crate) const TEXT_MAX: usize = 256;

const NPI: &str = "kMRMediaRemoteNowPlayingInfo";

/// What a sender said plays.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct NowPlaying {
    pub title: Option<String>,
    pub artist: Option<String>,
    pub album: Option<String>,
    /// the track's `UniqueIdentifier`
    pub id: Option<u64>,
}

/// One update: the keys it has.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Update {
    /// mergePolicy "replace": what was said before goes
    pub replace: bool,
    pub title: Option<String>,
    pub artist: Option<String>,
    pub album: Option<String>,
    pub id: Option<u64>,
}

/// S without control characters, trimmed, cut to [`TEXT_MAX`] bytes at a character boundary.
pub(crate) fn clean(s: &str) -> String {
    let mut out = String::new();
    for ch in s.trim().chars().filter(|c| !c.is_control()) {
        if out.len() + ch.len_utf8() > TEXT_MAX {
            break;
        }
        out.push(ch);
    }
    out.trim().to_string()
}

impl NowPlaying {
    /// Take update U; true if the title or the artist changed.
    pub fn apply(&mut self, u: Update) -> bool {
        let before = (self.title.clone(), self.artist.clone());
        let other_track = matches!((u.id, self.id), (Some(new), Some(old)) if new != old);
        if u.replace || other_track {
            *self = NowPlaying::default();
        }
        if u.title.is_some() {
            self.title = u.title;
        }
        if u.artist.is_some() {
            self.artist = u.artist;
        }
        if u.album.is_some() {
            self.album = u.album;
        }
        if u.id.is_some() {
            self.id = u.id;
        }
        before != (self.title.clone(), self.artist.clone())
    }
}

/// The now-playing update in a `POST /command` body, if it is one (anything else, malformed or not: None).
pub(crate) fn parse_command(body: &[u8]) -> Option<Update> {
    let p = Bplist::new(body)?;
    let top = p.top();
    let ty = p.dict_get(top, "type").and_then(|o| p.string(o, 64))?;
    if ty != "updateMRNowPlayingInfo" {
        return None;
    }
    let params = p.dict_get(top, "params")?;
    if p.dict_get(params, "type").and_then(|o| p.string(o, 64)).as_deref() != Some("npi-text") {
        return None;
    }
    let replace = p.dict_get(params, "mergePolicy").and_then(|o| p.string(o, 64)).as_deref() == Some("replace");
    let mut u = Update { replace, ..Update::default() };
    if let Some(npi) = p.dict_get(params, "params") {
        let text = |k: &str| p.dict_get(npi, &format!("{NPI}{k}")).and_then(|o| p.string(o, TEXT_MAX)).map(|s| clean(&s));
        u.title = text("Title");
        u.artist = text("Artist");
        u.album = text("Album");
        u.id = p.dict_get(npi, &format!("{NPI}UniqueIdentifier")).and_then(|o| p.uint(o));
    }
    Some(u)
}

/// What a `POST /command` body is, for a trace line: its type, and for now-playing info its policy, the keys it
/// has (without their common prefix) and the cover art's size. Never a value but `type`'s.
pub(crate) fn command_summary(body: &[u8]) -> Option<String> {
    let p = Bplist::new(body)?;
    let top = p.top();
    let ty = p.dict_get(top, "type").and_then(|o| p.string(o, 48)).map(|s| crate::session::clip(&s, 48));
    let mut out = format!("type={}", ty.as_deref().unwrap_or("?"));
    let Some(params) = p.dict_get(top, "params") else { return Some(out) };
    if let Some(t) = p.dict_get(params, "type").and_then(|o| p.string(o, 24)) {
        out.push_str(&format!(" {}", crate::session::clip(&t, 24)));
    }
    if let Some(m) = p.dict_get(params, "mergePolicy").and_then(|o| p.string(o, 16)) {
        out.push_str(&format!(" {}", crate::session::clip(&m, 16)));
    }
    if let Some(npi) = p.dict_get(params, "params") {
        let keys: Vec<String> = p
            .dict_keys(npi, 24, 64)
            .iter()
            .map(|k| crate::session::clip(k.strip_prefix(NPI).unwrap_or(k), 24))
            .collect();
        out.push_str(&format!(" [{}]", keys.join(",")));
        if let Some(n) = p.dict_get(npi, &format!("{NPI}ArtworkData")).and_then(|o| p.data_len(o)) {
            out.push_str(&format!(" artwork {n} B"));
        }
    }
    Some(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use plist::{Dictionary, Value};

    /// A `POST /command` now-playing body as iOS sends it: KEYS under params.params (names without the prefix).
    pub(crate) fn npi_body(policy: &str, keys: &[(&str, Value)]) -> Vec<u8> {
        let mut inner = Dictionary::new();
        for (k, v) in keys {
            inner.insert(format!("{NPI}{k}"), v.clone());
        }
        let mut params = Dictionary::new();
        params.insert("type".into(), Value::String("npi-text".into()));
        params.insert("mergePolicy".into(), Value::String(policy.into()));
        params.insert("params".into(), Value::Dictionary(inner));
        let mut top = Dictionary::new();
        top.insert("type".into(), Value::String("updateMRNowPlayingInfo".into()));
        top.insert("params".into(), Value::Dictionary(params));
        let mut out = Vec::new();
        Value::Dictionary(top).to_writer_binary(&mut out).unwrap();
        out
    }

    fn s(v: &str) -> Value {
        Value::String(v.into())
    }

    #[test]
    fn replace_then_merge_as_shairport_sync() {
        let mut np = NowPlaying::default();
        let u = parse_command(&npi_body(
            "replace",
            &[("Title", s("Song\nOne ")), ("Artist", s("Artist")), ("Album", s("Album")), ("UniqueIdentifier", Value::Integer(5.into())), ("ArtworkData", Value::Data(vec![1; 300_000]))],
        ))
        .unwrap();
        assert!(u.replace);
        assert!(np.apply(u));
        assert_eq!((np.title.as_deref(), np.artist.as_deref(), np.album.as_deref(), np.id), (Some("SongOne"), Some("Artist"), Some("Album"), Some(5)));
        // a merge without a title keeps it (elapsed time, artwork alone)
        let u = parse_command(&npi_body("merge", &[("ElapsedTime", Value::Real(12.0)), ("UniqueIdentifier", Value::Integer(5.into()))])).unwrap();
        assert!(!u.replace);
        assert!(!np.apply(u));
        assert_eq!(np.title.as_deref(), Some("SongOne"));
        // a merge naming another track starts over
        let u = parse_command(&npi_body("merge", &[("UniqueIdentifier", Value::Integer(6.into())), ("Artist", s("Other"))])).unwrap();
        assert!(np.apply(u));
        assert_eq!((np.title.as_deref(), np.artist.as_deref(), np.album.as_deref()), (None, Some("Other"), None));
        // replace with nothing: nothing
        assert!(np.apply(parse_command(&npi_body("replace", &[])).unwrap()));
        assert_eq!(np, NowPlaying::default());
    }

    #[test]
    fn other_commands_and_garbage_are_not_now_playing() {
        let mut d = Dictionary::new();
        d.insert("type".into(), s("updateMRPlaybackState"));
        let mut params = Dictionary::new();
        params.insert("mrPlaybackState".into(), Value::Integer(1.into()));
        d.insert("params".into(), Value::Dictionary(params));
        let mut b = Vec::new();
        Value::Dictionary(d).to_writer_binary(&mut b).unwrap();
        assert_eq!(parse_command(&b), None);
        assert_eq!(command_summary(&b).as_deref(), Some("type=updateMRPlaybackState"));
        assert_eq!(parse_command(b"volume: -3"), None);
        assert_eq!(parse_command(&[]), None);
        let body = npi_body("replace", &[("Title", s("T")), ("ArtworkData", Value::Data(vec![0; 1234]))]);
        assert_eq!(command_summary(&body).as_deref(), Some("type=updateMRNowPlayingInfo npi-text replace [Title,ArtworkData] artwork 1234 B"));
        for n in 0..body.len() {
            let _ = (parse_command(&body[..n]), command_summary(&body[..n]));
        }
    }

    #[test]
    fn long_text_is_cut() {
        let u = parse_command(&npi_body("replace", &[("Title", s(&"\u{e9}".repeat(400)))])).unwrap();
        let t = u.title.unwrap();
        assert!(t.len() <= TEXT_MAX && t.len() >= TEXT_MAX - 1, "{}", t.len());
        assert_eq!(clean("  a\u{7}b  "), "ab");
    }
}
