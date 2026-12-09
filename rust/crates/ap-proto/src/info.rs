//! The receiver's identity as AirPlay senders see it: the features mask, the mDNS TXT records of
//! `_airplay._tcp` and `_raop._tcp`, the RAOP instance name and the `GET /info` binary plist.
//!
//! Every key and value is shairport-sync's (AirPlay 2 mode, built with metadata support, its default: plist
//! metadata, feature bit 50):
//! - TXT records: bonjour_strings.c:80-202 (`build_bonjour_strings`)
//! - features: shairport.c:1999-2004 and 2016-2041; fex: shairport.c:2044-2058
//! - status flags: shairport.c:1819; rtsp.c:384 (session active), rtsp.c:2062 (HK access control)
//! - srcvers 366.0: shairport.c:630; model "ShairportSync": shairport.c:621; fv = PACKAGE_VERSION
//!   (configure.ac:4, 5.6.3)
//! - RAOP name: mdns/mdns.c:72-80
//! - psi: shairport.c:1949-1981
//! - /info: rtsp.c:1065-1240 (`generateTxtDataValueInfo`, `generateInfoPlist`), the template
//!   plists/get_info_response.xml, rtsp.c:1252-1373 (`handle_get_info`)

use md5::{Digest, Md5};
use plist::{Dictionary, Value};

/// shairport-sync's AirPlay 2 features: 0x00010340401C4A00 | bit 46 | bit 47 (shairport.c:1999, 2004)
/// | bit 50, which its metadata build sets by default (metadata_enabled and get_plist_metadata,
/// shairport.c:2016-2033): the sender then sends what plays (title, artist, artwork) as binary
/// plists in `POST /command` (shairport.c:2019-2026; the receiver's `session` module reads them).
/// Bits 15, 16 and 17 (AirPlay 1 artwork, progress, text) stay off: shairport-sync sets them only
/// without bit 50 (shairport.c:2036-2039). This is "0x401C4A00,0x5C340", as a real shairport-sync
/// 5.6.3 advertises it.
pub const FEATURES: u64 = 0x0005_C340_401C_4A00;
/// `md` in the `_raop._tcp` TXT record: the AirPlay 1 metadata kinds (0 text, 1 artwork,
/// 2 progress) of a metadata build with cover art on, its default (bonjour_strings.c:104-109,
/// shairport.c:653). AirPlay 2 senders use bit 50 instead (shairport.c:2021-2025).
pub const RAOP_MD: &str = "0,1,2";

/// `srcvers` / `vs` (shairport.c:630).
pub const SRCVERS: &str = "366.0";
/// `protovers` (bonjour_strings.c:191).
pub const PROTOVERS: &str = "1.1";
/// `fv`: shairport-sync's PACKAGE_VERSION (shairport.c:648, configure.ac:4).
pub const FIRMWARE_VERSION: &str = "5.6.3";
/// shairport-sync's default model (shairport.c:621).
pub const DEFAULT_MODEL: &str = "ShairportSync";

/// Status flag bit 2: audio cable attached; always set (shairport.c:1819).
pub const STATUS_AUDIO_CABLE_ATTACHED: u32 = 1 << 2;
/// Status flag bit 10: DeviceWasSetupForHKAccessControl (rtsp.c:2062, after a pair-add).
pub const STATUS_HK_ACCESS_CONTROL: u32 = 1 << 10;
/// Status flag bit 17: ReceiverSessionIsActive (rtsp.c:384/413, cleared at rtsp.c:314/334/405).
pub const STATUS_SESSION_ACTIVE: u32 = 1 << 17;
/// The initial status flags (shairport.c:1819, no password).
pub const DEFAULT_STATUS_FLAGS: u32 = STATUS_AUDIO_CABLE_ATTACHED;

/// `vv` (shairport.c:640).
pub const VV: u64 = 0;
/// `volumeControlType` (shairport.c:636: "3 seems normal").
pub const VOLUME_CONTROL_TYPE: u64 = 3;
/// shairport-sync's default AirPlay volume, used for `initialVolume` (shairport.c:594).
pub const DEFAULT_AIRPLAY_VOLUME: f64 = -24.0;
/// `supportedFormats.audioStream`: ALAC/S16/2 only (rtsp.c:1220).
pub const AUDIO_STREAM_FORMATS: u64 = 262_144;
/// `supportedFormats.bufferStream`: AAC-LC/44.1k (0x400000), ALAC/44.1k (0x40000),
/// ALAC/48k (0x200000), AAC-LC/48k (0x800000) (rtsp.c:1224-1236 with lossless on, the default,
/// shairport.c:2758). shairport-sync also adds 5.1/7.1 AAC (0x8000000000, 0x10000000000) when
/// built with FFmpeg channel layouts; we decode stereo only, so they are left out.
pub const BUFFER_STREAM_FORMATS: u64 = 0x40000 | 0x200000 | 0x400000 | 0x800000;

/// The ANNOUNCE limits of hassmic's net.announce (sdk/PROTOCOL.md:713, 1354).
pub const ANNOUNCE_TXT_MAX: usize = 1300;
pub const ANNOUNCE_TXT_ITEMS_MAX: usize = 32;
pub const ANNOUNCE_NAME_MAX: usize = 63;

/// What the device says about itself.
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceInfo {
    /// The service (speaker) name.
    pub name: String,
    /// "AA:BB:CC:DD:EE:FF" (either case; emitted as given).
    pub device_id: String,
    /// The pairing identifier (UUID string).
    pub pi: String,
    /// The Ed25519 public key.
    pub pk: [u8; 32],
    /// The RTSP port (informational; the announce entry carries the real port).
    pub port: u16,
    /// The group UUID from the last SETUP's `groupUUID`; `None` = not grouped (gid = pi).
    pub gid: Option<String>,
    /// `igl`. shairport-sync always advertises 0; keep false to match it.
    pub is_group_leader: bool,
    /// `gcgl`, from the last SETUP's `groupContainsGroupLeader`.
    pub group_contains_leader: bool,
    pub model: String,
    // ---- added beyond docs/DESIGN.md ----
    /// The public "psi" UUID; see [`psi_from_device_id`].
    pub psi: String,
    /// The "pgid" UUID in /info's txtAirPlay (shairport-sync makes a random one per run).
    pub pgid: String,
    /// `flags` / `sf` / statusFlags; see the `STATUS_*` constants.
    pub status_flags: u32,
    /// `fv`.
    pub firmware_version: String,
    /// `initialVolume` in /info (AirPlay dB, -30..0, or -144 for mute).
    pub initial_volume: f64,
    /// `supportedFormats.bufferStream` in /info.
    pub buffer_stream_formats: u64,
}

impl DeviceInfo {
    /// A device with shairport-sync's defaults: model "ShairportSync", status flags 0x4, no
    /// group, psi and pgid derived from the device id, fv 5.6.3, initial volume -24.
    pub fn new(name: &str, device_id: &str, pi: &str, pk: [u8; 32], port: u16) -> Self {
        DeviceInfo {
            name: name.to_string(),
            device_id: device_id.to_string(),
            pi: pi.to_string(),
            pk,
            port,
            gid: None,
            is_group_leader: false,
            group_contains_leader: false,
            model: DEFAULT_MODEL.to_string(),
            psi: psi_from_device_id(device_id).unwrap_or_else(|| pi.to_string()),
            pgid: pgid_from_device_id(device_id).unwrap_or_else(|| pi.to_string()),
            status_flags: DEFAULT_STATUS_FLAGS,
            firmware_version: FIRMWARE_VERSION.to_string(),
            initial_volume: DEFAULT_AIRPLAY_VOLUME,
            buffer_stream_formats: BUFFER_STREAM_FORMATS,
        }
    }

    /// The `gid` value: the group UUID, or `pi` when not in a group (bonjour_strings.c:173-177).
    pub fn gid_value(&self) -> &str {
        match &self.gid {
            Some(g) if !g.is_empty() => g,
            _ => &self.pi,
        }
    }
}

/// Parses "AA:BB:CC:DD:EE:FF" (or without colons) into its six bytes.
pub fn parse_device_id(s: &str) -> Option<[u8; 6]> {
    let hex: Vec<u8> = s.bytes().filter(|&c| c != b':' && c != b'-').collect();
    if hex.len() != 12 || !hex.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let mut out = [0u8; 6];
    for (o, pair) in out.iter_mut().zip(hex.as_chunks::<2>().0) {
        let s = std::str::from_utf8(pair.as_slice()).ok()?;
        *o = u8::from_str_radix(s, 16).ok()?;
    }
    Some(out)
}

fn uuid_lower(b: &[u8; 16]) -> String {
    let mut s = String::with_capacity(36);
    for (i, x) in b.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            s.push('-');
        }
        s.push_str(&format!("{:02x}", x));
    }
    s
}

fn md5_uuid4(parts: &[&[u8]]) -> String {
    let mut h = Md5::new();
    for p in parts {
        h.update(p);
    }
    let mut r: [u8; 16] = h.finalize().into();
    r[6] = (r[6] & 0x0F) | 0x40;
    r[8] = (r[8] & 0x3F) | 0x80;
    uuid_lower(&r)
}

/// shairport-sync's psi: MD5 of the six device-id bytes made a version-4 UUID, lower case
/// (shairport.c:1949-1981).
pub fn psi_from_device_id(device_id: &str) -> Option<String> {
    let id = parse_device_id(device_id)?;
    Some(md5_uuid4(&[&id]))
}

/// A stable "pgid" for /info (shairport-sync uses a random UUID per run, shairport.c:2063; a
/// stable one derived from the device id behaves the same for a sender).
pub fn pgid_from_device_id(device_id: &str) -> Option<String> {
    let id = parse_device_id(device_id)?;
    Some(md5_uuid4(&[b"pgid", &id]))
}

/// `fex`: the features as 8 little-endian bytes, base64 without padding (shairport.c:2045-2059).
pub fn fex(features: u64) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let b = features.to_le_bytes();
    let mut out = String::with_capacity(11);
    for chunk in b.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, &x)| acc | (u32::from(x) << (16 - 8 * i as u32)));
        let chars = chunk.len() + 1;
        for i in 0..chars {
            let idx = ((n >> (18 - 6 * i as u32)) & 0x3F) as usize;
            if let Some(&c) = T.get(idx) {
                out.push(c as char);
            }
        }
    }
    out
}

/// `0x<lo32>,0x<hi32>`, upper-case hex (bonjour_strings.c:168, 94).
pub fn features_string(features: u64) -> String {
    format!("0x{:X},0x{:X}", features & 0xffff_ffff, features >> 32)
}

fn pk_hex(pk: &[u8; 32]) -> String {
    pk.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Cuts `s` to at most `max` bytes at a char boundary.
fn truncate_utf8(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s.get(..end).unwrap_or("")
}

/// Removes control characters (not allowed by net.announce) and bounds a TXT value to `max`
/// bytes, so the whole record stays far below ANNOUNCE_TXT_MAX whatever the inputs.
fn txt_value(s: &str, max: usize) -> String {
    let clean: String = s.chars().filter(|c| !c.is_control()).collect();
    truncate_utf8(&clean, max).to_string()
}

/// Caps for the variable TXT values: ids (17-char device id, 36-char UUIDs) and free text.
const CAP_ID: usize = 64;
const CAP_TEXT: usize = 64;

/// The `_airplay._tcp` TXT record, in shairport-sync's order (bonjour_strings.c:160-200):
/// acl, deviceid, fex, features, flags, gid, igl, gcgl, model, protovers, pi, psi, pk, srcvers, fv.
///
/// Per-session values (re-announce when they change): `gid` (SETUP groupUUID, back to pi on
/// teardown), `gcgl` (SETUP groupContainsGroupLeader), `flags` (bit 17 while a session is
/// active, bit 10 once set up for HomeKit access control).
pub fn airplay_txt(d: &DeviceInfo) -> Vec<String> {
    vec![
        "acl=0".to_string(),
        format!("deviceid={}", txt_value(&d.device_id, CAP_ID)),
        format!("fex={}", fex(FEATURES)),
        format!("features={}", features_string(FEATURES)),
        format!("flags=0x{:X}", d.status_flags),
        format!("gid={}", txt_value(d.gid_value(), CAP_ID)),
        format!("igl={}", u8::from(d.is_group_leader)),
        format!("gcgl={}", u8::from(d.group_contains_leader)),
        format!("model={}", txt_value(&d.model, CAP_TEXT)),
        format!("protovers={}", PROTOVERS),
        format!("pi={}", txt_value(&d.pi, CAP_ID)),
        format!("psi={}", txt_value(&d.psi, CAP_ID)),
        format!("pk={}", pk_hex(&d.pk)),
        format!("srcvers={}", SRCVERS),
        format!("fv={}", txt_value(&d.firmware_version, CAP_TEXT)),
    ]
}

/// The `_raop._tcp` TXT record in AirPlay 2 mode, in shairport-sync's order
/// (bonjour_strings.c:86-121, no password; `md` as a metadata build has it, bonjour_strings.c:104-109):
/// cn, da, et, ft, fv, sf, md, am, pk, tp, vn, vs.
///
/// Per-session: `sf` (same status flags as `flags`).
pub fn raop_txt(d: &DeviceInfo) -> Vec<String> {
    vec![
        "cn=0,1".to_string(),
        "da=true".to_string(),
        "et=0,1".to_string(),
        format!("ft={}", features_string(FEATURES)),
        format!("fv={}", txt_value(&d.firmware_version, CAP_TEXT)),
        format!("sf=0x{:X}", d.status_flags),
        format!("md={}", RAOP_MD),
        format!("am={}", txt_value(&d.model, CAP_TEXT)),
        format!("pk={}", pk_hex(&d.pk)),
        "tp=UDP".to_string(),
        "vn=65537".to_string(),
        format!("vs={}", SRCVERS),
    ]
}

fn clean_name(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

/// The `_airplay._tcp` instance name: the device name, control characters removed, cut to 63
/// bytes (net.announce's limit). Falls back to "AirPlay" if nothing is left.
pub fn airplay_instance_name(d: &DeviceInfo) -> String {
    let n = clean_name(&d.name);
    let n = truncate_utf8(n.trim(), ANNOUNCE_NAME_MAX);
    if n.is_empty() {
        "AirPlay".to_string()
    } else {
        n.to_string()
    }
}

/// The `_raop._tcp` instance name: the device id's six bytes as upper-case hex, '@', the name
/// (mdns/mdns.c:72-80), cut to 63 bytes.
pub fn raop_instance_name(d: &DeviceInfo) -> String {
    let prefix = match parse_device_id(&d.device_id) {
        Some(b) => b.iter().map(|x| format!("{:02X}", x)).collect::<String>(),
        None => d
            .device_id
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .take(12)
            .collect::<String>()
            .to_ascii_uppercase(),
    };
    let head = format!("{}@", prefix);
    let room = ANNOUNCE_NAME_MAX.saturating_sub(head.len());
    let name = airplay_instance_name(d);
    format!("{}{}", head, truncate_utf8(&name, room))
}

/// Checks a TXT record against net.announce's rules (sdk/PROTOCOL.md:1354): at most 32 items,
/// each 1..=255 bytes, a key of 1..=32 printable ASCII characters other than '=', a value without
/// control characters, and at most 1300 bytes in all counting a length byte per item.
pub fn check_txt(items: &[String]) -> Result<(), String> {
    if items.len() > ANNOUNCE_TXT_ITEMS_MAX {
        return Err(format!("{} TXT items, max {}", items.len(), ANNOUNCE_TXT_ITEMS_MAX));
    }
    let mut total = 0usize;
    for it in items {
        if it.is_empty() || it.len() > 255 {
            return Err(format!("TXT item of {} bytes", it.len()));
        }
        let key = it.split('=').next().unwrap_or("");
        if key.is_empty() || key.len() > 32 || !key.bytes().all(|c| (0x21..=0x7e).contains(&c)) {
            return Err(format!("bad TXT key in {:?}", it));
        }
        if it.chars().any(char::is_control) {
            return Err(format!("control character in {:?}", it));
        }
        total = total.saturating_add(it.len() + 1);
    }
    if total > ANNOUNCE_TXT_MAX {
        return Err(format!("TXT record of {} bytes, max {}", total, ANNOUNCE_TXT_MAX));
    }
    Ok(())
}

/// The bytes of a TXT record on the wire: each item prefixed by its length (items over 255 bytes
/// are cut).
pub fn txt_wire(items: &[String]) -> Vec<u8> {
    let mut out = Vec::new();
    for it in items {
        let s = truncate_utf8(it, 255);
        out.push(s.len() as u8);
        out.extend_from_slice(s.as_bytes());
    }
    out
}

/// The TXT items for /info's `txtAirPlay` (rtsp.c:1065-1180), which differ slightly from the
/// mDNS ones: btaddr, flags in lower-case hex, pgid, vv; no fv. (shairport-sync's `pgcgl` is
/// nested inside the failure branch of the pgid append, rtsp.c:1133-1139, so it is never sent.)
pub fn info_txt_airplay(d: &DeviceInfo) -> Vec<String> {
    vec![
        "acl=0".to_string(),
        "btaddr=00:00:00:00:00:00".to_string(),
        format!("deviceid={}", txt_value(&d.device_id, CAP_ID)),
        format!("fex={}", fex(FEATURES)),
        format!("features={}", features_string(FEATURES)),
        format!("flags=0x{:x}", d.status_flags),
        format!("gid={}", txt_value(d.gid_value(), CAP_ID)),
        "igl=0".to_string(),
        format!("gcgl={}", u8::from(d.group_contains_leader)),
        format!("pgid={}", txt_value(&d.pgid, CAP_ID)),
        format!("model={}", txt_value(&d.model, CAP_TEXT)),
        format!("protovers={}", PROTOVERS),
        format!("pi={}", txt_value(&d.pi, CAP_ID)),
        format!("psi={}", txt_value(&d.psi, CAP_ID)),
        format!("pk={}", pk_hex(&d.pk)),
        format!("srcvers={}", SRCVERS),
        format!("vv={}", VV),
    ]
}

/// The `GET /info` response as a plist value. `sender_address` is "ip:port" of the requesting
/// connection (shairport-sync always includes it; pass `None` to leave it out).
pub fn info_value(d: &DeviceInfo, sender_address: Option<&str>) -> Value {
    let mut pc = Dictionary::new();
    pc.insert("supportsInterstitials".into(), Value::Boolean(false));
    pc.insert("supportsFPSSecureStop".into(), Value::Boolean(false));
    pc.insert("supportsUIForAudioOnlyContent".into(), Value::Boolean(false));

    let mut m = Dictionary::new();
    // From plists/get_info_response.xml.
    m.insert("playbackCapabilities".into(), Value::Dictionary(pc));
    m.insert("canRecordScreenStream".into(), Value::Boolean(false));
    m.insert("keepAliveSendStatsAsBody".into(), Value::Boolean(false));
    m.insert("protocolVersion".into(), Value::String(PROTOVERS.into()));
    m.insert("screenDemoMode".into(), Value::Boolean(false));
    m.insert("receiverHDRCapability".into(), Value::String("4k60".into()));
    // Added by generateInfoPlist (rtsp.c:1192-1240).
    m.insert("psi".into(), Value::String(d.psi.clone()));
    m.insert("featuresEx".into(), Value::String(fex(FEATURES)));
    m.insert("features".into(), Value::from(FEATURES));
    m.insert("statusFlags".into(), Value::from(u64::from(d.status_flags)));
    m.insert("deviceID".into(), Value::String(d.device_id.clone()));
    m.insert("pi".into(), Value::String(d.pi.clone()));
    m.insert("name".into(), Value::String(d.name.clone()));
    m.insert("model".into(), Value::String(d.model.clone()));
    m.insert("pk".into(), Value::Data(d.pk.to_vec()));
    if let Some(a) = sender_address {
        m.insert("senderAddress".into(), Value::String(a.to_string()));
    }
    let vol = if d.initial_volume.is_finite() { d.initial_volume } else { DEFAULT_AIRPLAY_VOLUME };
    m.insert("initialVolume".into(), Value::Real(vol));
    m.insert("vv".into(), Value::from(VV));
    m.insert("volumeControlType".into(), Value::from(VOLUME_CONTROL_TYPE));
    let mut sf = Dictionary::new();
    sf.insert("audioStream".into(), Value::from(AUDIO_STREAM_FORMATS));
    sf.insert("bufferStream".into(), Value::from(d.buffer_stream_formats));
    m.insert("supportedFormats".into(), Value::Dictionary(sf));
    // handle_get_info (rtsp.c:1340, 1366).
    m.insert("txtAirPlay".into(), Value::Data(txt_wire(&info_txt_airplay(d))));
    Value::Dictionary(m)
}

/// The binary plist for `GET /info` (Content-Type application/x-apple-binary-plist), without
/// `senderAddress`. Use [`info_plist_for`] to include it.
pub fn info_plist(d: &DeviceInfo) -> Vec<u8> {
    crate::plist_util::to_bplist(&info_value(d, None))
}

/// As [`info_plist`], with `senderAddress` "ip:port".
pub fn info_plist_for(d: &DeviceInfo, sender_address: &str) -> Vec<u8> {
    crate::plist_util::to_bplist(&info_value(d, Some(sender_address)))
}

/// Validates a `GET /info` request body the way shairport-sync does (rtsp.c:1253-1330): with a
/// body, it must be a plist dict whose `qualifier` is a non-empty array starting with a string
/// (else 400). Without a body it is "stage two" and always fine. Returns whether to answer 200.
pub fn info_request_ok(body: &[u8]) -> bool {
    if body.is_empty() {
        return true;
    }
    let v = match crate::plist_util::parse_plist(body) {
        Some(v) => v,
        None => return false,
    };
    crate::plist_util::dict_get_array(&v, "qualifier")
        .and_then(|a| a.first())
        .and_then(Value::as_string)
        .is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plist_util::*;

    fn dev() -> DeviceInfo {
        let mut pk = [0u8; 32];
        for (i, b) in pk.iter_mut().enumerate() {
            *b = 0xA0 + i as u8;
        }
        DeviceInfo::new(
            "Kitchen Echo",
            "aa:bb:cc:dd:ee:ff",
            "5ca2f7a4-c8f5-5b0e-9a55-3c2f6f0d6d00",
            pk,
            28940,
        )
    }

    #[test]
    fn features_value() {
        assert_eq!(FEATURES, 0x0001_0340_401C_4A00 | (1 << 46) | (1 << 47) | (1 << 50));
        // what a real shairport-sync 5.6.3 with metadata advertises (0x401c4a00,0x5c340)
        assert_eq!(features_string(FEATURES), "0x401C4A00,0x5C340");
        assert_eq!(FEATURES, 1_622_055_604_472_320);
        // AirPlay 2 plist metadata on; the AirPlay 1 metadata bits off (shairport.c:2031-2039)
        assert_ne!(FEATURES & (1 << 50), 0);
        assert_eq!(FEATURES & ((1 << 15) | (1 << 16) | (1 << 17)), 0);
        // shairport.c:1994's own example for the format.
        assert_eq!(features_string(0x1C340405F4A00), "0x405F4A00,0x1C340");
    }

    #[test]
    fn fex_known_answer() {
        // 00 4A 1C 40 40 C3 05 00 -> base64 "AEocQEDDBQA=" -> padding stripped.
        assert_eq!(fex(FEATURES), "AEocQEDDBQA");
        assert_eq!(fex(0), "AAAAAAAAAAA");
        assert_eq!(fex(u64::MAX), "//////////8");
    }

    #[test]
    fn device_id_and_uuids() {
        assert_eq!(parse_device_id("AA:bb:CC:dd:EE:ff"), Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]));
        assert_eq!(parse_device_id("aabbccddeeff"), Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]));
        assert_eq!(parse_device_id("aa:bb:cc:dd:ee"), None);
        assert_eq!(parse_device_id("zz:bb:cc:dd:ee:ff"), None);
        assert_eq!(parse_device_id("+a:bb:cc:dd:ee:ff"), None);
        assert_eq!(parse_device_id("é:bb:cc:dd:ee:f"), None);
        let psi = psi_from_device_id("aa:bb:cc:dd:ee:ff").unwrap();
        assert_eq!(psi.len(), 36);
        assert_eq!(&psi[14..15], "4");
        assert!(matches!(&psi[19..20], "8" | "9" | "a" | "b"));
        assert_eq!(psi, PSI_AABBCCDDEEFF);
        assert_ne!(pgid_from_device_id("aa:bb:cc:dd:ee:ff").unwrap(), psi);
    }

    // Python: hashlib.md5(bytes.fromhex("aabbccddeeff")), byte 6 -> 0x4_, byte 8 -> 0b10______.
    const PSI_AABBCCDDEEFF: &str = "66eaadc6-18a1-4802-aada-aabd84b22c58";

    #[test]
    fn airplay_txt_exact() {
        let d = dev();
        let t = airplay_txt(&d);
        let pk = "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf";
        let expect = vec![
            "acl=0".to_string(),
            "deviceid=aa:bb:cc:dd:ee:ff".into(),
            "fex=AEocQEDDBQA".into(),
            "features=0x401C4A00,0x5C340".into(),
            "flags=0x4".into(),
            "gid=5ca2f7a4-c8f5-5b0e-9a55-3c2f6f0d6d00".into(),
            "igl=0".into(),
            "gcgl=0".into(),
            "model=ShairportSync".into(),
            "protovers=1.1".into(),
            "pi=5ca2f7a4-c8f5-5b0e-9a55-3c2f6f0d6d00".into(),
            format!("psi={}", PSI_AABBCCDDEEFF),
            format!("pk={}", pk),
            "srcvers=366.0".into(),
            "fv=5.6.3".into(),
        ];
        assert_eq!(t, expect);
        check_txt(&t).unwrap();

        // In a session, grouped.
        let mut d2 = d.clone();
        d2.gid = Some("67EAD1FA-7EAF-4B6C-B2D0-0B3D2C9A5A6E".into());
        d2.group_contains_leader = true;
        d2.status_flags |= STATUS_SESSION_ACTIVE | STATUS_HK_ACCESS_CONTROL;
        let t2 = airplay_txt(&d2);
        assert!(t2.contains(&"gid=67EAD1FA-7EAF-4B6C-B2D0-0B3D2C9A5A6E".to_string()));
        assert!(t2.contains(&"gcgl=1".to_string()));
        assert!(t2.contains(&"flags=0x20404".to_string()));
        check_txt(&t2).unwrap();
    }

    #[test]
    fn raop_txt_exact() {
        let d = dev();
        let t = raop_txt(&d);
        let pk = "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf";
        let expect: Vec<String> = vec![
            "cn=0,1".into(),
            "da=true".into(),
            "et=0,1".into(),
            "ft=0x401C4A00,0x5C340".into(),
            "fv=5.6.3".into(),
            "sf=0x4".into(),
            "md=0,1,2".into(),
            "am=ShairportSync".into(),
            format!("pk={}", pk),
            "tp=UDP".into(),
            "vn=65537".into(),
            "vs=366.0".into(),
        ];
        assert_eq!(t, expect);
        check_txt(&t).unwrap();
    }

    #[test]
    fn txt_size_worst_case() {
        // Long, hostile values still fit hassmic's limits.
        let mut d = dev();
        d.model = "M".repeat(1000) + "\n\t";
        d.gid = Some("G".repeat(1000));
        d.pi = "P".repeat(1000);
        d.psi = "S".repeat(1000);
        d.device_id = "D".repeat(1000);
        d.firmware_version = "\u{1}F".repeat(500);
        d.status_flags = u32::MAX;
        for t in [airplay_txt(&d), raop_txt(&d)] {
            let total: usize = t.iter().map(|s| s.len() + 1).sum();
            assert!(total <= ANNOUNCE_TXT_MAX, "{}", total);
            assert!(t.iter().all(|s| s.len() <= 255 && !s.chars().any(char::is_control)));
            check_txt(&t).unwrap();
        }
        // Normal sizes, for the record.
        let n: usize = airplay_txt(&dev()).iter().map(|s| s.len() + 1).sum();
        assert!(n < 400, "{}", n);
    }

    #[test]
    fn check_txt_rejects() {
        assert!(check_txt(&["".to_string()]).is_err());
        assert!(check_txt(&["=x".to_string()]).is_err());
        assert!(check_txt(&["k y=1".to_string()]).is_err());
        assert!(check_txt(&["k=\n".to_string()]).is_err());
        assert!(check_txt(&["k".repeat(33)]).is_err());
        assert!(check_txt(&["k=".to_string() + &"v".repeat(254)]).is_err());
        assert!(check_txt(&vec!["k=1".to_string(); 33]).is_err());
        assert!(check_txt(&vec!["k=".to_string() + &"v".repeat(200); 7]).is_err());
        assert!(check_txt(&["flag".to_string(), "k=".to_string()]).is_ok());
    }

    #[test]
    fn instance_names() {
        let d = dev();
        assert_eq!(raop_instance_name(&d), "AABBCCDDEEFF@Kitchen Echo");
        assert_eq!(airplay_instance_name(&d), "Kitchen Echo");
        let mut long = dev();
        long.name = "é".repeat(100);
        let r = raop_instance_name(&long);
        assert!(r.len() <= 63 && r.starts_with("AABBCCDDEEFF@é"));
        assert!(airplay_instance_name(&long).len() <= 63);
        let mut empty = dev();
        empty.name = "\n".into();
        assert_eq!(airplay_instance_name(&empty), "AirPlay");
    }

    #[test]
    fn txt_wire_format() {
        let w = txt_wire(&["a=1".to_string(), "bc".to_string()]);
        assert_eq!(w, b"\x03a=1\x02bc".to_vec());
    }

    #[test]
    fn info_plist_round_trip() {
        let d = dev();
        let b = info_plist_for(&d, "192.168.1.10:51000");
        assert!(b.starts_with(b"bplist00"));
        let v = parse_plist(&b).unwrap();
        assert_eq!(dict_get_u64(&v, "features"), Some(FEATURES));
        assert_eq!(dict_get_str(&v, "featuresEx"), Some("AEocQEDDBQA"));
        assert_eq!(dict_get_u64(&v, "statusFlags"), Some(4));
        assert_eq!(dict_get_str(&v, "deviceID"), Some("aa:bb:cc:dd:ee:ff"));
        assert_eq!(dict_get_str(&v, "pi"), Some(d.pi.as_str()));
        assert_eq!(dict_get_str(&v, "psi"), Some(PSI_AABBCCDDEEFF));
        assert_eq!(dict_get_str(&v, "name"), Some("Kitchen Echo"));
        assert_eq!(dict_get_str(&v, "model"), Some("ShairportSync"));
        assert_eq!(dict_get_bytes(&v, "pk"), Some(&d.pk[..]));
        assert_eq!(dict_get_str(&v, "senderAddress"), Some("192.168.1.10:51000"));
        assert_eq!(dict_get_f64(&v, "initialVolume"), Some(-24.0));
        assert_eq!(dict_get_u64(&v, "vv"), Some(0));
        assert_eq!(dict_get_u64(&v, "volumeControlType"), Some(3));
        assert_eq!(dict_get_str(&v, "protocolVersion"), Some("1.1"));
        assert_eq!(dict_get_str(&v, "receiverHDRCapability"), Some("4k60"));
        assert_eq!(dict_get_bool(&v, "canRecordScreenStream"), Some(false));
        assert_eq!(dict_get_bool(&v, "keepAliveSendStatsAsBody"), Some(false));
        assert_eq!(dict_get_bool(&v, "screenDemoMode"), Some(false));
        let pc = dict_get(&v, "playbackCapabilities").unwrap();
        assert_eq!(dict_get_bool(pc, "supportsInterstitials"), Some(false));
        assert_eq!(dict_get_bool(pc, "supportsFPSSecureStop"), Some(false));
        assert_eq!(dict_get_bool(pc, "supportsUIForAudioOnlyContent"), Some(false));
        let sf = dict_get(&v, "supportedFormats").unwrap();
        assert_eq!(dict_get_u64(sf, "audioStream"), Some(262144));
        assert_eq!(dict_get_u64(sf, "bufferStream"), Some(0xE40000));

        // txtAirPlay decodes to the expected items.
        let txt = dict_get_bytes(&v, "txtAirPlay").unwrap();
        let mut items = Vec::new();
        let mut i = 0;
        while i < txt.len() {
            let n = txt[i] as usize;
            items.push(String::from_utf8(txt[i + 1..i + 1 + n].to_vec()).unwrap());
            i += 1 + n;
        }
        assert_eq!(items, info_txt_airplay(&d));
        assert_eq!(items[1], "btaddr=00:00:00:00:00:00");
        assert_eq!(items[5], "flags=0x4");
        assert!(items.iter().any(|s| s.starts_with("pgid=")));
        assert!(!items.iter().any(|s| s.starts_with("pgcgl=")));
        assert_eq!(items.last().unwrap(), "vv=0");

        // Without senderAddress.
        let v = parse_plist(&info_plist(&d)).unwrap();
        assert!(dict_get(&v, "senderAddress").is_none());

        // Flags lower-case hex in txtAirPlay, upper-case in mDNS.
        let mut d2 = d.clone();
        d2.status_flags = 0xA04;
        assert!(info_txt_airplay(&d2).contains(&"flags=0xa04".to_string()));
        assert!(airplay_txt(&d2).contains(&"flags=0xA04".to_string()));
    }

    #[test]
    fn info_request_validation() {
        assert!(info_request_ok(b""));
        assert!(!info_request_ok(b"junk"));
        let mut d = Dictionary::new();
        d.insert("qualifier".into(), Value::Array(vec![Value::String("txtAirPlay".into())]));
        assert!(info_request_ok(&to_bplist(&Value::Dictionary(d))));
        let mut d = Dictionary::new();
        d.insert("qualifier".into(), Value::Array(vec![]));
        assert!(!info_request_ok(&to_bplist(&Value::Dictionary(d))));
    }
}
