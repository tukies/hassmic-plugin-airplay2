//! PTPv2 (IEEE 1588-2008 / 802.1AS) messages as AirPlay 2 uses them over UDP: parse what a sender sends us and build
//! the few messages we send. No I/O; every read is bounds-checked, nothing here can panic on any input.
//!
//! Layout of the common header (34 bytes, all big-endian):
//!
//! | off | size | field |
//! |---|---|---|
//! | 0 | 1 | majorSdoId (transportSpecific, high nibble; Apple: 1) · messageType (low nibble) |
//! | 1 | 1 | minorVersionPTP (high) · versionPTP (low, must be 2) |
//! | 2 | 2 | messageLength (header included) |
//! | 4 | 1 | domainNumber |
//! | 5 | 1 | minorSdoId |
//! | 6 | 2 | flags (0x0200 twoStepFlag, 0x0400 unicastFlag, 0x0008 ptpTimescale) |
//! | 8 | 8 | correctionField (signed, nanoseconds × 2^16) |
//! | 16 | 4 | messageTypeSpecific |
//! | 20 | 8 | sourcePortIdentity.clockIdentity |
//! | 28 | 2 | sourcePortIdentity.portNumber |
//! | 30 | 2 | sequenceId |
//! | 32 | 1 | controlField |
//! | 33 | 1 | logMessageInterval (signed) |
//!
//! A timestamp is 10 bytes: seconds as a 48-bit unsigned integer, then nanoseconds as u32 (< 10^9).

use std::fmt;

pub const HEADER_LEN: usize = 34;
pub const TIMESTAMP_LEN: usize = 10;
/// Sync / Delay_Req: header + originTimestamp
pub const SYNC_LEN: usize = 44;
/// Follow_Up without TLVs
pub const FOLLOW_UP_MIN_LEN: usize = 44;
/// Delay_Resp: header + receiveTimestamp + requestingPortIdentity
pub const DELAY_RESP_LEN: usize = 54;
/// Announce without TLVs
pub const ANNOUNCE_LEN: usize = 64;
/// Signaling without TLVs
pub const SIGNALING_MIN_LEN: usize = 44;

pub const PTP_EVENT_PORT: u16 = 319;
pub const PTP_GENERAL_PORT: u16 = 320;

pub const TYPE_SYNC: u8 = 0x0;
pub const TYPE_DELAY_REQ: u8 = 0x1;
pub const TYPE_PDELAY_REQ: u8 = 0x2;
pub const TYPE_PDELAY_RESP: u8 = 0x3;
pub const TYPE_FOLLOW_UP: u8 = 0x8;
pub const TYPE_DELAY_RESP: u8 = 0x9;
pub const TYPE_PDELAY_RESP_FOLLOW_UP: u8 = 0xA;
pub const TYPE_ANNOUNCE: u8 = 0xB;
pub const TYPE_SIGNALING: u8 = 0xC;
pub const TYPE_MANAGEMENT: u8 = 0xD;

pub const FLAG_TWO_STEP: u16 = 0x0200;
pub const FLAG_UNICAST: u16 = 0x0400;
pub const FLAG_PTP_TIMESCALE: u16 = 0x0008;

/// TLV type ORGANIZATION_EXTENSION
pub const TLV_ORGANIZATION_EXTENSION: u16 = 0x0003;
/// IEEE 802.1 OUI: the Follow_Up information TLV (subtype 1) and the message interval request TLV (subtype 2)
pub const ORG_IEEE_802_1: u32 = 0x0080C2;
/// Apple's OUI, used by the extra TLV Apple appends to its Follow_Up messages
pub const ORG_APPLE: u32 = 0x000D93;

const NS_PER_S: u64 = 1_000_000_000;
const U48_MAX: u64 = (1 << 48) - 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    /// shorter than the header, or than its type's fixed part
    TooShort,
    /// versionPTP is not 2
    Version,
    /// messageLength below the header or beyond the datagram
    Length,
    /// a nanoseconds field of 10^9 or more
    Timestamp,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            ParseError::TooShort => "too short",
            ParseError::Version => "not PTP version 2",
            ParseError::Length => "bad messageLength",
            ParseError::Timestamp => "bad timestamp",
        };
        f.write_str(s)
    }
}

impl std::error::Error for ParseError {}

fn be16(b: &[u8], at: usize) -> Option<u16> {
    let s = b.get(at..at.checked_add(2)?)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    let mut a = [0u8; 4];
    a.copy_from_slice(s);
    Some(u32::from_be_bytes(a))
}

fn be64(b: &[u8], at: usize) -> Option<u64> {
    let s = b.get(at..at.checked_add(8)?)?;
    let mut a = [0u8; 8];
    a.copy_from_slice(s);
    Some(u64::from_be_bytes(a))
}

fn byte(b: &[u8], at: usize) -> Option<u8> {
    b.get(at).copied()
}

/// A PTP timestamp: 48-bit seconds and nanoseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Timestamp {
    /// only the low 48 bits are meaningful
    pub seconds: u64,
    pub nanos: u32,
}

impl Timestamp {
    /// Parse the 10 bytes at `at`. `None` if short or nanoseconds ≥ 10^9.
    pub fn parse(b: &[u8], at: usize) -> Option<Timestamp> {
        let hi = u64::from(be16(b, at)?);
        let lo = u64::from(be32(b, at.checked_add(2)?)?);
        let nanos = be32(b, at.checked_add(6)?)?;
        if u64::from(nanos) >= NS_PER_S {
            return None;
        }
        Some(Timestamp { seconds: (hi << 32) | lo, nanos })
    }

    /// Nanoseconds since the epoch of the timescale; `None` if it does not fit in u64 (seconds above ~1.8e10).
    pub fn to_ns(&self) -> Option<u64> {
        self.seconds.checked_mul(NS_PER_S)?.checked_add(u64::from(self.nanos))
    }

    /// From nanoseconds (seconds wrap at 48 bits, which no u64 count of nanoseconds reaches).
    pub fn from_ns(ns: u64) -> Timestamp {
        Timestamp { seconds: (ns / NS_PER_S) & U48_MAX, nanos: (ns % NS_PER_S) as u32 }
    }

    pub fn to_bytes(&self) -> [u8; TIMESTAMP_LEN] {
        let s = (self.seconds & U48_MAX).to_be_bytes();
        let n = self.nanos.to_be_bytes();
        [s[2], s[3], s[4], s[5], s[6], s[7], n[0], n[1], n[2], n[3]]
    }
}

/// The common header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Header {
    /// majorSdoId / transportSpecific (Apple sends 1)
    pub sdo_major: u8,
    pub message_type: u8,
    pub version: u8,
    pub minor_version: u8,
    pub length: u16,
    pub domain: u8,
    pub sdo_minor: u8,
    pub flags: u16,
    /// correctionField: nanoseconds × 2^16, signed
    pub correction: i64,
    pub clock_id: u64,
    pub port: u16,
    pub sequence: u16,
    pub control: u8,
    pub log_interval: i8,
}

impl Header {
    pub fn parse(b: &[u8]) -> Result<Header, ParseError> {
        if b.len() < HEADER_LEN {
            return Err(ParseError::TooShort);
        }
        let b0 = byte(b, 0).ok_or(ParseError::TooShort)?;
        let b1 = byte(b, 1).ok_or(ParseError::TooShort)?;
        if b1 & 0x0F != 2 {
            return Err(ParseError::Version);
        }
        let length = be16(b, 2).ok_or(ParseError::TooShort)?;
        if usize::from(length) < HEADER_LEN || usize::from(length) > b.len() {
            return Err(ParseError::Length);
        }
        Ok(Header {
            sdo_major: b0 >> 4,
            message_type: b0 & 0x0F,
            version: b1 & 0x0F,
            minor_version: b1 >> 4,
            length,
            domain: byte(b, 4).ok_or(ParseError::TooShort)?,
            sdo_minor: byte(b, 5).ok_or(ParseError::TooShort)?,
            flags: be16(b, 6).ok_or(ParseError::TooShort)?,
            correction: be64(b, 8).ok_or(ParseError::TooShort)? as i64,
            clock_id: be64(b, 20).ok_or(ParseError::TooShort)?,
            port: be16(b, 28).ok_or(ParseError::TooShort)?,
            sequence: be16(b, 30).ok_or(ParseError::TooShort)?,
            control: byte(b, 32).ok_or(ParseError::TooShort)?,
            log_interval: byte(b, 33).ok_or(ParseError::TooShort)? as i8,
        })
    }

    pub fn two_step(&self) -> bool {
        self.flags & FLAG_TWO_STEP != 0
    }

    /// The correction in whole nanoseconds (truncated toward zero).
    pub fn correction_ns(&self) -> i64 {
        self.correction / 65536
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        out.push((self.sdo_major << 4) | (self.message_type & 0x0F));
        out.push((self.minor_version << 4) | (self.version & 0x0F));
        out.extend_from_slice(&self.length.to_be_bytes());
        out.push(self.domain);
        out.push(self.sdo_minor);
        out.extend_from_slice(&self.flags.to_be_bytes());
        out.extend_from_slice(&self.correction.to_be_bytes());
        out.extend_from_slice(&[0u8; 4]);
        out.extend_from_slice(&self.clock_id.to_be_bytes());
        out.extend_from_slice(&self.port.to_be_bytes());
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.push(self.control);
        out.push(self.log_interval as u8);
    }
}

/// grandmasterClockQuality
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ClockQuality {
    pub class: u8,
    pub accuracy: u8,
    pub variance: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Announce {
    pub origin: Timestamp,
    pub utc_offset: i16,
    pub priority1: u8,
    pub quality: ClockQuality,
    pub priority2: u8,
    pub gm_identity: u64,
    pub steps_removed: u16,
    pub time_source: u8,
}

/// IEEE 802.1AS Follow_Up information TLV (org 00-80-C2, subtype 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FollowUpInfo {
    /// (rateRatio − 1) × 2^41 of the grandmaster against the sending system's clock
    pub cumulative_scaled_rate_offset: i32,
    pub gm_time_base_indicator: u16,
    /// ScaledNs (96-bit signed, ns × 2^16), sign-extended
    pub last_gm_phase_change: i128,
    pub scaled_last_gm_freq_change: i32,
}

/// One TLV: its type and value (the bytes after the 4-byte type/length).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tlv<'a> {
    pub tlv_type: u16,
    pub value: &'a [u8],
}

impl<'a> Tlv<'a> {
    /// An ORGANIZATION_EXTENSION TLV's (organizationId, organizationSubType, data).
    pub fn organization(&self) -> Option<(u32, u32, &'a [u8])> {
        if self.tlv_type != TLV_ORGANIZATION_EXTENSION || self.value.len() < 6 {
            return None;
        }
        let v = self.value;
        let org = (u32::from(v[0]) << 16) | (u32::from(v[1]) << 8) | u32::from(v[2]);
        let sub = (u32::from(v[3]) << 16) | (u32::from(v[4]) << 8) | u32::from(v[5]);
        Some((org, sub, &v[6..]))
    }
}

/// Iterates the TLVs of a byte run; stops (without error) at the first truncated one.
#[derive(Debug, Clone)]
pub struct Tlvs<'a> {
    rest: &'a [u8],
}

impl<'a> Tlvs<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Tlvs { rest: b }
    }
}

impl<'a> Iterator for Tlvs<'a> {
    type Item = Tlv<'a>;
    fn next(&mut self) -> Option<Tlv<'a>> {
        let t = be16(self.rest, 0)?;
        let len = usize::from(be16(self.rest, 2)?);
        let end = 4usize.checked_add(len)?;
        let value = self.rest.get(4..end);
        match value {
            Some(v) => {
                self.rest = self.rest.get(end..).unwrap_or(&[]);
                Some(Tlv { tlv_type: t, value: v })
            }
            None => {
                self.rest = &[];
                None
            }
        }
    }
}

impl FollowUpInfo {
    /// From an ORGANIZATION_EXTENSION TLV, if it is the 802.1AS one.
    pub fn from_tlv(t: &Tlv<'_>) -> Option<FollowUpInfo> {
        let (org, sub, d) = t.organization()?;
        if org != ORG_IEEE_802_1 || sub != 1 || d.len() < 22 {
            return None;
        }
        let csro = be32(d, 0)? as i32;
        let tbi = be16(d, 4)?;
        let pc = d.get(6..18)?;
        let mut wide = [0u8; 16];
        // sign-extend the 96-bit value into i128
        let fill = if pc[0] & 0x80 != 0 { 0xFF } else { 0x00 };
        wide[..4].copy_from_slice(&[fill; 4]);
        wide[4..].copy_from_slice(pc);
        let freq = be32(d, 18)? as i32;
        Some(FollowUpInfo {
            cumulative_scaled_rate_offset: csro,
            gm_time_base_indicator: tbi,
            last_gm_phase_change: i128::from_be_bytes(wide),
            scaled_last_gm_freq_change: freq,
        })
    }
}

/// What follows the header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body<'a> {
    Sync { origin: Timestamp },
    DelayReq { origin: Timestamp },
    FollowUp {
        precise_origin: Timestamp,
        /// the 802.1AS Follow_Up information TLV, if present
        info: Option<FollowUpInfo>,
        /// all TLV bytes after preciseOriginTimestamp (the 802.1AS TLV, then Apple's 00-0D-93 one)
        tlvs: &'a [u8],
    },
    DelayResp { receive: Timestamp, requesting_clock: u64, requesting_port: u16 },
    Announce(Announce),
    Signaling { target_clock: u64, target_port: u16, tlvs: &'a [u8] },
    /// Pdelay_*, Management, reserved: parsed header only
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message<'a> {
    pub header: Header,
    pub body: Body<'a>,
}

/// Parse one datagram. Bytes past messageLength are ignored.
pub fn parse(data: &[u8]) -> Result<Message<'_>, ParseError> {
    let header = Header::parse(data)?;
    let b = data.get(..usize::from(header.length)).ok_or(ParseError::Length)?;
    let need = |n: usize| if b.len() < n { Err(ParseError::TooShort) } else { Ok(()) };
    let ts = |at: usize| Timestamp::parse(b, at).ok_or(ParseError::Timestamp);
    let body = match header.message_type {
        TYPE_SYNC => {
            need(SYNC_LEN)?;
            Body::Sync { origin: ts(34)? }
        }
        TYPE_DELAY_REQ => {
            need(SYNC_LEN)?;
            Body::DelayReq { origin: ts(34)? }
        }
        TYPE_FOLLOW_UP => {
            need(FOLLOW_UP_MIN_LEN)?;
            let tlvs = b.get(FOLLOW_UP_MIN_LEN..).unwrap_or(&[]);
            let info = Tlvs::new(tlvs).find_map(|t| FollowUpInfo::from_tlv(&t));
            Body::FollowUp { precise_origin: ts(34)?, info, tlvs }
        }
        TYPE_DELAY_RESP => {
            need(DELAY_RESP_LEN)?;
            Body::DelayResp {
                receive: ts(34)?,
                requesting_clock: be64(b, 44).ok_or(ParseError::TooShort)?,
                requesting_port: be16(b, 52).ok_or(ParseError::TooShort)?,
            }
        }
        TYPE_ANNOUNCE => {
            need(ANNOUNCE_LEN)?;
            let g = |o| byte(b, o).ok_or(ParseError::TooShort);
            Body::Announce(Announce {
                origin: ts(34)?,
                utc_offset: be16(b, 44).ok_or(ParseError::TooShort)? as i16,
                priority1: g(47)?,
                quality: ClockQuality {
                    class: g(48)?,
                    accuracy: g(49)?,
                    variance: be16(b, 50).ok_or(ParseError::TooShort)?,
                },
                priority2: g(52)?,
                gm_identity: be64(b, 53).ok_or(ParseError::TooShort)?,
                steps_removed: be16(b, 61).ok_or(ParseError::TooShort)?,
                time_source: g(63)?,
            })
        }
        TYPE_SIGNALING => {
            need(SIGNALING_MIN_LEN)?;
            Body::Signaling {
                target_clock: be64(b, 34).ok_or(ParseError::TooShort)?,
                target_port: be16(b, 42).ok_or(ParseError::TooShort)?,
                tlvs: b.get(SIGNALING_MIN_LEN..).unwrap_or(&[]),
            }
        }
        _ => Body::Other,
    };
    Ok(Message { header, body })
}

fn header_for(message_type: u8, len: usize, src_clock: u64, src_port: u16, seq: u16) -> Header {
    Header {
        sdo_major: 1,
        message_type,
        version: 2,
        minor_version: 0,
        length: len as u16,
        domain: 0,
        sdo_minor: 0,
        flags: 0,
        correction: 0,
        clock_id: src_clock,
        port: src_port,
        sequence: seq,
        control: 5,
        log_interval: 0,
    }
}

/// Fields of an Announce we send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnnounceSpec {
    pub sdo_major: u8,
    pub domain: u8,
    pub clock_id: u64,
    pub port: u16,
    pub sequence: u16,
    /// grandmasterIdentity (our own clock_id when we announce ourselves)
    pub grandmaster: u64,
    pub priority1: u8,
    pub priority2: u8,
    pub quality: ClockQuality,
    pub steps_removed: u16,
    pub time_source: u8,
    pub log_interval: i8,
    pub flags: u16,
}

/// An Announce (64 bytes, no TLVs).
pub fn build_announce(s: &AnnounceSpec) -> Vec<u8> {
    let mut h = header_for(TYPE_ANNOUNCE, ANNOUNCE_LEN, s.clock_id, s.port, s.sequence);
    h.sdo_major = s.sdo_major;
    h.domain = s.domain;
    h.flags = s.flags;
    h.log_interval = s.log_interval;
    let mut out = Vec::with_capacity(ANNOUNCE_LEN);
    h.write(&mut out);
    out.extend_from_slice(&Timestamp::default().to_bytes());
    out.extend_from_slice(&37i16.to_be_bytes()); // currentUtcOffset: TAI − UTC
    out.push(0);
    out.push(s.priority1);
    out.push(s.quality.class);
    out.push(s.quality.accuracy);
    out.extend_from_slice(&s.quality.variance.to_be_bytes());
    out.push(s.priority2);
    out.extend_from_slice(&s.grandmaster.to_be_bytes());
    out.extend_from_slice(&s.steps_removed.to_be_bytes());
    out.push(s.time_source);
    out
}

/// A Delay_Req (44 bytes) from our port identity.
pub fn build_delay_req(sdo_major: u8, domain: u8, clock_id: u64, port: u16, seq: u16) -> Vec<u8> {
    let mut h = header_for(TYPE_DELAY_REQ, SYNC_LEN, clock_id, port, seq);
    h.sdo_major = sdo_major;
    h.domain = domain;
    h.control = 1;
    h.log_interval = 0x7F;
    let mut out = Vec::with_capacity(SYNC_LEN);
    h.write(&mut out);
    out.extend_from_slice(&Timestamp::default().to_bytes());
    out
}

/// A Sync. `two_step` sets the flag (origin then usually zero and the time in the Follow_Up). Test/sender helper.
pub fn build_sync(clock_id: u64, port: u16, seq: u16, origin: Timestamp, two_step: bool, correction: i64) -> Vec<u8> {
    let mut h = header_for(TYPE_SYNC, SYNC_LEN, clock_id, port, seq);
    h.flags = if two_step { FLAG_TWO_STEP | FLAG_UNICAST } else { FLAG_UNICAST };
    h.correction = correction;
    h.control = 0;
    h.log_interval = -3;
    let mut out = Vec::with_capacity(SYNC_LEN);
    h.write(&mut out);
    out.extend_from_slice(&origin.to_bytes());
    out
}

/// A Follow_Up with the 802.1AS information TLV and `extra_tlvs` appended raw. Test/sender helper.
pub fn build_follow_up(clock_id: u64, port: u16, seq: u16, precise: Timestamp, correction: i64, extra_tlvs: &[u8]) -> Vec<u8> {
    let len = FOLLOW_UP_MIN_LEN + 32 + extra_tlvs.len();
    let mut h = header_for(TYPE_FOLLOW_UP, len, clock_id, port, seq);
    h.flags = FLAG_UNICAST;
    h.correction = correction;
    h.control = 2;
    h.log_interval = -3;
    let mut out = Vec::with_capacity(len);
    h.write(&mut out);
    out.extend_from_slice(&precise.to_bytes());
    out.extend_from_slice(&TLV_ORGANIZATION_EXTENSION.to_be_bytes());
    out.extend_from_slice(&28u16.to_be_bytes());
    out.extend_from_slice(&[0x00, 0x80, 0xC2, 0x00, 0x00, 0x01]);
    out.extend_from_slice(&[0u8; 22]);
    out.extend_from_slice(extra_tlvs);
    out
}

/// A Delay_Resp. Test/sender helper.
pub fn build_delay_resp(clock_id: u64, port: u16, seq: u16, receive: Timestamp, req_clock: u64, req_port: u16) -> Vec<u8> {
    let mut h = header_for(TYPE_DELAY_RESP, DELAY_RESP_LEN, clock_id, port, seq);
    h.control = 3;
    h.log_interval = -3;
    let mut out = Vec::with_capacity(DELAY_RESP_LEN);
    h.write(&mut out);
    out.extend_from_slice(&receive.to_bytes());
    out.extend_from_slice(&req_clock.to_be_bytes());
    out.extend_from_slice(&req_port.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn timestamp_u48() {
        // seconds 0x0001_0000_0002 (needs all 48 bits), nanos 999_999_999
        let b = hex("000100000002 3B9AC9FF");
        let t = Timestamp::parse(&b, 0).unwrap();
        assert_eq!(t.seconds, 0x0001_0000_0002);
        assert_eq!(t.nanos, 999_999_999);
        assert_eq!(t.to_ns(), Some(0x0001_0000_0002u64 * 1_000_000_000 + 999_999_999));
        assert_eq!(t.to_bytes().to_vec(), b);
        // nanoseconds out of range
        assert_eq!(Timestamp::parse(&hex("000000000000 3B9ACA00"), 0), None);
        // the largest 48-bit seconds do not fit u64 nanoseconds
        let max = Timestamp::parse(&hex("FFFFFFFFFFFF 00000000"), 0).unwrap();
        assert_eq!(max.seconds, (1u64 << 48) - 1);
        assert_eq!(max.to_ns(), None);
        // u64 round trip near the top of what fits
        let ns = u64::MAX - 5;
        assert_eq!(Timestamp::from_ns(ns).to_ns(), Some(ns));
        assert_eq!(Timestamp::parse(&hex("0000"), 0), None);
    }

    /// A Follow_Up shaped like an Apple device's: 44 bytes, the 802.1AS information TLV, then an Apple (00-0D-93)
    /// org-extension TLV whose data starts with a clock identity (nqptp reads one at byte 86). The Apple TLV's
    /// subtype and tail here are illustrative, not captured.
    #[test]
    fn apple_follow_up() {
        let b = hex(
            "18 02 0060 00 00 0408 0000000000010000 00000000 AABBCCFFFEDDEEFF 8005 1234 02 FD
             0000 0000 0064 1DCD6500
             0003 001C 0080C2 000001 00000000 0000 000000000000000000000000 00000000
             0003 0010 000D93 000004 AABBCCFFFEDDEEFF 0000",
        );
        let m = parse(&b).unwrap();
        assert_eq!(m.header.message_type, TYPE_FOLLOW_UP);
        assert_eq!(m.header.sdo_major, 1);
        assert_eq!(m.header.clock_id, 0xAABB_CCFF_FEDD_EEFF);
        assert_eq!(m.header.port, 0x8005);
        assert_eq!(m.header.sequence, 0x1234);
        assert_eq!(m.header.log_interval, -3);
        assert_eq!(m.header.correction_ns(), 1);
        match m.body {
            Body::FollowUp { precise_origin, info, tlvs } => {
                assert_eq!(precise_origin.to_ns(), Some(100 * 1_000_000_000 + 500_000_000));
                assert_eq!(info, Some(FollowUpInfo::default()));
                let all: Vec<_> = Tlvs::new(tlvs).collect();
                assert_eq!(all.len(), 2);
                let (org, sub, data) = all[1].organization().unwrap();
                assert_eq!((org, sub), (ORG_APPLE, 4));
                assert_eq!(&data[..8], &hex("AABBCCFFFEDDEEFF")[..]);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn announce_round_trip() {
        let spec = AnnounceSpec {
            sdo_major: 1,
            domain: 0,
            clock_id: 0x0011_22FF_FE33_4455,
            port: 32776,
            sequence: 7,
            grandmaster: 0x0011_22FF_FE33_4455,
            priority1: 247,
            priority2: 248,
            quality: ClockQuality { class: 248, accuracy: 254, variance: 0x436A },
            steps_removed: 0,
            time_source: 0xA0,
            log_interval: -2,
            flags: 0x0408,
        };
        let b = build_announce(&spec);
        assert_eq!(b.len(), ANNOUNCE_LEN);
        assert_eq!(b[0], 0x1B);
        let m = parse(&b).unwrap();
        assert_eq!(m.header.flags, 0x0408);
        assert_eq!(m.header.port, 32776);
        match m.body {
            Body::Announce(a) => {
                assert_eq!(a.priority1, 247);
                assert_eq!(a.priority2, 248);
                assert_eq!(a.gm_identity, spec.clock_id);
                assert_eq!(a.quality, spec.quality);
                assert_eq!(a.utc_offset, 37);
                assert_eq!(a.time_source, 0xA0);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn delay_req_resp() {
        let q = build_delay_req(1, 0, 42, 1, 9);
        assert_eq!(q.len(), 44);
        let m = parse(&q).unwrap();
        assert_eq!(m.header.message_type, TYPE_DELAY_REQ);
        assert_eq!(m.header.log_interval, 0x7F);
        let r = build_delay_resp(7, 1, 9, Timestamp { seconds: 5, nanos: 6 }, 42, 1);
        match parse(&r).unwrap().body {
            Body::DelayResp { receive, requesting_clock, requesting_port } => {
                assert_eq!(receive, Timestamp { seconds: 5, nanos: 6 });
                assert_eq!((requesting_clock, requesting_port), (42, 1));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn malformed() {
        assert_eq!(parse(&[]), Err(ParseError::TooShort));
        assert_eq!(parse(&[0u8; 33]), Err(ParseError::TooShort));
        let mut s = build_sync(1, 1, 1, Timestamp::default(), true, 0);
        s[1] = 0x01;
        assert_eq!(parse(&s), Err(ParseError::Version));
        let mut s = build_sync(1, 1, 1, Timestamp::default(), true, 0);
        s[3] = 200; // longer than the datagram
        assert_eq!(parse(&s), Err(ParseError::Length));
        s[3] = 10; // shorter than the header
        assert_eq!(parse(&s), Err(ParseError::Length));
        s[3] = 40; // a Sync needs 44
        assert_eq!(parse(&s), Err(ParseError::TooShort));
        let mut s = build_sync(1, 1, 1, Timestamp::default(), true, 0);
        s[40] = 0xFF; // nanoseconds ≥ 1e9
        assert_eq!(parse(&s), Err(ParseError::Timestamp));
        // a TLV whose length runs past the end is dropped, not read
        let mut f = build_follow_up(1, 1, 1, Timestamp::default(), 0, &[0x00, 0x03, 0xFF, 0xFF, 1, 2]);
        let n = f.len();
        f[2] = (n >> 8) as u8;
        f[3] = n as u8;
        match parse(&f).unwrap().body {
            Body::FollowUp { tlvs, .. } => assert_eq!(Tlvs::new(tlvs).count(), 1),
            other => panic!("{other:?}"),
        }
        // every truncation of every message type parses or errors, never panics
        let samples = [
            build_sync(1, 1, 1, Timestamp::from_ns(123), true, -5),
            build_follow_up(1, 1, 1, Timestamp::from_ns(123), 3, &[0, 3, 0, 2, 9, 9]),
            build_delay_resp(1, 1, 1, Timestamp::from_ns(1), 2, 3),
            build_delay_req(1, 0, 1, 1, 1),
        ];
        for s in samples.iter() {
            for cut in 0..=s.len() {
                let mut t = s[..cut].to_vec();
                let _ = parse(&t);
                if t.len() >= 4 {
                    t[2] = 0;
                    t[3] = cut as u8;
                    let _ = parse(&t);
                }
            }
        }
        // extra bytes past messageLength are ignored
        let mut s = build_sync(1, 1, 1, Timestamp::from_ns(77), false, 0);
        s.extend_from_slice(&[0xEE; 20]);
        assert!(matches!(parse(&s).unwrap().body, Body::Sync { origin } if origin.to_ns() == Some(77)));
    }

    #[test]
    fn negative_correction_and_phase_change() {
        let s = build_sync(1, 1, 1, Timestamp::default(), false, -3 * 65536);
        assert_eq!(parse(&s).unwrap().header.correction_ns(), -3);
        let mut tlv = vec![0x00, 0x03, 0x00, 0x1C, 0x00, 0x80, 0xC2, 0x00, 0x00, 0x01];
        tlv.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFE]); // csro −2
        tlv.extend_from_slice(&[0x00, 0x01]);
        tlv.extend_from_slice(&[0xFF; 11]);
        tlv.push(0xF0); // −16 scaled ns
        tlv.extend_from_slice(&[0x00, 0x00, 0x00, 0x05]);
        let t = Tlvs::new(&tlv).next().unwrap();
        let i = FollowUpInfo::from_tlv(&t).unwrap();
        assert_eq!(i.cumulative_scaled_rate_offset, -2);
        assert_eq!(i.gm_time_base_indicator, 1);
        assert_eq!(i.last_gm_phase_change, -16);
        assert_eq!(i.scaled_last_gm_freq_change, 5);
    }
}
