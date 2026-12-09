//! HAP pairing server: `/pair-setup` (transient M1-M4 and PIN M1-M6) and `/pair-verify` (M1-M4).
//!
//! Behaviour follows pair_ap's `pair_server_homekit` (pair_homekit.c `server_setup_*`, `server_verify_*`)
//! as shairport-sync uses it (rtsp.c `handle_pair_setup`, `handle_pair_verify`), with a real Ed25519 identity
//! instead of pair_ap's key seeded from the device id.
//!
//! Return values of `handle`:
//! - `Ok((body, outcome))`: send `body` as `application/octet-stream` with status 200. This includes
//!   authentication failures, which HAP reports inside the TLV (`State`, `Error = 2`); the outcome is then
//!   [`PairOutcome::AuthFailed`].
//! - `Err(_)`: a malformed or out-of-sequence request; shairport-sync answers these with RTSP status 470.

use std::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::Sha512;
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret};

use crate::aead;
pub use crate::hkdf::hkdf_sha512;
use crate::srp::{self, Group, SrpServer};
use crate::tlv8::{self, errors, types};

/// The SRP username of HAP pair-setup.
pub const SRP_USERNAME: &str = "Pair-Setup";
/// The PIN used when none is configured (pair_ap `server_setup_new`).
pub const DEFAULT_PIN: &str = "3939";
/// PairingFlagsTransient (pair_homekit.c `enum pair_flags`).
pub const FLAG_TRANSIENT: u64 = 0x10;

// HKDF labels and nonces (pair_homekit.c `pair_keys_map`).
pub const PS_ENCRYPT_SALT: &str = "Pair-Setup-Encrypt-Salt";
pub const PS_ENCRYPT_INFO: &str = "Pair-Setup-Encrypt-Info";
pub const PS_CONTROLLER_SIGN_SALT: &str = "Pair-Setup-Controller-Sign-Salt";
pub const PS_CONTROLLER_SIGN_INFO: &str = "Pair-Setup-Controller-Sign-Info";
pub const PS_ACCESSORY_SIGN_SALT: &str = "Pair-Setup-Accessory-Sign-Salt";
pub const PS_ACCESSORY_SIGN_INFO: &str = "Pair-Setup-Accessory-Sign-Info";
pub const PV_ENCRYPT_SALT: &str = "Pair-Verify-Encrypt-Salt";
pub const PV_ENCRYPT_INFO: &str = "Pair-Verify-Encrypt-Info";
pub const NONCE_PS_M5: &[u8; 8] = b"PS-Msg05";
pub const NONCE_PS_M6: &[u8; 8] = b"PS-Msg06";
pub const NONCE_PV_M2: &[u8; 8] = b"PV-Msg02";
pub const NONCE_PV_M3: &[u8; 8] = b"PV-Msg03";

/// Longest pairing identifier we accept (pair_ap `PAIR_AP_DEVICE_ID_LEN_MAX` is 64 including the NUL).
pub const MAX_ID_LEN: usize = 63;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairError {
    /// The body is not valid TLV8.
    Tlv(tlv8::Tlv8Error),
    /// No State item, or one that is not a single byte.
    NoState,
    /// A state we do not expect now (the value is the received state).
    UnexpectedState(u8),
    /// A required item is missing or has the wrong size.
    BadItem(&'static str),
    /// The OS random number generator failed.
    Random,
}

impl fmt::Display for PairError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PairError::Tlv(e) => write!(f, "pairing: {e}"),
            PairError::NoState => f.write_str("pairing: missing or invalid State"),
            PairError::UnexpectedState(s) => write!(f, "pairing: unexpected state M{s}"),
            PairError::BadItem(what) => write!(f, "pairing: missing or invalid {what}"),
            PairError::Random => f.write_str("pairing: random number generator failed"),
        }
    }
}

impl std::error::Error for PairError {}

impl From<tlv8::Tlv8Error> for PairError {
    fn from(e: tlv8::Tlv8Error) -> Self {
        PairError::Tlv(e)
    }
}

fn random<const N: usize>() -> Result<[u8; N], PairError> {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).map_err(|_| PairError::Random)?;
    Ok(b)
}

/// The receiver's long-term identity: the AirPlay device id, the `pi` UUID and the Ed25519 key whose
/// public half is the `pk` TXT record.
#[derive(Clone)]
pub struct Identity {
    /// "AA:BB:CC:DD:EE:FF": the TXT `deviceid`, also the pairing identifier we sign with.
    pub device_id: String,
    /// A UUID string: the TXT `pi`.
    pub pi: String,
    key: SigningKey,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("device_id", &self.device_id)
            .field("pi", &self.pi)
            .field("public_key", &self.public_key())
            .finish_non_exhaustive()
    }
}

const IDENTITY_MAGIC: &[u8; 4] = b"API1";

impl Identity {
    /// A new random identity. Aborts if the OS random number generator fails (it does not on Linux
    /// 3.17+ or macOS); use [`Identity::try_generate`] to handle that case.
    pub fn generate() -> Self {
        match Self::try_generate() {
            Some(id) => id,
            None => std::process::abort(),
        }
    }

    /// A new random identity: a random locally administered unicast MAC-style device id, a random
    /// version 4 UUID and a random Ed25519 key.
    pub fn try_generate() -> Option<Self> {
        let mut mac: [u8; 6] = random().ok()?;
        mac[0] = (mac[0] & 0xfc) | 0x02; // locally administered, unicast
        let device_id = mac.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":");
        let mut u: [u8; 16] = random().ok()?;
        u[6] = (u[6] & 0x0f) | 0x40;
        u[8] = (u[8] & 0x3f) | 0x80;
        let pi = format_uuid(&u);
        let seed: [u8; 32] = random().ok()?;
        Some(Self::from_parts(device_id, pi, seed))
    }

    /// An identity from its parts (e.g. a device id from the real MAC address).
    pub fn from_parts(device_id: String, pi: String, ed25519_seed: [u8; 32]) -> Self {
        Identity { device_id, pi, key: SigningKey::from_bytes(&ed25519_seed) }
    }

    /// Serialises the identity for storage: `"API1" | len | device_id | len | pi | 32-byte Ed25519 seed`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let d = self.device_id.as_bytes();
        let p = self.pi.as_bytes();
        let mut out = Vec::with_capacity(4 + 2 + d.len() + p.len() + 32);
        out.extend_from_slice(IDENTITY_MAGIC);
        let dlen = u8::try_from(d.len()).unwrap_or(0);
        out.push(dlen);
        out.extend_from_slice(d.get(..usize::from(dlen)).unwrap_or_default());
        let plen = u8::try_from(p.len()).unwrap_or(0);
        out.push(plen);
        out.extend_from_slice(p.get(..usize::from(plen)).unwrap_or_default());
        out.extend_from_slice(&self.key.to_bytes());
        out
    }

    /// Parses [`Identity::to_bytes`] output. `None` if it is malformed.
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        let rest = b.strip_prefix(IDENTITY_MAGIC)?;
        let (&dlen, rest) = rest.split_first()?;
        let (d, rest) = split_checked(rest, usize::from(dlen))?;
        let (&plen, rest) = rest.split_first()?;
        let (p, rest) = split_checked(rest, usize::from(plen))?;
        let seed: [u8; 32] = rest.try_into().ok()?;
        let device_id = std::str::from_utf8(d).ok()?.to_owned();
        let pi = std::str::from_utf8(p).ok()?.to_owned();
        if device_id.is_empty() || device_id.len() > MAX_ID_LEN {
            return None;
        }
        Some(Self::from_parts(device_id, pi, seed))
    }

    /// The Ed25519 public key (TXT `pk`, hex encoded there).
    pub fn public_key(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    pub fn sign(&self, m: &[u8]) -> [u8; 64] {
        self.key.sign(m).to_bytes()
    }
}

fn split_checked(b: &[u8], n: usize) -> Option<(&[u8], &[u8])> {
    if b.len() < n {
        None
    } else {
        Some(b.split_at(n))
    }
}

fn format_uuid(u: &[u8; 16]) -> String {
    let h: String = u.iter().map(|b| format!("{b:02X}")).collect();
    let part = |r: std::ops::Range<usize>| h.get(r).unwrap_or_default().to_owned();
    format!("{}-{}-{}-{}-{}", part(0..8), part(8..12), part(12..16), part(16..20), part(20..32))
}

/// A controller (iPhone, Mac, ...) that completed a PIN pair-setup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Controller {
    /// Its pairing identifier (usually a UUID string).
    pub id: String,
    /// Its long-term Ed25519 public key.
    pub ltpk: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairOutcome {
    /// More messages follow.
    Continue,
    /// The pairing step produced a session secret: a transient pair-setup (M4, `shared_secret` is the
    /// 64-byte SRP session key K) or a pair-verify (M4, the 32-byte X25519 secret). Send the body in
    /// plaintext, then encrypt the connection with [`crate::channel::SecureChannel::new`].
    Done { shared_secret: Vec<u8>, transient: bool },
    /// A PIN pair-setup finished (M6). No secret: the controller runs pair-verify next. Keep the
    /// controller if pair-verify should check its signature later.
    Paired(Controller),
    /// Authentication failed (wrong PIN, bad signature); the body is the TLV error to send.
    AuthFailed,
}

fn state_of(items: &[(u8, Vec<u8>)]) -> Result<u8, PairError> {
    match tlv8::get(items, types::STATE) {
        Some([s]) => Ok(*s),
        _ => Err(PairError::NoState),
    }
}

fn error_tlv(state: u8) -> Vec<u8> {
    tlv8::encode(&[(types::STATE, &[state]), (types::ERROR, &[errors::AUTHENTICATION])])
}

fn hkdf_key(ikm: &[u8], salt: &str, info: &str) -> [u8; 32] {
    hkdf_sha512(ikm, salt.as_bytes(), info.as_bytes())
}

fn verify_sig(ltpk: &[u8; 32], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(ltpk) else { return false };
    let Ok(sig) = <[u8; 64]>::try_from(sig) else { return false };
    vk.verify_strict(msg, &Signature::from_bytes(&sig)).is_ok()
}

enum SetupState {
    Idle,
    /// M2 sent, waiting for M3.
    SentM2 { srp: Box<SrpServer>, transient: bool },
    /// M4 sent (PIN setup), waiting for M5.
    SentM4 { key: Vec<u8> },
    Done,
}

/// `/pair-setup` server state for one connection.
pub struct PairSetup {
    pin: String,
    state: SetupState,
}

impl Default for PairSetup {
    fn default() -> Self {
        Self::new()
    }
}

impl PairSetup {
    /// PIN "3939" (pair_ap's default), transient setups allowed.
    pub fn new() -> Self {
        Self::with_pin(DEFAULT_PIN)
    }

    pub fn with_pin(pin: &str) -> Self {
        PairSetup { pin: pin.to_owned(), state: SetupState::Idle }
    }

    /// Handles one `/pair-setup` request body. See the module docs for how to answer.
    pub fn handle(&mut self, id: &Identity, body: &[u8]) -> Result<(Vec<u8>, PairOutcome), PairError> {
        let items = tlv8::decode(body)?;
        let st = state_of(&items)?;
        // Steps set the next state on success; a failed authentication leaves Idle (restart at M1);
        // a malformed request keeps the state it found.
        let prev = std::mem::replace(&mut self.state, SetupState::Idle);
        let res = match (st, &prev) {
            // M1 always (re)starts a setup.
            (1, _) => self.m1(&items),
            (3, SetupState::SentM2 { srp, transient }) => self.m3(&items, srp, *transient),
            (5, SetupState::SentM4 { key }) => self.m5(id, &items, key),
            (s, _) => Err(PairError::UnexpectedState(s)),
        };
        if res.is_err() {
            self.state = prev;
        }
        res
    }

    fn m1(&mut self, items: &[(u8, Vec<u8>)]) -> Result<(Vec<u8>, PairOutcome), PairError> {
        if tlv8::get(items, types::METHOD) != Some(&[0u8][..]) {
            return Err(PairError::BadItem("Method"));
        }
        let transient = tlv8::get_uint(items, types::FLAGS).is_some_and(|f| f & FLAG_TRANSIENT != 0);

        // A 16-byte salt with a non-zero first byte, so its minimal and full forms are the same.
        let mut salt: [u8; 16] = random()?;
        salt[0] |= 0x80;
        let grp = Group::rfc5054_3072();
        let n_len = grp.n_len();
        // Pick b so that B has no leading zero byte: then every encoding of B agrees.
        let x = srp::compute_x::<Sha512>(&salt, SRP_USERNAME.as_bytes(), self.pin.as_bytes());
        let v = srp::compute_verifier(&grp, &x);
        let mut srp = None;
        for _ in 0..16 {
            let b: [u8; 32] = random()?;
            let s = SrpServer::with_verifier::<Sha512>(grp.clone(), SRP_USERNAME.as_bytes(), &salt, v.clone(), &b);
            if s.public_key().len() == n_len {
                srp = Some(s);
                break;
            }
        }
        let srp = srp.ok_or(PairError::Random)?;
        let b_pub = srp.public_key();
        let body = tlv8::encode(&[(types::STATE, &[2]), (types::SALT, &salt), (types::PUBLIC_KEY, &b_pub)]);
        self.state = SetupState::SentM2 { srp: Box::new(srp), transient };
        Ok((body, PairOutcome::Continue))
    }

    fn m3(&mut self, items: &[(u8, Vec<u8>)], srp: &SrpServer, transient: bool) -> Result<(Vec<u8>, PairOutcome), PairError> {
        let a_pub = tlv8::get(items, types::PUBLIC_KEY)
            .filter(|a| !a.is_empty() && a.len() <= srp.group().n_len())
            .ok_or(PairError::BadItem("PublicKey"))?;
        let m1 = tlv8::get(items, types::PROOF).filter(|p| p.len() == 64).ok_or(PairError::BadItem("Proof"))?;
        let session = match srp.verify_client::<Sha512>(a_pub, m1) {
            Ok(s) => s,
            Err(_) => return Ok((error_tlv(4), PairOutcome::AuthFailed)),
        };
        let body = tlv8::encode(&[(types::STATE, &[4]), (types::PROOF, &session.m2)]);
        if transient {
            self.state = SetupState::Done;
            Ok((body, PairOutcome::Done { shared_secret: session.key, transient: true }))
        } else {
            self.state = SetupState::SentM4 { key: session.key };
            Ok((body, PairOutcome::Continue))
        }
    }

    fn m5(&mut self, id: &Identity, items: &[(u8, Vec<u8>)], key: &[u8]) -> Result<(Vec<u8>, PairOutcome), PairError> {
        let enc = tlv8::get(items, types::ENCRYPTED_DATA)
            .filter(|e| e.len() >= aead::TAG_LEN)
            .ok_or(PairError::BadItem("EncryptedData"))?;
        let k = hkdf_key(key, PS_ENCRYPT_SALT, PS_ENCRYPT_INFO);
        let Some(plain) = aead::open(&k, &aead::label_nonce(NONCE_PS_M5), &[], enc) else {
            return Ok((error_tlv(6), PairOutcome::AuthFailed));
        };
        let sub = tlv8::decode(&plain)?;
        let ctrl_id = tlv8::get(&sub, types::IDENTIFIER)
            .filter(|i| !i.is_empty() && i.len() <= MAX_ID_LEN)
            .ok_or(PairError::BadItem("Identifier"))?;
        let ltpk: [u8; 32] = tlv8::get(&sub, types::PUBLIC_KEY)
            .and_then(|p| p.try_into().ok())
            .ok_or(PairError::BadItem("PublicKey"))?;
        let sig = tlv8::get(&sub, types::SIGNATURE).filter(|s| s.len() == 64).ok_or(PairError::BadItem("Signature"))?;
        let ctrl_name = std::str::from_utf8(ctrl_id).map_err(|_| PairError::BadItem("Identifier"))?.to_owned();

        // iOSDeviceInfo = iOSDeviceX | iOSDevicePairingID | iOSDeviceLTPK
        let ios_x = hkdf_key(key, PS_CONTROLLER_SIGN_SALT, PS_CONTROLLER_SIGN_INFO);
        let info = [&ios_x[..], ctrl_id, &ltpk].concat();
        if !verify_sig(&ltpk, &info, sig) {
            return Ok((error_tlv(6), PairOutcome::AuthFailed));
        }

        // AccessoryInfo = AccessoryX | AccessoryPairingID | AccessoryLTPK
        let acc_x = hkdf_key(key, PS_ACCESSORY_SIGN_SALT, PS_ACCESSORY_SIGN_INFO);
        let our_pk = id.public_key();
        let acc_info = [&acc_x[..], id.device_id.as_bytes(), &our_pk].concat();
        let our_sig = id.sign(&acc_info);
        let sub = tlv8::encode(&[
            (types::IDENTIFIER, id.device_id.as_bytes()),
            (types::SIGNATURE, &our_sig),
            (types::PUBLIC_KEY, &our_pk),
        ]);
        let sealed = aead::seal(&k, &aead::label_nonce(NONCE_PS_M6), &[], &sub);
        let body = tlv8::encode(&[(types::STATE, &[6]), (types::ENCRYPTED_DATA, &sealed)]);
        self.state = SetupState::Done;
        Ok((body, PairOutcome::Paired(Controller { id: ctrl_name, ltpk })))
    }
}

enum VerifyState {
    Idle,
    /// M2 sent, waiting for M3.
    SentM2 { shared: [u8; 32], our_eph: [u8; 32], their_eph: [u8; 32] },
    Done,
}

/// `/pair-verify` server state for one connection.
pub struct PairVerify {
    /// `None`: accept any controller's M3 signature unchecked, as shairport-sync does (it passes no
    /// lookup callback to pair_ap, so `verify_client_signature` is false). `Some`: only these.
    controllers: Option<Vec<Controller>>,
    state: VerifyState,
}

impl Default for PairVerify {
    fn default() -> Self {
        Self::new()
    }
}

impl PairVerify {
    /// Accepts any controller (shairport-sync behaviour; needed for transient-only senders that never
    /// ran a PIN setup with us).
    pub fn new() -> Self {
        PairVerify { controllers: None, state: VerifyState::Idle }
    }

    /// Only controllers in `known` pass M3; their signature is checked against the stored LTPK.
    pub fn with_controllers(known: Vec<Controller>) -> Self {
        PairVerify { controllers: Some(known), state: VerifyState::Idle }
    }

    /// Handles one `/pair-verify` request body. See the module docs for how to answer.
    pub fn handle(&mut self, id: &Identity, body: &[u8]) -> Result<(Vec<u8>, PairOutcome), PairError> {
        let items = tlv8::decode(body)?;
        let st = state_of(&items)?;
        let prev = std::mem::replace(&mut self.state, VerifyState::Idle);
        let res = match (st, &prev) {
            (1, _) => self.m1(id, &items),
            (3, VerifyState::SentM2 { shared, our_eph, their_eph }) => self.m3(&items, shared, our_eph, their_eph),
            (s, _) => Err(PairError::UnexpectedState(s)),
        };
        if res.is_err() {
            self.state = prev;
        }
        res
    }

    fn m1(&mut self, id: &Identity, items: &[(u8, Vec<u8>)]) -> Result<(Vec<u8>, PairOutcome), PairError> {
        let their_eph: [u8; 32] = tlv8::get(items, types::PUBLIC_KEY)
            .and_then(|p| p.try_into().ok())
            .ok_or(PairError::BadItem("PublicKey"))?;
        let secret = StaticSecret::from(random::<32>()?);
        let our_eph = XPublicKey::from(&secret).to_bytes();
        let shared = secret.diffie_hellman(&XPublicKey::from(their_eph));
        if !shared.was_contributory() {
            return Err(PairError::BadItem("PublicKey"));
        }
        let shared = shared.to_bytes();

        // AccessoryInfo = our ephemeral key | AccessoryPairingID | their ephemeral key
        let info = [&our_eph[..], id.device_id.as_bytes(), &their_eph].concat();
        let sig = id.sign(&info);
        let sub = tlv8::encode(&[(types::IDENTIFIER, id.device_id.as_bytes()), (types::SIGNATURE, &sig)]);
        let k = hkdf_key(&shared, PV_ENCRYPT_SALT, PV_ENCRYPT_INFO);
        let sealed = aead::seal(&k, &aead::label_nonce(NONCE_PV_M2), &[], &sub);
        let body = tlv8::encode(&[(types::STATE, &[2]), (types::PUBLIC_KEY, &our_eph), (types::ENCRYPTED_DATA, &sealed)]);
        self.state = VerifyState::SentM2 { shared, our_eph, their_eph };
        Ok((body, PairOutcome::Continue))
    }

    fn m3(
        &mut self,
        items: &[(u8, Vec<u8>)],
        shared: &[u8; 32],
        our_eph: &[u8; 32],
        their_eph: &[u8; 32],
    ) -> Result<(Vec<u8>, PairOutcome), PairError> {
        let enc = tlv8::get(items, types::ENCRYPTED_DATA)
            .filter(|e| e.len() >= aead::TAG_LEN)
            .ok_or(PairError::BadItem("EncryptedData"))?;
        let k = hkdf_key(shared, PV_ENCRYPT_SALT, PV_ENCRYPT_INFO);
        let Some(plain) = aead::open(&k, &aead::label_nonce(NONCE_PV_M3), &[], enc) else {
            return Ok((error_tlv(4), PairOutcome::AuthFailed));
        };
        let sub = tlv8::decode(&plain)?;
        let ctrl_id = tlv8::get(&sub, types::IDENTIFIER).ok_or(PairError::BadItem("Identifier"))?;
        let sig = tlv8::get(&sub, types::SIGNATURE).filter(|s| s.len() == 64).ok_or(PairError::BadItem("Signature"))?;

        if let Some(known) = &self.controllers {
            // iOSDeviceInfo = their ephemeral key | iOSDevicePairingID | our ephemeral key
            let info = [&their_eph[..], ctrl_id, &our_eph[..]].concat();
            let ok = known
                .iter()
                .find(|c| c.id.as_bytes() == ctrl_id)
                .is_some_and(|c| verify_sig(&c.ltpk, &info, sig));
            if !ok {
                return Ok((error_tlv(4), PairOutcome::AuthFailed));
            }
        }
        self.state = VerifyState::Done;
        let body = tlv8::encode(&[(types::STATE, &[4])]);
        Ok((body, PairOutcome::Done { shared_secret: shared.to_vec(), transient: false }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_roundtrip() {
        let id = Identity::generate();
        assert_eq!(id.device_id.len(), 17);
        assert_eq!(id.pi.len(), 36);
        let b = id.to_bytes();
        let back = Identity::from_bytes(&b).unwrap();
        assert_eq!(back.device_id, id.device_id);
        assert_eq!(back.pi, id.pi);
        assert_eq!(back.public_key(), id.public_key());
        assert_eq!(back.sign(b"x"), id.sign(b"x"));
        for n in 0..b.len() {
            assert!(Identity::from_bytes(&b[..n]).is_none());
        }
        let mut longer = b.clone();
        longer.push(0);
        assert!(Identity::from_bytes(&longer).is_none());
    }

    #[test]
    fn identity_signature_verifies() {
        let id = Identity::from_parts("AA:BB:CC:DD:EE:FF".into(), "x".into(), [9; 32]);
        let sig = id.sign(b"hello");
        assert!(verify_sig(&id.public_key(), b"hello", &sig));
        assert!(!verify_sig(&id.public_key(), b"hellO", &sig));
    }

    #[test]
    fn out_of_sequence_and_garbage() {
        let id = Identity::generate();
        let mut ps = PairSetup::new();
        assert_eq!(ps.handle(&id, &[]).err(), Some(PairError::NoState));
        assert_eq!(ps.handle(&id, &[6, 1, 3]).err(), Some(PairError::UnexpectedState(3)));
        assert_eq!(ps.handle(&id, &[6, 1, 5]).err(), Some(PairError::UnexpectedState(5)));
        assert_eq!(ps.handle(&id, &[6, 1, 1]).err(), Some(PairError::BadItem("Method")));
        assert!(matches!(ps.handle(&id, &[6, 2, 1]), Err(PairError::Tlv(_))));
        let mut pv = PairVerify::new();
        assert_eq!(pv.handle(&id, &[6, 1, 3]).err(), Some(PairError::UnexpectedState(3)));
        assert_eq!(pv.handle(&id, &[6, 1, 1]).err(), Some(PairError::BadItem("PublicKey")));
        // low-order X25519 point (all zero) is refused
        let mut m1 = vec![6, 1, 1, 3, 32];
        m1.extend_from_slice(&[0; 32]);
        assert_eq!(pv.handle(&id, &m1).err(), Some(PairError::BadItem("PublicKey")));
    }

    #[test]
    fn m1_response_shape() {
        let id = Identity::generate();
        let mut ps = PairSetup::new();
        let (body, out) = ps.handle(&id, &tlv8::encode(&[(types::STATE, &[1]), (types::METHOD, &[0])])).unwrap();
        assert_eq!(out, PairOutcome::Continue);
        let items = tlv8::decode(&body).unwrap();
        assert_eq!(tlv8::get(&items, types::STATE), Some(&[2u8][..]));
        assert_eq!(tlv8::get(&items, types::SALT).map(<[u8]>::len), Some(16));
        assert_eq!(tlv8::get(&items, types::PUBLIC_KEY).map(<[u8]>::len), Some(384));
        // M3 with a malformed proof is a protocol error, the state stays at M2
        let bad = tlv8::encode(&[(types::STATE, &[3]), (types::PUBLIC_KEY, &[1; 384]), (types::PROOF, &[0; 10])]);
        assert_eq!(ps.handle(&id, &bad).err(), Some(PairError::BadItem("Proof")));
    }
}
