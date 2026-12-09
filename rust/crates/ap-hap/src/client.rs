//! The controller (sender) side of pair-setup and pair-verify, as an Apple device runs it. Used by
//! this crate's tests against the server and by a fake sender. Written from the protocol description
//! (pair_ap pair_homekit.c `client_setup_*`, `client_verify_*`) independently of [`crate::pairing`]:
//! it shares only TLV8, HKDF, the AEAD and the SRP premaster with it, all checked by known-answer tests.

use std::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use num_bigint::BigUint;
use sha2::{Digest, Sha512};
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret};

use crate::aead;
use crate::hkdf::hkdf_sha512;
use crate::pairing::PairError;
use crate::srp::{be_minimal, ct_eq, Group, SrpClient};
use crate::tlv8::{self, types};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientError {
    /// Malformed or unexpected response.
    Protocol(PairError),
    /// The accessory answered with a TLV Error item (the code).
    Rejected(u8),
    /// The accessory's SRP proof M2 is wrong.
    BadServerProof,
    /// The accessory's encrypted data did not decrypt, or its signature is wrong.
    BadServerSignature,
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientError::Protocol(e) => write!(f, "{e}"),
            ClientError::Rejected(c) => write!(f, "accessory rejected pairing (error {c})"),
            ClientError::BadServerProof => f.write_str("accessory SRP proof mismatch"),
            ClientError::BadServerSignature => f.write_str("accessory signature or encryption invalid"),
        }
    }
}

impl std::error::Error for ClientError {}

impl From<PairError> for ClientError {
    fn from(e: PairError) -> Self {
        ClientError::Protocol(e)
    }
}

impl From<tlv8::Tlv8Error> for ClientError {
    fn from(e: tlv8::Tlv8Error) -> Self {
        ClientError::Protocol(PairError::Tlv(e))
    }
}

fn rand32() -> Result<[u8; 32], ClientError> {
    let mut b = [0u8; 32];
    getrandom::getrandom(&mut b).map_err(|_| ClientError::Protocol(PairError::Random))?;
    Ok(b)
}

/// A controller's long-term identity.
#[derive(Clone)]
pub struct ControllerKeys {
    pub id: String,
    key: SigningKey,
}

impl ControllerKeys {
    pub fn from_seed(id: &str, seed: [u8; 32]) -> Self {
        ControllerKeys { id: id.to_owned(), key: SigningKey::from_bytes(&seed) }
    }

    pub fn generate(id: &str) -> Result<Self, ClientError> {
        Ok(Self::from_seed(id, rand32()?))
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }
}

/// What the client should do next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientStep {
    /// Send this body to the accessory.
    Send(Vec<u8>),
    /// Transient setup finished: encrypt with this 64-byte secret.
    TransientDone { shared_secret: Vec<u8> },
    /// PIN setup finished: the accessory's id and long-term key, for pair-verify.
    Paired { accessory_id: String, accessory_ltpk: [u8; 32] },
    /// Pair-verify finished: encrypt with this 32-byte secret.
    Verified { shared_secret: Vec<u8> },
}

fn check(items: &[(u8, Vec<u8>)], want_state: u8) -> Result<(), ClientError> {
    if let Some(code) = tlv8::get(items, types::ERROR) {
        return Err(ClientError::Rejected(code.first().copied().unwrap_or(0)));
    }
    match tlv8::get(items, types::STATE) {
        Some([s]) if *s == want_state => Ok(()),
        Some([s]) => Err(PairError::UnexpectedState(*s).into()),
        _ => Err(PairError::NoState.into()),
    }
}

fn sha512(parts: &[&[u8]]) -> Vec<u8> {
    let mut h = Sha512::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().to_vec()
}

enum SetupClientState {
    Start,
    SentM1 { a: [u8; 32] },
    SentM3 { key: Vec<u8>, expected_m2: Vec<u8> },
    SentM5 { key: Vec<u8> },
    Done,
}

/// Controller side of `/pair-setup`.
pub struct PairSetupClient {
    pin: String,
    keys: Option<ControllerKeys>,
    state: SetupClientState,
}

impl PairSetupClient {
    /// Transient setup (Flags = 0x10, PIN 3939), as AirPlay 2 senders do without a HomeKit pairing.
    pub fn transient() -> Self {
        PairSetupClient { pin: crate::pairing::DEFAULT_PIN.to_owned(), keys: None, state: SetupClientState::Start }
    }

    /// Normal setup with a PIN and a long-term controller key (M1-M6).
    pub fn with_pin(pin: &str, keys: ControllerKeys) -> Self {
        PairSetupClient { pin: pin.to_owned(), keys: Some(keys), state: SetupClientState::Start }
    }

    /// M1.
    pub fn start(&mut self) -> Result<Vec<u8>, ClientError> {
        let a = rand32()?;
        self.state = SetupClientState::SentM1 { a };
        let mut items: Vec<(u8, &[u8])> = vec![(types::STATE, &[1]), (types::METHOD, &[0])];
        if self.keys.is_none() {
            items.push((types::FLAGS, &[0x10]));
        }
        Ok(tlv8::encode(&items))
    }

    /// Processes M2, M4 or M6.
    pub fn handle(&mut self, body: &[u8]) -> Result<ClientStep, ClientError> {
        let items = tlv8::decode(body)?;
        match std::mem::replace(&mut self.state, SetupClientState::Done) {
            SetupClientState::SentM1 { a } => {
                check(&items, 2)?;
                let salt = tlv8::get(&items, types::SALT).ok_or(PairError::BadItem("Salt"))?;
                let b_pub = tlv8::get(&items, types::PUBLIC_KEY).ok_or(PairError::BadItem("PublicKey"))?;
                let grp = Group::rfc5054_3072();
                let srp = SrpClient::new(grp.clone(), b"Pair-Setup", self.pin.as_bytes(), &a);
                let s = srp.premaster::<Sha512>(salt, b_pub).map_err(|_| PairError::BadItem("PublicKey"))?;
                // K = H(S), M1 = H(H(N) ^ H(g) | H(I) | s | A | B | K), M2 = H(A | M1 | K), minimal forms
                let key = sha512(&[&be_minimal(&s)]);
                let hn = sha512(&[&be_minimal(grp.n())]);
                let hg = sha512(&[&be_minimal(grp.g())]);
                let hxor: Vec<u8> = hn.iter().zip(&hg).map(|(x, y)| x ^ y).collect();
                let a_pub = srp.public_key();
                let b_min = be_minimal(&BigUint::from_bytes_be(b_pub));
                let s_min = be_minimal(&BigUint::from_bytes_be(salt));
                let m1 = sha512(&[&hxor, &sha512(&[b"Pair-Setup"]), &s_min, &a_pub, &b_min, &key]);
                let expected_m2 = sha512(&[&a_pub, &m1, &key]);
                self.state = SetupClientState::SentM3 { key, expected_m2 };
                Ok(ClientStep::Send(tlv8::encode(&[
                    (types::STATE, &[3]),
                    (types::PUBLIC_KEY, &a_pub),
                    (types::PROOF, &m1),
                ])))
            }
            SetupClientState::SentM3 { key, expected_m2 } => {
                check(&items, 4)?;
                let m2 = tlv8::get(&items, types::PROOF).ok_or(PairError::BadItem("Proof"))?;
                if !ct_eq(m2, &expected_m2) {
                    return Err(ClientError::BadServerProof);
                }
                let Some(keys) = &self.keys else {
                    return Ok(ClientStep::TransientDone { shared_secret: key });
                };
                let x = hkdf_sha512(&key, b"Pair-Setup-Controller-Sign-Salt", b"Pair-Setup-Controller-Sign-Info");
                let ltpk = keys.public_key();
                let sig = keys.key.sign(&[&x[..], keys.id.as_bytes(), &ltpk].concat()).to_bytes();
                let sub = tlv8::encode(&[
                    (types::IDENTIFIER, keys.id.as_bytes()),
                    (types::PUBLIC_KEY, &ltpk),
                    (types::SIGNATURE, &sig),
                ]);
                let k = hkdf_sha512(&key, b"Pair-Setup-Encrypt-Salt", b"Pair-Setup-Encrypt-Info");
                let enc = aead::seal(&k, b"\0\0\0\0PS-Msg05", &[], &sub);
                self.state = SetupClientState::SentM5 { key };
                Ok(ClientStep::Send(tlv8::encode(&[(types::STATE, &[5]), (types::ENCRYPTED_DATA, &enc)])))
            }
            SetupClientState::SentM5 { key } => {
                check(&items, 6)?;
                let enc = tlv8::get(&items, types::ENCRYPTED_DATA).ok_or(PairError::BadItem("EncryptedData"))?;
                let k = hkdf_sha512(&key, b"Pair-Setup-Encrypt-Salt", b"Pair-Setup-Encrypt-Info");
                let plain = aead::open(&k, b"\0\0\0\0PS-Msg06", &[], enc).ok_or(ClientError::BadServerSignature)?;
                let sub = tlv8::decode(&plain)?;
                let acc_id = tlv8::get(&sub, types::IDENTIFIER).ok_or(PairError::BadItem("Identifier"))?;
                let acc_pk: [u8; 32] = tlv8::get(&sub, types::PUBLIC_KEY)
                    .and_then(|p| p.try_into().ok())
                    .ok_or(PairError::BadItem("PublicKey"))?;
                let sig = tlv8::get(&sub, types::SIGNATURE).ok_or(PairError::BadItem("Signature"))?;
                let x = hkdf_sha512(&key, b"Pair-Setup-Accessory-Sign-Salt", b"Pair-Setup-Accessory-Sign-Info");
                if !verify(&acc_pk, &[&x[..], acc_id, &acc_pk].concat(), sig) {
                    return Err(ClientError::BadServerSignature);
                }
                let accessory_id = String::from_utf8(acc_id.to_vec()).map_err(|_| PairError::BadItem("Identifier"))?;
                Ok(ClientStep::Paired { accessory_id, accessory_ltpk: acc_pk })
            }
            SetupClientState::Start | SetupClientState::Done => Err(PairError::UnexpectedState(0).into()),
        }
    }
}

fn verify(pk: &[u8; 32], msg: &[u8], sig: &[u8]) -> bool {
    let (Ok(vk), Ok(sig)) = (VerifyingKey::from_bytes(pk), <[u8; 64]>::try_from(sig)) else { return false };
    vk.verify_strict(msg, &Signature::from_bytes(&sig)).is_ok()
}

enum VerifyClientState {
    Start,
    SentM1 { secret: StaticSecret, our_eph: [u8; 32] },
    SentM3 { shared: [u8; 32] },
    Done,
}

/// Controller side of `/pair-verify`.
pub struct PairVerifyClient {
    keys: ControllerKeys,
    accessory_ltpk: Option<[u8; 32]>,
    state: VerifyClientState,
}

impl PairVerifyClient {
    /// `accessory_ltpk`: check the accessory's signature against this key (from a PIN setup, or its
    /// TXT `pk`); `None` skips the check.
    pub fn new(keys: ControllerKeys, accessory_ltpk: Option<[u8; 32]>) -> Self {
        PairVerifyClient { keys, accessory_ltpk, state: VerifyClientState::Start }
    }

    /// M1.
    pub fn start(&mut self) -> Result<Vec<u8>, ClientError> {
        let secret = StaticSecret::from(rand32()?);
        let our_eph = XPublicKey::from(&secret).to_bytes();
        self.state = VerifyClientState::SentM1 { secret, our_eph };
        Ok(tlv8::encode(&[(types::STATE, &[1]), (types::PUBLIC_KEY, &our_eph)]))
    }

    /// Processes M2 or M4.
    pub fn handle(&mut self, body: &[u8]) -> Result<ClientStep, ClientError> {
        let items = tlv8::decode(body)?;
        match std::mem::replace(&mut self.state, VerifyClientState::Done) {
            VerifyClientState::SentM1 { secret, our_eph } => {
                check(&items, 2)?;
                let their_eph: [u8; 32] = tlv8::get(&items, types::PUBLIC_KEY)
                    .and_then(|p| p.try_into().ok())
                    .ok_or(PairError::BadItem("PublicKey"))?;
                let shared = secret.diffie_hellman(&XPublicKey::from(their_eph)).to_bytes();
                let k = hkdf_sha512(&shared, b"Pair-Verify-Encrypt-Salt", b"Pair-Verify-Encrypt-Info");
                let enc = tlv8::get(&items, types::ENCRYPTED_DATA).ok_or(PairError::BadItem("EncryptedData"))?;
                let plain = aead::open(&k, b"\0\0\0\0PV-Msg02", &[], enc).ok_or(ClientError::BadServerSignature)?;
                let sub = tlv8::decode(&plain)?;
                let acc_id = tlv8::get(&sub, types::IDENTIFIER).ok_or(PairError::BadItem("Identifier"))?;
                let sig = tlv8::get(&sub, types::SIGNATURE).ok_or(PairError::BadItem("Signature"))?;
                if let Some(pk) = &self.accessory_ltpk {
                    if !verify(pk, &[&their_eph[..], acc_id, &our_eph].concat(), sig) {
                        return Err(ClientError::BadServerSignature);
                    }
                }
                let my_sig = self.keys.key.sign(&[&our_eph[..], self.keys.id.as_bytes(), &their_eph].concat()).to_bytes();
                let sub = tlv8::encode(&[(types::IDENTIFIER, self.keys.id.as_bytes()), (types::SIGNATURE, &my_sig)]);
                let enc = aead::seal(&k, b"\0\0\0\0PV-Msg03", &[], &sub);
                self.state = VerifyClientState::SentM3 { shared };
                Ok(ClientStep::Send(tlv8::encode(&[(types::STATE, &[3]), (types::ENCRYPTED_DATA, &enc)])))
            }
            VerifyClientState::SentM3 { shared } => {
                check(&items, 4)?;
                Ok(ClientStep::Verified { shared_secret: shared.to_vec() })
            }
            VerifyClientState::Start | VerifyClientState::Done => Err(PairError::UnexpectedState(0).into()),
        }
    }
}
