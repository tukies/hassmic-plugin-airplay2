//! Transient HAP pair-setup, client side (pair_homekit.c `client_setup_request1/2`,
//! `client_setup_response1/2`, and pair_ap client-example.c for the headers).
//!
//! - M1: `State=1, Method=0 (PairSetup), Flags=0x10 (Transient)` (TLV order as pair_ap writes it)
//! - M2: `State=2, Salt (16 bytes), PublicKey B (<= 384 bytes)`; an `Error` item means refusal
//! - M3: `State=3, PublicKey A, Proof M1`
//! - M4: `State=4, Proof M2 (64 bytes)`; the shared secret is the SRP session key K (64 bytes)
//!
//! Requests are `POST /pair-setup` with `Content-Type: application/octet-stream` and
//! `X-Apple-HKP: 4` (transient; client-example.c:112). The reply to M3 is still plain;
//! everything after it is encrypted (rtsp.c handle_pair_setup: "don't activate yet, the response
//! to this request is still plaintext").

use crate::rtsp::RtspClient;
use crate::srp::{group_3072, SrpClient, HAP_USERNAME};
use crate::tlv8::{self, T_ERROR, T_FLAGS, T_METHOD, T_PROOF, T_PUBLIC_KEY, T_SALT, T_STATE};

pub const TRANSIENT_PIN: &str = "3939";
pub const FLAG_TRANSIENT: u8 = 0x10;

/// The client side of transient pair-setup as two pure steps, so a test can drive it without I/O.
pub struct TransientSetup {
    pin: String,
    group: crate::srp::Group,
    session_key: Option<Vec<u8>>,
    expected_m2: Option<Vec<u8>>,
}

impl TransientSetup {
    pub fn new(pin: &str) -> Self {
        TransientSetup { pin: pin.to_string(), group: group_3072(), session_key: None, expected_m2: None }
    }

    pub fn m1(&self) -> Vec<u8> {
        tlv8::encode(&[(T_STATE, &[1]), (T_METHOD, &[0]), (T_FLAGS, &[FLAG_TRANSIENT])])
    }

    /// Process M2, produce M3.
    pub fn m3(&mut self, m2: &[u8]) -> Result<Vec<u8>, String> {
        let items = tlv8::decode(m2)?;
        check_state(&items, 2)?;
        let salt = tlv8::get(&items, T_SALT).ok_or("M2: no salt")?;
        if salt.len() != 16 {
            return Err(format!("M2: salt of {} bytes (pair_ap requires 16)", salt.len()));
        }
        let b = tlv8::get(&items, T_PUBLIC_KEY).ok_or("M2: no public key")?;
        if b.is_empty() || b.len() > self.group.n_len {
            return Err(format!("M2: public key of {} bytes", b.len()));
        }
        let client = SrpClient::new(&self.group, HAP_USERNAME.as_bytes(), self.pin.as_bytes())?;
        let sess = client.process_challenge::<sha2::Sha512>(salt, b).map_err(|e| e.to_string())?;
        let a = client.public_a();
        let out = tlv8::encode(&[(T_STATE, &[3]), (T_PUBLIC_KEY, &a), (T_PROOF, &sess.m1)]);
        self.expected_m2 = Some(sess.expected_m2.clone());
        self.session_key = Some(sess.key);
        Ok(out)
    }

    /// Process M4; returns the shared secret.
    pub fn finish(&mut self, m4: &[u8]) -> Result<Vec<u8>, String> {
        let items = tlv8::decode(m4)?;
        check_state(&items, 4)?;
        let proof = tlv8::get(&items, T_PROOF).ok_or("M4: no proof")?;
        let expected = self.expected_m2.as_ref().ok_or("M4 before M3")?;
        if proof.len() != 64 || !ct_eq(proof, expected) {
            return Err("M4: the receiver's SRP proof is wrong (PIN mismatch or SRP bug)".into());
        }
        self.session_key.clone().ok_or_else(|| "no session key".into())
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn check_state(items: &[(u8, Vec<u8>)], want: u8) -> Result<(), String> {
    if let Some(e) = tlv8::get(items, T_ERROR) {
        return Err(format!("M{want}: receiver sent Error {e:?}"));
    }
    match tlv8::get(items, T_STATE) {
        Some([s]) if *s == want => Ok(()),
        other => Err(format!("M{want}: State is {other:?}")),
    }
}

/// Run M1..M4 on `rtsp` (which must still be plain). Returns the shared secret.
pub fn pair_setup_transient(rtsp: &mut RtspClient, pin: &str) -> Result<Vec<u8>, String> {
    let mut s = TransientSetup::new(pin);
    let hdr = [("X-Apple-HKP", "4")];
    let ct = Some("application/octet-stream");
    let m2 = rtsp.request_ok("POST", "/pair-setup", &hdr, ct, &s.m1())?;
    let m3 = s.m3(&m2.body)?;
    let m4 = rtsp.request_ok("POST", "/pair-setup", &hdr, ct, &m3)?;
    s.finish(&m4.body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use num_bigint::BigUint;
    use sha2::{Digest, Sha512};

    /// A tiny SRP-6a server written from RFC 5054 / RFC 2945 directly (v = g^x, B = k*v + g^b,
    /// S = (A * v^u)^b), with pair_ap's hashing conventions, answering our client's M1 and M3.
    struct TinyServer {
        n: BigUint,
        g: BigUint,
        salt: [u8; 16],
        b: BigUint,
        b_pub: BigUint,
        v: BigUint,
        k: BigUint,
    }

    fn sha(parts: &[&[u8]]) -> Vec<u8> {
        let mut d = Sha512::new();
        for p in parts {
            d.update(p);
        }
        d.finalize().to_vec()
    }
    fn pad384(x: &BigUint) -> Vec<u8> {
        let b = x.to_bytes_be();
        let mut v = vec![0u8; 384 - b.len()];
        v.extend(b);
        v
    }

    impl TinyServer {
        fn new(pin: &str, salt: [u8; 16], b: BigUint) -> Self {
            let gr = group_3072();
            let (n, g) = (gr.n, gr.g);
            let k = BigUint::from_bytes_be(&sha(&[&pad384(&n), &pad384(&g)]));
            let x = BigUint::from_bytes_be(&sha(&[&BigUint::from_bytes_be(&salt).to_bytes_be(), &sha(&[b"Pair-Setup:", pin.as_bytes()])]));
            let v = g.modpow(&x, &n);
            let b_pub = (&k * &v + g.modpow(&b, &n)) % &n;
            TinyServer { n, g, salt, b, b_pub, v, k }
        }
        fn m2(&self, m1: &[u8]) -> Vec<u8> {
            let items = tlv8::decode(m1).unwrap();
            assert_eq!(tlv8::get(&items, T_STATE), Some(&[1u8][..]));
            assert_eq!(tlv8::get(&items, T_METHOD), Some(&[0u8][..]));
            assert_eq!(tlv8::get(&items, T_FLAGS), Some(&[0x10u8][..]));
            tlv8::encode(&[(T_STATE, &[2]), (T_SALT, &self.salt), (T_PUBLIC_KEY, &self.b_pub.to_bytes_be())])
        }
        /// Returns (M4, K) or panics if the client proof is wrong.
        fn m4(&self, m3: &[u8]) -> Result<(Vec<u8>, Vec<u8>), &'static str> {
            let items = tlv8::decode(m3).unwrap();
            let a_bytes = tlv8::get(&items, T_PUBLIC_KEY).unwrap();
            let m1 = tlv8::get(&items, T_PROOF).unwrap();
            let a_pub = BigUint::from_bytes_be(a_bytes);
            let u = BigUint::from_bytes_be(&sha(&[&pad384(&a_pub), &pad384(&self.b_pub)]));
            let s = (&a_pub * self.v.modpow(&u, &self.n)).modpow(&self.b, &self.n);
            let key = sha(&[&s.to_bytes_be()]);
            let hn = sha(&[&self.n.to_bytes_be()]);
            let hg = sha(&[&self.g.to_bytes_be()]);
            let x: Vec<u8> = hn.iter().zip(&hg).map(|(a, b)| a ^ b).collect();
            let want = sha(&[&x, &sha(&[b"Pair-Setup"]), &BigUint::from_bytes_be(&self.salt).to_bytes_be(), &a_pub.to_bytes_be(), &self.b_pub.to_bytes_be(), &key]);
            if want != m1 {
                return Err("bad client proof");
            }
            let _ = &self.k;
            let m2 = sha(&[&a_pub.to_bytes_be(), m1, &key]);
            Ok((tlv8::encode(&[(T_STATE, &[4]), (T_PROOF, &m2)]), key))
        }
    }

    #[test]
    fn client_against_tiny_rfc5054_server() {
        for round in 0..3u8 {
            let mut salt = [0x5Au8; 16];
            salt[0] = round.wrapping_mul(77).wrapping_add(1);
            let server = TinyServer::new("3939", salt, BigUint::from_bytes_be(&[round + 3; 32]));
            let mut c = TransientSetup::new("3939");
            let m2 = server.m2(&c.m1());
            let m3 = c.m3(&m2).unwrap();
            let (m4, server_key) = server.m4(&m3).unwrap();
            let k = c.finish(&m4).unwrap();
            assert_eq!(k.len(), 64);
            assert_eq!(k, server_key);
        }
    }

    #[test]
    fn wrong_pin_fails_both_ways() {
        let server = TinyServer::new("1234", [7; 16], BigUint::from(123456789u64));
        let mut c = TransientSetup::new("3939");
        let m3 = c.m3(&server.m2(&c.m1())).unwrap();
        assert!(server.m4(&m3).is_err());
        // a forged M4 is refused by the client
        let bad = tlv8::encode(&[(T_STATE, &[4]), (T_PROOF, &[0u8; 64])]);
        assert!(c.finish(&bad).is_err());
    }

    #[test]
    fn error_and_bad_state_are_reported() {
        let mut c = TransientSetup::new("3939");
        assert!(c.m3(&tlv8::encode(&[(T_STATE, &[2]), (T_ERROR, &[2])])).is_err());
        assert!(c.m3(&tlv8::encode(&[(T_STATE, &[4])])).is_err());
        assert!(c.m3(&tlv8::encode(&[(T_STATE, &[2]), (T_SALT, &[1; 15]), (T_PUBLIC_KEY, &[1])])).is_err());
        assert!(c.m3(&[0xFF]).is_err());
        assert!(c.finish(&tlv8::encode(&[(T_STATE, &[4]), (T_PROOF, &[0; 64])])).is_err());
    }
}
