//! SRP-6a, with the hash and group as parameters, encoded exactly as pair_ap / csrp do it
//! (pair_homekit.c `calculate_x`, `calculate_M`, `calculate_H_AMK`, `srp_verifier_new`; pair.c `H_nn_pad`,
//! `H_ns`, `update_hash_n`, `hash_num`):
//!
//! - `k = H(N | PAD(g))`, `u = H(PAD(A) | PAD(B))` (PAD = left-pad with zeros to the length of N)
//! - `x = H(s | H(I | ":" | P))`, `v = g^x`
//! - `B = (k*v + g^b) mod N`, server `S = (A * v^u)^b mod N`, client `S = (B - k*g^x)^(a + u*x) mod N`
//! - `K = H(S)`, `M1 = H(H(N) xor H(g) | H(I) | s | A | B | K)`, `M2 = H(A | M1 | K)`
//!
//! Every number hashed outside PAD is in its minimal big-endian form (no leading zero bytes).
//! For AirPlay: group 3072-bit (RFC 5054, g = 5), SHA-512, `I = "Pair-Setup"`, `P` = the PIN.
//!
//! Implementations differ on whether the leading zero bytes of S, A and B are hashed into K / M1 / M2,
//! which shows only about once in 256 pairings. The server tries pair_ap's minimal form first, then
//! the padded forms, and answers with M2 in whichever form the client's M1 used.

use num_bigint::BigUint;
use sha2::Digest;
use subtle::ConstantTimeEq;

use std::fmt;

const fn hex_val(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => panic!("bad hex digit"), // compile-time only
    }
}

const fn hex_array<const L: usize>(s: &str) -> [u8; L] {
    let b = s.as_bytes();
    assert!(b.len() == 2 * L, "hex length");
    let mut out = [0u8; L];
    let mut i = 0;
    while i < L {
        out[i] = (hex_val(b[2 * i]) << 4) | hex_val(b[2 * i + 1]);
        i += 1;
    }
    out
}

/// RFC 5054 appendix A, 1024-bit group (g = 2). Used for the RFC 5054 appendix B test vectors.
const N_1024: [u8; 128] = hex_array(concat!(
    "EEAF0AB9ADB38DD69C33F80AFA8FC5E86072618775FF3C0B9EA2314C9C256576D674DF7496EA81D3383B4813D692C6E0",
    "E0D5D8E250B98BE48E495C1D6089DAD15DC7D7B46154D6B6CE8EF4AD69B15D4982559B297BCF1885C529F566660E57EC",
    "68EDBC3C05726CC02FD4CBF4976EAA9AFD5138FE8376435B9FC61D2FC0EB06E3"
));

/// RFC 5054 appendix A, 3072-bit group (g = 5). The HomeKit / AirPlay 2 group.
const N_3072: [u8; 384] = hex_array(concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD",
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F",
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B",
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA0510",
    "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7",
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200C",
    "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF"
));

/// An SRP group: safe prime N and generator g.
#[derive(Clone, Debug)]
pub struct Group {
    n: BigUint,
    g: BigUint,
    n_len: usize,
}

impl Group {
    /// RFC 5054 1024-bit group, g = 2.
    pub fn rfc5054_1024() -> Self {
        Self::from_be(&N_1024, 2)
    }

    /// RFC 5054 3072-bit group, g = 5 (HAP / AirPlay 2).
    pub fn rfc5054_3072() -> Self {
        Self::from_be(&N_3072, 5)
    }

    fn from_be(n: &[u8], g: u32) -> Self {
        let n = BigUint::from_bytes_be(n);
        let n_len = be_minimal(&n).len();
        Group { n, g: BigUint::from(g), n_len }
    }

    pub fn n(&self) -> &BigUint {
        &self.n
    }

    pub fn g(&self) -> &BigUint {
        &self.g
    }

    /// Length of N in bytes (384 for the 3072-bit group).
    pub fn n_len(&self) -> usize {
        self.n_len
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SrpError {
    /// The peer's public key is empty, longer than N, or 0 mod N.
    BadPublicKey,
    /// u = 0.
    BadScrambler,
    /// The peer's proof does not match.
    BadProof,
}

impl fmt::Display for SrpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SrpError::BadPublicKey => "invalid SRP public key",
            SrpError::BadScrambler => "SRP scrambler u is zero",
            SrpError::BadProof => "SRP proof mismatch",
        })
    }
}

impl std::error::Error for SrpError {}

fn is_zero(n: &BigUint) -> bool {
    n.bits() == 0
}

/// Minimal big-endian bytes; empty for zero (as `BN_bn2bin` / `gcry_mpi_print` give it).
pub fn be_minimal(n: &BigUint) -> Vec<u8> {
    if is_zero(n) {
        Vec::new()
    } else {
        n.to_bytes_be()
    }
}

/// Big-endian bytes left-padded with zeros to `len`. `None` if `n` does not fit.
pub fn be_padded(n: &BigUint, len: usize) -> Option<Vec<u8>> {
    let m = be_minimal(n);
    let pad = len.checked_sub(m.len())?;
    let mut out = vec![0u8; pad];
    out.extend_from_slice(&m);
    Some(out)
}

fn hash_parts<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
    let mut h = D::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().to_vec()
}

/// `k = H(N | PAD(g))`.
pub fn compute_k<D: Digest>(grp: &Group) -> BigUint {
    let n = be_minimal(&grp.n);
    let g = be_padded(&grp.g, grp.n_len).unwrap_or_default();
    BigUint::from_bytes_be(&hash_parts::<D>(&[&n, &g]))
}

/// `u = H(PAD(A) | PAD(B))`. `None` if A or B is longer than N.
pub fn compute_u<D: Digest>(grp: &Group, a_pub: &BigUint, b_pub: &BigUint) -> Option<BigUint> {
    let a = be_padded(a_pub, grp.n_len)?;
    let b = be_padded(b_pub, grp.n_len)?;
    Some(BigUint::from_bytes_be(&hash_parts::<D>(&[&a, &b])))
}

/// `x = H(s | H(I | ":" | P))`, s in minimal form (pair_ap `H_ns` on the salt as a bignum).
pub fn compute_x<D: Digest>(salt: &[u8], username: &[u8], password: &[u8]) -> BigUint {
    let inner = hash_parts::<D>(&[username, b":", password]);
    let s = be_minimal(&BigUint::from_bytes_be(salt));
    BigUint::from_bytes_be(&hash_parts::<D>(&[&s, &inner]))
}

/// `v = g^x mod N`.
pub fn compute_verifier(grp: &Group, x: &BigUint) -> BigUint {
    grp.g.modpow(x, &grp.n)
}

/// `M1 = H(H(N) xor H(g) | H(I) | s | A | B | K)` with the given byte forms of A and B.
pub fn compute_m1<D: Digest>(grp: &Group, username: &[u8], salt: &[u8], a: &[u8], b: &[u8], key: &[u8]) -> Vec<u8> {
    let hn = hash_parts::<D>(&[&be_minimal(&grp.n)]);
    let hg = hash_parts::<D>(&[&be_minimal(&grp.g)]);
    let x: Vec<u8> = hn.iter().zip(hg.iter()).map(|(p, q)| p ^ q).collect();
    let hi = hash_parts::<D>(&[username]);
    let s = be_minimal(&BigUint::from_bytes_be(salt));
    hash_parts::<D>(&[&x, &hi, &s, a, b, key])
}

/// `M2 = H(A | M1 | K)`.
pub fn compute_m2<D: Digest>(a: &[u8], m1: &[u8], key: &[u8]) -> Vec<u8> {
    hash_parts::<D>(&[a, m1, key])
}

/// The server half of SRP-6a.
pub struct SrpServer {
    grp: Group,
    username: Vec<u8>,
    salt: Vec<u8>,
    v: BigUint,
    b: BigUint,
    b_pub: BigUint,
}

/// What a successful verification yields.
#[derive(Clone)]
pub struct SrpSession {
    /// K = H(S), the session key (64 bytes with SHA-512).
    pub key: Vec<u8>,
    /// M2, the server's proof to send back.
    pub m2: Vec<u8>,
}

impl SrpServer {
    /// Starts a session: computes `v` from the password and salt, and `B` from the secret `b`.
    pub fn new<D: Digest>(grp: Group, username: &[u8], password: &[u8], salt: &[u8], b: &[u8]) -> Self {
        let x = compute_x::<D>(salt, username, password);
        let v = compute_verifier(&grp, &x);
        Self::with_verifier::<D>(grp, username, salt, v, b)
    }

    /// Starts a session from a stored verifier.
    pub fn with_verifier<D: Digest>(grp: Group, username: &[u8], salt: &[u8], v: BigUint, b: &[u8]) -> Self {
        let b = BigUint::from_bytes_be(b);
        let k = compute_k::<D>(&grp);
        let b_pub = (k * &v + grp.g.modpow(&b, &grp.n)) % &grp.n;
        SrpServer { grp, username: username.to_vec(), salt: salt.to_vec(), v, b, b_pub }
    }

    /// B in minimal form, as pair_ap sends it.
    pub fn public_key(&self) -> Vec<u8> {
        be_minimal(&self.b_pub)
    }

    pub fn group(&self) -> &Group {
        &self.grp
    }

    /// The verifier v.
    pub fn verifier(&self) -> &BigUint {
        &self.v
    }

    /// `S = (A * v^u)^b mod N` after the SRP-6a safety checks.
    pub fn premaster<D: Digest>(&self, a_pub: &[u8]) -> Result<BigUint, SrpError> {
        if a_pub.is_empty() || a_pub.len() > self.grp.n_len {
            return Err(SrpError::BadPublicKey);
        }
        let a = BigUint::from_bytes_be(a_pub);
        if is_zero(&(&a % &self.grp.n)) {
            return Err(SrpError::BadPublicKey);
        }
        let u = compute_u::<D>(&self.grp, &a, &self.b_pub).ok_or(SrpError::BadPublicKey)?;
        if is_zero(&u) {
            return Err(SrpError::BadScrambler);
        }
        let base = (a * self.v.modpow(&u, &self.grp.n)) % &self.grp.n;
        Ok(base.modpow(&self.b, &self.grp.n))
    }

    /// Checks the client's `A` and proof `M1` (constant-time comparison) and returns K and M2.
    pub fn verify_client<D: Digest>(&self, a_pub: &[u8], m1: &[u8]) -> Result<SrpSession, SrpError> {
        let s = self.premaster::<D>(a_pub)?;
        let a = BigUint::from_bytes_be(a_pub);
        let n_len = self.grp.n_len;

        let s_min = be_minimal(&s);
        let s_pad = be_padded(&s, n_len).unwrap_or_default();
        let a_min = be_minimal(&a);
        let a_pad = be_padded(&a, n_len).unwrap_or_default();
        let b_min = be_minimal(&self.b_pub);
        let b_pad = be_padded(&self.b_pub, n_len).unwrap_or_default();

        let mut s_forms: Vec<&[u8]> = vec![&s_min];
        if s_pad != s_min {
            s_forms.push(&s_pad);
        }
        let mut ab_forms: Vec<(&[u8], &[u8])> = vec![(&a_min, &b_min)];
        if a_pad != a_min || b_pad != b_min {
            ab_forms.push((&a_pad, &b_pad));
        }

        for s_bytes in &s_forms {
            let key = hash_parts::<D>(&[s_bytes]);
            for (a_bytes, b_bytes) in &ab_forms {
                let expect = compute_m1::<D>(&self.grp, &self.username, &self.salt, a_bytes, b_bytes, &key);
                if expect.len() == m1.len() && bool::from(expect.ct_eq(m1)) {
                    let m2 = compute_m2::<D>(a_bytes, &expect, &key);
                    return Ok(SrpSession { key, m2 });
                }
            }
        }
        Err(SrpError::BadProof)
    }
}

/// The client half of SRP-6a (used by tests and by a fake sender).
pub struct SrpClient {
    grp: Group,
    username: Vec<u8>,
    password: Vec<u8>,
    a: BigUint,
    a_pub: BigUint,
}

/// What the client computes from the server's challenge.
#[derive(Clone)]
pub struct SrpClientProof {
    /// K = H(S).
    pub key: Vec<u8>,
    /// M1, to send.
    pub m1: Vec<u8>,
    /// The M2 the server must answer with.
    pub expected_m2: Vec<u8>,
}

impl SrpClient {
    pub fn new(grp: Group, username: &[u8], password: &[u8], a: &[u8]) -> Self {
        let a = BigUint::from_bytes_be(a);
        let a_pub = grp.g.modpow(&a, &grp.n);
        SrpClient { grp, username: username.to_vec(), password: password.to_vec(), a, a_pub }
    }

    /// A in minimal form.
    pub fn public_key(&self) -> Vec<u8> {
        be_minimal(&self.a_pub)
    }

    /// `S = (B - k*g^x)^(a + u*x) mod N` after the SRP-6a safety checks.
    pub fn premaster<D: Digest>(&self, salt: &[u8], b_pub: &[u8]) -> Result<BigUint, SrpError> {
        let n = &self.grp.n;
        if b_pub.is_empty() || b_pub.len() > self.grp.n_len {
            return Err(SrpError::BadPublicKey);
        }
        let b = BigUint::from_bytes_be(b_pub) % n;
        if is_zero(&b) {
            return Err(SrpError::BadPublicKey);
        }
        let u = compute_u::<D>(&self.grp, &self.a_pub, &b).ok_or(SrpError::BadPublicKey)?;
        if is_zero(&u) {
            return Err(SrpError::BadScrambler);
        }
        let k = compute_k::<D>(&self.grp);
        let x = compute_x::<D>(salt, &self.username, &self.password);
        let kgx = (k * self.grp.g.modpow(&x, n)) % n;
        // b and kgx are both < n, so b + n - kgx cannot underflow
        let base = (b + n - kgx) % n;
        let exp = &self.a + u * x;
        Ok(base.modpow(&exp, n))
    }

    /// Computes K, M1 and the expected M2 (pair_ap's minimal encodings).
    pub fn process_challenge<D: Digest>(&self, salt: &[u8], b_pub: &[u8]) -> Result<SrpClientProof, SrpError> {
        let s = self.premaster::<D>(salt, b_pub)?;
        let key = hash_parts::<D>(&[&be_minimal(&s)]);
        let a = be_minimal(&self.a_pub);
        let b = be_minimal(&BigUint::from_bytes_be(b_pub));
        let m1 = compute_m1::<D>(&self.grp, &self.username, salt, &a, &b, &key);
        let expected_m2 = compute_m2::<D>(&a, &m1, &key);
        Ok(SrpClientProof { key, m1, expected_m2 })
    }
}

/// Constant-time equality of two byte strings (false if the lengths differ).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::hex;
    use sha2::Sha512;

    fn big(h: &str) -> BigUint {
        BigUint::from_bytes_be(&hex(h))
    }

    // RFC 5054 appendix B: 1024-bit group, SHA-1.
    const S: &str = "BEB25379D1A8581EB5A727673A2441EE";
    const A_SECRET: &str = "60975527035CF2AD1989806F0407210BC81EDC04E2762A56AFD529DDDA2D4393";
    const B_SECRET: &str = "E487CB59D31AC550471E81F00F6928E01DDA08E974A004F49E61F5D105284D20";
    const V: &str = concat!(
        "7E273DE8696FFC4F4E337D05B4B375BEB0DDE1569E8FA00A9886D8129BADA1F1822223CA1A605B530E379BA4729FDC59",
        "F105B4787E5186F5C671085A1447B52A48CF1970B4FB6F8400BBF4CEBFBB168152E08AB5EA53D15C1AFF87B2B9DA6E04",
        "E058AD51CC72BFC9033B564E26480D78E955A5E29E7AB245DB2BE315E2099AFB"
    );
    const A_PUB: &str = concat!(
        "61D5E490F6F1B79547B0704C436F523DD0E560F0C64115BB72557EC44352E8903211C04692272D8B2D1A5358A2CF1B6E",
        "0BFCF99F921530EC8E39356179EAE45E42BA92AEACED825171E1E8B9AF6D9C03E1327F44BE087EF06530E69F66615261",
        "EEF54073CA11CF5858F0EDFDFE15EFEAB349EF5D76988A3672FAC47B0769447B"
    );
    const B_PUB: &str = concat!(
        "BD0C61512C692C0CB6D041FA01BB152D4916A1E77AF46AE105393011BAF38964DC46A0670DD125B95A981652236F99D9",
        "B681CBF87837EC996C6DA04453728610D0C6DDB58B318885D7D82C7F8DEB75CE7BD4FBAA37089E6F9C6059F388838E7A",
        "00030B331EB76840910440B1B27AAEAEEB4012B7D7665238A8E3FB004B117B58"
    );
    const PREMASTER: &str = concat!(
        "B0DC82BABCF30674AE450C0287745E7990A3381F63B387AAF271A10D233861E359B48220F7C4693C9AE12B0A6F67809F",
        "0876E2D013800D6C41BB59B6D5979B5C00A172B4A2A5903A0BDCAF8A709585EB2AFAFA8F3499B200210DCC1F10EB3394",
        "3CD67FC88A2F39A4BE5BEC4EC0A3212DC346D7E474B29EDE8A469FFECA686E5A"
    );

    #[test]
    fn rfc5054_k_x_v_u() {
        let grp = Group::rfc5054_1024();
        assert_eq!(grp.n_len(), 128);
        assert_eq!(compute_k::<sha1::Sha1>(&grp), big("7556AA045AEF2CDD07ABAF0F665C3E818913186F"));
        let x = compute_x::<sha1::Sha1>(&hex(S), b"alice", b"password123");
        assert_eq!(x, big("94B7555AABE9127CC58CCF4993DB6CF84D16C124"));
        assert_eq!(compute_verifier(&grp, &x), big(V));
        let u = compute_u::<sha1::Sha1>(&grp, &big(A_PUB), &big(B_PUB)).unwrap();
        assert_eq!(u, big("CE38B9593487DA98554ED47D70A7AE5F462EF019"));
    }

    #[test]
    fn rfc5054_server_side() {
        let grp = Group::rfc5054_1024();
        let srv = SrpServer::new::<sha1::Sha1>(grp, b"alice", b"password123", &hex(S), &hex(B_SECRET));
        assert_eq!(srv.verifier(), &big(V));
        assert_eq!(srv.public_key(), hex(B_PUB));
        assert_eq!(srv.premaster::<sha1::Sha1>(&hex(A_PUB)).unwrap(), big(PREMASTER));
    }

    #[test]
    fn rfc5054_client_side() {
        let grp = Group::rfc5054_1024();
        let cli = SrpClient::new(grp, b"alice", b"password123", &hex(A_SECRET));
        assert_eq!(cli.public_key(), hex(A_PUB));
        assert_eq!(cli.premaster::<sha1::Sha1>(&hex(S), &hex(B_PUB)).unwrap(), big(PREMASTER));
    }

    #[test]
    fn rfc5054_proofs_agree() {
        let grp = Group::rfc5054_1024();
        let srv = SrpServer::new::<sha1::Sha1>(grp.clone(), b"alice", b"password123", &hex(S), &hex(B_SECRET));
        let cli = SrpClient::new(grp, b"alice", b"password123", &hex(A_SECRET));
        let proof = cli.process_challenge::<sha1::Sha1>(&hex(S), &srv.public_key()).unwrap();
        let sess = srv.verify_client::<sha1::Sha1>(&cli.public_key(), &proof.m1).unwrap();
        assert_eq!(sess.key, proof.key);
        assert_eq!(sess.m2, proof.expected_m2);
        // K = H(S)
        use sha1::Digest as _;
        assert_eq!(sess.key, sha1::Sha1::digest(hex(PREMASTER)).to_vec());
    }

    #[test]
    fn group_3072_sha512_roundtrip_and_wrong_password() {
        let grp = Group::rfc5054_3072();
        assert_eq!(grp.n_len(), 384);
        let salt = [0x5au8; 16];
        let srv = SrpServer::new::<Sha512>(grp.clone(), b"Pair-Setup", b"3939", &salt, &[0x42; 32]);
        let cli = SrpClient::new(grp.clone(), b"Pair-Setup", b"3939", &[0x17; 32]);
        let p = cli.process_challenge::<Sha512>(&salt, &srv.public_key()).unwrap();
        let s = srv.verify_client::<Sha512>(&cli.public_key(), &p.m1).unwrap();
        assert_eq!(s.key.len(), 64);
        assert_eq!(s.key, p.key);
        assert!(ct_eq(&s.m2, &p.expected_m2));

        let bad = SrpClient::new(grp, b"Pair-Setup", b"0000", &[0x17; 32]);
        let p = bad.process_challenge::<Sha512>(&salt, &srv.public_key()).unwrap();
        assert_eq!(srv.verify_client::<Sha512>(&bad.public_key(), &p.m1).err(), Some(SrpError::BadProof));
    }

    #[test]
    fn padded_proof_forms_accepted() {
        // A client hashing PAD(A), PAD(B) and PAD(S) into M1 is accepted with the matching M2.
        let grp = Group::rfc5054_3072();
        let salt = [0x11u8; 16];
        let srv = SrpServer::new::<Sha512>(grp.clone(), b"Pair-Setup", b"3939", &salt, &[0x42; 32]);
        // Find a client secret whose A has a leading zero byte, so the padded form differs.
        let mut seed = 1u8;
        let cli = loop {
            let c = SrpClient::new(grp.clone(), b"Pair-Setup", b"3939", &[seed; 32]);
            if c.public_key().len() < 384 {
                break c;
            }
            seed = seed.wrapping_add(1);
            assert_ne!(seed, 0, "no short A found");
        };
        let s = cli.premaster::<Sha512>(&salt, &srv.public_key()).unwrap();
        let key = hash_parts::<Sha512>(&[&be_padded(&s, 384).unwrap()]);
        let a = be_padded(&BigUint::from_bytes_be(&cli.public_key()), 384).unwrap();
        let b = be_padded(&BigUint::from_bytes_be(&srv.public_key()), 384).unwrap();
        let m1 = compute_m1::<Sha512>(&grp, b"Pair-Setup", &salt, &a, &b, &key);
        let sess = srv.verify_client::<Sha512>(&cli.public_key(), &m1).unwrap();
        assert_eq!(sess.key, key);
        assert_eq!(sess.m2, compute_m2::<Sha512>(&a, &m1, &key));
    }

    #[test]
    fn bad_public_keys_rejected() {
        let grp = Group::rfc5054_3072();
        let srv = SrpServer::new::<Sha512>(grp.clone(), b"Pair-Setup", b"3939", &[1; 16], &[2; 32]);
        let m1 = [0u8; 64];
        assert_eq!(srv.verify_client::<Sha512>(&[], &m1).err(), Some(SrpError::BadPublicKey));
        assert_eq!(srv.verify_client::<Sha512>(&[0; 384], &m1).err(), Some(SrpError::BadPublicKey));
        assert_eq!(srv.verify_client::<Sha512>(&be_minimal(grp.n()), &m1).err(), Some(SrpError::BadPublicKey));
        assert_eq!(srv.verify_client::<Sha512>(&[1; 385], &m1).err(), Some(SrpError::BadPublicKey));
        assert_eq!(srv.verify_client::<Sha512>(&[1; 384], &m1[..10]).err(), Some(SrpError::BadProof));
    }
}
