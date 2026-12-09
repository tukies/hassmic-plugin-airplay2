//! SRP-6a client, as pair_ap's HomeKit client computes it (pair_homekit.c `srp_user_*`,
//! pair.c `H_nn_pad` / `H_ns` / `hash_num` / `update_hash_n`):
//!
//! - `k = H(PAD(N) | PAD(g))`, `u = H(PAD(A) | PAD(B))` (PAD = left-pad to the length of N; RFC 5054)
//! - `x = H(s | H(I | ":" | P))`
//! - `S = (B - k * g^x) ^ (a + u * x) mod N`, `K = H(S)`
//! - `M1 = H(H(N) xor H(g) | H(I) | s | A | B | K)`, `M2 = H(A | M1 | K)`
//!
//! Every number that is not PADded is hashed in its *minimal* big-endian form (bnum_bn2bin), so
//! a salt with a leading zero byte loses it, exactly as pair_ap does. HAP uses SHA-512 with the
//! RFC 5054 3072-bit group, username "Pair-Setup" and (transient) password "3939"
//! (pair_homekit.c:52, :1200, :1250).

use num_bigint::BigUint;
use sha2::Digest;

pub const HAP_USERNAME: &str = "Pair-Setup";

pub struct Group {
    pub n: BigUint,
    pub g: BigUint,
    /// Length of N in bytes (the PAD length).
    pub n_len: usize,
}

const N_3072_HEX: &str = concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B",
    "139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485",
    "B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1F",
    "E649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23",
    "DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32",
    "905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF69558",
    "17183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521",
    "ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D7",
    "1E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B1817",
    "7B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82",
    "D120A93AD2CAFFFFFFFFFFFFFFFF"
);

const N_1024_HEX: &str = concat!(
    "EEAF0AB9ADB38DD69C33F80AFA8FC5E86072618775FF3C0B9EA2314C9C256576D674DF7496EA81D3383B4813",
    "D692C6E0E0D5D8E250B98BE48E495C1D6089DAD15DC7D7B46154D6B6CE8EF4AD69B15D4982559B297BCF1885",
    "C529F566660E57EC68EDBC3C05726CC02FD4CBF4976EAA9AFD5138FE8376435B9FC61D2FC0EB06E3"
);

fn group_from_hex(n_hex: &str, g: u32) -> Group {
    // The constants above are valid hex; parse_bytes cannot fail on them. Fall back to zero
    // rather than panic (a zero N makes every later step fail cleanly).
    let n = BigUint::parse_bytes(n_hex.as_bytes(), 16).unwrap_or_default();
    let n_len = n.to_bytes_be().len();
    Group { n, g: BigUint::from(g), n_len }
}

/// RFC 5054 Appendix A 3072-bit group, g = 5 (the HAP group).
pub fn group_3072() -> Group {
    group_from_hex(N_3072_HEX, 5)
}

/// RFC 5054 Appendix A 1024-bit group, g = 2 (used by the RFC's Appendix B test vectors).
pub fn group_1024() -> Group {
    group_from_hex(N_1024_HEX, 2)
}

fn h<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
    let mut d = D::new();
    for p in parts {
        d.update(p);
    }
    d.finalize().to_vec()
}

fn pad(x: &BigUint, len: usize) -> Vec<u8> {
    let b = x.to_bytes_be();
    let mut out = vec![0u8; len.saturating_sub(b.len())];
    out.extend_from_slice(&b);
    out
}

/// Minimal big-endian bytes (bnum_bn2bin): zero is the empty string.
fn minimal(x: &BigUint) -> Vec<u8> {
    if *x == BigUint::default() {
        Vec::new()
    } else {
        x.to_bytes_be()
    }
}

pub(crate) fn compute_k<D: Digest>(g: &Group) -> BigUint {
    BigUint::from_bytes_be(&h::<D>(&[&pad(&g.n, g.n_len), &pad(&g.g, g.n_len)]))
}

pub(crate) fn compute_u<D: Digest>(g: &Group, a_pub: &BigUint, b_pub: &BigUint) -> BigUint {
    BigUint::from_bytes_be(&h::<D>(&[&pad(a_pub, g.n_len), &pad(b_pub, g.n_len)]))
}

pub(crate) fn compute_x<D: Digest>(salt: &BigUint, user: &[u8], pass: &[u8]) -> BigUint {
    let inner = h::<D>(&[user, b":", pass]);
    BigUint::from_bytes_be(&h::<D>(&[&minimal(salt), &inner]))
}

#[derive(Debug)]
pub enum SrpError {
    BadServerKey,
    BadGroup,
}

impl std::fmt::Display for SrpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SrpError::BadServerKey => write!(f, "SRP: server public key B is 0 mod N (or u is 0)"),
            SrpError::BadGroup => write!(f, "SRP: invalid group"),
        }
    }
}

/// The client half of one SRP exchange.
pub struct SrpClient<'g> {
    group: &'g Group,
    user: Vec<u8>,
    pass: Vec<u8>,
    a: BigUint,
    a_pub: BigUint,
}

/// What the client knows after processing the server's challenge.
pub struct SrpSession {
    /// The premaster secret S (minimal bytes).
    pub premaster: Vec<u8>,
    /// K = H(S): the HAP shared secret (64 bytes for SHA-512).
    pub key: Vec<u8>,
    /// The client proof M1, sent in pair-setup M3.
    pub m1: Vec<u8>,
    /// The server proof the client expects in M4.
    pub expected_m2: Vec<u8>,
}

impl SrpSession {
    /// Constant-time-ish comparison of the server proof.
    pub fn verify_server(&self, m2: &[u8]) -> bool {
        if m2.len() != self.expected_m2.len() {
            return false;
        }
        self.expected_m2.iter().zip(m2).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
    }
}

impl<'g> SrpClient<'g> {
    /// With an explicit private exponent `a` (tests / known-answer vectors).
    pub fn with_private(group: &'g Group, user: &[u8], pass: &[u8], a: BigUint) -> Self {
        let a_pub = group.g.modpow(&a, &group.n);
        SrpClient { group, user: user.to_vec(), pass: pass.to_vec(), a, a_pub }
    }

    /// With a random 256-bit `a` (pair_homekit.c `bnum_random(usr->a, 256)`). The private value is
    /// redrawn until A is a full-length number, so the minimal and the padded encodings of A agree
    /// (receivers that pad A in M1, like HomeKitADK, and those that do not, like pair_ap, then both
    /// accept us).
    pub fn new(group: &'g Group, user: &[u8], pass: &[u8]) -> Result<Self, String> {
        for _ in 0..64 {
            let mut buf = [0u8; 32];
            getrandom::getrandom(&mut buf).map_err(|e| format!("getrandom: {e}"))?;
            let c = Self::with_private(group, user, pass, BigUint::from_bytes_be(&buf));
            if c.a_pub.to_bytes_be().len() == group.n_len {
                return Ok(c);
            }
        }
        Err("SRP: could not draw a full-length A".into())
    }

    /// A, as sent in M3 (minimal big-endian, like pair_ap's bnum_bn2bin).
    pub fn public_a(&self) -> Vec<u8> {
        minimal(&self.a_pub)
    }

    pub fn process_challenge<D: Digest>(&self, salt: &[u8], b_bytes: &[u8]) -> Result<SrpSession, SrpError> {
        let g = self.group;
        if g.n == BigUint::default() {
            return Err(SrpError::BadGroup);
        }
        let zero = BigUint::default();
        let b_pub = BigUint::from_bytes_be(b_bytes);
        if &b_pub % &g.n == zero {
            return Err(SrpError::BadServerKey);
        }
        let s = BigUint::from_bytes_be(salt);
        let k = compute_k::<D>(g);
        let u = compute_u::<D>(g, &self.a_pub, &b_pub);
        if u == zero {
            return Err(SrpError::BadServerKey);
        }
        let x = compute_x::<D>(&s, &self.user, &self.pass);
        let v = g.g.modpow(&x, &g.n);
        let kv = (&k * &v) % &g.n;
        let base = ((&b_pub % &g.n) + &g.n - kv) % &g.n;
        let exp = &self.a + &u * &x;
        let s_secret = base.modpow(&exp, &g.n);
        let premaster = minimal(&s_secret);
        let key = h::<D>(&[&premaster]);

        let hn = h::<D>(&[&minimal(&g.n)]);
        let hg = h::<D>(&[&minimal(&g.g)]);
        let hxor: Vec<u8> = hn.iter().zip(&hg).map(|(a, b)| a ^ b).collect();
        let hi = h::<D>(&[&self.user]);
        let a_min = minimal(&self.a_pub);
        let m1 = h::<D>(&[&hxor, &hi, &minimal(&s), &a_min, &minimal(&b_pub), &key]);
        let expected_m2 = h::<D>(&[&a_min, &m1, &key]);
        Ok(SrpSession { premaster, key, m1, expected_m2 })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }
    fn big(s: &str) -> BigUint {
        BigUint::from_bytes_be(&hex(s))
    }

    /// RFC 5054 Appendix B known-answer test (SHA-1, 1024-bit group): k, x, A, u and the
    /// premaster secret S, computed by our client code.
    #[test]
    fn rfc5054_appendix_b() {
        type D = sha1::Sha1;
        let g = group_1024();
        assert_eq!(g.n_len, 128);
        let salt = hex("BEB25379 D1A8581E B5A72767 3A2441EE");
        let a = big("60975527 035CF2AD 1989806F 0407210B C81EDC04 E2762A56 AFD529DD DA2D4393");
        let b = big("E487CB59 D31AC550 471E81F0 0F6928E0 1DDA08E9 74A004F4 9E61F5D1 05284D20");
        assert_eq!(compute_k::<D>(&g), big("7556AA04 5AEF2CDD 07ABAF0F 665C3E81 8913186F"));
        let x = compute_x::<D>(&BigUint::from_bytes_be(&salt), b"alice", b"password123");
        assert_eq!(x, big("94B7555A ABE9127C C58CCF49 93DB6CF8 4D16C124"));
        let v = g.g.modpow(&x, &g.n);
        assert_eq!(
            v,
            big("7E273DE8 696FFC4F 4E337D05 B4B375BE B0DDE156 9E8FA00A 9886D812
                 9BADA1F1 822223CA 1A605B53 0E379BA4 729FDC59 F105B478 7E5186F5
                 C671085A 1447B52A 48CF1970 B4FB6F84 00BBF4CE BFBB1681 52E08AB5
                 EA53D15C 1AFF87B2 B9DA6E04 E058AD51 CC72BFC9 033B564E 26480D78
                 E955A5E2 9E7AB245 DB2BE315 E2099AFB")
        );
        let client = SrpClient::with_private(&g, b"alice", b"password123", a);
        let a_expected = hex(
            "61D5E490 F6F1B795 47B0704C 436F523D D0E560F0 C64115BB 72557EC4
             4352E890 3211C046 92272D8B 2D1A5358 A2CF1B6E 0BFCF99F 921530EC
             8E393561 79EAE45E 42BA92AE ACED8251 71E1E8B9 AF6D9C03 E1327F44
             BE087EF0 6530E69F 66615261 EEF54073 CA11CF58 58F0EDFD FE15EFEA
             B349EF5D 76988A36 72FAC47B 0769447B",
        );
        assert_eq!(client.public_a(), a_expected);
        // B = k*v + g^b mod N (server side, RFC 5054 2.5.3) must match the RFC's B.
        let k = compute_k::<D>(&g);
        let b_pub = (&k * &v + g.g.modpow(&b, &g.n)) % &g.n;
        let b_expected = big(
            "BD0C6151 2C692C0C B6D041FA 01BB152D 4916A1E7 7AF46AE1 05393011
             BAF38964 DC46A067 0DD125B9 5A981652 236F99D9 B681CBF8 7837EC99
             6C6DA044 53728610 D0C6DDB5 8B318885 D7D82C7F 8DEB75CE 7BD4FBAA
             37089E6F 9C6059F3 88838E7A 00030B33 1EB76840 910440B1 B27AAEAE
             EB4012B7 D7665238 A8E3FB00 4B117B58",
        );
        assert_eq!(b_pub, b_expected);
        assert_eq!(
            compute_u::<D>(&g, &BigUint::from_bytes_be(&a_expected), &b_pub),
            big("CE38B959 3487DA98 554ED47D 70A7AE5F 462EF019")
        );
        let sess = client.process_challenge::<D>(&salt, &b_pub.to_bytes_be()).unwrap();
        assert_eq!(
            sess.premaster,
            hex("B0DC82BA BCF30674 AE450C02 87745E79 90A3381F 63B387AA F271A10D
                 233861E3 59B48220 F7C4693C 9AE12B0A 6F67809F 0876E2D0 13800D6C
                 41BB59B6 D5979B5C 00A172B4 A2A5903A 0BDCAF8A 709585EB 2AFAFA8F
                 3499B200 210DCC1F 10EB3394 3CD67FC8 8A2F39A4 BE5BEC4E C0A3212D
                 C346D7E4 74B29EDE 8A469FFE CA686E5A")
        );
    }

    #[test]
    fn zero_b_is_rejected() {
        let g = group_3072();
        let c = SrpClient::new(&g, HAP_USERNAME.as_bytes(), b"3939").unwrap();
        assert_eq!(c.public_a().len(), 384);
        assert!(c.process_challenge::<sha2::Sha512>(&[1; 16], &[0]).is_err());
        assert!(c.process_challenge::<sha2::Sha512>(&[1; 16], &g.n.to_bytes_be()).is_err());
    }
}
