use sm2::{
    FieldBytes, NonZeroScalar, ProjectivePoint, PublicKey, Scalar, SecretKey, Sm2, U256,
    dsa::{
        DerSignature, Signature, SigningKey, VerifyingKey,
        signature::{
            Signer, Verifier,
            hazmat::{PrehashSigner, PrehashVerifier},
        },
    },
    elliptic_curve::{
        Curve, Generate, Group, PrimeField, common::getrandom::SysRng, ops::Reduce,
        point::AffineCoordinates, sec1::ToSec1Point,
    },
    pke::{DecryptingKey, EncryptingKey, Mode},
};
use subtle::ConstantTimeEq;

use crate::{DEFAULT_SM2_DIST_ID, GmError, Result};

/// SM2 ciphertext layout mode (`0 = C1C2C3`, `1 = C1C3C2`, compatible with Python `gmssl`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Sm2Mode {
    C1C2C3 = 0,
    C1C3C2 = 1,
}

impl Sm2Mode {
    pub fn from_int(mode: i32) -> Result<Self> {
        match mode {
            0 => Ok(Sm2Mode::C1C2C3),
            1 => Ok(Sm2Mode::C1C3C2),
            _ => Err(GmError::InvalidParam("mode must be one of (0, 1)".into())),
        }
    }

    #[inline]
    fn to_pke_mode(self) -> Mode {
        match self {
            Sm2Mode::C1C2C3 => Mode::C1C2C3,
            Sm2Mode::C1C3C2 => Mode::C1C3C2,
        }
    }
}

/// Parse a 32-byte SM2 private key from raw bytes or hex string.
/// Accepts left-unpadded shorter hex strings (matching Python `int(hex, 16)`).
pub fn parse_private_key_bytes(raw_or_hex: &str) -> Result<[u8; 32]> {
    let clean = raw_or_hex.trim();
    if clean.is_empty() {
        return Err(GmError::InvalidKey("private key is empty".into()));
    }
    let padded = if clean.len() % 2 == 1 {
        format!("0{clean}")
    } else {
        clean.to_string()
    };
    let decoded = hex::decode(&padded).map_err(|e| GmError::InvalidHex(e.to_string()))?;
    if decoded.len() > 32 {
        return Err(GmError::InvalidKey(format!(
            "SM2 private key too long: {} bytes",
            decoded.len()
        )));
    }
    let mut out = [0u8; 32];
    out[32 - decoded.len()..].copy_from_slice(&decoded);
    Ok(out)
}

/// Parse an SM2 public key from hex string (`X||Y` 128 chars, `04||X||Y` 130 chars, or compressed 66 chars).
pub fn parse_public_key_hex(pub_hex: &str) -> Result<PublicKey> {
    let clean = pub_hex.trim();
    if clean.is_empty() {
        return Err(GmError::InvalidKey("public key is empty".into()));
    }
    let bytes = hex::decode(clean).map_err(|e| GmError::InvalidHex(e.to_string()))?;
    parse_public_key_bytes(&bytes)
}

/// Parse an SM2 public key from raw bytes (`64B X||Y`, `65B 04||X||Y`, or `33B compressed`).
pub fn parse_public_key_bytes(bytes: &[u8]) -> Result<PublicKey> {
    if bytes.len() == 64 {
        let mut sec1 = [0u8; 65];
        sec1[0] = 0x04;
        sec1[1..].copy_from_slice(bytes);
        PublicKey::from_sec1_bytes(&sec1)
            .map_err(|e| GmError::InvalidKey(format!("invalid SM2 public key: {e}")))
    } else if bytes.len() == 65 || bytes.len() == 33 {
        PublicKey::from_sec1_bytes(bytes)
            .map_err(|e| GmError::InvalidKey(format!("invalid SM2 public key: {e}")))
    } else {
        Err(GmError::InvalidKey(format!(
            "invalid SM2 public key length: {} bytes (expected 64, 65, or 33)",
            bytes.len()
        )))
    }
}

/// Cached SM2 cryptographic context holding pre-parsed keys and precomputed `Z_A`.
#[derive(Clone)]
pub struct Sm2Context {
    secret_key: Option<SecretKey>,
    public_key: Option<PublicKey>,
    signing_key: Option<SigningKey>,
    verifying_key: Option<VerifyingKey>,
    encrypting_key: Option<EncryptingKey>,
    decrypting_key: Option<DecryptingKey>,
    mode: Sm2Mode,
    asn1: bool,
    dist_id: String,
}

impl Sm2Context {
    /// Build a reusable SM2 context from optional hex private/public keys.
    pub fn from_hex(
        private_key_hex: Option<&str>,
        public_key_hex: Option<&str>,
        mode: Sm2Mode,
        asn1: bool,
        dist_id: Option<&str>,
    ) -> Result<Self> {
        let dist_id_str = dist_id.unwrap_or(DEFAULT_SM2_DIST_ID);

        let secret_key = match private_key_hex.map(str::trim).filter(|s| !s.is_empty()) {
            Some(hex_str) => {
                let bytes = parse_private_key_bytes(hex_str)?;
                let sk = SecretKey::from_slice(&bytes)
                    .map_err(|e| GmError::InvalidKey(format!("invalid SM2 private key: {e}")))?;
                Some(sk)
            }
            None => None,
        };

        let explicit_pub = match public_key_hex.map(str::trim).filter(|s| !s.is_empty()) {
            Some(hex_str) => Some(parse_public_key_hex(hex_str)?),
            None => None,
        };

        let public_key = explicit_pub.or_else(|| secret_key.as_ref().map(SecretKey::public_key));

        let signing_key =
            match &secret_key {
                Some(sk) => Some(SigningKey::new(dist_id_str, sk).map_err(|e| {
                    GmError::InvalidKey(format!("SM2 signing key init failed: {e}"))
                })?),
                None => None,
            };

        let verifying_key =
            match &public_key {
                Some(pk) => Some(VerifyingKey::new(dist_id_str, *pk).map_err(|e| {
                    GmError::InvalidKey(format!("SM2 verifying key init failed: {e}"))
                })?),
                None => None,
            };

        let encrypting_key = public_key
            .as_ref()
            .map(|pk| EncryptingKey::new_with_mode(*pk, mode.to_pke_mode()));

        let decrypting_key = secret_key
            .as_ref()
            .map(|sk| DecryptingKey::new_with_mode(sk.to_nonzero_scalar(), mode.to_pke_mode()));

        Ok(Self {
            secret_key,
            public_key,
            signing_key,
            verifying_key,
            encrypting_key,
            decrypting_key,
            mode,
            asn1,
            dist_id: dist_id_str.to_string(),
        })
    }

    /// Generate a fresh random SM2 keypair, returning `(private_hex_64, public_hex_128_xy)`.
    pub fn generate_keypair_hex() -> (String, String) {
        let sk = SecretKey::generate();
        let pk = sk.public_key();
        let priv_hex = hex::encode(sk.to_bytes());
        let sec1 = pk.to_sec1_point(false);
        // Strip leading 0x04 to match 128-char hex X||Y convention
        let pub_hex = hex::encode(&sec1.as_bytes()[1..]);
        (priv_hex, pub_hex)
    }

    /// Return uncompressed public key `X||Y` as 128-char lowercase hex (if available).
    pub fn public_key_xy_hex(&self) -> Option<String> {
        self.public_key.as_ref().map(|pk| {
            let sec1 = pk.to_sec1_point(false);
            hex::encode(&sec1.as_bytes()[1..])
        })
    }

    /// SM2 public-key encryption.
    ///
    /// When `with_04_prefix` is `false` (default for Python `gmssl` compatibility), returns `C1(64B) || C3(32B) || C2`
    /// (mode=1) or `C1(64B) || C2 || C3(32B)` (mode=0) with NO leading `0x04` byte.
    pub fn encrypt(&self, plaintext: &[u8], with_04_prefix: bool) -> Result<Vec<u8>> {
        let ek = self
            .encrypting_key
            .as_ref()
            .ok_or_else(|| GmError::InvalidKey("public key is required for encryption".into()))?;
        if plaintext.is_empty() {
            return Err(GmError::InvalidParam(
                "SM2 plaintext must not be empty".into(),
            ));
        }
        let ct = ek
            .encrypt(&mut SysRng, plaintext)
            .map_err(|_| GmError::CryptoFailed("SM2 encrypt failed".into()))?;
        if with_04_prefix {
            Ok(ct)
        } else {
            // `sm2::pke::EncryptingKey::encrypt` always writes uncompressed SEC1 `0x04 || X1 || Y1`
            Ok(ct[1..].to_vec())
        }
    }

    /// SM2 private-key decryption.
    ///
    /// Accepts Python `gmssl` format (`64B C1`, no `0x04` prefix) by default, and transparently falls
    /// back to `65B C1` (`0x04 || X1 || Y1`) if needed.
    pub fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let dk = self
            .decrypting_key
            .as_ref()
            .ok_or_else(|| GmError::InvalidKey("private key is required for decryption".into()))?;
        if ciphertext.len() < 96 {
            return Err(GmError::InvalidCiphertext(format!(
                "SM2 ciphertext too short: {} bytes",
                ciphertext.len()
            )));
        }

        // Primary path: 64-byte raw C1 format (prepend 0x04 for RustCrypto SEC1).
        let mut with_prefix = Vec::with_capacity(1 + ciphertext.len());
        with_prefix.push(0x04);
        with_prefix.extend_from_slice(ciphertext);
        if let Ok(pt) = dk.decrypt(&with_prefix) {
            return Ok(pt);
        }

        // Fallback: caller passed 65-byte uncompressed C1 starting with 0x04.
        if ciphertext[0] == 0x04
            && ciphertext.len() >= 97
            && let Ok(pt) = dk.decrypt(ciphertext)
        {
            return Ok(pt);
        }

        Err(GmError::InvalidCiphertext("SM2 decrypt failed".into()))
    }

    /// Compute `Z_A || M` hash `e` (32 bytes) using SM3 (`GB/T 32918.2-2016 §5.5`).
    pub fn sm3_z_digest(&self, data: &[u8]) -> Result<[u8; 32]> {
        let pk = self
            .public_key
            .as_ref()
            .ok_or_else(|| GmError::InvalidKey("public key is required for SM3-Z digest".into()))?;
        let z = compute_za(self.dist_id.as_bytes(), pk);
        let mut out = [0u8; 32];
        let mut hasher = <sm3::Sm3 as sm3::Digest>::new();
        sm3::Digest::update(&mut hasher, z);
        sm3::Digest::update(&mut hasher, data);
        out.copy_from_slice(&sm3::Digest::finalize(hasher));
        Ok(out)
    }

    /// Sign raw message with SM3 (`e = SM3(Z_A || M)`).
    /// Returns lowercase hex (`128` chars `r||s` when `asn1=false`, or DER hex when `asn1=true`).
    pub fn sign_with_sm3(&self, data: &[u8], custom_k_hex: Option<&str>) -> Result<String> {
        let sk = self
            .signing_key
            .as_ref()
            .ok_or_else(|| GmError::InvalidKey("private key is required for signing".into()))?;

        let sig = match custom_k_hex.map(str::trim).filter(|s| !s.is_empty()) {
            Some(k_hex) => {
                let digest = self.sm3_z_digest(data)?;
                sign_prehash_with_custom_k(sk.as_nonzero_scalar(), &digest, k_hex)?
            }
            None => sk.sign(data),
        };
        Ok(encode_signature(&sig, self.asn1))
    }

    /// Sign a pre-hashed 32-byte digest using either a caller-provided hex nonce `k` or RFC 6979.
    pub fn sign_prehash(&self, prehash: &[u8], custom_k_hex: Option<&str>) -> Result<String> {
        let sk = self
            .signing_key
            .as_ref()
            .ok_or_else(|| GmError::InvalidKey("private key is required for signing".into()))?;
        let sig = match custom_k_hex.map(str::trim).filter(|s| !s.is_empty()) {
            Some(k_hex) => sign_prehash_with_custom_k(sk.as_nonzero_scalar(), prehash, k_hex)?,
            None => {
                let normalized = normalize_prehash_32(prehash);
                sk.sign_prehash(&normalized)
                    .map_err(|_| GmError::CryptoFailed("SM2 prehash signing failed".into()))?
            }
        };
        Ok(encode_signature(&sig, self.asn1))
    }

    /// Verify raw message signature using SM3 (`e = SM3(Z_A || M)`).
    pub fn verify_with_sm3(&self, sig_bytes_or_hex: &[u8], data: &[u8]) -> Result<bool> {
        let vk = self
            .verifying_key
            .as_ref()
            .ok_or_else(|| GmError::InvalidKey("public key is required for verification".into()))?;
        let sig = match decode_signature(sig_bytes_or_hex, self.asn1) {
            Ok(s) => s,
            Err(_) => return Ok(false),
        };
        Ok(vk.verify(data, &sig).is_ok())
    }

    /// Verify signature against a pre-hashed digest.
    pub fn verify_prehash(&self, sig_bytes_or_hex: &[u8], prehash: &[u8]) -> Result<bool> {
        let vk = self
            .verifying_key
            .as_ref()
            .ok_or_else(|| GmError::InvalidKey("public key is required for verification".into()))?;
        let sig = match decode_signature(sig_bytes_or_hex, self.asn1) {
            Ok(s) => s,
            Err(_) => return Ok(false),
        };
        let normalized = normalize_prehash_32(prehash);
        Ok(vk.verify_prehash(&normalized, &sig).is_ok())
    }

    #[inline]
    pub fn mode(&self) -> Sm2Mode {
        self.mode
    }

    #[inline]
    pub fn asn1(&self) -> bool {
        self.asn1
    }

    #[inline]
    pub fn has_private_key(&self) -> bool {
        self.secret_key.is_some()
    }
}

/// Standard SM2 curve constants for `Z_A = SM3(ENTL || ID || a || b || Gx || Gy || Px || Py)`.
const SM2_A: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFC,
];
const SM2_B: [u8; 32] = [
    0x28, 0xE9, 0xFA, 0x9E, 0x9D, 0x9F, 0x5E, 0x34, 0x4D, 0x5A, 0x9E, 0x4B, 0xCF, 0x65, 0x09, 0xA7,
    0xF3, 0x97, 0x89, 0xF5, 0x15, 0xAB, 0x8F, 0x92, 0xDD, 0xBC, 0xBD, 0x41, 0x4D, 0x94, 0x0E, 0x93,
];
const SM2_GX: [u8; 32] = [
    0x32, 0xC4, 0xAE, 0x2C, 0x1F, 0x19, 0x81, 0x19, 0x5F, 0x99, 0x04, 0x46, 0x6A, 0x39, 0xC9, 0x94,
    0x8F, 0xE3, 0x0B, 0xBF, 0xF2, 0x66, 0x0B, 0xE1, 0x71, 0x5A, 0x45, 0x89, 0x33, 0x4C, 0x74, 0xC7,
];
const SM2_GY: [u8; 32] = [
    0xBC, 0x37, 0x36, 0xA2, 0xF4, 0xF6, 0x77, 0x9C, 0x59, 0xBD, 0xCE, 0xE3, 0x6B, 0x69, 0x21, 0x53,
    0xD0, 0xA9, 0x87, 0x7C, 0xC6, 0x2A, 0x47, 0x40, 0x02, 0xDF, 0x32, 0xE5, 0x21, 0x39, 0xF0, 0xA0,
];

fn compute_za(dist_id: &[u8], pub_key: &PublicKey) -> [u8; 32] {
    let entl = ((dist_id.len() * 8) as u16).to_be_bytes();
    let sec1 = pub_key.to_sec1_point(false);
    let xy = &sec1.as_bytes()[1..]; // 64 bytes: Px || Py
    let mut hasher = <sm3::Sm3 as sm3::Digest>::new();
    sm3::Digest::update(&mut hasher, entl);
    sm3::Digest::update(&mut hasher, dist_id);
    sm3::Digest::update(&mut hasher, SM2_A);
    sm3::Digest::update(&mut hasher, SM2_B);
    sm3::Digest::update(&mut hasher, SM2_GX);
    sm3::Digest::update(&mut hasher, SM2_GY);
    sm3::Digest::update(&mut hasher, xy);
    let mut out = [0u8; 32];
    out.copy_from_slice(&sm3::Digest::finalize(hasher));
    out
}

fn normalize_prehash_32(prehash: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    if prehash.len() >= 32 {
        out.copy_from_slice(&prehash[..32]);
    } else {
        out[32 - prehash.len()..].copy_from_slice(prehash);
    }
    out
}

fn sign_prehash_with_custom_k(
    secret_scalar: &NonZeroScalar,
    prehash: &[u8],
    k_hex: &str,
) -> Result<Signature> {
    let k_bytes = parse_private_key_bytes(k_hex)?;
    let k_fb = FieldBytes::from(k_bytes);
    let k = Scalar::from_repr(k_fb)
        .into_option()
        .ok_or_else(|| GmError::InvalidParam("SM2 nonce k out of range".into()))?;
    if bool::from(k.is_zero()) {
        return Err(GmError::InvalidParam("SM2 nonce k must be non-zero".into()));
    }

    let n_bits = Sm2::ORDER.bit_width();
    let e_bytes = normalize_prehash_32(prehash);
    let e = <Scalar as Reduce<U256>>::reduce(&U256::from_be_slice_truncated(&e_bytes, n_bits));

    let r_point = ProjectivePoint::mul_by_generator(&k).to_affine();
    let r = e + Scalar::reduce(&r_point.x());
    if bool::from(r.is_zero() | (r + k).ct_eq(&Scalar::ZERO)) {
        return Err(GmError::CryptoFailed(
            "SM2 signature invalid for given k (r == 0 or r + k == n)".into(),
        ));
    }

    let d: &Scalar = secret_scalar.as_ref();
    let d_plus_1_inv = Option::<Scalar>::from((*d + Scalar::ONE).invert())
        .ok_or_else(|| GmError::InvalidKey("invalid SM2 private key scalar".into()))?;
    let s = d_plus_1_inv * (k - (r * *d));
    if bool::from(s.is_zero()) {
        return Err(GmError::CryptoFailed(
            "SM2 signature invalid for given k (s == 0)".into(),
        ));
    }

    Signature::from_scalars(r, s)
        .map_err(|_| GmError::CryptoFailed("failed to construct SM2 signature".into()))
}

fn encode_signature(sig: &Signature, asn1: bool) -> String {
    if asn1 {
        let der_sig: DerSignature = (*sig).into();
        hex::encode(der_sig.as_bytes())
    } else {
        hex::encode(sig.to_bytes())
    }
}

fn decode_signature(input: &[u8], asn1: bool) -> Result<Signature> {
    if asn1 {
        // Accept either hex-encoded DER (str/bytes) or raw DER bytes.
        if let Ok(decoded) = hex::decode(input)
            && let Ok(sig) = Signature::from_der(&decoded)
        {
            return Ok(sig);
        }
        Signature::from_der(input)
            .map_err(|_| GmError::InvalidSignature("invalid ASN.1 DER SM2 signature".into()))
    } else {
        // Accept 128-char ASCII hex `r||s` as well as 64-byte raw `r||s`.
        if input.len() == 64 {
            return Signature::from_slice(input)
                .map_err(|_| GmError::InvalidSignature("invalid 64-byte SM2 signature".into()));
        }
        let decoded = hex::decode(input)
            .map_err(|e| GmError::InvalidSignature(format!("invalid hex signature: {e}")))?;
        Signature::from_slice(&decoded)
            .map_err(|_| GmError::InvalidSignature("invalid SM2 signature bytes".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sm2_mode_from_int() {
        assert_eq!(Sm2Mode::from_int(0).unwrap(), Sm2Mode::C1C2C3);
        assert_eq!(Sm2Mode::from_int(1).unwrap(), Sm2Mode::C1C3C2);
        assert!(matches!(
            Sm2Mode::from_int(2),
            Err(GmError::InvalidParam(_))
        ));
        assert!(matches!(
            Sm2Mode::from_int(-1),
            Err(GmError::InvalidParam(_))
        ));
    }

    #[test]
    fn test_sm2_key_parsing_variants() {
        // Odd and short private key hex strings are left-padded to 32 bytes
        let p1 = parse_private_key_bytes("  1 ").unwrap();
        assert_eq!(p1[31], 1);
        assert!(p1[..31].iter().all(|&b| b == 0));

        let p2 = parse_private_key_bytes("abc").unwrap();
        assert_eq!(&p2[30..], &[0x0A, 0xBC]);

        assert!(matches!(
            parse_private_key_bytes("   "),
            Err(GmError::InvalidKey(_))
        ));
        assert!(matches!(
            parse_private_key_bytes("zzzz"),
            Err(GmError::InvalidHex(_))
        ));
        assert!(matches!(
            parse_private_key_bytes(&"aa".repeat(33)),
            Err(GmError::InvalidKey(_))
        ));
        // Zero scalar is rejected by SecretKey::from_slice
        assert!(matches!(
            Sm2Context::from_hex(Some(&"00".repeat(32)), None, Sm2Mode::C1C3C2, false, None),
            Err(GmError::InvalidKey(_))
        ));

        // Public key formats: 64B raw X||Y, 65B 04||X||Y, 33B compressed
        let (_priv_hex, pub_hex) = Sm2Context::generate_keypair_hex();
        let pub_raw = hex::decode(&pub_hex).unwrap();
        let pk_64 = parse_public_key_bytes(&pub_raw).unwrap();
        let pk_65 = parse_public_key_hex(&format!("04{pub_hex}")).unwrap();
        let compressed = pk_64.to_sec1_point(true);
        let pk_33 = parse_public_key_bytes(compressed.as_bytes()).unwrap();
        assert_eq!(pk_64, pk_65);
        assert_eq!(pk_64, pk_33);

        // Public key errors
        assert!(matches!(
            parse_public_key_hex(""),
            Err(GmError::InvalidKey(_))
        ));
        assert!(matches!(
            parse_public_key_hex("not-hex!"),
            Err(GmError::InvalidHex(_))
        ));
        for bad_len in [0usize, 32, 63, 66] {
            assert!(matches!(
                parse_public_key_bytes(&vec![0x04u8; bad_len]),
                Err(GmError::InvalidKey(_))
            ));
        }
        // Off-curve point (all zeros)
        assert!(matches!(
            parse_public_key_bytes(&[0u8; 64]),
            Err(GmError::InvalidKey(_))
        ));
    }

    #[test]
    fn test_sm2_context_partial_and_empty_keys() {
        let (priv_hex, pub_hex) = Sm2Context::generate_keypair_hex();

        // Private-only context derives public key automatically
        let priv_only =
            Sm2Context::from_hex(Some(&priv_hex), None, Sm2Mode::C1C3C2, false, None).unwrap();
        assert!(priv_only.has_private_key());
        assert_eq!(priv_only.mode(), Sm2Mode::C1C3C2);
        assert!(!priv_only.asn1());
        assert_eq!(
            priv_only.public_key_xy_hex().as_deref(),
            Some(pub_hex.as_str())
        );

        let ct = priv_only.encrypt(b"hello", false).unwrap();
        assert_eq!(priv_only.decrypt(&ct).unwrap(), b"hello");

        // Public-only context allows encrypt & verify, rejects decrypt & sign
        let pub_only =
            Sm2Context::from_hex(None, Some(&pub_hex), Sm2Mode::C1C3C2, false, None).unwrap();
        assert!(!pub_only.has_private_key());
        let ct2 = pub_only.encrypt(b"from-pub-only", false).unwrap();
        assert_eq!(priv_only.decrypt(&ct2).unwrap(), b"from-pub-only");
        assert!(matches!(
            pub_only.decrypt(&ct2),
            Err(GmError::InvalidKey(_))
        ));
        assert!(matches!(
            pub_only.sign_with_sm3(b"msg", None),
            Err(GmError::InvalidKey(_))
        ));
        assert!(matches!(
            pub_only.sign_prehash(&[1u8; 32], None),
            Err(GmError::InvalidKey(_))
        ));

        // Empty context rejects all operations cleanly
        let empty = Sm2Context::from_hex(None, None, Sm2Mode::C1C2C3, true, None).unwrap();
        assert!(!empty.has_private_key());
        assert_eq!(empty.mode(), Sm2Mode::C1C2C3);
        assert!(empty.asn1());
        assert!(empty.public_key_xy_hex().is_none());
        assert!(matches!(
            empty.encrypt(b"a", false),
            Err(GmError::InvalidKey(_))
        ));
        assert!(matches!(empty.decrypt(&ct2), Err(GmError::InvalidKey(_))));
        assert!(matches!(
            empty.sm3_z_digest(b"a"),
            Err(GmError::InvalidKey(_))
        ));
        assert!(matches!(
            empty.verify_with_sm3(b"00", b"a"),
            Err(GmError::InvalidKey(_))
        ));
        assert!(matches!(
            empty.verify_prehash(b"00", &[0u8; 32]),
            Err(GmError::InvalidKey(_))
        ));
    }

    #[test]
    fn test_sm2_encrypt_decrypt_both_modes_and_sizes() {
        let (priv_hex, pub_hex) = Sm2Context::generate_keypair_hex();
        assert_eq!(priv_hex.len(), 64);
        assert_eq!(pub_hex.len(), 128);

        let ctx_c1c3c2 = Sm2Context::from_hex(
            Some(&priv_hex),
            Some(&pub_hex),
            Sm2Mode::C1C3C2,
            false,
            None,
        )
        .unwrap();
        let ctx_c1c2c3 = Sm2Context::from_hex(
            Some(&priv_hex),
            Some(&pub_hex),
            Sm2Mode::C1C2C3,
            false,
            None,
        )
        .unwrap();

        for (ctx, other_mode_ctx) in [(&ctx_c1c3c2, &ctx_c1c2c3), (&ctx_c1c2c3, &ctx_c1c3c2)] {
            for len in [1usize, 16, 32, 1024, 4096] {
                let msg: Vec<u8> = (0..len).map(|i| (i & 0xFF) as u8).collect();
                let ct = ctx.encrypt(&msg, false).unwrap();
                // 64B C1 + 32B C3 + msg.len() (no 0x04 prefix)
                assert_eq!(ct.len(), 64 + 32 + msg.len());
                assert_eq!(ctx.decrypt(&ct).unwrap(), msg);
                // Cross-mode decrypt fails
                assert!(matches!(
                    other_mode_ctx.decrypt(&ct),
                    Err(GmError::InvalidCiphertext(_))
                ));

                // 0x04-prefixed ciphertext decrypts cleanly
                let ct04 = ctx.encrypt(&msg, true).unwrap();
                assert_eq!(ct04[0], 0x04);
                assert_eq!(ct04.len(), 65 + 32 + msg.len());
                assert_eq!(ctx.decrypt(&ct04).unwrap(), msg);
            }
        }
    }

    #[test]
    fn test_sm2_encrypt_decrypt_error_paths() {
        let (priv_hex, pub_hex) = Sm2Context::generate_keypair_hex();
        let (other_priv, other_pub) = Sm2Context::generate_keypair_hex();
        let ctx = Sm2Context::from_hex(
            Some(&priv_hex),
            Some(&pub_hex),
            Sm2Mode::C1C3C2,
            false,
            None,
        )
        .unwrap();
        let other_ctx = Sm2Context::from_hex(
            Some(&other_priv),
            Some(&other_pub),
            Sm2Mode::C1C3C2,
            false,
            None,
        )
        .unwrap();

        // Empty plaintext is rejected
        assert!(matches!(
            ctx.encrypt(b"", false),
            Err(GmError::InvalidParam(_))
        ));

        // Truncated ciphertexts are rejected
        for short_len in [0usize, 1, 64, 95] {
            assert!(matches!(
                ctx.decrypt(&vec![0u8; short_len]),
                Err(GmError::InvalidCiphertext(_))
            ));
        }

        let ct = ctx.encrypt(b"sensitive payload", false).unwrap();

        // Wrong private key fails decryption
        assert!(matches!(
            other_ctx.decrypt(&ct),
            Err(GmError::InvalidCiphertext(_))
        ));

        // Tampering with C1, C3, or C2 fails decryption
        for idx in [0usize, 64, ct.len() - 1] {
            let mut tampered = ct.clone();
            tampered[idx] ^= 0x01;
            assert!(matches!(
                ctx.decrypt(&tampered),
                Err(GmError::InvalidCiphertext(_))
            ));
        }
    }

    #[test]
    fn test_sm2_sign_verify_raw_der_custom_k_and_dist_id() {
        let (priv_hex, pub_hex) = Sm2Context::generate_keypair_hex();
        let (_other_priv, other_pub) = Sm2Context::generate_keypair_hex();
        let msg = b"gmssl rust sm2 test payload";
        let k_hex = "6cb28d99385c175c94f94e934817663fc176d925dd72b727260dbaae1fb2f96f";

        for asn1 in [false, true] {
            let ctx =
                Sm2Context::from_hex(Some(&priv_hex), Some(&pub_hex), Sm2Mode::C1C3C2, asn1, None)
                    .unwrap();
            let other_pub_ctx =
                Sm2Context::from_hex(None, Some(&other_pub), Sm2Mode::C1C3C2, asn1, None).unwrap();

            let sig = ctx.sign_with_sm3(msg, None).unwrap();
            let sig_raw = hex::decode(&sig).unwrap();
            if !asn1 {
                assert_eq!(sig.len(), 128);
                assert_eq!(sig_raw.len(), 64);
            }

            // Verify both hex ASCII bytes and raw binary signature bytes
            assert!(ctx.verify_with_sm3(sig.as_bytes(), msg).unwrap());
            assert!(ctx.verify_with_sm3(&sig_raw, msg).unwrap());
            assert!(!ctx.verify_with_sm3(sig.as_bytes(), b"tampered").unwrap());
            assert!(!other_pub_ctx.verify_with_sm3(sig.as_bytes(), msg).unwrap());

            // Malformed signatures return Ok(false), not Err
            assert!(!ctx.verify_with_sm3(b"", msg).unwrap());
            assert!(!ctx.verify_with_sm3(b"not-valid-hex!", msg).unwrap());
            assert!(!ctx.verify_with_sm3(&[0u8; 10], msg).unwrap());

            // Deterministic custom k produces identical signatures
            let sig_k1 = ctx.sign_with_sm3(msg, Some(k_hex)).unwrap();
            let sig_k2 = ctx.sign_with_sm3(msg, Some(k_hex)).unwrap();
            assert_eq!(sig_k1, sig_k2);
            assert!(ctx.verify_with_sm3(sig_k1.as_bytes(), msg).unwrap());

            // Invalid custom k values are rejected
            assert!(ctx.sign_with_sm3(msg, Some("00")).is_err());
            assert!(
                ctx.sign_with_sm3(
                    msg,
                    Some("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")
                )
                .is_err()
            );
            assert!(ctx.sign_with_sm3(msg, Some("zz")).is_err());
        }

        // Custom distinguishing ID (Z_A) isolation
        let ctx_default = Sm2Context::from_hex(
            Some(&priv_hex),
            Some(&pub_hex),
            Sm2Mode::C1C3C2,
            false,
            None,
        )
        .unwrap();
        let ctx_custom = Sm2Context::from_hex(
            Some(&priv_hex),
            Some(&pub_hex),
            Sm2Mode::C1C3C2,
            false,
            Some("alice@example.com"),
        )
        .unwrap();
        assert_ne!(
            ctx_default.sm3_z_digest(msg).unwrap(),
            ctx_custom.sm3_z_digest(msg).unwrap()
        );
        let sig_custom = ctx_custom.sign_with_sm3(msg, None).unwrap();
        assert!(
            ctx_custom
                .verify_with_sm3(sig_custom.as_bytes(), msg)
                .unwrap()
        );
        assert!(
            !ctx_default
                .verify_with_sm3(sig_custom.as_bytes(), msg)
                .unwrap()
        );
    }

    #[test]
    fn test_sm2_prehash_sign_verify_all_lengths() {
        let (priv_hex, pub_hex) = Sm2Context::generate_keypair_hex();
        let k_hex = "6cb28d99385c175c94f94e934817663fc176d925dd72b727260dbaae1fb2f96f";
        let digests: [&[u8]; 3] = [
            b"short-digest", // < 32 bytes (left-padded)
            &[0x33u8; 32],   // exact 32 bytes
            &[0x44u8; 48],   // > 32 bytes (truncated to 32)
        ];

        for asn1 in [false, true] {
            let ctx =
                Sm2Context::from_hex(Some(&priv_hex), Some(&pub_hex), Sm2Mode::C1C3C2, asn1, None)
                    .unwrap();
            for digest in digests {
                for custom_k in [None, Some(k_hex)] {
                    let sig = ctx.sign_prehash(digest, custom_k).unwrap();
                    assert!(ctx.verify_prehash(sig.as_bytes(), digest).unwrap());
                    let mut wrong = digest.to_vec();
                    wrong[0] ^= 0xFF;
                    assert!(!ctx.verify_prehash(sig.as_bytes(), &wrong).unwrap());
                }
            }
        }
    }
}
