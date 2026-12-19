use hmac::{Hmac, KeyInit, Mac};
use sm3::{Digest, Sm3};

type HmacSm3Inner = Hmac<Sm3>;

/// Pre-initialized HMAC-SM3 key (caches both inner `ipad` and outer `opad` compressed states).
#[derive(Clone)]
pub struct Sm3HmacKey {
    inner: HmacSm3Inner,
}

impl Sm3HmacKey {
    /// Create a reusable HMAC-SM3 key state.
    #[inline]
    pub fn new(key: &[u8]) -> Self {
        let inner = <HmacSm3Inner as KeyInit>::new_from_slice(key)
            .expect("HMAC accepts keys of any length");
        Self { inner }
    }

    /// Compute 32-byte HMAC-SM3 tag using cached key state.
    #[inline]
    pub fn compute(&self, data: &[u8]) -> [u8; 32] {
        let mut mac = self.inner.clone();
        mac.update(data);
        let bytes = mac.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        out
    }

    /// Compute 64-char lowercase hex HMAC-SM3 digest.
    #[inline]
    pub fn compute_hex(&self, data: &[u8]) -> String {
        hex::encode(self.compute(data))
    }
}

/// Compute raw 32-byte SM3 digest.
#[inline]
pub fn sm3_hash(data: &[u8]) -> [u8; 32] {
    let digest = Sm3::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Compute 64-char lowercase hex SM3 digest.
#[inline]
pub fn sm3_hash_hex(data: &[u8]) -> String {
    hex::encode(sm3_hash(data))
}

/// Compute raw 32-byte HMAC-SM3 tag.
#[inline]
pub fn sm3_hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    Sm3HmacKey::new(key).compute(data)
}

/// Compute 64-char lowercase hex HMAC-SM3 tag.
#[inline]
pub fn sm3_hmac_hex(key: &[u8], data: &[u8]) -> String {
    hex::encode(sm3_hmac(key, data))
}

/// SM3 Key Derivation Function (GB/T 32918.4-2016 §5.4.3).
/// Takes raw seed bytes `z` and returns `klen` derived bytes.
pub fn sm3_kdf_bytes(z: &[u8], klen: usize) -> Vec<u8> {
    if klen == 0 {
        return Vec::new();
    }
    let rounds = klen.div_ceil(32);
    let mut out = Vec::with_capacity(rounds * 32);
    for ct in 1u32..=(rounds as u32) {
        let mut hasher = Sm3::new();
        hasher.update(z);
        hasher.update(ct.to_be_bytes());
        out.extend_from_slice(&hasher.finalize());
    }
    out.truncate(klen);
    out
}

/// SM3 KDF returning lowercase hex string (`klen * 2` chars).
pub fn sm3_kdf_hex(z: &[u8], klen: usize) -> String {
    hex::encode(sm3_kdf_bytes(z, klen))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sm3_standard_vector() {
        // GB/T 32905-2016 Appendix A.1: SM3("abc")
        assert_eq!(
            sm3_hash_hex(b"abc"),
            "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
        );
    }

    #[test]
    fn test_sm3_hmac_reused_matches_oneshot() {
        let key = b"0123456789abcdef";
        let data = b"hello fast-gmssld";
        let oneshot = sm3_hmac_hex(key, data);
        let cached = Sm3HmacKey::new(key).compute_hex(data);
        assert_eq!(oneshot, cached);
        assert_eq!(oneshot.len(), 64);
    }

    #[test]
    fn test_sm3_kdf() {
        let k = sm3_kdf_bytes(b"seed", 48);
        assert_eq!(k.len(), 48);
        assert_eq!(sm3_kdf_hex(b"seed", 48), hex::encode(&k));
    }
}
