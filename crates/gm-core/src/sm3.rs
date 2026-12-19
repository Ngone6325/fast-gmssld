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

    fn reference_hmac_sm3(key: &[u8], data: &[u8]) -> [u8; 32] {
        let mut block = [0u8; 64];
        if key.len() > 64 {
            let hashed = sm3_hash(key);
            block[..32].copy_from_slice(&hashed);
        } else {
            block[..key.len()].copy_from_slice(key);
        }
        let mut ipad = [0u8; 64];
        let mut opad = [0u8; 64];
        for i in 0..64 {
            ipad[i] = block[i] ^ 0x36;
            opad[i] = block[i] ^ 0x5c;
        }
        let mut inner_in = Vec::with_capacity(64 + data.len());
        inner_in.extend_from_slice(&ipad);
        inner_in.extend_from_slice(data);
        let inner = sm3_hash(&inner_in);

        let mut outer_in = Vec::with_capacity(96);
        outer_in.extend_from_slice(&opad);
        outer_in.extend_from_slice(&inner);
        sm3_hash(&outer_in)
    }

    #[test]
    fn test_sm3_standard_vectors() {
        // GB/T 32905-2016 Appendix A.1: SM3("abc")
        assert_eq!(
            sm3_hash_hex(b"abc"),
            "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
        );
        // GB/T 32905-2016 Appendix A.2: SM3("abcd" * 16)
        let a2 = b"abcd".repeat(16);
        assert_eq!(
            sm3_hash_hex(&a2),
            "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732"
        );
        // Empty input vector
        assert_eq!(
            sm3_hash_hex(b""),
            "1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b"
        );
        assert_eq!(hex::encode(sm3_hash(b"abc")), sm3_hash_hex(b"abc"));
    }

    #[test]
    fn test_sm3_block_boundaries() {
        let mut prev = sm3_hash(b"");
        for len in [1, 55, 56, 57, 63, 64, 65, 119, 120, 128, 1025] {
            let data: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(31)).collect();
            let digest = sm3_hash(&data);
            assert_ne!(digest, prev);
            assert_eq!(sm3_hash_hex(&data), hex::encode(digest));
            prev = digest;
        }
    }

    #[test]
    fn test_sm3_hmac_key_lengths_and_reuse() {
        let keys: [&[u8]; 5] = [
            b"",
            b"0123456789abcdef",
            &[0x42u8; 64],
            &[0x99u8; 65],
            &[0xABu8; 130],
        ];
        let msgs: [&[u8]; 4] = [b"", b"hello fast-gmssld", &[0x55u8; 64], &[0x77u8; 257]];

        for key in keys {
            let cached = Sm3HmacKey::new(key);
            for msg in msgs {
                let expected = reference_hmac_sm3(key, msg);
                assert_eq!(sm3_hmac(key, msg), expected);
                assert_eq!(cached.compute(msg), expected);
                let hex_tag = cached.compute_hex(msg);
                assert_eq!(hex_tag.len(), 64);
                assert_eq!(hex_tag, sm3_hmac_hex(key, msg));
                assert_eq!(hex_tag, hex::encode(expected));
            }
        }
    }

    #[test]
    fn test_sm3_kdf_lengths_and_spec() {
        assert!(sm3_kdf_bytes(b"seed", 0).is_empty());
        assert!(sm3_kdf_hex(b"seed", 0).is_empty());

        let seed = b"gmssl-kdf-seed";
        let full = sm3_kdf_bytes(seed, 100);
        assert_eq!(full.len(), 100);
        assert_eq!(sm3_kdf_hex(seed, 100), hex::encode(&full));

        for klen in [1, 16, 32, 33, 48, 64, 65] {
            let part = sm3_kdf_bytes(seed, klen);
            assert_eq!(part.len(), klen);
            assert_eq!(part.as_slice(), &full[..klen]);
        }

        // Verify GB/T 32918.4 counter blocks explicitly
        let mut b1 = seed.to_vec();
        b1.extend_from_slice(&1u32.to_be_bytes());
        let mut b2 = seed.to_vec();
        b2.extend_from_slice(&2u32.to_be_bytes());
        assert_eq!(&full[..32], &sm3_hash(&b1));
        assert_eq!(&full[32..64], &sm3_hash(&b2));
    }
}
