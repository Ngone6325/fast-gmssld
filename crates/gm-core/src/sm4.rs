use cbc::cipher::{
    BlockCipherDecrypt, BlockCipherEncrypt, BlockModeDecrypt, BlockModeEncrypt, InnerIvInit,
    KeyInit, block_padding::Pkcs7, common::InnerInit,
};
use sm4::Sm4;

use crate::{GmError, Result};

type Sm4CbcEnc = cbc::Encryptor<Sm4>;
type Sm4CbcDec = cbc::Decryptor<Sm4>;
type Sm4EcbEnc = ecb::Encryptor<Sm4>;
type Sm4EcbDec = ecb::Decryptor<Sm4>;

/// SM4 padding mode (`PKCS7 = 0`, `ZERO = 1`, `None = 2`, compatible with Python `gmssl.sm4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PaddingMode {
    Pkcs7 = 0,
    Zero = 1,
    None = 2,
}

impl PaddingMode {
    pub fn from_int(v: i32) -> Self {
        match v {
            0 => PaddingMode::Pkcs7,
            1 => PaddingMode::Zero,
            _ => PaddingMode::None,
        }
    }
}

/// Pre-expanded SM4 cipher key (avoids repeating 32-round key schedule on every call).
#[derive(Clone)]
pub struct Sm4Key {
    cipher: Sm4,
}

impl Sm4Key {
    /// Expand a 16-byte SM4 key.
    #[inline]
    pub fn new(key: &[u8]) -> Result<Self> {
        let arr: [u8; 16] = key
            .try_into()
            .map_err(|_| GmError::InvalidKey("SM4 key must be exactly 16 bytes".into()))?;
        Ok(Self {
            cipher: Sm4::new(&arr.into()),
        })
    }

    /// Encrypt a single 16-byte block in place.
    #[inline]
    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        self.cipher.encrypt_block(block.into());
    }

    /// Decrypt a single 16-byte block in place.
    #[inline]
    pub fn decrypt_block(&self, block: &mut [u8; 16]) {
        self.cipher.decrypt_block(block.into());
    }

    /// Encrypt in ECB mode with the specified padding.
    pub fn encrypt_ecb(&self, plaintext: &[u8], padding: PaddingMode) -> Result<Vec<u8>> {
        match padding {
            PaddingMode::Pkcs7 => {
                let enc = Sm4EcbEnc::inner_init(self.cipher.clone());
                Ok(enc.encrypt_padded_vec::<Pkcs7>(plaintext))
            }
            PaddingMode::Zero => {
                let padded = apply_zero_padding(plaintext);
                let mut out = padded;
                self.ecb_encrypt_raw_in_place(&mut out);
                Ok(out)
            }
            PaddingMode::None => {
                if !plaintext.len().is_multiple_of(16) {
                    return Err(GmError::InvalidParam(
                        "unpadded SM4-ECB input length must be a multiple of 16".into(),
                    ));
                }
                let mut out = plaintext.to_vec();
                self.ecb_encrypt_raw_in_place(&mut out);
                Ok(out)
            }
        }
    }

    /// Decrypt in ECB mode with the specified padding.
    pub fn decrypt_ecb(&self, ciphertext: &[u8], padding: PaddingMode) -> Result<Vec<u8>> {
        if ciphertext.is_empty() {
            return Ok(Vec::new());
        }
        if !ciphertext.len().is_multiple_of(16) {
            return Err(GmError::InvalidCiphertext(format!(
                "SM4-ECB ciphertext length {} is not a multiple of 16",
                ciphertext.len()
            )));
        }
        match padding {
            PaddingMode::Pkcs7 => {
                let dec = Sm4EcbDec::inner_init(self.cipher.clone());
                dec.decrypt_padded_vec::<Pkcs7>(ciphertext)
                    .map_err(|_| GmError::InvalidCiphertext("invalid PKCS#7 padding".into()))
            }
            PaddingMode::Zero => {
                let mut out = ciphertext.to_vec();
                self.ecb_decrypt_raw_in_place(&mut out);
                strip_zero_padding(&mut out);
                Ok(out)
            }
            PaddingMode::None => {
                let mut out = ciphertext.to_vec();
                self.ecb_decrypt_raw_in_place(&mut out);
                Ok(out)
            }
        }
    }

    /// Encrypt in CBC mode with the specified padding.
    pub fn encrypt_cbc(
        &self,
        iv: &[u8],
        plaintext: &[u8],
        padding: PaddingMode,
    ) -> Result<Vec<u8>> {
        let iv_arr: [u8; 16] = iv
            .try_into()
            .map_err(|_| GmError::InvalidIvLength(iv.len()))?;
        match padding {
            PaddingMode::Pkcs7 => {
                let enc = Sm4CbcEnc::inner_iv_init(self.cipher.clone(), &iv_arr.into());
                Ok(enc.encrypt_padded_vec::<Pkcs7>(plaintext))
            }
            PaddingMode::Zero => {
                let mut out = apply_zero_padding(plaintext);
                self.cbc_encrypt_raw_in_place(&iv_arr, &mut out);
                Ok(out)
            }
            PaddingMode::None => {
                if !plaintext.len().is_multiple_of(16) {
                    return Err(GmError::InvalidParam(
                        "unpadded SM4-CBC input length must be a multiple of 16".into(),
                    ));
                }
                let mut out = plaintext.to_vec();
                self.cbc_encrypt_raw_in_place(&iv_arr, &mut out);
                Ok(out)
            }
        }
    }

    /// Decrypt in CBC mode with the specified padding.
    pub fn decrypt_cbc(
        &self,
        iv: &[u8],
        ciphertext: &[u8],
        padding: PaddingMode,
    ) -> Result<Vec<u8>> {
        let iv_arr: [u8; 16] = iv
            .try_into()
            .map_err(|_| GmError::InvalidIvLength(iv.len()))?;
        if ciphertext.is_empty() {
            return Ok(Vec::new());
        }
        if !ciphertext.len().is_multiple_of(16) {
            return Err(GmError::InvalidCiphertext(format!(
                "SM4-CBC ciphertext length {} is not a multiple of 16",
                ciphertext.len()
            )));
        }
        match padding {
            PaddingMode::Pkcs7 => {
                let dec = Sm4CbcDec::inner_iv_init(self.cipher.clone(), &iv_arr.into());
                dec.decrypt_padded_vec::<Pkcs7>(ciphertext)
                    .map_err(|_| GmError::InvalidCiphertext("invalid PKCS#7 padding".into()))
            }
            PaddingMode::Zero => {
                let mut out = ciphertext.to_vec();
                self.cbc_decrypt_raw_in_place(&iv_arr, &mut out);
                strip_zero_padding(&mut out);
                Ok(out)
            }
            PaddingMode::None => {
                let mut out = ciphertext.to_vec();
                self.cbc_decrypt_raw_in_place(&iv_arr, &mut out);
                Ok(out)
            }
        }
    }

    #[inline]
    fn ecb_encrypt_raw_in_place(&self, buf: &mut [u8]) {
        for block in buf.as_chunks_mut::<16>().0 {
            self.cipher.encrypt_block(block.into());
        }
    }

    #[inline]
    fn ecb_decrypt_raw_in_place(&self, buf: &mut [u8]) {
        for block in buf.as_chunks_mut::<16>().0 {
            self.cipher.decrypt_block(block.into());
        }
    }

    #[inline]
    fn cbc_encrypt_raw_in_place(&self, iv: &[u8; 16], buf: &mut [u8]) {
        let mut prev = *iv;
        for block in buf.as_chunks_mut::<16>().0 {
            for i in 0..16 {
                block[i] ^= prev[i];
            }
            self.cipher.encrypt_block(block.into());
            prev = *block;
        }
    }

    #[inline]
    fn cbc_decrypt_raw_in_place(&self, iv: &[u8; 16], buf: &mut [u8]) {
        let mut prev = *iv;
        for block in buf.as_chunks_mut::<16>().0 {
            let ct = *block;
            self.cipher.decrypt_block(block.into());
            for i in 0..16 {
                block[i] ^= prev[i];
            }
            prev = ct;
        }
    }
}

/// Zero padding compatible with Python `gmssl`: always appends `16 - (len % 16)` zero bytes.
#[inline]
fn apply_zero_padding(data: &[u8]) -> Vec<u8> {
    let pad = 16 - (data.len() % 16);
    let mut out = Vec::with_capacity(data.len() + pad);
    out.extend_from_slice(data);
    out.resize(data.len() + pad, 0u8);
    out
}

/// Zero unpadding compatible with Python `gmssl`: strips trailing `0x00` bytes.
#[inline]
fn strip_zero_padding(data: &mut Vec<u8>) {
    while data.last() == Some(&0u8) {
        data.pop();
    }
}

/// One-shot SM4-ECB encrypt (PKCS#7).
#[inline]
pub fn sm4_enc_ecb(data: &[u8], key: &[u8]) -> Result<Vec<u8>> {
    Sm4Key::new(key)?.encrypt_ecb(data, PaddingMode::Pkcs7)
}

/// One-shot SM4-ECB decrypt (PKCS#7).
#[inline]
pub fn sm4_dec_ecb(data: &[u8], key: &[u8]) -> Result<Vec<u8>> {
    Sm4Key::new(key)?.decrypt_ecb(data, PaddingMode::Pkcs7)
}

/// One-shot SM4-CBC encrypt (PKCS#7).
#[inline]
pub fn sm4_enc_cbc(data: &[u8], key: &[u8], iv: &[u8]) -> Result<Vec<u8>> {
    Sm4Key::new(key)?.encrypt_cbc(iv, data, PaddingMode::Pkcs7)
}

/// One-shot SM4-CBC decrypt (PKCS#7).
#[inline]
pub fn sm4_dec_cbc(data: &[u8], key: &[u8], iv: &[u8]) -> Result<Vec<u8>> {
    Sm4Key::new(key)?.decrypt_cbc(iv, data, PaddingMode::Pkcs7)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DEFAULT_IV;

    #[test]
    fn test_sm4_ecb_standard_block() {
        // GB/T 32907-2016 Appendix A.1
        let key = hex::decode("0123456789abcdeffedcba9876543210").unwrap();
        let pt = hex::decode("0123456789abcdeffedcba9876543210").unwrap();
        let expected = hex::decode("681edf34d206965e86b3e94f536e4246").unwrap();

        let k = Sm4Key::new(&key).unwrap();
        let ct = k.encrypt_ecb(&pt, PaddingMode::None).unwrap();
        assert_eq!(ct, expected);
        let dec = k.decrypt_ecb(&ct, PaddingMode::None).unwrap();
        assert_eq!(dec, pt);

        let mut block: [u8; 16] = pt.as_slice().try_into().unwrap();
        k.encrypt_block(&mut block);
        assert_eq!(&block[..], expected.as_slice());
        k.decrypt_block(&mut block);
        assert_eq!(&block[..], pt.as_slice());
    }

    #[test]
    fn test_sm4_gb_million_iterations() {
        // GB/T 32907-2016 Appendix A.2: 1,000,000 repeated encryptions
        let key = hex::decode("0123456789abcdeffedcba9876543210").unwrap();
        let initial: [u8; 16] = hex::decode("0123456789abcdeffedcba9876543210")
            .unwrap()
            .try_into()
            .unwrap();
        let expected: [u8; 16] = hex::decode("595298c7c6fd271f0402f804c33d3f66")
            .unwrap()
            .try_into()
            .unwrap();

        let k = Sm4Key::new(&key).unwrap();
        let mut block = initial;
        for _ in 0..1_000_000 {
            k.encrypt_block(&mut block);
        }
        assert_eq!(block, expected);

        for _ in 0..1_000_000 {
            k.decrypt_block(&mut block);
        }
        assert_eq!(block, initial);
    }

    #[test]
    fn test_sm4_all_padding_modes_and_boundaries() {
        let key = hex::decode("0123456789abcdeffedcba9876543210").unwrap();
        let iv = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let k = Sm4Key::new(&key).unwrap();

        // PKCS#7 across block boundaries
        for len in [0, 1, 15, 16, 17, 31, 32, 1024] {
            let msg: Vec<u8> = (0..len).map(|i| ((i % 251) + 1) as u8).collect();
            let expected_ct_len = (len / 16 + 1) * 16;

            let ct_ecb = k.encrypt_ecb(&msg, PaddingMode::Pkcs7).unwrap();
            assert_eq!(ct_ecb.len(), expected_ct_len);
            assert_eq!(k.decrypt_ecb(&ct_ecb, PaddingMode::Pkcs7).unwrap(), msg);

            let ct_cbc = k.encrypt_cbc(&iv, &msg, PaddingMode::Pkcs7).unwrap();
            assert_eq!(ct_cbc.len(), expected_ct_len);
            assert_eq!(
                k.decrypt_cbc(&iv, &ct_cbc, PaddingMode::Pkcs7).unwrap(),
                msg
            );
        }

        // Zero padding (non-zero trailing bytes roundtrip losslessly; empty strips back to empty)
        for len in [0, 1, 15, 16, 17, 31, 32, 1024] {
            let msg: Vec<u8> = (0..len).map(|i| ((i % 250) + 1) as u8).collect();
            let expected_ct_len = (len / 16 + 1) * 16;

            let ct_ecb = k.encrypt_ecb(&msg, PaddingMode::Zero).unwrap();
            assert_eq!(ct_ecb.len(), expected_ct_len);
            assert_eq!(k.decrypt_ecb(&ct_ecb, PaddingMode::Zero).unwrap(), msg);

            let ct_cbc = k.encrypt_cbc(&iv, &msg, PaddingMode::Zero).unwrap();
            assert_eq!(ct_cbc.len(), expected_ct_len);
            assert_eq!(k.decrypt_cbc(&iv, &ct_cbc, PaddingMode::Zero).unwrap(), msg);
        }

        // Unpadded aligned blocks
        for len in [0, 16, 32, 1024] {
            let msg: Vec<u8> = (0..len).map(|i| (i & 0xFF) as u8).collect();
            let ct_ecb = k.encrypt_ecb(&msg, PaddingMode::None).unwrap();
            assert_eq!(ct_ecb.len(), len);
            assert_eq!(k.decrypt_ecb(&ct_ecb, PaddingMode::None).unwrap(), msg);

            let ct_cbc = k.encrypt_cbc(&iv, &msg, PaddingMode::None).unwrap();
            assert_eq!(ct_cbc.len(), len);
            assert_eq!(k.decrypt_cbc(&iv, &ct_cbc, PaddingMode::None).unwrap(), msg);
        }
    }

    #[test]
    fn test_sm4_oneshot_and_mode_properties() {
        let key = hex::decode("0123456789abcdeffedcba9876543210").unwrap();
        let iv_a = DEFAULT_IV;
        let iv_b = [0xAAu8; 16];
        let repeated_blocks = [0x42u8; 32];

        let ct_ecb = sm4_enc_ecb(&repeated_blocks, &key).unwrap();
        assert_eq!(&ct_ecb[0..16], &ct_ecb[16..32]);
        assert_eq!(sm4_dec_ecb(&ct_ecb, &key).unwrap(), repeated_blocks);

        let ct_cbc_a = sm4_enc_cbc(&repeated_blocks, &key, &iv_a).unwrap();
        let ct_cbc_b = sm4_enc_cbc(&repeated_blocks, &key, &iv_b).unwrap();
        assert_ne!(&ct_cbc_a[0..16], &ct_cbc_a[16..32]);
        assert_ne!(ct_cbc_a, ct_cbc_b);
        assert_eq!(
            sm4_dec_cbc(&ct_cbc_a, &key, &iv_a).unwrap(),
            repeated_blocks
        );
        assert_eq!(
            sm4_dec_cbc(&ct_cbc_b, &key, &iv_b).unwrap(),
            repeated_blocks
        );
    }

    #[test]
    fn test_sm4_error_paths_and_padding_enum() {
        assert_eq!(PaddingMode::from_int(0), PaddingMode::Pkcs7);
        assert_eq!(PaddingMode::from_int(1), PaddingMode::Zero);
        assert_eq!(PaddingMode::from_int(2), PaddingMode::None);
        assert_eq!(PaddingMode::from_int(-1), PaddingMode::None);

        for bad_len in [0usize, 15, 17, 32] {
            let bad_key = vec![0u8; bad_len];
            assert!(matches!(Sm4Key::new(&bad_key), Err(GmError::InvalidKey(_))));
        }

        let key = [0x11u8; 16];
        let k = Sm4Key::new(&key).unwrap();

        for bad_iv_len in [0usize, 15, 17, 32] {
            let bad_iv = vec![0u8; bad_iv_len];
            assert!(matches!(
                k.encrypt_cbc(&bad_iv, b"abc", PaddingMode::Pkcs7),
                Err(GmError::InvalidIvLength(n)) if n == bad_iv_len
            ));
            assert!(matches!(
                k.decrypt_cbc(&bad_iv, &[0u8; 16], PaddingMode::Pkcs7),
                Err(GmError::InvalidIvLength(n)) if n == bad_iv_len
            ));
        }

        // Empty ciphertext decrypt returns empty vector
        assert!(k.decrypt_ecb(&[], PaddingMode::Pkcs7).unwrap().is_empty());
        assert!(
            k.decrypt_cbc(&DEFAULT_IV, &[], PaddingMode::Pkcs7)
                .unwrap()
                .is_empty()
        );

        // Unaligned plaintext for PaddingMode::None
        for bad_len in [1usize, 15, 17] {
            let buf = vec![0x5Au8; bad_len];
            assert!(matches!(
                k.encrypt_ecb(&buf, PaddingMode::None),
                Err(GmError::InvalidParam(_))
            ));
            assert!(matches!(
                k.encrypt_cbc(&DEFAULT_IV, &buf, PaddingMode::None),
                Err(GmError::InvalidParam(_))
            ));
            // Unaligned ciphertext for all decrypt modes
            for mode in [PaddingMode::Pkcs7, PaddingMode::Zero, PaddingMode::None] {
                assert!(matches!(
                    k.decrypt_ecb(&buf, mode),
                    Err(GmError::InvalidCiphertext(_))
                ));
                assert!(matches!(
                    k.decrypt_cbc(&DEFAULT_IV, &buf, mode),
                    Err(GmError::InvalidCiphertext(_))
                ));
            }
        }

        // Corrupted PKCS#7 padding blocks
        for bad_block in [
            [0x00u8; 16], // pad byte 0 is invalid
            [0x11u8; 16], // pad byte 17 > 16 is invalid
            [
                1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 0xFF,
                0x02, // inconsistent pad bytes
            ],
        ] {
            let ct_ecb = k.encrypt_ecb(&bad_block, PaddingMode::None).unwrap();
            assert!(matches!(
                k.decrypt_ecb(&ct_ecb, PaddingMode::Pkcs7),
                Err(GmError::InvalidCiphertext(_))
            ));
            let ct_cbc = k
                .encrypt_cbc(&DEFAULT_IV, &bad_block, PaddingMode::None)
                .unwrap();
            assert!(matches!(
                k.decrypt_cbc(&DEFAULT_IV, &ct_cbc, PaddingMode::Pkcs7),
                Err(GmError::InvalidCiphertext(_))
            ));
        }
    }
}
