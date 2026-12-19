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
    }

    #[test]
    fn test_sm4_cbc_pkcs7_and_zero() {
        let key = hex::decode("0123456789abcdeffedcba9876543210").unwrap();
        let msg = b"hello sm4 cbc mode test!";
        for mode in [PaddingMode::Pkcs7, PaddingMode::Zero] {
            let k = Sm4Key::new(&key).unwrap();
            let ct = k.encrypt_cbc(&DEFAULT_IV, msg, mode).unwrap();
            let pt = k.decrypt_cbc(&DEFAULT_IV, &ct, mode).unwrap();
            assert_eq!(pt, msg);
        }
    }
}
