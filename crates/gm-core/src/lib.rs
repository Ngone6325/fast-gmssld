pub mod sm2;
pub mod sm3;
pub mod sm4;

use thiserror::Error;

/// Default SM4-CBC IV (16 zero bytes). Callers should supply a per-message IV or configure
/// an application-level default when required by a protocol.
pub const DEFAULT_IV: [u8; 16] = [0u8; 16];

/// Default SM2 user distinguishing ID (`GB/T 32918.2-2016`).
pub const DEFAULT_SM2_DIST_ID: &str = "1234567812345678";

#[derive(Debug, Error)]
pub enum GmError {
    #[error("invalid hex input: {0}")]
    InvalidHex(String),
    #[error("invalid key: {0}")]
    InvalidKey(String),
    #[error("invalid IV length: expected 16 bytes, got {0}")]
    InvalidIvLength(usize),
    #[error("invalid ciphertext or padding: {0}")]
    InvalidCiphertext(String),
    #[error("invalid signature: {0}")]
    InvalidSignature(String),
    #[error("invalid parameter: {0}")]
    InvalidParam(String),
    #[error("crypto operation failed: {0}")]
    CryptoFailed(String),
}

pub type Result<T> = std::result::Result<T, GmError>;
