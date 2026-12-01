use thiserror::Error;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("key derivation failed: {0}")]
    Kdf(String),

    #[error("KDF parameter policy violation: {0}")]
    KdfPolicy(String),

    #[error("encryption failed")]
    Encrypt,

    #[error("decryption failed (wrong key, tampered ciphertext, or mismatched AAD)")]
    Decrypt,

    #[error("invalid base64 encoding: {0}")]
    Base64(#[from] base64::DecodeError),

    #[error("invalid nonce length: expected {expected}, got {actual}")]
    InvalidNonceLength { expected: usize, actual: usize },

    #[error("invalid key length: expected {expected}, got {actual}")]
    InvalidKeyLength { expected: usize, actual: usize },

    #[error("invalid item id (must be a UUID): {0}")]
    InvalidItemId(String),

    #[error("unsupported format version: {0}")]
    UnsupportedVersion(String),

    #[error("sync rollback or integrity violation: {0}")]
    SyncIntegrity(String),

    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("invalid TOTP configuration: {0}")]
    Totp(String),

    #[error("import error: {0}")]
    Import(String),

    /// Bad user input, worded for showing to the user as-is.
    #[error("{0}")]
    Input(String),

    #[error("random number generation failed: {0}")]
    Rng(String),
}

pub type Result<T> = std::result::Result<T, VaultError>;
