use aes_gcm::{
    Aes256Gcm, Key, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};

use crate::error::{Result, VaultError};

pub const NONCE_LEN: usize = 12;
pub const KEY_LEN: usize = 32;

/// Generates `N` cryptographically secure random bytes.
pub fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    getrandom::getrandom(&mut buf).map_err(|e| VaultError::Rng(e.to_string()))?;
    Ok(buf)
}

/// Encrypts `plaintext` with AES-256-GCM using a fresh 96-bit random nonce and `aad`.
/// Returns `(nonce_b64, ciphertext_b64)`.
pub fn encrypt_aes_gcm(key: &[u8; KEY_LEN], plaintext: &[u8], aad: &[u8]) -> Result<(String, String)> {
    let nonce_bytes = random_bytes::<NONCE_LEN>()?;
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, Payload { msg: plaintext, aad })
        .map_err(|_| VaultError::Encrypt)?;

    Ok((B64.encode(nonce_bytes), B64.encode(ciphertext)))
}

/// Decrypts base64-encoded AES-256-GCM `(nonce_b64, ciphertext_b64)` with `aad`.
pub fn decrypt_aes_gcm(
    key: &[u8; KEY_LEN],
    nonce_b64: &str,
    ciphertext_b64: &str,
    aad: &[u8],
) -> Result<Vec<u8>> {
    let nonce_bytes = B64.decode(nonce_b64)?;
    if nonce_bytes.len() != NONCE_LEN {
        return Err(VaultError::InvalidNonceLength {
            expected: NONCE_LEN,
            actual: nonce_bytes.len(),
        });
    }
    let ciphertext = B64.decode(ciphertext_b64)?;
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let nonce = Nonce::from_slice(&nonce_bytes);

    cipher
        .decrypt(nonce, Payload { msg: &ciphertext, aad })
        .map_err(|_| VaultError::Decrypt)
}
