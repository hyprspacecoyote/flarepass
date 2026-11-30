#[cfg(target_arch = "wasm32")]
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::crypto::aead::{KEY_LEN, random_bytes};
use crate::error::{Result, VaultError};

pub const SALT_LEN: usize = 32;
pub const MIN_SALT_LEN: usize = 16;
pub const MAX_SALT_LEN: usize = 64;
pub const MIN_MEMORY_KIB: u32 = 65_536; // 64 MiB floor prevents server KDF downgrade
pub const MAX_MEMORY_KIB: u32 = 262_144; // 256 MiB ceiling prevents OOM on mobile/WASM
pub const MIN_ITERATIONS: u32 = 3;
pub const MAX_ITERATIONS: u32 = 20;
pub const MIN_PARALLELISM: u32 = 1;
pub const MAX_PARALLELISM: u32 = 4;

pub const AUTH_KEY_INFO: &[u8] = b"vaultworker-v1-auth-key";
pub const WRAP_KEY_INFO: &[u8] = b"vaultworker-v1-wrap-key";

/// Serialized Argon2id parameters stored alongside vault metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub algorithm: String,
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    /// Base64-encoded 32-byte salt.
    pub salt_b64: String,
}

impl KdfParams {
    /// Production OWASP-recommended Argon2id defaults (64 MiB, 3 iterations, 4 lanes).
    pub fn default_secure() -> Result<Self> {
        let salt = random_bytes::<SALT_LEN>()?;
        Ok(Self {
            algorithm: "argon2id".to_string(),
            memory_kib: MIN_MEMORY_KIB,
            iterations: MIN_ITERATIONS,
            parallelism: 4,
            salt_b64: B64.encode(salt),
        })
    }

    /// Lightweight parameters strictly for unit tests (never accepted by `validate()`).
    #[cfg(test)]
    pub fn fast_for_tests() -> Result<Self> {
        let salt = random_bytes::<SALT_LEN>()?;
        Ok(Self {
            algorithm: "argon2id".to_string(),
            memory_kib: 1024,
            iterations: 1,
            parallelism: 1,
            salt_b64: B64.encode(salt),
        })
    }

    pub fn salt_bytes(&self) -> Result<Vec<u8>> {
        let bytes = B64.decode(&self.salt_b64)?;
        if bytes.len() < MIN_SALT_LEN || bytes.len() > MAX_SALT_LEN {
            return Err(VaultError::KdfPolicy(format!(
                "salt must be between {MIN_SALT_LEN} and {MAX_SALT_LEN} bytes"
            )));
        }
        Ok(bytes)
    }

    /// Enforces KDF floor & ceiling bounds so a malicious server cannot downgrade KDF
    /// or exhaust client memory.
    pub fn validate(&self) -> Result<()> {
        if self.algorithm != "argon2id" {
            return Err(VaultError::KdfPolicy(format!(
                "unsupported KDF algorithm: {}",
                self.algorithm
            )));
        }
        if !(MIN_MEMORY_KIB..=MAX_MEMORY_KIB).contains(&self.memory_kib) {
            return Err(VaultError::KdfPolicy(format!(
                "memory_kib {} out of bounds ({MIN_MEMORY_KIB}..={MAX_MEMORY_KIB})",
                self.memory_kib
            )));
        }
        if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&self.iterations) {
            return Err(VaultError::KdfPolicy(format!(
                "iterations {} out of bounds ({MIN_ITERATIONS}..={MAX_ITERATIONS})",
                self.iterations
            )));
        }
        if !(MIN_PARALLELISM..=MAX_PARALLELISM).contains(&self.parallelism) {
            return Err(VaultError::KdfPolicy(format!(
                "parallelism {} out of bounds ({MIN_PARALLELISM}..={MAX_PARALLELISM})",
                self.parallelism
            )));
        }
        self.salt_bytes()?;
        Ok(())
    }

    /// Rejects any server-provided KDF params weaker than the client's locally pinned params.
    pub fn assert_no_downgrade(pinned: &Self, incoming: &Self) -> Result<()> {
        incoming.validate()?;
        if incoming.memory_kib < pinned.memory_kib || incoming.iterations < pinned.iterations {
            return Err(VaultError::KdfPolicy(
                "server attempted to downgrade KDF parameters below pinned values".into(),
            ));
        }
        Ok(())
    }
}

/// Derives the 32-byte `MasterKey` from `master_password` and validated `KdfParams`.
pub fn derive_master_key(master_password: &str, kdf: &KdfParams) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    kdf.validate()?;
    derive_master_key_inner(master_password, kdf)
}

#[cfg(test)]
pub(crate) fn derive_master_key_for_tests(
    master_password: &str,
    kdf: &KdfParams,
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    derive_master_key_inner(master_password, kdf)
}

fn derive_master_key_inner(
    master_password: &str,
    kdf: &KdfParams,
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    if kdf.algorithm != "argon2id" {
        return Err(VaultError::KdfPolicy(format!(
            "unsupported KDF algorithm: {}",
            kdf.algorithm
        )));
    }
    let salt = kdf.salt_bytes()?;

    #[cfg(not(target_arch = "wasm32"))]
    {
        // Native C libargon2 with SIMD (NEON/AVX2) + true multi-threaded lane parallelism.
        let hash = argon2_kdf::Hasher::new()
            .algorithm(argon2_kdf::Algorithm::Argon2id)
            .memory_cost_kib(kdf.memory_kib)
            .iterations(kdf.iterations)
            .threads(kdf.parallelism)
            .hash_length(KEY_LEN as u32)
            .custom_salt(&salt)
            .hash(master_password.as_bytes())
            .map_err(|e| VaultError::Kdf(e.to_string()))?;
        let raw = hash.as_bytes();
        let arr: [u8; KEY_LEN] = raw
            .try_into()
            .map_err(|_| VaultError::Kdf("unexpected argon2 output length".into()))?;
        return Ok(Zeroizing::new(arr));
    }

    #[cfg(target_arch = "wasm32")]
    {
        let params = Params::new(kdf.memory_kib, kdf.iterations, kdf.parallelism, Some(KEY_LEN))
            .map_err(|e| VaultError::Kdf(e.to_string()))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

        let mut out = Zeroizing::new([0u8; KEY_LEN]);
        argon2
            .hash_password_into(master_password.as_bytes(), &salt, out.as_mut())
            .map_err(|e| VaultError::Kdf(e.to_string()))?;
        Ok(out)
    }
}

/// Splits `MasterKey` into independent `AuthKey` and `VaultWrapKey` using HKDF-SHA256.
pub fn split_master_key(
    master_key: &[u8; KEY_LEN],
) -> Result<(Zeroizing<[u8; KEY_LEN]>, Zeroizing<[u8; KEY_LEN]>)> {
    let hk = Hkdf::<Sha256>::new(None, master_key);

    let mut auth_key = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(AUTH_KEY_INFO, auth_key.as_mut())
        .map_err(|e| VaultError::Kdf(format!("HKDF auth key expand: {e}")))?;

    let mut wrap_key = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(WRAP_KEY_INFO, wrap_key.as_mut())
        .map_err(|e| VaultError::Kdf(format!("HKDF wrap key expand: {e}")))?;

    Ok((auth_key, wrap_key))
}
