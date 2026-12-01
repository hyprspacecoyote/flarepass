pub mod aead;
pub mod kdf;

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::aead::{KEY_LEN, decrypt_aes_gcm, encrypt_aes_gcm, random_bytes};
use crate::crypto::kdf::{KdfParams, derive_master_key, split_master_key};
use crate::error::{Result, VaultError};
use crate::model::VaultItem;

pub const ENVELOPE_VERSION: &str = "vw-v1";
const VAULT_KEY_AAD: &[u8] = b"vw-v1:vault-key";
const PIN_WRAP_AAD: &[u8] = b"vw-v1:pin-wrap";

/// Local-only PIN-wrapped `VaultKey` blob (never synced to the Worker).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinWrappedKey {
    pub version: String,
    pub kdf: KdfParams,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

/// Encrypted representation of the random 256-bit `VaultKey` stored on the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedVaultKey {
    pub version: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

/// Encrypted representation of a single vault item or tombstone stored in D1 or local cache.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedItem {
    pub id: String,
    pub revision: u64,
    pub version: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub deleted: bool,
    pub updated_at: String,
}

/// Authenticated tombstone payload stored inside a deleted item's ciphertext.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tombstone {
    pub id: String,
    pub deleted_at: String,
}

/// Result of decrypting an `EncryptedItem`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecryptedEntry {
    Item(Box<VaultItem>),
    Tombstone(Tombstone),
}

/// In-memory unlocked vault keys. Automatically zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct UnlockedKeys {
    auth_key: [u8; KEY_LEN],
    vault_key: [u8; KEY_LEN],
}

impl std::fmt::Debug for UnlockedKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnlockedKeys")
            .field("auth_key", &"[REDACTED]")
            .field("vault_key", &"[REDACTED]")
            .finish()
    }
}

impl UnlockedKeys {
    /// Constructs `UnlockedKeys` from previously unsealed OS keychain / session storage bytes.
    pub fn from_parts(auth_key: [u8; KEY_LEN], vault_key: [u8; KEY_LEN]) -> Self {
        Self { auth_key, vault_key }
    }

    /// Returns the raw `AuthKey` bytes for OS keychain / session sealing.
    pub fn auth_key_bytes(&self) -> Zeroizing<[u8; KEY_LEN]> {
        Zeroizing::new(self.auth_key)
    }

    /// Returns the raw `VaultKey` bytes for OS keychain / biometric sealing (avoids re-running Argon2id).
    pub fn vault_key_bytes(&self) -> Zeroizing<[u8; KEY_LEN]> {
        Zeroizing::new(self.vault_key)
    }

    /// Returns the base64-encoded `AuthKey` used to authenticate with the Worker.
    /// (Never used to decrypt vault items.)
    pub fn auth_key_b64(&self) -> Zeroizing<String> {
        Zeroizing::new(B64.encode(self.auth_key))
    }

    /// Encrypts a `VaultItem` bound via AAD to `(item.id, revision, deleted=0)`.
    /// `envelope_updated_at` is the current sync timestamp (avoids leaking historical import dates).
    pub fn encrypt_item(
        &self,
        item: &VaultItem,
        revision: u64,
        envelope_updated_at: impl Into<String>,
    ) -> Result<EncryptedItem> {
        validate_uuid(&item.id)?;
        let plaintext = Zeroizing::new(serde_json::to_vec(item)?);
        let aad = item_aad(&item.id, revision, false);
        let (nonce_b64, ciphertext_b64) = encrypt_aes_gcm(&self.vault_key, &plaintext, aad.as_bytes())?;

        Ok(EncryptedItem {
            id: item.id.clone(),
            revision,
            version: ENVELOPE_VERSION.to_string(),
            nonce_b64,
            ciphertext_b64,
            deleted: false,
            updated_at: envelope_updated_at.into(),
        })
    }

    /// Encrypts an authenticated tombstone bound via AAD to `(id, revision, deleted=1)`.
    pub fn encrypt_tombstone(
        &self,
        item_id: &str,
        revision: u64,
        deleted_at: impl Into<String>,
    ) -> Result<EncryptedItem> {
        validate_uuid(item_id)?;
        let deleted_at = deleted_at.into();
        let tombstone = Tombstone {
            id: item_id.to_string(),
            deleted_at: deleted_at.clone(),
        };
        let plaintext = Zeroizing::new(serde_json::to_vec(&tombstone)?);
        let aad = item_aad(item_id, revision, true);
        let (nonce_b64, ciphertext_b64) = encrypt_aes_gcm(&self.vault_key, &plaintext, aad.as_bytes())?;

        Ok(EncryptedItem {
            id: item_id.to_string(),
            revision,
            version: ENVELOPE_VERSION.to_string(),
            nonce_b64,
            ciphertext_b64,
            deleted: true,
            updated_at: deleted_at,
        })
    }

    /// Decrypts an `EncryptedItem` (either live item or tombstone), verifying AAD binding
    /// against `(id, revision, deleted)`.
    pub fn decrypt_entry(&self, enc: &EncryptedItem) -> Result<DecryptedEntry> {
        if enc.version != ENVELOPE_VERSION {
            return Err(VaultError::UnsupportedVersion(enc.version.clone()));
        }
        validate_uuid(&enc.id)?;
        let aad = item_aad(&enc.id, enc.revision, enc.deleted);
        let plaintext = Zeroizing::new(decrypt_aes_gcm(
            &self.vault_key,
            &enc.nonce_b64,
            &enc.ciphertext_b64,
            aad.as_bytes(),
        )?);

        if enc.deleted {
            let tomb: Tombstone = crate::json::from_slice(&plaintext)?;
            if tomb.id != enc.id {
                return Err(VaultError::Decrypt);
            }
            Ok(DecryptedEntry::Tombstone(tomb))
        } else {
            let item: VaultItem = crate::json::from_slice(&plaintext)?;
            if item.id != enc.id {
                return Err(VaultError::Decrypt);
            }
            Ok(DecryptedEntry::Item(Box::new(item)))
        }
    }

    /// Convenience helper for decrypting a non-deleted `VaultItem`.
    pub fn decrypt_item(&self, enc: &EncryptedItem) -> Result<VaultItem> {
        match self.decrypt_entry(enc)? {
            DecryptedEntry::Item(item) => Ok(*item),
            DecryptedEntry::Tombstone(_) => Err(VaultError::Decrypt),
        }
    }

    /// Decrypts a batch of encrypted entries in parallel across all CPU cores (native)
    /// or sequentially on `wasm32`.
    pub fn decrypt_entries_parallel(&self, entries: &[EncryptedItem]) -> Vec<Result<DecryptedEntry>> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            use rayon::prelude::*;
            entries.par_iter().map(|enc| self.decrypt_entry(enc)).collect()
        }
        #[cfg(target_arch = "wasm32")]
        {
            entries.iter().map(|enc| self.decrypt_entry(enc)).collect()
        }
    }

    /// Encrypts a binary attachment bound to `(att_id, item_id)` via AES-256-GCM AAD.
    /// Returns `(nonce_b64, ciphertext_b64)`.
    pub fn encrypt_attachment(
        &self,
        att_id: &str,
        item_id: &str,
        plaintext: &[u8],
    ) -> Result<(String, String)> {
        validate_uuid(att_id)?;
        validate_uuid(item_id)?;
        let aad = attachment_aad(att_id, item_id);
        encrypt_aes_gcm(&self.vault_key, plaintext, aad.as_bytes())
    }

    /// Decrypts a binary attachment bound to `(att_id, item_id)` via AES-256-GCM AAD.
    pub fn decrypt_attachment(
        &self,
        att_id: &str,
        item_id: &str,
        nonce_b64: &str,
        ciphertext_b64: &str,
    ) -> Result<Vec<u8>> {
        validate_uuid(att_id)?;
        validate_uuid(item_id)?;
        let aad = attachment_aad(att_id, item_id);
        decrypt_aes_gcm(&self.vault_key, nonce_b64, ciphertext_b64, aad.as_bytes())
    }

    /// Wraps `self.vault_key` under a local quick-unlock PIN using Argon2id + AES-256-GCM.
    /// This blob is strictly local-only (never synced to the Worker) and must be wiped after
    /// max failed attempts.
    pub fn wrap_for_local_pin(&self, pin: &str) -> Result<PinWrappedKey> {
        if crate::model::js_trim(pin).encode_utf16().count() < 4 {
            return Err(VaultError::Import("PIN must be at least 4 characters".into()));
        }
        let kdf = KdfParams::default_secure()?;
        let pin_master = derive_master_key(pin, &kdf)?;
        let (nonce_b64, ciphertext_b64) =
            encrypt_aes_gcm(&pin_master, &self.vault_key, PIN_WRAP_AAD)?;
        Ok(PinWrappedKey {
            version: ENVELOPE_VERSION.to_string(),
            kdf,
            nonce_b64,
            ciphertext_b64,
        })
    }

    /// Routine master password rotation: re-wraps the existing `VaultKey` under a new master password
    /// without re-encrypting items. Also verifies the new wrapped key can be unwrapped locally.
    pub fn rotate_master_password(
        &self,
        new_master_password: &str,
        new_kdf: &KdfParams,
    ) -> Result<(UnlockedKeys, WrappedVaultKey)> {
        let new_master = derive_master_key(new_master_password, new_kdf)?;
        let (new_auth, new_wrap) = split_master_key(&new_master)?;
        let wrapped = wrap_vault_key(&new_wrap, &self.vault_key)?;
        // Self-verify unwrap before returning so a buggy key never overwrites the server.
        let verified = Zeroizing::new(decrypt_aes_gcm(
            &new_wrap,
            &wrapped.nonce_b64,
            &wrapped.ciphertext_b64,
            VAULT_KEY_AAD,
        )?);
        if verified.as_slice() != self.vault_key.as_slice() {
            return Err(VaultError::Encrypt);
        }
        Ok((
            UnlockedKeys {
                auth_key: *new_auth,
                vault_key: self.vault_key,
            },
            wrapped,
        ))
    }

    /// Full compromise-recovery rekey: generates a brand-new `VaultKey`, wraps it under
    /// `new_master_password`, and re-encrypts all provided `(item, next_revision)` pairs.
    pub fn rekey_vault(
        new_master_password: &str,
        new_kdf: &KdfParams,
        items_with_next_rev: &[(&VaultItem, u64)],
        now_iso: &str,
    ) -> Result<(UnlockedKeys, WrappedVaultKey, Vec<EncryptedItem>)> {
        let (new_keys, new_wrapped) = create_vault_keys(new_master_password, new_kdf)?;
        let mut reencrypted = Vec::with_capacity(items_with_next_rev.len());
        for (item, next_rev) in items_with_next_rev {
            reencrypted.push(new_keys.encrypt_item(item, *next_rev, now_iso)?);
        }
        Ok((new_keys, new_wrapped, reencrypted))
    }
}

/// Initializes a brand-new vault from a master password and validated KDF parameters.
pub fn create_vault_keys(
    master_password: &str,
    kdf: &KdfParams,
) -> Result<(UnlockedKeys, WrappedVaultKey)> {
    let master_key = derive_master_key(master_password, kdf)?;
    create_vault_keys_from_master(&master_key)
}

#[cfg(test)]
pub(crate) fn create_vault_keys_for_tests(
    master_password: &str,
    kdf: &KdfParams,
) -> Result<(UnlockedKeys, WrappedVaultKey)> {
    let master_key = crate::crypto::kdf::derive_master_key_for_tests(master_password, kdf)?;
    create_vault_keys_from_master(&master_key)
}

fn create_vault_keys_from_master(
    master_key: &Zeroizing<[u8; KEY_LEN]>,
) -> Result<(UnlockedKeys, WrappedVaultKey)> {
    let (auth_key, wrap_key) = split_master_key(master_key)?;
    let vault_key = Zeroizing::new(random_bytes::<KEY_LEN>()?);
    let wrapped = wrap_vault_key(&wrap_key, &vault_key)?;

    Ok((
        UnlockedKeys {
            auth_key: *auth_key,
            vault_key: *vault_key,
        },
        wrapped,
    ))
}

/// Unlocks an existing vault from a pre-derived `MasterKey` (avoids running Argon2id twice
/// during login when `MasterKey` was already derived for `AuthKey`).
pub fn unlock_vault_keys_with_master(
    master_key: &Zeroizing<[u8; KEY_LEN]>,
    wrapped: &WrappedVaultKey,
) -> Result<UnlockedKeys> {
    unlock_vault_keys_from_master(master_key, wrapped)
}

/// Unlocks an existing vault from `master_password`, validated `kdf`, and `wrapped`.
pub fn unlock_vault_keys(
    master_password: &str,
    kdf: &KdfParams,
    wrapped: &WrappedVaultKey,
) -> Result<UnlockedKeys> {
    let master_key = derive_master_key(master_password, kdf)?;
    unlock_vault_keys_from_master(&master_key, wrapped)
}

#[cfg(test)]
pub(crate) fn unlock_vault_keys_for_tests(
    master_password: &str,
    kdf: &KdfParams,
    wrapped: &WrappedVaultKey,
) -> Result<UnlockedKeys> {
    let master_key = crate::crypto::kdf::derive_master_key_for_tests(master_password, kdf)?;
    unlock_vault_keys_from_master(&master_key, wrapped)
}

fn unlock_vault_keys_from_master(
    master_key: &Zeroizing<[u8; KEY_LEN]>,
    wrapped: &WrappedVaultKey,
) -> Result<UnlockedKeys> {
    if wrapped.version != ENVELOPE_VERSION {
        return Err(VaultError::UnsupportedVersion(wrapped.version.clone()));
    }
    let (auth_key, wrap_key) = split_master_key(master_key)?;
    let raw_vault_key = Zeroizing::new(decrypt_aes_gcm(
        &wrap_key,
        &wrapped.nonce_b64,
        &wrapped.ciphertext_b64,
        VAULT_KEY_AAD,
    )?);

    let vault_key: [u8; KEY_LEN] =
        raw_vault_key
            .as_slice()
            .try_into()
            .map_err(|_| VaultError::InvalidKeyLength {
                expected: KEY_LEN,
                actual: raw_vault_key.len(),
            })?;

    Ok(UnlockedKeys {
        auth_key: *auth_key,
        vault_key,
    })
}

fn wrap_vault_key(wrap_key: &[u8; KEY_LEN], vault_key: &[u8; KEY_LEN]) -> Result<WrappedVaultKey> {
    let (nonce_b64, ciphertext_b64) = encrypt_aes_gcm(wrap_key, vault_key, VAULT_KEY_AAD)?;
    Ok(WrappedVaultKey {
        version: ENVELOPE_VERSION.to_string(),
        nonce_b64,
        ciphertext_b64,
    })
}

/// Wraps arbitrary sensitive session bytes under a local quick-unlock PIN using Argon2id + AES-256-GCM.
pub fn wrap_bytes_for_local_pin(plaintext: &[u8], pin: &str) -> Result<PinWrappedKey> {
    if crate::model::js_trim(pin).encode_utf16().count() < 4 {
        return Err(VaultError::Import("PIN must be at least 4 characters".into()));
    }
    let kdf = KdfParams::default_secure()?;
    let pin_master = derive_master_key(pin, &kdf)?;
    let (nonce_b64, ciphertext_b64) = encrypt_aes_gcm(&pin_master, plaintext, PIN_WRAP_AAD)?;
    Ok(PinWrappedKey {
        version: ENVELOPE_VERSION.to_string(),
        kdf,
        nonce_b64,
        ciphertext_b64,
    })
}

/// Unwraps sensitive session bytes from a local PIN-wrapped blob.
pub fn unwrap_bytes_for_local_pin(pin: &str, blob: &PinWrappedKey) -> Result<Zeroizing<Vec<u8>>> {
    if blob.version != ENVELOPE_VERSION {
        return Err(VaultError::UnsupportedVersion(blob.version.clone()));
    }
    let pin_master = derive_master_key(pin, &blob.kdf)?;
    let raw = decrypt_aes_gcm(
        &pin_master,
        &blob.nonce_b64,
        &blob.ciphertext_b64,
        PIN_WRAP_AAD,
    )?;
    Ok(Zeroizing::new(raw))
}

/// Unwraps a local PIN-wrapped `VaultKey` blob, returning the raw 32-byte `VaultKey`.
pub fn unwrap_local_pin(pin: &str, blob: &PinWrappedKey) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    if blob.version != ENVELOPE_VERSION {
        return Err(VaultError::UnsupportedVersion(blob.version.clone()));
    }
    let pin_master = derive_master_key(pin, &blob.kdf)?;
    let raw = Zeroizing::new(decrypt_aes_gcm(
        &pin_master,
        &blob.nonce_b64,
        &blob.ciphertext_b64,
        PIN_WRAP_AAD,
    )?);
    let key: [u8; KEY_LEN] = raw
        .as_slice()
        .try_into()
        .map_err(|_| VaultError::InvalidKeyLength {
            expected: KEY_LEN,
            actual: raw.len(),
        })?;
    Ok(Zeroizing::new(key))
}

pub fn validate_uuid(id: &str) -> Result<()> {
    let bytes = id.as_bytes();
    if bytes.len() != 36 {
        return Err(VaultError::InvalidItemId(id.to_string()));
    }
    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return Err(VaultError::InvalidItemId(id.to_string()));
            }
        } else if !b.is_ascii_hexdigit() {
            return Err(VaultError::InvalidItemId(id.to_string()));
        }
    }
    Uuid::parse_str(id).map_err(|_| VaultError::InvalidItemId(id.to_string()))?;
    Ok(())
}

fn item_aad(id: &str, revision: u64, deleted: bool) -> String {
    let del = u8::from(deleted);
    format!("{ENVELOPE_VERSION}:item:{id}:rev:{revision}:del:{del}")
}

fn attachment_aad(att_id: &str, item_id: &str) -> String {
    format!("{ENVELOPE_VERSION}:att:{att_id}:item:{item_id}")
}
