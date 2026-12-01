pub mod bitwarden;
pub mod csv;
pub mod ente;
pub mod onepassword;

use serde::{Deserialize, Serialize};

use crate::crypto::{
    DecryptedEntry, ENVELOPE_VERSION, EncryptedItem, UnlockedKeys, WrappedVaultKey, kdf::KdfParams,
};
use crate::error::{Result, VaultError};
use crate::model::VaultItem;

/// Items produced by an importer plus per-row warnings (a bad row never aborts the import).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportReport {
    pub items: Vec<VaultItem>,
    pub warnings: Vec<String>,
}

pub use crate::model::js_trim;

/// A TOTP cell that is either an `otpauth://` URI or a bare base32 secret.
pub(crate) fn loose_totp(raw: &str) -> Result<crate::model::TotpConfig> {
    if raw.starts_with("otpauth://") {
        return crate::totp::parse_otpauth_uri(raw);
    }
    crate::totp::decode_base32_lenient(raw)?;
    let secret: String = raw
        .chars()
        .filter(|c| !(c.is_whitespace() || *c == '=' || *c == '-' || *c == '\u{feff}'))
        .flat_map(char::to_uppercase)
        .collect();
    Ok(crate::model::TotpConfig {
        secret,
        issuer: None,
        account: None,
        digits: 6,
        period: 30,
        algorithm: crate::model::TotpAlgorithm::Sha1,
    })
}

pub const BACKUP_FORMAT: &str = "flarepass-backup-v1";

/// Self-contained encrypted backup file (`.fpbackup`) that can be restored completely offline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedBackup {
    pub format: String,
    pub exported_at: String,
    pub kdf: KdfParams,
    pub wrapped_vault_key: WrappedVaultKey,
    pub items: Vec<EncryptedItem>,
}

/// Result of restoring an `EncryptedBackup`. Partial corruption never blocks recovering valid items.
pub struct RestoreResult {
    pub keys: UnlockedKeys,
    pub items: Vec<VaultItem>,
    pub failed_item_ids: Vec<String>,
}

/// Exports already-encrypted cached items directly (preserving real revisions so backups can be re-uploaded).
pub fn export_encrypted_backup_from_cache(
    kdf: KdfParams,
    wrapped_vault_key: WrappedVaultKey,
    encrypted_items: Vec<EncryptedItem>,
    exported_at: impl Into<String>,
) -> EncryptedBackup {
    EncryptedBackup {
        format: BACKUP_FORMAT.to_string(),
        exported_at: exported_at.into(),
        kdf,
        wrapped_vault_key,
        items: encrypted_items,
    }
}

/// Exports decrypted `(item, revision)` pairs into a standalone encrypted backup bundle.
pub fn export_encrypted_backup(
    keys: &UnlockedKeys,
    kdf: KdfParams,
    wrapped_vault_key: WrappedVaultKey,
    items_with_rev: &[(&VaultItem, u64)],
    exported_at: impl Into<String>,
) -> Result<EncryptedBackup> {
    let exported_at = exported_at.into();
    let mut encrypted = Vec::with_capacity(items_with_rev.len());
    for (item, rev) in items_with_rev {
        encrypted.push(keys.encrypt_item(item, *rev, &exported_at)?);
    }

    Ok(EncryptedBackup {
        format: BACKUP_FORMAT.to_string(),
        exported_at,
        kdf,
        wrapped_vault_key,
        items: encrypted,
    })
}

/// Restores all valid items from an `EncryptedBackup` using `master_password`.
/// Individual corrupt items are recorded in `failed_item_ids` rather than aborting the restore.
pub fn restore_encrypted_backup(
    backup: &EncryptedBackup,
    master_password: &str,
) -> Result<RestoreResult> {
    let keys = unlock_for_backup(backup, master_password)?;
    Ok(decrypt_backup_items(backup, keys))
}

#[cfg(test)]
pub(crate) fn restore_encrypted_backup_for_tests(
    backup: &EncryptedBackup,
    master_password: &str,
) -> Result<RestoreResult> {
    if backup.format != BACKUP_FORMAT {
        return Err(VaultError::UnsupportedVersion(backup.format.clone()));
    }
    let keys = crate::crypto::unlock_vault_keys_for_tests(
        master_password,
        &backup.kdf,
        &backup.wrapped_vault_key,
    )?;
    Ok(decrypt_backup_items(backup, keys))
}

fn unlock_for_backup(backup: &EncryptedBackup, master_password: &str) -> Result<UnlockedKeys> {
    if backup.format != BACKUP_FORMAT {
        return Err(VaultError::UnsupportedVersion(backup.format.clone()));
    }
    if backup.wrapped_vault_key.version != ENVELOPE_VERSION {
        return Err(VaultError::UnsupportedVersion(
            backup.wrapped_vault_key.version.clone(),
        ));
    }
    crate::crypto::unlock_vault_keys(master_password, &backup.kdf, &backup.wrapped_vault_key)
}

fn decrypt_backup_items(backup: &EncryptedBackup, keys: UnlockedKeys) -> RestoreResult {
    let mut items = Vec::with_capacity(backup.items.len());
    let mut failed_item_ids = Vec::new();

    for enc in &backup.items {
        match keys.decrypt_entry(enc) {
            Ok(DecryptedEntry::Item(item)) => items.push(*item),
            Ok(DecryptedEntry::Tombstone(_)) => {}
            Err(_) => failed_item_ids.push(enc.id.clone()),
        }
    }

    RestoreResult {
        keys,
        items,
        failed_item_ids,
    }
}
