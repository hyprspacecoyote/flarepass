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

/// A digest of what an item holds, leaving out what an import always changes (id, created,
/// updated and last-used times). Two items with the same digest are the same entry.
fn content_digest(item: &VaultItem) -> Option<[u8; 32]> {
    use sha2::{Digest, Sha256};
    // A copy with those fields blanked (it zeroizes on drop), serialized straight into the hash,
    // so no other plaintext copy is made. Field order is fixed, so equal items hash equally.
    let mut blanked = item.clone();
    blanked.id = String::new();
    blanked.created_at = String::new();
    blanked.updated_at = String::new();
    blanked.last_used_at = None;
    let mut hasher = Sha256::new();
    serde_json::to_writer(&mut hasher, &blanked).ok()?;
    Some(hasher.finalize().into())
}

/// The imported items not already in the vault: an item identical to a live (not trashed) item
/// of `existing`, or to an earlier item of the same import, is left out. Only the id and the
/// created, updated and last-used times may differ; anything else (a changed password, note,
/// folder, URL…) makes it a different item, which is imported. Returns the items to save and
/// how many were left out.
pub fn skip_items_already_in_vault<'a>(imported: Vec<VaultItem>, existing: impl IntoIterator<Item = &'a VaultItem>) -> (Vec<VaultItem>, usize) {
    let mut seen: std::collections::HashSet<[u8; 32]> =
        existing.into_iter().filter(|i| !i.is_trashed()).filter_map(content_digest).collect();
    let total = imported.len();
    let kept: Vec<VaultItem> = imported.into_iter().filter(|item| content_digest(item).is_none_or(|d| seen.insert(d))).collect();
    let skipped = total - kept.len();
    (kept, skipped)
}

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

#[cfg(test)]
mod import_dedupe_tests {
    use super::skip_items_already_in_vault;
    use crate::import_export::bitwarden::import_bitwarden_json;

    const EXPORT: &str = r#"{"encrypted":false,"folders":[{"id":"f1","name":"Work"}],"items":[
        {"type":1,"name":"GitHub","folderId":"f1","login":{"username":"me","password":"pw1","uris":[{"uri":"https://github.com"}]}},
        {"type":1,"name":"GitHub","folderId":"f1","login":{"username":"me","password":"pw1","uris":[{"uri":"https://github.com"}]}},
        {"type":1,"name":"Bank","login":{"username":"me","password":"pw2","uris":[{"uri":"https://bank.example"}]}}
    ]}"#;

    #[test]
    fn a_second_import_of_the_same_export_adds_only_what_changed() {
        let first = import_bitwarden_json(EXPORT, "2026-12-01T00:00:00Z").unwrap().items;
        // The export repeats GitHub: imported once.
        let (vault, skipped) = skip_items_already_in_vault(first, std::iter::empty());
        assert_eq!((vault.len(), skipped), (2, 1));

        // Imported again later (new ids and times): nothing is added.
        let again = import_bitwarden_json(EXPORT, "2026-12-02T00:00:00Z").unwrap().items;
        let (added, skipped) = skip_items_already_in_vault(again, &vault);
        assert_eq!((added.len(), skipped), (0, 3));

        // An item changed in the vault since: the export's older version is a different item.
        let mut edited = vault.clone();
        edited.iter_mut().find(|i| i.title == "Bank").unwrap().password = Some("new".into());
        let again = import_bitwarden_json(EXPORT, "2026-12-02T00:00:00Z").unwrap().items;
        let (added, _) = skip_items_already_in_vault(again, &edited);
        assert_eq!(added.iter().map(|i| i.title.as_str()).collect::<Vec<_>>(), ["Bank"]);

        // An identical item in Trash does not count: the import brings it back.
        let mut trashed = vault.clone();
        trashed.iter_mut().find(|i| i.title == "Bank").unwrap().trashed_at = Some("2026-12-01T01:00:00Z".into());
        let again = import_bitwarden_json(EXPORT, "2026-12-02T00:00:00Z").unwrap().items;
        let (added, _) = skip_items_already_in_vault(again, &trashed);
        assert_eq!(added.iter().map(|i| i.title.as_str()).collect::<Vec<_>>(), ["Bank"]);
    }
}
