use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use rusqlite::{Connection, OptionalExtension, params};
use flarepass_core::{
    DecryptedEntry, EncryptedItem, KdfParams, UnlockedKeys, VaultItem,
    sync::{LocalVaultState, VaultMetadata},
};
use zeroize::Zeroizing;

const KEYRING_SERVICE: &str = "app.flarepass.cli";
const KEYRING_VAULT_KEY: &str = "vault_key_b64";
const KEYRING_AUTH_KEY: &str = "auth_key_b64";
const KEYRING_TOKEN: &str = "session_token";
const KEYRING_SERVER_URL: &str = "server_url";
const KEYRING_REV_FLOOR: &str = "rev_floor_v1";

pub struct LocalStore {
    conn: Connection,
    config_dir: PathBuf,
    allow_insecure_file_keystore: bool,
}

impl LocalStore {
    pub fn open_default(allow_insecure_file_keystore: bool) -> Result<Self> {
        let base = dirs::config_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("flarepass");
        Self::open_at(base, allow_insecure_file_keystore)
    }

    pub fn open_at(config_dir: PathBuf, allow_insecure_file_keystore: bool) -> Result<Self> {
        fs::create_dir_all(&config_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&config_dir, fs::Permissions::from_mode(0o700));
        }

        let db_path = config_dir.join("cache.db");
        let conn = Connection::open(&db_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600));
        }
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS config (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS encrypted_items (
                id TEXT PRIMARY KEY,
                revision INTEGER NOT NULL,
                version TEXT NOT NULL,
                nonce_b64 TEXT NOT NULL,
                ciphertext_b64 TEXT NOT NULL,
                deleted INTEGER NOT NULL,
                updated_at TEXT NOT NULL
            );",
        )?;
        Ok(Self {
            conn,
            config_dir,
            allow_insecure_file_keystore,
        })
    }

    pub fn config_dir(&self) -> &PathBuf {
        &self.config_dir
    }

    pub fn set_config(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO config (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn delete_config(&self, key: &str) -> Result<()> {
        self.conn
            .execute("DELETE FROM config WHERE key = ?1", params![key])?;
        Ok(())
    }

    pub fn get_config(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row("SELECT value FROM config WHERE key = ?1", params![key], |r| {
                r.get(0)
            })
            .optional()?)
    }

    pub fn server_url(&self) -> Result<String> {
        let db_raw = self
            .get_config("server_url")?
            .ok_or_else(|| anyhow!("Not logged in. Run `flarepass login --server <url>` first."))?;
        let db_origin = flarepass_core::normalize_server_origin(&db_raw)
            .map_err(|e| anyhow!("Invalid server_url in local config: {e}"))?;
        if !self.allow_insecure_file_keystore {
            let kr_raw = keyring::Entry::new(KEYRING_SERVICE, KEYRING_SERVER_URL)?
                .get_password()
                .map_err(|_| anyhow!("Pinned server URL missing from OS Keychain. Run `flarepass login` again."))?;
            let kr_origin = flarepass_core::normalize_server_origin(&kr_raw)
                .map_err(|e| anyhow!("Invalid pinned server_url in OS Keychain: {e}"))?;
            if kr_origin != db_origin {
                return Err(anyhow!(
                    "Local cache server_url mismatch against OS Keychain pin; refusing to send bearer token"
                ));
            }
            return Ok(kr_origin);
        }
        Ok(db_origin)
    }

    pub fn last_sync_seq(&self) -> Result<u64> {
        Ok(self
            .get_config("last_sync_seq")?
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0))
    }

    pub fn set_last_sync_seq(&self, seq: u64) -> Result<()> {
        self.set_config("last_sync_seq", &seq.to_string())
    }

    /// Advances `last_sync_seq` after a local PUT ONLY if there is no gap (`new_seq == prev + 1`).
    /// Never jumps over changes from other devices.
    pub fn maybe_advance_sync_seq_on_push(&self, new_seq: u64) -> Result<()> {
        let current = self.last_sync_seq()?;
        if new_seq == current + 1 {
            self.set_last_sync_seq(new_seq)?;
        }
        Ok(())
    }

    pub fn pinned_kdf(&self) -> Result<Option<KdfParams>> {
        match self.get_config("pinned_kdf")? {
            Some(json) => Ok(Some(serde_json::from_str(&json)?)),
            None => Ok(None),
        }
    }

    pub fn clear_cache_for_server_switch(&self) -> Result<()> {
        self.conn.execute("DELETE FROM encrypted_items", [])?;
        self.delete_config("last_sync_seq")?;
        self.delete_config("pinned_kdf")?;
        if !self.allow_insecure_file_keystore {
            if let Ok(e) = keyring::Entry::new(KEYRING_SERVICE, KEYRING_REV_FLOOR) {
                let _ = e.delete_credential();
            }
        }
        Ok(())
    }

    pub fn save_metadata(&self, server_origin: &str, meta: &VaultMetadata) -> Result<()> {
        let normalized = flarepass_core::normalize_server_origin(server_origin)
            .map_err(|e| anyhow!("Invalid server URL: {e}"))?;
        if let Some(prev) = self.get_config("server_url")? {
            if prev != normalized {
                self.clear_cache_for_server_switch()?;
            }
        }
        self.set_config("server_url", &normalized)?;
        if !self.allow_insecure_file_keystore {
            keyring::Entry::new(KEYRING_SERVICE, KEYRING_SERVER_URL)?.set_password(&normalized)?;
        }
        self.set_config("pinned_kdf", &serde_json::to_string(&meta.kdf)?)?;
        self.set_config("metadata", &serde_json::to_string(meta)?)?;
        Ok(())
    }

    pub fn save_session_secrets(&self, keys: &UnlockedKeys, token: &str) -> Result<()> {
        let auth_b64 = Zeroizing::new(B64.encode(*keys.auth_key_bytes()));
        let vault_b64 = Zeroizing::new(B64.encode(*keys.vault_key_bytes()));

        if self.allow_insecure_file_keystore {
            self.set_config("fallback_auth_key_b64", &auth_b64)?;
            self.set_config("fallback_vault_key_b64", &vault_b64)?;
            self.set_config("fallback_token", token)?;
            return Ok(());
        }

        let kr_res = (|| -> Result<()> {
            keyring::Entry::new(KEYRING_SERVICE, KEYRING_AUTH_KEY)?.set_password(&auth_b64)?;
            keyring::Entry::new(KEYRING_SERVICE, KEYRING_VAULT_KEY)?.set_password(&vault_b64)?;
            keyring::Entry::new(KEYRING_SERVICE, KEYRING_TOKEN)?.set_password(token)?;
            Ok(())
        })();

        match kr_res {
            Ok(()) => {
                // Wipe any stale fallback secrets once OS keyring succeeds.
                let _ = self.delete_config("fallback_auth_key_b64");
                let _ = self.delete_config("fallback_vault_key_b64");
                let _ = self.delete_config("fallback_token");
                Ok(())
            }
            Err(e) => Err(anyhow!(
                "OS keyring unavailable ({e}). Pass --insecure-file-keystore only on trusted headless nodes."
            )),
        }
    }

    pub fn clear_session_secrets(&self) -> Result<()> {
        if !self.allow_insecure_file_keystore {
            for key in [KEYRING_AUTH_KEY, KEYRING_VAULT_KEY, KEYRING_TOKEN] {
                if let Ok(entry) = keyring::Entry::new(KEYRING_SERVICE, key) {
                    let _ = entry.delete_credential();
                }
            }
        }
        let _ = self.delete_config("fallback_auth_key_b64");
        let _ = self.delete_config("fallback_vault_key_b64");
        let _ = self.delete_config("fallback_token");
        Ok(())
    }

    pub fn load_session_secrets(&self) -> Result<(UnlockedKeys, String)> {
        let (auth_b64, vault_b64, token) = if self.allow_insecure_file_keystore {
            let a = self
                .get_config("fallback_auth_key_b64")?
                .ok_or_else(|| anyhow!("Vault is locked. Run `flarepass login` first."))?;
            let v = self
                .get_config("fallback_vault_key_b64")?
                .ok_or_else(|| anyhow!("Vault is locked. Run `flarepass login` first."))?;
            let t = self
                .get_config("fallback_token")?
                .ok_or_else(|| anyhow!("Vault is locked. Run `flarepass login` first."))?;
            (a, v, t)
        } else {
            let from_keyring = (|| -> Result<(String, String, String)> {
                let a = keyring::Entry::new(KEYRING_SERVICE, KEYRING_AUTH_KEY)?.get_password()?;
                let v = keyring::Entry::new(KEYRING_SERVICE, KEYRING_VAULT_KEY)?.get_password()?;
                let t = keyring::Entry::new(KEYRING_SERVICE, KEYRING_TOKEN)?.get_password()?;
                Ok((a, v, t))
            })();
            from_keyring.map_err(|_| {
                anyhow!("Vault is locked or OS keyring is unavailable. Run `flarepass login` first.")
            })?
        };

        let auth_b64 = Zeroizing::new(auth_b64);
        let vault_b64 = Zeroizing::new(vault_b64);
        let auth_raw = Zeroizing::new(B64.decode(auth_b64.as_str())?);
        let auth_bytes: [u8; 32] = auth_raw
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("Corrupt auth key length"))?;
        let vault_raw = Zeroizing::new(B64.decode(vault_b64.as_str())?);
        let vault_bytes: [u8; 32] = vault_raw
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("Corrupt vault key length"))?;

        Ok((UnlockedKeys::from_parts(auth_bytes, vault_bytes), token))
    }

    pub fn upsert_encrypted_item(&self, item: &EncryptedItem) -> Result<()> {
        self.conn.execute(
            "INSERT INTO encrypted_items (id, revision, version, nonce_b64, ciphertext_b64, deleted, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET
               revision = excluded.revision,
               version = excluded.version,
               nonce_b64 = excluded.nonce_b64,
               ciphertext_b64 = excluded.ciphertext_b64,
               deleted = excluded.deleted,
               updated_at = excluded.updated_at",
            params![
                item.id,
                item.revision as i64,
                item.version,
                item.nonce_b64,
                item.ciphertext_b64,
                i32::from(item.deleted),
                item.updated_at,
            ],
        )?;
        Ok(())
    }

    pub fn load_encrypted_items(&self) -> Result<Vec<EncryptedItem>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, revision, version, nonce_b64, ciphertext_b64, deleted, updated_at FROM encrypted_items",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(EncryptedItem {
                    id: r.get(0)?,
                    revision: r.get::<_, i64>(1)? as u64,
                    version: r.get(2)?,
                    nonce_b64: r.get(3)?,
                    ciphertext_b64: r.get(4)?,
                    deleted: r.get::<_, i32>(5)? != 0,
                    updated_at: r.get(6)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    fn load_revision_floor(&self, keys: &UnlockedKeys) -> Result<std::collections::BTreeMap<String, u64>> {
        if self.allow_insecure_file_keystore {
            return Ok(Default::default());
        }
        let Ok(entry) = keyring::Entry::new(KEYRING_SERVICE, KEYRING_REV_FLOOR) else {
            return Ok(Default::default());
        };
        let Ok(raw) = entry.get_password() else {
            return Ok(Default::default());
        };
        let (nonce_b64, ciphertext_b64) = raw
            .split_once(':')
            .ok_or_else(|| anyhow!("Corrupt Keychain revision floor"))?;
        let pt = keys
            .decrypt_attachment(KEYRING_REV_FLOOR, KEYRING_REV_FLOOR, nonce_b64, ciphertext_b64)
            .map_err(|_| anyhow!("Failed to authenticate Keychain revision floor"))?;
        Ok(serde_json::from_slice(&pt)?)
    }

    pub fn update_revision_floor(&self, keys: &UnlockedKeys, revisions: &std::collections::HashMap<String, u64>) {
        if self.allow_insecure_file_keystore {
            return;
        }
        let mut floor = self.load_revision_floor(keys).unwrap_or_default();
        for (id, &rev) in revisions {
            let entry = floor.entry(id.clone()).or_insert(0);
            if rev > *entry {
                *entry = rev;
            }
        }
        if let Ok(pt) = serde_json::to_vec(&floor) {
            if let Ok((n, c)) = keys.encrypt_attachment(KEYRING_REV_FLOOR, KEYRING_REV_FLOOR, &pt) {
                if let Ok(e) = keyring::Entry::new(KEYRING_SERVICE, KEYRING_REV_FLOOR) {
                    let _ = e.set_password(&format!("{n}:{c}"));
                }
            }
        }
    }

    pub fn load_decrypted_state(&self, keys: &UnlockedKeys) -> Result<LocalVaultState> {
        let mut state = LocalVaultState {
            last_sync_seq: self.last_sync_seq()?,
            ..Default::default()
        };
        for enc in self.load_encrypted_items()? {
            let entry = keys
                .decrypt_entry(&enc)
                .with_context(|| format!("Failed to decrypt cached item {}", enc.id))?;
            state.revisions.insert(enc.id.clone(), enc.revision);
            match entry {
                DecryptedEntry::Item(item) => {
                    state.items.insert(enc.id, *item);
                }
                DecryptedEntry::Tombstone(_) => {
                    state.tombstoned.insert(enc.id);
                }
            }
        }
        // Reject local SQLite cache rollback against Keychain-sealed revision floor.
        let floor = self.load_revision_floor(keys)?;
        for (id, min_rev) in &floor {
            let observed = state.revisions.get(id).copied().unwrap_or(0);
            if observed < *min_rev {
                return Err(anyhow!(
                    "Local cache rollback detected for item {id} (observed rev {observed} < floor {min_rev})"
                ));
            }
        }
        Ok(state)
    }

    pub fn sync_pull_and_persist(
        &self,
        keys: &UnlockedKeys,
        token: &str,
    ) -> Result<(LocalVaultState, usize)> {
        let client = crate::client::WorkerClient::new(self.server_url()?, Some(token.to_string()));
        let mut state = self.load_decrypted_state(keys)?;
        let pull = client.sync_pull(state.last_sync_seq)?;
        let outcome = flarepass_core::sync::SyncEngine::apply_pull(keys, &mut state, &pull)?;
        for enc in &pull.items {
            self.upsert_encrypted_item(enc)?;
        }
        self.set_last_sync_seq(outcome.new_sync_seq)?;
        self.update_revision_floor(keys, &state.revisions);
        Ok((state, pull.items.len()))
    }

    pub fn all_items(&self, keys: &UnlockedKeys) -> Result<Vec<VaultItem>> {
        let state = self.load_decrypted_state(keys)?;
        Ok(state.items.into_values().collect())
    }
}
