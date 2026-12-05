//! An unlocked vault held in memory: the vault key, the server-confirmed state, local edits
//! that have not reached the server yet, and an index for finding logins by site.
//!
//! Clients that cannot link Rust directly (the browser extension through WASM, iOS through
//! UniFFI) drive one of these through `bridge::call("session_*")`, so sync validation, login
//! matching, search and encryption all happen here and nowhere else.

use std::collections::{HashMap, HashSet};

use crate::crypto::{DecryptedEntry, EncryptedItem, UnlockedKeys};
use crate::error::{Result, VaultError};
use crate::model::domain::{match_items_for_url_ranked, site_group_key};
use crate::model::{PasskeyRecord, UriMatchMode, VaultItem, search_items_ranked};
use crate::sync::{LocalVaultState, PendingOp, SyncEngine, SyncPullResponse};

const PENDING_AAD_PREFIX: &str = "vw-v1:pending-op:";

#[derive(Default)]
struct SiteIndex {
    /// eTLD+1 → ids of items with a domain or URI rule on that site.
    by_site: HashMap<String, HashSet<String>>,
    /// Items with `starts_with`, `exact` or `regex` rules, which can match any site.
    any_site: HashSet<String>,
    /// id → the site keys it is filed under (for O(sites) removal).
    sites_of: HashMap<String, Vec<String>>,
}

impl SiteIndex {
    fn remove(&mut self, id: &str) {
        self.any_site.remove(id);
        for site in self.sites_of.remove(id).unwrap_or_default() {
            if let Some(ids) = self.by_site.get_mut(&site) {
                ids.remove(id);
                if ids.is_empty() {
                    self.by_site.remove(&site);
                }
            }
        }
    }

    fn insert(&mut self, item: &VaultItem) {
        self.remove(&item.id);
        if item.is_trashed() {
            return;
        }
        let mut sites: Vec<String> = Vec::new();
        let mut any = false;
        if item.uris.is_empty() {
            sites.extend(item.domains.iter().filter_map(|d| site_group_key(d)));
        } else {
            for rule in item.uris.iter().filter(|r| r.match_mode != UriMatchMode::Never) {
                any |= matches!(rule.match_mode, UriMatchMode::StartsWith | UriMatchMode::Exact | UriMatchMode::Regex);
                sites.extend(site_group_key(&rule.uri));
            }
        }
        sites.sort();
        sites.dedup();
        for site in &sites {
            self.by_site.entry(site.clone()).or_default().insert(item.id.clone());
        }
        if any {
            self.any_site.insert(item.id.clone());
        }
        self.sites_of.insert(item.id.clone(), sites);
    }

    /// Every item that could match `url`. A superset: the matcher makes the decision.
    fn candidates(&self, url: &str) -> HashSet<&str> {
        let mut out: HashSet<&str> = self.any_site.iter().map(String::as_str).collect();
        if let Some(ids) = site_group_key(url).and_then(|site| self.by_site.get(&site)) {
            out.extend(ids.iter().map(String::as_str));
        }
        out
    }
}

/// Visible-state change produced by a session operation, for clients that mirror items.
#[derive(Debug, Default, serde::Serialize)]
pub struct Changes {
    pub upserted: Vec<VaultItem>,
    pub removed: Vec<String>,
}

pub struct VaultSession {
    keys: UnlockedKeys,
    /// What the server has confirmed: revisions, tombstones and the decrypted live items.
    server: LocalVaultState,
    /// Local edits not yet on the server (offline queue). They win over `server` until committed.
    pending_upserts: HashMap<String, VaultItem>,
    pending_deletes: HashSet<String>,
    index: SiteIndex,
    /// Uses recorded on this device (item id → time), for ranking only: never part of an item,
    /// never sent (`note_use`).
    uses: HashMap<String, String>,
}

impl VaultSession {
    pub fn new(vault_key: [u8; 32]) -> Self {
        Self {
            keys: UnlockedKeys::from_parts([0u8; 32], vault_key),
            server: LocalVaultState::default(),
            pending_upserts: HashMap::new(),
            pending_deletes: HashSet::new(),
            index: SiteIndex::default(),
            uses: HashMap::new(),
        }
    }

    pub fn keys(&self) -> &UnlockedKeys {
        &self.keys
    }

    /// The item a client should show for `id`, local edits first.
    pub fn get(&self, id: &str) -> Option<&VaultItem> {
        if self.pending_deletes.contains(id) {
            return None;
        }
        self.pending_upserts.get(id).or_else(|| self.server.items.get(id))
    }

    /// Visible items in id order, so every ranking breaks ties the same way on every device.
    pub fn items(&self) -> impl Iterator<Item = &VaultItem> {
        let shadowed = |id: &String| self.pending_upserts.contains_key(id) || self.pending_deletes.contains(id);
        let mut all: Vec<&VaultItem> = self
            .server
            .items
            .iter()
            .filter(|(id, _)| !shadowed(id))
            .map(|(_, item)| item)
            .chain(self.pending_upserts.values())
            .collect();
        all.sort_unstable_by(|a, b| a.id.cmp(&b.id));
        all.into_iter()
    }

    /// The server-confirmed copy of `id`, ignoring local edits that are still queued.
    pub fn server_item(&self, id: &str) -> Option<&VaultItem> {
        self.server.items.get(id)
    }

    pub fn revision(&self, id: &str) -> u64 {
        self.server.revisions.get(id).copied().unwrap_or(0)
    }

    pub fn is_tombstoned(&self, id: &str) -> bool {
        self.server.tombstoned.contains(id)
    }

    pub fn last_sync_seq(&self) -> u64 {
        self.server.last_sync_seq
    }

    fn reindex(&mut self, id: &str, changes: &mut Changes) {
        match self.get(id).cloned() {
            Some(item) => {
                self.index.insert(&item);
                changes.upserted.push(item);
            }
            None => {
                self.index.remove(id);
                changes.removed.push(id.to_string());
            }
        }
    }

    /// Loads the locally cached envelopes after unlock. Envelopes that fail to decrypt are
    /// skipped (and reported) rather than blocking the unlock; the next pull replaces them.
    pub fn load(&mut self, entries: &[EncryptedItem], last_sync_seq: u64) -> (Changes, Vec<String>) {
        let mut failed = Vec::new();
        self.server = LocalVaultState { last_sync_seq, ..Default::default() };
        self.index = SiteIndex::default();
        for enc in entries {
            match self.keys.decrypt_entry(enc) {
                Ok(DecryptedEntry::Item(item)) => {
                    self.server.revisions.insert(enc.id.clone(), enc.revision);
                    self.server.items.insert(enc.id.clone(), *item);
                }
                Ok(DecryptedEntry::Tombstone(_)) => {
                    self.server.revisions.insert(enc.id.clone(), enc.revision);
                    self.server.tombstoned.insert(enc.id.clone());
                }
                Err(_) => failed.push(enc.id.clone()),
            }
        }
        let ids: Vec<String> = self.items().map(|i| i.id.clone()).collect();
        let mut changes = Changes::default();
        for id in ids {
            self.reindex(&id, &mut changes);
        }
        (changes, failed)
    }

    /// Validates and applies a server pull all-or-nothing (no cursor or revision rollback,
    /// no tombstone resurrection, every envelope must authenticate).
    pub fn apply_pull(&mut self, pull: &SyncPullResponse) -> Result<Changes> {
        let outcome = SyncEngine::apply_pull(&self.keys, &mut self.server, pull)?;
        let mut changes = Changes::default();
        for id in outcome.upserted_ids.iter().chain(&outcome.deleted_ids) {
            self.reindex(id, &mut changes);
        }
        Ok(changes)
    }

    /// Records the server's acceptance of `enc` (an item, or a tombstone when `item` is None).
    pub fn commit(&mut self, enc: &EncryptedItem, item: Option<VaultItem>) -> Result<Changes> {
        if item.as_ref().is_some_and(|i| i.id != enc.id) || item.is_none() != enc.deleted {
            return Err(VaultError::SyncIntegrity(format!("commit does not match envelope {}", enc.id)));
        }
        self.server.revisions.insert(enc.id.clone(), enc.revision);
        match item {
            Some(item) => {
                self.server.items.insert(enc.id.clone(), item);
            }
            None => {
                self.server.items.remove(&enc.id);
                self.server.tombstoned.insert(enc.id.clone());
            }
        }
        self.pending_upserts.remove(&enc.id);
        self.pending_deletes.remove(&enc.id);
        let mut changes = Changes::default();
        self.reindex(&enc.id, &mut changes);
        Ok(changes)
    }

    /// Shows a queued offline edit (upsert, or delete when `item` is None) until it is committed.
    pub fn stage(&mut self, id: &str, item: Option<VaultItem>) -> Changes {
        match item {
            Some(item) => {
                self.pending_deletes.remove(id);
                self.pending_upserts.insert(id.to_string(), item);
            }
            None => {
                self.pending_upserts.remove(id);
                self.pending_deletes.insert(id.to_string());
            }
        }
        let mut changes = Changes::default();
        self.reindex(id, &mut changes);
        changes
    }

    /// Records a use of `id` (a fill, a copied secret, a passkey sign-in) at `at`. Uses rank
    /// matches and the list, most recent first. They are kept by each device and handed back
    /// here after unlock; they are never written into an item, so they are never synced: the
    /// server does not learn when an item is used, and a use never conflicts with an edit or a
    /// delete made elsewhere. Returns whether the recorded time moved forward.
    pub fn note_use(&mut self, id: &str, at: &str) -> bool {
        let Some((secs, nanos)) = crate::sync::rfc3339_instant(at) else { return false };
        if self.get(id).is_none() {
            return false;
        }
        let at = crate::sync::format_instant_millis(secs, nanos);
        match self.uses.get(id) {
            Some(prev) if crate::sync::not_after(&at, prev) => false,
            _ => {
                self.uses.insert(id.to_string(), at);
                true
            }
        }
    }

    /// When `item` was last used: the later of its own `last_used_at` and a use on this device.
    fn last_used(&self, item: &VaultItem) -> Option<String> {
        match (item.last_used_at.as_deref(), self.uses.get(&item.id)) {
            (Some(a), Some(b)) => Some(if crate::sync::not_after(a, b) { b.clone() } else { a.to_string() }),
            (a, b) => a.map(str::to_string).or_else(|| b.cloned()),
        }
    }

    /// Drops a queued edit without committing it (e.g. the server already deleted the item).
    pub fn unstage(&mut self, id: &str) -> Changes {
        self.pending_upserts.remove(id);
        self.pending_deletes.remove(id);
        let mut changes = Changes::default();
        self.reindex(id, &mut changes);
        changes
    }

    pub fn seal_pending(&self, item_id: &str, payload: &[u8]) -> Result<(String, String)> {
        crate::crypto::aead::encrypt_aes_gcm(
            &self.keys.vault_key_bytes(),
            payload,
            format!("{PENDING_AAD_PREFIX}{item_id}").as_bytes(),
        )
    }

    pub fn open_pending(&self, item_id: &str, nonce_b64: &str, ciphertext_b64: &str) -> Result<Vec<u8>> {
        crate::crypto::aead::decrypt_aes_gcm(
            &self.keys.vault_key_bytes(),
            nonce_b64,
            ciphertext_b64,
            format!("{PENDING_AAD_PREFIX}{item_id}").as_bytes(),
        )
    }

    /// Logins to offer on `url`, best first. The site index only narrows the candidates;
    /// `match_items_for_url_with_rules` decides.
    pub fn match_url(&self, url: &str, never_fill: &[String]) -> Vec<&VaultItem> {
        let mut candidates: Vec<&str> = self.index.candidates(url).into_iter().collect();
        candidates.sort_unstable();
        match_items_for_url_ranked(candidates.into_iter().filter_map(|id| self.get(id)), url, never_fill, |i| self.last_used(i))
    }

    pub fn search(&self, query: &str, include_trashed: bool) -> Vec<&VaultItem> {
        search_items_ranked(self.items(), query, include_trashed, |i| self.last_used(i))
    }

    /// Passkeys for `rp_id` (optionally limited to `allow` credential ids), preferred logins first.
    pub fn passkeys_for_rp(&self, rp_id: &str, allow: &[String]) -> Vec<(&VaultItem, &PasskeyRecord)> {
        let rp = rp_id.to_lowercase();
        let mut out: Vec<(&VaultItem, &PasskeyRecord)> = self
            .items()
            .filter(|i| !i.is_trashed())
            .flat_map(|i| i.passkeys.iter().map(move |pk| (i, pk)))
            .filter(|(_, pk)| pk.rp_id.to_lowercase() == rp)
            .filter(|(_, pk)| allow.is_empty() || allow.contains(&pk.credential_id))
            .collect();
        out.sort_by(|(a, _), (b, _)| {
            b.preferred_for_domain.cmp(&a.preferred_for_domain).then_with(|| b.favorite.cmp(&a.favorite))
        });
        out
    }
}

pub use crate::sync::Push;

impl VaultSession {
    /// Before saving `item`: the stored password history is kept and, when the password changed,
    /// the previous one is recorded first (`VaultItem::set_password`, as on desktop).
    pub fn prepare_save(&self, mut item: VaultItem, now_iso: &str) -> VaultItem {
        let Some(existing) = self.get(&item.id) else { return item };
        let new_password = item.password.take();
        item.password = existing.password.clone();
        item.password_history = existing.password_history.clone();
        item.set_password(new_password, now_iso);
        item
    }

    /// Whether `plan_flush` pushes an edit queued at `base_revision` as it is.
    pub fn flush_is_direct(&self, item_id: &str, base_revision: Option<u64>) -> bool {
        SyncEngine::unchanged_since(&self.server, item_id, base_revision)
    }

    /// What to push for a queued edit made when the server was at `base_revision`
    /// (`SyncEngine::plan_flush`, the same plan desktop uses): the edit itself if the server has
    /// not moved, otherwise the shared conflict policy against the current server state.
    pub fn plan_flush(
        &self,
        item_id: &str,
        local: Option<VaultItem>,
        base: Option<VaultItem>,
        base_revision: Option<u64>,
        deleted_at: &str,
        now_iso: &str,
    ) -> Vec<Push> {
        let pending = match local {
            Some(local) => PendingOp::Upsert { base: base.map(Box::new), local: Box::new(local) },
            None => PendingOp::Delete { item_id: item_id.to_string(), deleted_at: deleted_at.to_string() },
        };
        SyncEngine::plan_flush(&self.server, item_id, pending, base_revision, now_iso)
    }
}
