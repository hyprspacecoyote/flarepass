#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod clipboard;
mod pending_ops;
mod security;

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime};

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::Utc;
use reqwest::blocking::{Client, RequestBuilder};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tauri::{Emitter, State};
use flarepass_core::{
    AttachmentMeta, DecryptedEntry, ENVELOPE_VERSION, EncryptedItem, GeneratedSecret,
    GeneratorHistoryEntry, KdfParams, PassphraseGeneratorOptions, PasswordGeneratorOptions,
    PinWrappedKey, SmartView, TagCount, UnlockedKeys, VaultHealthReport, VaultItem,
    VaultItemSummary, VaultSearchIndex, analyze_vault_health_cached, compute_tag_counts,
    create_vault_keys,
    crypto::{
        kdf::{derive_master_key, split_master_key},
        validate_uuid,
    },
    expired_trash_item_ids, generate_passphrase, generate_password,
    hibp_sha1_prefix_and_suffix, normalize_server_origin, parse_hibp_range_response,
    sync::{
        AuthSessionResponse, InitVaultRequest, Landed, LocalVaultState, LoginRequest, PutItemRequest,
        PutItemResponse, SyncEngine, SyncPullResponse, VaultMetaPublic,
    },
    totp::generate_totp_at,
    unlock_vault_keys_with_master, unwrap_bytes_for_local_pin, wrap_bytes_for_local_pin,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::pending_ops::QueuedOp;
use crate::security::{
    DesktopSettings, clear_biometric_keyring_session, clear_pin_pepper,
    create_and_save_pin_pepper, decode_key32, get_pin_attempts, is_screen_locked,
    load_biometric_keyring_session, load_pin_pepper, save_biometric_keyring_session,
    set_pin_attempts,
};

const SETTINGS_CFG_KEY: &str = "desktop_settings_v1";
const PIN_BLOB_CFG_KEY: &str = "pin_blob_v2";
const MAX_PIN_ATTEMPTS: u32 = 5;
const PIN_LOCKED_ERR: &str = "Too many incorrect PIN attempts; PIN cleared. Use your master password.";

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct PinSessionPayload {
    vault_key_b64: String,
    auth_key_b64: String,
    token: String,
    server_url: String,
}

struct UnlockedSession {
    keys: UnlockedKeys,
    token: Zeroizing<String>,
    /// Pinned at unlock time so external edits to SQLite config cannot redirect bearer tokens.
    server_url: String,
    last_activity: Instant,
    vault_state: LocalVaultState,
    /// Items permanently deleted while offline; kept separate from `vault_state.tombstoned`
    /// so `flush_pending_ops` never mistakes a local offline delete for a server-confirmed tombstone.
    pending_deletes: HashSet<String>,
    /// Items saved offline and still queued, shown over the server copy in `vault_state` (which
    /// stays what the server holds, so `plan_flush` compares against the real server state).
    staged: HashMap<String, VaultItem>,
    /// What landed for each item's last settled queued op, by `op_id` (see `queue_mutation_on`).
    last_landed: HashMap<String, (String, Landed)>,
    /// Uses recorded on this device (item id → time), for ranking only (`item_uses`).
    uses: HashMap<String, String>,
    search_index: VaultSearchIndex,
    tag_counts: Vec<TagCount>,
    health_score_cache: HashMap<(String, String), u8>,
}

impl UnlockedSession {
    fn new(
        keys: UnlockedKeys,
        token: String,
        server_url: String,
        vault_state: LocalVaultState,
        (pending_deletes, staged): (HashSet<String>, HashMap<String, VaultItem>),
    ) -> Self {
        let mut s = Self {
            keys,
            token: Zeroizing::new(token),
            server_url,
            last_activity: Instant::now(),
            vault_state,
            pending_deletes,
            staged,
            last_landed: HashMap::new(),
            uses: HashMap::new(),
            search_index: VaultSearchIndex::build(std::iter::empty()),
            tag_counts: Vec::new(),
            health_score_cache: HashMap::new(),
        };
        s.rebuild_indexes();
        s
    }

    fn with_uses(mut self, uses: HashMap<String, String>) -> Self {
        self.uses = uses;
        self.rebuild_indexes();
        self
    }

    fn rebuild_indexes(&mut self) {
        let all = self.all_items();
        let uses = &self.uses;
        // The later of an item's own last_used_at and a use recorded on this device (both are
        // `...mmmZ` timestamps, so they compare as text).
        self.search_index = VaultSearchIndex::build_ranked(all.iter(), |i| i.last_used_at.clone().max(uses.get(&i.id).cloned()));
        self.tag_counts = compute_tag_counts(&all);
    }

    fn visible_item(&self, id: &str) -> Option<&VaultItem> {
        if self.pending_deletes.contains(id) {
            return None;
        }
        self.staged.get(id).or_else(|| self.vault_state.items.get(id))
    }

    /// After the queued op for `id` landed: show the op still queued for it, or the server copy.
    fn restage(&mut self, id: &str, next: Option<QueuedOp>) {
        self.pending_deletes.remove(id);
        self.staged.remove(id);
        match next {
            Some(QueuedOp::Upsert { item, .. }) => {
                self.staged.insert(id.to_string(), item);
            }
            Some(QueuedOp::Delete { .. }) => {
                self.pending_deletes.insert(id.to_string());
            }
            None => {}
        }
    }

    fn all_items(&self) -> Vec<VaultItem> {
        let server = self.vault_state.items.iter().filter(|(id, _)| !self.staged.contains_key(*id));
        server
            .chain(self.staged.iter())
            .filter(|(id, _)| !self.pending_deletes.contains(*id))
            .map(|(_, it)| it.clone())
            .collect()
    }

    fn is_expired(&self, timeout_minutes: u64) -> bool {
        timeout_minutes > 0 && self.last_activity.elapsed() > Duration::from_secs(timeout_minutes * 60)
    }
}

struct SharedRuntime {
    conn: Mutex<Connection>,
    unlocked: Mutex<Option<UnlockedSession>>,
    ephemeral_pin: Mutex<Option<(PinWrappedKey, u32)>>,
    gen_history: Mutex<Vec<GeneratorHistoryEntry>>,
    pin_unlock_lock: Mutex<()>,
    flush_lock: tauri::async_runtime::Mutex<()>,
    /// One write per item at a time (see `save_or_queue`).
    item_writes: Mutex<HashMap<String, Arc<tauri::async_runtime::Mutex<()>>>>,
}

impl SharedRuntime {
    fn db(&self) -> Result<MutexGuard<'_, Connection>, String> {
        self.conn.lock().map_err(|_| "DB lock poisoned".into())
    }

    fn lock_now(&self) -> Option<(String, Zeroizing<String>)> {
        let out = self
            .unlocked
            .lock()
            .ok()
            .and_then(|mut g| g.take())
            .map(|s| (s.server_url, s.token));
        if let Ok(mut h) = self.gen_history.lock() {
            h.clear();
        }
        out
    }

    fn has_ephemeral_pin(&self) -> bool {
        self.ephemeral_pin.lock().map(|g| g.is_some()).unwrap_or(false)
    }

    fn with_session_inner<T>(
        &self,
        touch: bool,
        f: impl FnOnce(&Connection, &DesktopSettings, &mut UnlockedSession) -> Result<T, String>,
    ) -> Result<T, String> {
        let conn = self.db()?;
        let settings = load_settings(&conn);
        let mut guard = self.unlocked.lock().map_err(|_| "Key lock poisoned")?;
        if guard.as_ref().is_some_and(|s| s.is_expired(settings.auto_lock_minutes)) {
            *guard = None;
            if let Ok(mut h) = self.gen_history.lock() {
                h.clear();
            }
        }
        let sess = guard.as_mut().ok_or("Vault is locked")?;
        if touch {
            sess.last_activity = Instant::now();
        }
        f(&conn, &settings, sess)
    }

    /// Runs `f` with active session, resetting idle timer (for user-driven actions).
    fn with_session<T>(
        &self,
        f: impl FnOnce(&Connection, &DesktopSettings, &mut UnlockedSession) -> Result<T, String>,
    ) -> Result<T, String> {
        self.with_session_inner(true, f)
    }

    /// Runs `f` with active session WITHOUT resetting idle timer (for background TOTP/status polling).
    fn with_session_passive<T>(
        &self,
        f: impl FnOnce(&Connection, &DesktopSettings, &mut UnlockedSession) -> Result<T, String>,
    ) -> Result<T, String> {
        self.with_session_inner(false, f)
    }
}

struct AppState(Arc<SharedRuntime>);

#[derive(Serialize)]
struct StatusResponse {
    unlocked: bool,
    server_url: String,
    lock_timeout_minutes: u64,
    has_pin: bool,
    pending_count: usize,
    settings: DesktopSettings,
}

#[derive(Serialize, Deserialize)]
struct ActiveSessionInfo {
    id: String,
    device_label: String,
    created_at: i64,
    expires_at: i64,
    is_current: bool,
}

#[derive(Serialize)]
struct TotpResponse {
    code: String,
    next_code: String,
    effective_code: String,
    rolled_over: bool,
    remaining_seconds: u64,
    period: u64,
}

#[derive(Deserialize)]
struct AttachmentRow {
    #[serde(default)]
    version: String,
    nonce_b64: String,
    ciphertext_b64: String,
}

fn open_db() -> Connection {
    let dir = dirs::config_dir().unwrap_or_else(|| PathBuf::from(".")).join("flarepass");
    let _ = fs::create_dir_all(&dir);
    // Dedicated DB isolated from `vw` CLI/MCP's `cache.db` so CLI config changes never redirect Desktop tokens.
    let db_path = dir.join("desktop-cache.db");
    let conn = Connection::open(&db_path).expect("open cache.db");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        let _ = fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600));
    }
    let _ = conn.busy_timeout(Duration::from_secs(5));
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS config (key TEXT PRIMARY KEY, value TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS encrypted_items (
           id TEXT PRIMARY KEY, revision INTEGER NOT NULL, version TEXT NOT NULL,
           nonce_b64 TEXT NOT NULL, ciphertext_b64 TEXT NOT NULL, deleted INTEGER NOT NULL,
           updated_at TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS pending_ops (
           item_id TEXT PRIMARY KEY, op_id TEXT NOT NULL,
           nonce_b64 TEXT NOT NULL, ciphertext_b64 TEXT NOT NULL, queued_at TEXT NOT NULL
         );",
    )
    .expect("init cache schema");
    conn
}

fn get_cfg(conn: &Connection, key: &str) -> Option<String> {
    conn.query_row("SELECT value FROM config WHERE key = ?1", params![key], |r| r.get(0))
        .optional()
        .ok()
        .flatten()
}

fn set_cfg(conn: &Connection, key: &str, value: &str) -> Result<(), String> {
    conn.execute(
        "INSERT INTO config (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

fn del_cfg(conn: &Connection, key: &str) {
    let _ = conn.execute("DELETE FROM config WHERE key = ?1", params![key]);
}

fn get_sync_seq(conn: &Connection) -> u64 {
    get_cfg(conn, "last_sync_seq").and_then(|s| s.parse().ok()).unwrap_or(0)
}

fn load_settings(conn: &Connection) -> DesktopSettings {
    if let Some(s) = get_cfg(conn, SETTINGS_CFG_KEY).and_then(|r| serde_json::from_str(&r).ok()) {
        return s;
    }
    let mut s = DesktopSettings::default();
    if let Some(mins) = get_cfg(conn, "lock_timeout_minutes").and_then(|v| v.parse().ok()) {
        s.auto_lock_minutes = mins;
    }
    s
}

fn save_settings(conn: &Connection, settings: &DesktopSettings) -> Result<(), String> {
    let json = serde_json::to_string(settings).map_err(|e| e.to_string())?;
    set_cfg(conn, SETTINGS_CFG_KEY, &json)?;
    set_cfg(conn, "lock_timeout_minutes", &settings.auto_lock_minutes.to_string())
}

fn load_state(conn: &Connection, keys: &UnlockedKeys) -> Result<LocalVaultState, String> {
    let mut state = LocalVaultState { last_sync_seq: get_sync_seq(conn), ..Default::default() };
    let mut stmt = conn
        .prepare("SELECT id, revision, version, nonce_b64, ciphertext_b64, deleted, updated_at FROM encrypted_items")
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |row| {
            Ok(EncryptedItem {
                id: row.get(0)?,
                revision: row.get::<_, i64>(1)? as u64,
                version: row.get(2)?,
                nonce_b64: row.get(3)?,
                ciphertext_b64: row.get(4)?,
                deleted: row.get::<_, i64>(5)? != 0,
                updated_at: row.get(6)?,
            })
        })
        .map_err(|e| e.to_string())?;

    let mut raw_entries = Vec::new();
    for row in rows {
        let enc = row.map_err(|e| e.to_string())?;
        state.revisions.insert(enc.id.clone(), enc.revision);
        raw_entries.push(enc);
    }
    for dec in keys.decrypt_entries_parallel(&raw_entries) {
        match dec {
            Ok(DecryptedEntry::Item(item)) => {
                state.items.insert(item.id.clone(), *item);
            }
            Ok(DecryptedEntry::Tombstone(tomb)) => {
                state.tombstoned.insert(tomb.id);
            }
            Err(_) => {}
        }
    }
    Ok(state)
}

fn upsert_encrypted_item(conn: &Connection, enc: &EncryptedItem) -> Result<(), String> {
    conn.execute(
        "INSERT INTO encrypted_items (id, revision, version, nonce_b64, ciphertext_b64, deleted, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(id) DO UPDATE SET
           revision=excluded.revision, version=excluded.version, nonce_b64=excluded.nonce_b64,
           ciphertext_b64=excluded.ciphertext_b64, deleted=excluded.deleted, updated_at=excluded.updated_at",
        params![enc.id, enc.revision as i64, enc.version, enc.nonce_b64, enc.ciphertext_b64, i32::from(enc.deleted), enc.updated_at],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

fn persist_pull(
    conn: &Connection,
    keys: &UnlockedKeys,
    state: &mut LocalVaultState,
    pull: &SyncPullResponse,
) -> Result<usize, String> {
    let outcome = SyncEngine::apply_pull(keys, state, pull).map_err(|e| e.to_string())?;
    for enc in &pull.items {
        upsert_encrypted_item(conn, enc)?;
    }
    set_cfg(conn, "last_sync_seq", &outcome.new_sync_seq.to_string())?;
    Ok(pull.items.len())
}

fn http_client() -> Result<Client, String> {
    Client::builder()
        .timeout(Duration::from_secs(15))
        .user_agent("Flarepass-Desktop/0.1")
        .build()
        .map_err(|e| e.to_string())
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(|e| e.to_string())?
}

/// Connection failures read as a plain sentence instead of reqwest's "error sending request for url (…)".
fn net_err(e: reqwest::Error) -> String {
    if e.is_connect() || e.is_timeout() {
        "Can't reach the server. Check your connection.".into()
    } else {
        e.to_string()
    }
}

fn send_json<T: DeserializeOwned>(req: RequestBuilder, label: &str) -> Result<T, String> {
    let res = req.send().map_err(net_err)?;
    if !res.status().is_success() {
        return Err(format!("{label} failed: {}", res.status()));
    }
    res.json().map_err(|e| e.to_string())
}

fn send_ok(req: RequestBuilder, label: &str) -> Result<(), String> {
    let res = req.send().map_err(net_err)?;
    if !res.status().is_success() {
        return Err(format!("{label} failed: {}", res.status()));
    }
    Ok(())
}

fn spawn_system_lock_watchdog(rt: Arc<SharedRuntime>, app_handle: tauri::AppHandle) {
    std::thread::spawn(move || {
        let (mut prev_mono, mut prev_wall) = (Instant::now(), SystemTime::now());
        loop {
            std::thread::sleep(Duration::from_secs(5));
            let (now_mono, now_wall) = (Instant::now(), SystemTime::now());
            let mono_s = now_mono.duration_since(prev_mono).as_secs() as i64;
            let wall_s = now_wall.duration_since(prev_wall).map(|d| d.as_secs() as i64).unwrap_or(mono_s);
            (prev_mono, prev_wall) = (now_mono, now_wall);

            let Ok(conn) = rt.db() else { continue };
            let s = load_settings(&conn);
            drop(conn);
            let slept = (wall_s - mono_s).abs() > 8;
            let idle_expired = rt
                .unlocked
                .lock()
                .ok()
                .is_some_and(|g| g.as_ref().is_some_and(|sess| sess.is_expired(s.auto_lock_minutes)));
            if ((slept && s.lock_on_sleep) || (s.lock_on_screen_lock && is_screen_locked()) || idle_expired)
                && rt.lock_now().is_some()
            {
                let _ = app_handle.emit("vault-locked", ());
            }
        }
    });
}

fn clear_pin_internal(rt: &SharedRuntime) -> Result<(), String> {
    let conn = rt.db()?;
    del_cfg(&conn, PIN_BLOB_CFG_KEY);
    clear_pin_pepper();
    let mut s = load_settings(&conn);
    s.pin_unlock_enabled = false;
    save_settings(&conn, &s)?;
    if let Ok(mut ep) = rt.ephemeral_pin.lock() {
        *ep = None;
    }
    Ok(())
}

async fn install_session_and_sync(
    state: State<'_, AppState>,
    keys: UnlockedKeys,
    token: String,
    server_url: String,
    ignore_sync_err: bool,
) -> Result<usize, String> {
    let base = normalize_server_origin(&server_url).map_err(|e| e.to_string())?;
    let (local_state, pending_deletes) = {
        let conn = state.0.db()?;
        if let Some(cfg_url) = get_cfg(&conn, "server_url") {
            if normalize_server_origin(&cfg_url).ok().as_deref() != Some(base.as_str()) {
                return Err("Saved unlock session belongs to a different server; unlock with master password".into());
            }
        }
        (load_state(&conn, &keys)?, (pending_ops::hydrate_overlay(&conn, &keys), item_uses::load(&conn)))
    };
    let (pending_deletes, uses) = pending_deletes;
    *state.0.unlocked.lock().map_err(|_| "Key lock poisoned")? =
        Some(UnlockedSession::new(keys, token, base, local_state, pending_deletes).with_uses(uses));
    let res = sync_vault(state.clone()).await;
    if ignore_sync_err {
        res.or(Ok(0))
    } else if res.is_err() {
        let _ = state.0.lock_now();
        res
    } else {
        res
    }
}

/// Queues an offline mutation against the current server revision and copy (tests).
#[cfg(test)]
fn queue_mutation(rt: &SharedRuntime, id: &str, item: Option<VaultItem>, req: &PutItemRequest) -> Result<(), String> {
    queue_mutation_on(rt, id, item, req, None, None)
}

/// A queued op that a later save or delete found when it started, and joins.
struct Joined {
    op_id: String,
    op: QueuedOp,
}

/// Queues an offline save or delete.
/// - `base`: the server revision and copy it was made against, read before anything was sent
///   (default: the current ones).
/// - An op already queued for the item: the new one takes over its base (`pending_ops::enqueue`).
/// - `joined`, now gone from the queue: it landed after this write started. The write continues
///   from what landed exactly as if it had been queued first (`SyncEngine::rebase_queued`).
fn queue_mutation_on(
    rt: &SharedRuntime,
    id: &str,
    item: Option<VaultItem>,
    req: &PutItemRequest,
    base: Option<(u64, Option<VaultItem>)>,
    joined: Option<Joined>,
) -> Result<(), String> {
    let id = id.to_string();
    rt.with_session(|conn, _, sess| {
        let (mut base_revision, mut base) = base.clone().unwrap_or_else(|| (req.expected_revision, sess.vault_state.items.get(&id).cloned()));
        let mut joined_landed = None;
        if let Some(j) = joined.as_ref().filter(|_| !pending_ops::has(conn, &id)) {
            let (rev, b, predecessor) = match &j.op {
                QueuedOp::Upsert { base_revision, base, item } => (*base_revision, base.clone(), Some(item.clone())),
                QueuedOp::Delete { base_revision, .. } => (*base_revision, None, None),
            };
            let landed = match sess.last_landed.get(&id) {
                Some((op_id, landed)) if *op_id == j.op_id => landed.clone(),
                _ => Landed::Resolved { predecessor, copies: Vec::new() },
            };
            let (r, b) = SyncEngine::rebase_queued(landed.clone(), Some(rev), b);
            base_revision = r.unwrap_or(rev);
            base = b;
            joined_landed = Some(landed);
        }
        let queued = match item.clone() {
            Some(it) => QueuedOp::Upsert { base_revision, base, item: it },
            None => QueuedOp::Delete {
                base_revision,
                item_id: id.clone(),
                deleted_at: req.updated_at.clone(),
            },
        };
        pending_ops::enqueue(conn, &sess.keys, &id, &queued)?;
        let copies = match &joined_landed {
            Some(landed) => pending_ops::queue_copy_deletes(conn, &sess.keys, &id, landed)?,
            None => Vec::new(),
        };
        match item {
            Some(it) => {
                sess.pending_deletes.remove(&id);
                sess.staged.insert(id.clone(), it);
            }
            None => {
                // Hide in UI via `pending_deletes` without polluting server-confirmed `tombstoned`.
                sess.staged.remove(&id);
                sess.pending_deletes.insert(id.clone());
            }
        }
        for copy in copies {
            sess.staged.remove(&copy);
            sess.pending_deletes.insert(copy);
        }
        sess.rebuild_indexes();
        Ok(())
    })
}

/// Settles queued op `op_id` of `item_id` once everything planned for it landed as `landed`:
/// removes it, moves the base of an op queued for the item meanwhile onto what landed, deletes
/// conflict copies along with a delete queued behind them, and updates what is shown. Each step
/// can run again after an interruption, so the landing record goes last.
fn settle_landed(conn: &Connection, sess: &mut UnlockedSession, item_id: &str, op_id: &str, landed: Landed) -> Result<(), String> {
    pending_ops::delete_op(conn, &pending_ops::PendingRow { item_id: item_id.to_string(), op_id: op_id.to_string(), nonce_b64: String::new(), ciphertext_b64: String::new() });
    sess.last_landed.insert(item_id.to_string(), (op_id.to_string(), landed.clone()));
    // An edit queued while this one was in flight now builds on what just landed.
    if pending_ops::has(conn, item_id) {
        pending_ops::rebase(conn, &sess.keys, item_id, landed.clone())?;
    }
    let copies = pending_ops::queue_copy_deletes(conn, &sess.keys, item_id, &landed)?;
    pending_ops::drop_landing(conn, item_id, op_id);
    let next = pending_ops::queued_op(conn, &sess.keys, item_id);
    sess.restage(item_id, next);
    for copy in copies {
        let op = pending_ops::queued_op(conn, &sess.keys, &copy);
        sess.restage(&copy, op);
    }
    sess.rebuild_indexes();
    Ok(())
}

/// Saves `item` (or deletes `id` when `None`) through `write_item`.
async fn save_or_queue(rt: &SharedRuntime, id: String, item: Option<VaultItem>) -> Result<(), String> {
    write_item(rt, id, match item {
        Some(item) => ItemWrite::Save(item),
        None => ItemWrite::Delete,
    })
    .await
}

const ITEM_NOT_FOUND: &str = "Item not found";

/// One write to an item.
enum ItemWrite {
    Save(VaultItem),
    /// A change to the item as it is once its earlier writes are done (trash, restore), so it
    /// never carries a stale copy of the rest over a save that was in flight. An edit that changes
    /// nothing writes nothing.
    Edit(Box<dyn FnOnce(VaultItem) -> VaultItem + Send>),
    Delete,
    /// Delete only if this still holds for the item as it is in its own write turn (Empty Trash,
    /// the purge: a restore that landed after the item was picked keeps it).
    DeleteIf(Box<dyn FnOnce(&VaultItem) -> bool + Send>),
}

/// Saves or deletes now, unless an edit to the item is still queued: then the new edit joins the
/// queue and the queue is flushed, so it goes through `plan_flush` and never overwrites a change
/// from another device that was pulled meanwhile. The request is built once this item's previous
/// write is done, so it carries the item's current revision and password history.
async fn write_item(rt: &SharedRuntime, id: String, write: ItemWrite) -> Result<(), String> {
    // One write per item at a time: a save starts only after the previous one for the item has
    // landed or been queued, so an older save that fails late (and is queued) can never replace
    // a newer edit or delete queued meanwhile.
    let lock = rt
        .item_writes
        .lock()
        .map_err(|_| "item lock poisoned")?
        .entry(id.clone())
        .or_default()
        .clone();
    let _writing = lock.lock().await;
    let result = async {
        let planned = rt.with_session(|_, _, sess| {
            let expected = sess.vault_state.revisions.get(&id).copied().unwrap_or(0);
            // What this write is made against, read before anything is sent: a pull while it is in
            // flight must not become its base if it fails and is queued.
            let base = (expected, sess.vault_state.items.get(&id).cloned());
            let now = Utc::now().to_rfc3339();
            let item = match write {
                ItemWrite::Save(item) => Some(item),
                ItemWrite::Edit(edit) => {
                    let current = sess.visible_item(&id).cloned().ok_or_else(|| ITEM_NOT_FOUND.to_string())?;
                    let next = edit(current.clone());
                    if next == current {
                        return Ok(None); // nothing to change
                    }
                    Some(next)
                }
                ItemWrite::Delete => None,
                ItemWrite::DeleteIf(still) => {
                    if !sess.visible_item(&id).is_some_and(still) {
                        return Ok(None);
                    }
                    None
                }
            };
            match item {
                Some(mut item) => {
                    if let Some(existing) = sess.visible_item(&item.id) {
                        let new_pw = item.password.clone();
                        item.password_history = existing.password_history.clone();
                        item.password = existing.password.clone();
                        item.set_password(new_pw, &now);
                    }
                    item.updated_at = now.clone();
                    let req = SyncEngine::prepare_put(&sess.keys, &item, expected, &now).map_err(|e| e.to_string())?;
                    Ok(Some((req, Some(item), base)))
                }
                None => Ok(Some((SyncEngine::prepare_delete(&sess.keys, &id, expected, &now).map_err(|e| e.to_string())?, None, base))),
            }
        })?;
        match planned {
            Some((req, item, base)) => save_or_queue_now(rt, id.clone(), req, item, base).await,
            None => Ok(()),
        }
    }
    .await;
    if let Ok(mut map) = rt.item_writes.lock() {
        // Drop the entry once nobody else holds or waits on it.
        if map.get(&id).is_some_and(|l| Arc::strong_count(l) <= 2) {
            map.remove(&id);
        }
    }
    result
}

async fn save_or_queue_now(
    rt: &SharedRuntime,
    id: String,
    req: PutItemRequest,
    item: Option<VaultItem>,
    base: (u64, Option<VaultItem>),
) -> Result<(), String> {
    let joined = rt.with_session(|conn, _, sess| {
        Ok(pending_ops::queued_row(conn, &sess.keys, &id).map(|(op_id, op)| Joined { op_id, op }))
    })?;
    if joined.is_some() {
        queue_mutation_on(rt, &id, item, &req, Some(base), joined)?;
        return flush_pending_ops(rt).await.map(|_| ());
    }
    if !push_item_mutation(rt, id.clone(), req.clone(), item.clone()).await? {
        // Offline or a transient failure: queue it against what it was made on.
        queue_mutation_on(rt, &id, item, &req, Some(base), None)?;
    }
    Ok(())
}

/// Pushes an item mutation to the Worker. `Ok(true)` once the server accepted it, `Ok(false)` when
/// offline or on a transient failure (nothing is queued here).
async fn push_item_mutation(
    rt: &SharedRuntime,
    id: String,
    req: PutItemRequest,
    item: Option<VaultItem>,
) -> Result<bool, String> {
    validate_uuid(&id).map_err(|e| e.to_string())?;
    let (base, token, prev_seq) = rt.with_session(|_, _, sess| {
        Ok((sess.server_url.clone(), sess.token.clone(), sess.vault_state.last_sync_seq))
    })?;
    let enc = EncryptedItem {
        id: id.clone(),
        revision: req.item_revision,
        version: req.version.clone(),
        nonce_b64: req.nonce_b64.clone(),
        ciphertext_b64: req.ciphertext_b64.clone(),
        deleted: req.deleted,
        updated_at: req.updated_at.clone(),
    };
    let label = if item.is_some() { "Save" } else { "Delete" };
    let item_id = id.clone();
    let req_clone = req.clone();
    let push_result: Result<PutItemResponse, (bool, String)> = tauri::async_runtime::spawn_blocking(move || {
        let client = http_client().map_err(|e| (true, e))?;
        let res = client
            .put(format!("{base}/api/items/{item_id}"))
            .bearer_auth(token.as_str())
            .json(&req_clone)
            .send()
            .map_err(|e| (true, net_err(e)))?;
        let status = res.status();
        if !status.is_success() {
            let transient = status.is_server_error() || status.as_u16() == 408 || status.as_u16() == 429;
            return Err((transient, format!("{label} failed: {status}")));
        }
        res.json::<PutItemResponse>().map_err(|e| (false, e.to_string()))
    })
    .await
    .map_err(|e| (true, e.to_string()))
    .and_then(|r| r);

    match push_result {
        Ok(put_res) => {
            let conn = rt.db()?;
            upsert_encrypted_item(&conn, &enc)?;
            if put_res.sync_seq == prev_seq + 1 {
                set_cfg(&conn, "last_sync_seq", &put_res.sync_seq.to_string())?;
            }
            if let Ok(mut guard) = rt.unlocked.lock() {
                if let Some(sess) = guard.as_mut() {
                    sess.vault_state.revisions.insert(id.clone(), put_res.item_revision);
                    // A flush's push: `restage` updates what is shown once the queued op is settled.
                    if !pending_ops::has(&conn, &id) {
                        sess.pending_deletes.remove(&id);
                    }
                    match item {
                        Some(it) => { sess.vault_state.items.insert(id, it); }
                        None => {
                            sess.vault_state.items.remove(&id);
                            sess.vault_state.tombstoned.insert(id);
                        }
                    }
                    if put_res.sync_seq == prev_seq + 1 {
                        sess.vault_state.last_sync_seq = put_res.sync_seq;
                    }
                    sess.rebuild_indexes();
                }
            }
            Ok(true)
        }
        // Offline or a transient failure: `Ok(false)`, nothing queued here. A direct save is
        // queued by `save_or_queue_now`; a flush keeps its queue row (removed only once everything
        // planned for it landed), so it never replaces an edit or delete queued meanwhile.
        Err((true, _offline_err)) => Ok(false),
        Err((false, err)) => Err(err),
    }
}

#[tauri::command]
fn vault_status(state: State<'_, AppState>) -> Result<StatusResponse, String> {
    let conn = state.0.db()?;
    let settings = load_settings(&conn);
    let mut guard = state.0.unlocked.lock().map_err(|_| "Key lock poisoned")?;
    if guard.as_ref().is_some_and(|s| s.is_expired(settings.auto_lock_minutes)) {
        *guard = None;
        if let Ok(mut h) = state.0.gen_history.lock() {
            h.clear();
        }
    }
    let has_pin = state.0.has_ephemeral_pin() || get_cfg(&conn, PIN_BLOB_CFG_KEY).is_some();
    let pending_count = pending_ops::count(&conn);
    Ok(StatusResponse {
        unlocked: guard.is_some(),
        server_url: get_cfg(&conn, "server_url").unwrap_or_default(),
        lock_timeout_minutes: settings.auto_lock_minutes,
        has_pin,
        pending_count,
        settings,
    })
}

#[tauri::command]
fn get_settings(state: State<'_, AppState>) -> Result<DesktopSettings, String> {
    Ok(load_settings(&*state.0.db()?))
}

#[tauri::command]
fn update_settings(state: State<'_, AppState>, mut settings: DesktopSettings) -> Result<DesktopSettings, String> {
    #[cfg(not(target_os = "macos"))]
    if settings.biometric_unlock_enabled {
        return Err("OS biometric unlock is not supported on this platform yet".into());
    }
    settings.auto_lock_minutes = settings.auto_lock_minutes.min(1440);
    settings.clipboard_clear_seconds = settings.clipboard_clear_seconds.min(300);
    settings.totp_rollover_seconds = settings.totp_rollover_seconds.min(15);
    settings.trash_retention_days = settings.trash_retention_days.min(365);

    state.0.with_session(|conn, _, sess| {
        save_settings(conn, &settings)?;
        if settings.biometric_unlock_enabled {
            let _ = save_biometric_keyring_session(&sess.keys, &sess.token, &sess.server_url);
        } else {
            clear_biometric_keyring_session();
        }
        if !settings.pin_unlock_enabled || settings.pin_require_master_on_restart {
            del_cfg(conn, PIN_BLOB_CFG_KEY);
            clear_pin_pepper();
        }
        if !settings.pin_unlock_enabled {
            if let Ok(mut ep) = state.0.ephemeral_pin.lock() {
                *ep = None;
            }
        }
        Ok(())
    })?;
    Ok(settings)
}

fn post_login(
    http: &Client,
    base: &str,
    password: &str,
    kdf: &KdfParams,
    totp_code: Option<String>,
    since: u64,
) -> Result<(zeroize::Zeroizing<[u8; 32]>, AuthSessionResponse), String> {
    let master = derive_master_key(password, kdf).map_err(|e| e.to_string())?;
    let (auth_key, _) = split_master_key(&master).map_err(|e| e.to_string())?;
    let session = send_json(
        http.post(format!("{base}/api/login")).json(&LoginRequest {
            auth_key_b64: B64.encode(*auth_key),
            totp_code,
            device_label: Some(desktop_device_label()),
            since: Some(since),
        }),
        "Login",
    )?;
    Ok((master, session))
}

/// Readable name for this computer in Settings → Devices, e.g. "Flarepass · macOS".
fn desktop_device_label() -> String {
    let os = match std::env::consts::OS {
        "macos" => "macOS",
        "windows" => "Windows",
        "linux" => "Linux",
        other => other,
    };
    format!("Flarepass · {os}")
}

#[derive(Serialize)]
struct ServerProbe {
    origin: String,
    initialized: bool,
    totp_required: bool,
    setup_token_required: bool,
}

/// Asks a server whether it already has a vault, so the UI can offer Create or Unlock.
#[tauri::command]
async fn probe_server(server_url: String) -> Result<ServerProbe, String> {
    let origin = normalize_server_origin(&server_url).map_err(|e| e.to_string())?;
    let o = origin.clone();
    let meta: VaultMetaPublic = blocking(move || {
        let http = http_client()?;
        send_json(http.get(format!("{o}/api/meta")), "Connect")
    })
    .await
    .map_err(|_| format!("Couldn't reach a Flarepass server at {origin}"))?;
    Ok(ServerProbe {
        origin,
        initialized: meta.initialized,
        totp_required: meta.totp_required,
        setup_token_required: meta.setup_token_required,
    })
}

#[tauri::command]
async fn init_vault(
    state: State<'_, AppState>,
    server_url: String,
    setup_token: String,
    password: String,
) -> Result<usize, String> {
    let base = normalize_server_origin(&server_url).map_err(|e| e.to_string())?;
    let token_trimmed = Some(setup_token.trim().to_string()).filter(|t| !t.is_empty());
    if password.chars().count() < 12 {
        return Err("Master password must be at least 12 characters.".into());
    }

    let base_clone = base.clone();
    let (keys, init_res) = blocking(move || {
        let http = http_client()?;
        let kdf = KdfParams::default_secure().map_err(|e| e.to_string())?;
        let (keys, wrapped_vault_key) = create_vault_keys(&password, &kdf).map_err(|e| e.to_string())?;
        let res: AuthSessionResponse = send_json(
            http.post(format!("{base_clone}/api/init")).json(&InitVaultRequest {
                setup_token: token_trimmed,
                version: ENVELOPE_VERSION.to_string(),
                kdf,
                wrapped_vault_key,
                auth_key_b64: (*keys.auth_key_b64()).clone(),
                totp_secret_b32: None,
                totp_code: None,
                device_label: Some(desktop_device_label()),
            }),
            "Initialize vault",
        )?;
        Ok((keys, res))
    })
    .await?;

    let local_state = {
        let conn = state.0.db()?;
        let _ = conn.execute("DELETE FROM encrypted_items", []);
        let _ = conn.execute("DELETE FROM pending_ops", []);
        let _ = conn.execute("DELETE FROM item_uses", []); // this device's uses of the old vault's items
        set_cfg(&conn, "server_url", &base)?;
        set_cfg(&conn, "kdf_json", &serde_json::to_string(&init_res.metadata.kdf).map_err(|e| e.to_string())?)?;
        set_cfg(&conn, "last_sync_seq", &init_res.metadata.latest_sync_seq.to_string())?;
        LocalVaultState {
            last_sync_seq: init_res.metadata.latest_sync_seq,
            ..Default::default()
        }
    };

    *state.0.unlocked.lock().map_err(|_| "Key lock poisoned")? =
        Some(UnlockedSession::new(keys, init_res.token, base, local_state, (HashSet::new(), HashMap::new())));
    Ok(0)
}

#[tauri::command]
async fn unlock(
    state: State<'_, AppState>,
    server_url: String,
    password: String,
    totp_code: Option<String>,
) -> Result<usize, String> {
    let base = normalize_server_origin(&server_url).map_err(|e| e.to_string())?;
    let (pinned_kdf, switching_server, bio_enabled, local_since) = {
        let conn = state.0.db()?;
        let switching = get_cfg(&conn, "server_url").as_deref().is_some_and(|u| u != base);
        let pinned = get_cfg(&conn, "kdf_json").and_then(|s| serde_json::from_str::<KdfParams>(&s).ok());
        (pinned, switching, load_settings(&conn).biometric_unlock_enabled, if switching { 0 } else { get_sync_seq(&conn) })
    };

    let base_clone = base.clone();
    let (keys, login_res) = blocking(move || {
        let http = http_client()?;
        let totp = totp_code.filter(|s| !s.trim().is_empty());

        // Fast 1-RTT path using pinned KDF + piggybacked delta sync (`since`).
        let mut prefetched_meta: Option<VaultMetaPublic> = None;
        if !switching_server {
            if let Some(pinned) = pinned_kdf.as_ref().filter(|k| k.validate().is_ok()) {
                match post_login(&http, &base_clone, &password, pinned, totp.clone(), local_since) {
                    Ok((master, session)) => {
                        KdfParams::assert_no_downgrade(pinned, &session.metadata.kdf).map_err(|e| e.to_string())?;
                        if session.metadata.kdf == *pinned {
                            let keys = unlock_vault_keys_with_master(&master, &session.metadata.wrapped_vault_key)
                                .map_err(|e| e.to_string())?;
                            return Ok((keys, session));
                        }
                        // Server rotated KDF — revoke the orphan session before falling through to 2-RTT.
                        let _ = http.post(format!("{base_clone}/api/logout")).bearer_auth(&session.token).send();
                    }
                    Err(e) if e.contains("429") => {
                        return Err(e);
                    }
                    Err(e) if e.contains("401") => {
                        // On 401, check /api/meta once: if another device rotated master password/KDF,
                        // reuse the fetched meta in the 2-RTT fallback; otherwise fail immediately.
                        let meta_opt = send_json::<VaultMetaPublic>(
                            http.get(format!("{base_clone}/api/meta")),
                            "Fetch metadata",
                        )
                        .ok();
                        let rotated = meta_opt.as_ref().and_then(|m| m.kdf.as_ref()).is_some_and(|k| k != pinned);
                        if !rotated {
                            return Err(e);
                        }
                        prefetched_meta = meta_opt;
                    }
                    Err(_) => {}
                }
            }
        }

        // Standard 2-RTT fallback (first login, server switch, or KDF rotation).
        let meta: VaultMetaPublic = match prefetched_meta {
            Some(m) => m,
            None => send_json(http.get(format!("{base_clone}/api/meta")), "Fetch metadata")?,
        };
        if !meta.initialized {
            return Err("Vault is not initialized on this Worker yet.".into());
        }
        let kdf = meta.kdf.ok_or("Missing KDF params from server")?;
        if !switching_server {
            if let Some(pinned) = pinned_kdf.as_ref() {
                KdfParams::assert_no_downgrade(pinned, &kdf).map_err(|e| e.to_string())?;
            }
        }
        let (master, session) = post_login(&http, &base_clone, &password, &kdf, totp, local_since)?;
        if session.metadata.kdf != kdf {
            return Err("Server returned mismatched KDF params between /meta and /login".into());
        }
        let keys = unlock_vault_keys_with_master(&master, &session.metadata.wrapped_vault_key)
            .map_err(|e| e.to_string())?;
        Ok((keys, session))
    })
    .await?;

    let piggybacked = {
        let conn = state.0.db()?;
        if switching_server {
            let _ = conn.execute("DELETE FROM encrypted_items", []);
            let _ = conn.execute("DELETE FROM pending_ops", []);
            let _ = conn.execute("DELETE FROM item_uses", []); // this device's uses of the old vault's items
            del_cfg(&conn, PIN_BLOB_CFG_KEY);
            clear_pin_pepper();
            let mut s = load_settings(&conn);
            s.pin_unlock_enabled = false;
            let _ = save_settings(&conn, &s);
            if let Ok(mut ep) = state.0.ephemeral_pin.lock() {
                *ep = None;
            }
            if !bio_enabled {
                clear_biometric_keyring_session();
            }
            set_cfg(&conn, "last_sync_seq", "0")?;
        }
        set_cfg(&conn, "server_url", &base)?;
        set_cfg(&conn, "kdf_json", &serde_json::to_string(&login_res.metadata.kdf).map_err(|e| e.to_string())?)?;
        let mut local_state = load_state(&conn, &keys)?;
        let pending_deletes = pending_ops::hydrate_overlay(&conn, &keys);
        let pulled = match login_res.sync.as_ref() {
            Some(pull) => Some(persist_pull(&conn, &keys, &mut local_state, pull)?),
            None => None,
        };
        if bio_enabled {
            let _ = save_biometric_keyring_session(&keys, &login_res.token, &base);
        }
        *state.0.unlocked.lock().map_err(|_| "Key lock poisoned")? =
            Some(UnlockedSession::new(keys, login_res.token, base.clone(), local_state, pending_deletes).with_uses(item_uses::load(&conn)));
        pulled
    };

    match piggybacked {
        Some(n) => Ok(n),
        None => sync_vault(state).await,
    }
}

#[tauri::command]
async fn unlock_with_biometrics(state: State<'_, AppState>) -> Result<usize, String> {
    if !load_settings(&*state.0.db()?).biometric_unlock_enabled {
        return Err("Biometric unlock is disabled in Settings".into());
    }
    let (keys, token, server_url) = blocking(|| load_biometric_keyring_session("Unlock Flarepass")).await?;
    install_session_and_sync(state, keys, token, server_url, false).await
}

#[tauri::command]
async fn setup_pin(state: State<'_, AppState>, pin: String) -> Result<(), String> {
    let (payload_bytes, require_restart) = state.0.with_session(|_, s, sess| {
        if !s.pin_require_master_on_restart && flarepass_core::model::js_trim(&pin).encode_utf16().count() < 6 {
            return Err("Persisted PIN must be at least 6 characters".into());
        }
        let payload = PinSessionPayload {
            vault_key_b64: B64.encode(sess.keys.vault_key_bytes()),
            auth_key_b64: (*sess.keys.auth_key_b64()).clone(),
            token: (*sess.token).clone(),
            server_url: sess.server_url.clone(),
        };
        Ok((Zeroizing::new(serde_json::to_vec(&payload).map_err(|e| e.to_string())?), s.pin_require_master_on_restart))
    })?;

    let pin_material = if require_restart {
        Zeroizing::new(pin)
    } else {
        // Mix a random 32-byte Keychain pepper into persisted PIN derivation so copying desktop-cache.db alone is useless.
        let pepper = create_and_save_pin_pepper()?;
        Zeroizing::new(format!("{pin}:{}", pepper.as_str()))
    };
    let blob = blocking(move || wrap_bytes_for_local_pin(&payload_bytes, &pin_material).map_err(|e| e.to_string())).await?;
    let conn = state.0.db()?;
    let mut s = load_settings(&conn);
    s.pin_unlock_enabled = true;
    save_settings(&conn, &s)?;

    let mut ep = state.0.ephemeral_pin.lock().map_err(|_| "PIN lock poisoned")?;
    if require_restart {
        del_cfg(&conn, PIN_BLOB_CFG_KEY);
        clear_pin_pepper();
        *ep = Some((blob, 0));
    } else {
        set_cfg(&conn, PIN_BLOB_CFG_KEY, &serde_json::to_string(&blob).map_err(|e| e.to_string())?)?;
        *ep = None;
    }
    Ok(())
}

#[tauri::command]
fn clear_pin(state: State<'_, AppState>) -> Result<(), String> {
    state.0.with_session(|_, _, _| Ok(()))?;
    clear_pin_internal(&state.0)
}

#[tauri::command]
async fn unlock_with_pin(state: State<'_, AppState>, pin: String) -> Result<usize, String> {
    // Serialize attempts & increment Keychain-backed failure counter BEFORE Argon2id to stop brute-force & SQLite-reset races.
    let (blob, is_ephemeral, next_fails) = {
        let _serial = state.0.pin_unlock_lock.try_lock().map_err(|_| "PIN unlock already in progress")?;
        let mut ep = state.0.ephemeral_pin.lock().map_err(|_| "PIN lock poisoned")?;
        if let Some((b, f)) = ep.as_mut() {
            *f += 1;
            if *f > MAX_PIN_ATTEMPTS {
                *ep = None;
                return Err(PIN_LOCKED_ERR.into());
            }
            (b.clone(), true, *f)
        } else {
            drop(ep);
            let conn = state.0.db()?;
            let raw = get_cfg(&conn, PIN_BLOB_CFG_KEY)
                .ok_or("PIN not set or master password required after restart")?;
            let blob: PinWrappedKey = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
            let nf = get_pin_attempts()? + 1;
            if nf > MAX_PIN_ATTEMPTS {
                drop(conn);
                let _ = clear_pin_internal(&state.0);
                return Err(PIN_LOCKED_ERR.into());
            }
            set_pin_attempts(nf)?;
            (blob, false, nf)
        }
    };

    let pin_material = if is_ephemeral {
        Zeroizing::new(pin)
    } else {
        let pepper = load_pin_pepper()?;
        Zeroizing::new(format!("{pin}:{}", pepper.as_str()))
    };
    let unwrap_res = tauri::async_runtime::spawn_blocking(move || unwrap_bytes_for_local_pin(&pin_material, &blob))
        .await
        .map_err(|e| e.to_string())?;

    let Ok(raw_bytes) = unwrap_res else {
        if next_fails >= MAX_PIN_ATTEMPTS {
            let _ = clear_pin_internal(&state.0);
            return Err(PIN_LOCKED_ERR.into());
        }
        return Err(format!("Incorrect PIN ({} attempts remaining)", MAX_PIN_ATTEMPTS - next_fails));
    };

    let payload: PinSessionPayload = serde_json::from_slice(&raw_bytes).map_err(|_| "Corrupt PIN payload")?;
    let keys = UnlockedKeys::from_parts(
        decode_key32(&payload.auth_key_b64, "auth key")?,
        decode_key32(&payload.vault_key_b64, "vault key")?,
    );
    if is_ephemeral {
        if let Ok(mut ep) = state.0.ephemeral_pin.lock() {
            if let Some((_, f)) = ep.as_mut() { *f = 0; }
        }
    } else {
        let _ = set_pin_attempts(0);
    }
    install_session_and_sync(state, keys, payload.token.clone(), payload.server_url.clone(), true).await
}

#[tauri::command]
async fn lock_vault(state: State<'_, AppState>) -> Result<(), String> {
    let locked_session = state.0.lock_now();
    let has_ep = state.0.has_ephemeral_pin();
    let keep_session = state.0.db().ok().map(|c| {
        let s = load_settings(&c);
        let has_pin = has_ep || get_cfg(&c, PIN_BLOB_CFG_KEY).is_some();
        s.biometric_unlock_enabled || (s.pin_unlock_enabled && has_pin)
    }).unwrap_or(false);

    if !keep_session {
        if let Some((base, token)) = locked_session {
            let _ = blocking(move || {
                let _ = http_client()?.post(format!("{base}/api/logout")).bearer_auth(token.as_str()).send();
                Ok(())
            })
            .await;
        }
    }
    Ok(())
}

async fn flush_pending_ops(rt: &SharedRuntime) -> Result<usize, String> {
    // One flush at a time: two would plan the same queued op against the same revision.
    let _flushing = rt.flush_lock.lock().await;
    let rows = rt.with_session(|conn, _, _| pending_ops::load_rows(conn))?;
    if rows.is_empty() {
        return Ok(0);
    }
    rt.with_session(|conn, _, _| {
        pending_ops::prune_landings(conn);
        Ok(())
    })?;
    let mut flushed = 0usize;
    for mut row in rows {
        // An op landed before, but the vault locked before it was settled: settle it now. (The
        // writes it made are already in the local cache, so the plan below sees them.)
        let landing = rt.with_session(|conn, _, sess| Ok(pending_ops::confirmed_landing(conn, &sess.keys, &row.item_id)))?;
        if let Some((op_id, landed)) = landing {
            rt.with_session(|conn, _, sess| settle_landed(conn, sess, &row.item_id, &op_id, landed))?;
            if op_id == row.op_id {
                flushed += 1;
                continue;
            }
            // This op was queued behind the one that landed and has just been rebased onto it.
            match rt.db().ok().and_then(|conn| pending_ops::row_for(&conn, &row.item_id)) {
                Some(current) => row = current,
                None => continue,
            }
        }
        let op_opt = rt.with_session(|_, _, sess| Ok(pending_ops::decrypt_op(&sess.keys, &row)))?;
        let Some(op) = op_opt else {
            if let Ok(conn) = rt.db() {
                pending_ops::delete_op(&conn, &row);
            }
            continue;
        };

        let planned = rt.with_session(|_, _, sess| {
            pending_ops::plan_pushes(&sess.keys, &sess.vault_state, &row.item_id, op.clone())
        });
        let Ok(plan) = planned else { continue };
        let landed = pending_ops::landed(&row.item_id, &op, &plan);
        // Without a record (it could not be written) the op is still pushed; only a lock before
        // it is settled then goes unrepaired.
        let record = rt.with_session(|conn, _, sess| pending_ops::record_landing(conn, &sess.keys, &row.item_id, &row.op_id, &landed)).ok();
        let mut all_pushed_online = true;
        for (target_id, req, opt_item) in plan.pushes {
            match push_item_mutation(rt, target_id, req, opt_item).await {
                Ok(true) => {}
                Ok(false) | Err(_) => {
                    all_pushed_online = false;
                    break;
                }
            }
        }
        if all_pushed_online {
            // Confirmed first, without the key: if the vault locked meanwhile, the next flush settles it.
            if let (Some(record), Ok(conn)) = (&record, rt.db()) {
                pending_ops::confirm_landing(&conn, &row.item_id, record);
            }
            let _ = rt.with_session(|conn, _, sess| settle_landed(conn, sess, &row.item_id, &row.op_id, landed));
            flushed += 1;
        }
    }
    Ok(flushed)
}

#[tauri::command]
async fn sync_vault(state: State<'_, AppState>) -> Result<usize, String> {
    let (base, token, since) = state.0.with_session(|conn, _, sess| {
        Ok((sess.server_url.clone(), sess.token.clone(), get_sync_seq(conn)))
    })?;
    let pull: SyncPullResponse = blocking(move || {
        send_json(http_client()?.get(format!("{base}/api/sync?since={since}")).bearer_auth(token.as_str()), "Sync")
    })
    .await?;

    let pulled = state.0.with_session(|conn, _, sess| {
        let n = persist_pull(conn, &sess.keys, &mut sess.vault_state, &pull)?;
        if n > 0 {
            sess.rebuild_indexes();
        }
        Ok(n)
    })?;
    let _ = flush_pending_ops(&state.0).await;
    Ok(pulled)
}

#[tauri::command]
fn list_items(
    state: State<'_, AppState>,
    view: String,
    query: String,
    tag: Option<String>,
) -> Result<Vec<VaultItemSummary>, String> {
    let smart = match view.as_str() {
        "favorites" => SmartView::Favorites,
        "preferred" => SmartView::Preferred,
        "passkeys" => SmartView::Passkeys,
        "totp" => SmartView::Totp,
        "agent_allowed" => SmartView::AgentAllowed,
        "needs_attention" => SmartView::NeedsAttention,
        "trash" => SmartView::Trash,
        _ => SmartView::All,
    };
    state.0.with_session(|_, _, sess| {
        let flagged_owned: HashSet<String> = if smart == SmartView::NeedsAttention {
            let all = sess.all_items();
            let h = analyze_vault_health_cached(&all, &mut sess.health_score_cache);
            h.weak_password_ids.into_iter().chain(h.reused_password_groups.into_iter().flatten()).collect()
        } else {
            HashSet::new()
        };
        let flagged_refs: HashSet<&str> = flagged_owned.iter().map(String::as_str).collect();
        let filter = (smart == SmartView::NeedsAttention).then_some(&flagged_refs);
        Ok(sess.search_index.query(smart, &query, tag.as_deref(), filter).into_iter().cloned().collect())
    })
}

#[tauri::command]
fn get_item(state: State<'_, AppState>, id: String) -> Result<VaultItem, String> {
    state.0.with_session(|_, _, sess| {
        sess.visible_item(&id).cloned().ok_or_else(|| "Item not found".into())
    })
}

#[tauri::command]
fn list_tags(state: State<'_, AppState>) -> Result<Vec<TagCount>, String> {
    state.0.with_session_passive(|_, _, sess| Ok(sess.tag_counts.clone()))
}

#[tauri::command]
fn get_totp(state: State<'_, AppState>, id: String) -> Result<TotpResponse, String> {
    state.0.with_session_passive(|_, settings, sess| {
        let cfg = sess.visible_item(&id).ok_or("Item not found")?.totp.as_ref().ok_or("No TOTP configured")?;
        let code = generate_totp_at(cfg, Utc::now().timestamp().max(0) as u64).map_err(|e| e.to_string())?;
        let (eff, rolled_over) = code.effective_code(settings.totp_rollover_seconds);
        Ok(TotpResponse {
            effective_code: eff.to_string(),
            rolled_over,
            code: code.code,
            next_code: code.next_code,
            remaining_seconds: code.remaining_seconds,
            period: code.period,
        })
    })
}

#[tauri::command]
fn copy_secret(state: State<'_, AppState>, text: String) -> Result<(), String> {
    state.0.with_session(|_, s, _| {
        clipboard::copy_secret(&text, s.concealed_clipboard_enabled, s.clipboard_clear_seconds)
    })
}

/// Records a use of the item (a copied username, password or code), so it ranks first in the
/// list. Kept on this device only (`item_uses`): never written into the item or synced.
#[tauri::command]
fn mark_used(state: State<'_, AppState>, id: String) -> Result<(), String> {
    mark_item_used(&state.0, &id)
}

fn mark_item_used(rt: &SharedRuntime, id: &str) -> Result<(), String> {
    rt.with_session(|conn, _, sess| {
        if sess.visible_item(id).is_none() {
            return Ok(());
        }
        let at = Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string();
        item_uses::save(conn, id, &at)?;
        sess.uses.insert(id.to_string(), at);
        sess.rebuild_indexes();
        Ok(())
    })
}

/// Uses recorded on this device: item id → time of the last use (no names, sites or secrets).
/// They rank the list; they are never part of an item, so the server never learns them and a
/// use never conflicts with an edit or delete made elsewhere.
mod item_uses {
    use std::collections::HashMap;

    use rusqlite::{Connection, params};

    const MAX: i64 = 2000;

    fn table(conn: &Connection) -> Result<(), String> {
        conn.execute_batch("CREATE TABLE IF NOT EXISTS item_uses (item_id TEXT PRIMARY KEY, used_at TEXT NOT NULL);")
            .map_err(|e| e.to_string())
    }

    pub fn load(conn: &Connection) -> HashMap<String, String> {
        if table(conn).is_err() {
            return HashMap::new();
        }
        let Ok(mut stmt) = conn.prepare("SELECT item_id, used_at FROM item_uses") else { return HashMap::new() };
        stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .map(|rows| rows.filter_map(Result::ok).collect())
            .unwrap_or_default()
    }

    /// Records a use (keeping the most recent `MAX`).
    pub fn save(conn: &Connection, item_id: &str, at: &str) -> Result<(), String> {
        table(conn)?;
        conn.execute(
            "INSERT INTO item_uses (item_id, used_at) VALUES (?1, ?2)
             ON CONFLICT(item_id) DO UPDATE SET used_at = MAX(used_at, excluded.used_at)",
            params![item_id, at],
        )
        .map_err(|e| e.to_string())?;
        conn.execute(
            "DELETE FROM item_uses WHERE item_id NOT IN (SELECT item_id FROM item_uses ORDER BY used_at DESC LIMIT ?1)",
            params![MAX],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }
}

#[tauri::command]
fn generate_secret(
    state: State<'_, AppState>,
    mode: String,
    password_opts: Option<PasswordGeneratorOptions>,
    passphrase_opts: Option<PassphraseGeneratorOptions>,
) -> Result<GeneratedSecret, String> {
    state.0.with_session(|_, _, _| Ok(()))?;
    let secret = if mode == "passphrase" {
        generate_passphrase(&passphrase_opts.unwrap_or_default())
    } else {
        generate_password(&password_opts.unwrap_or_default())
    }
    .map_err(|e| e.to_string())?;

    if let Ok(mut hist) = state.0.gen_history.lock() {
        hist.retain(|e| e.value != secret.value);
        hist.insert(0, GeneratorHistoryEntry { value: secret.value.clone(), mode: secret.mode.clone(), created_at: Utc::now().to_rfc3339() });
        hist.truncate(25);
    }
    Ok(secret)
}

#[tauri::command]
fn get_generator_history(state: State<'_, AppState>) -> Result<Vec<GeneratorHistoryEntry>, String> {
    state.0.with_session(|_, _, _| Ok(()))?;
    Ok(state.0.gen_history.lock().map_err(|_| "History lock poisoned")?.clone())
}

#[tauri::command]
fn clear_generator_history(state: State<'_, AppState>) -> Result<(), String> {
    state.0.with_session(|_, _, _| Ok(()))?;
    if let Ok(mut h) = state.0.gen_history.lock() {
        h.clear();
    }
    Ok(())
}

#[tauri::command]
async fn save_item(state: State<'_, AppState>, item: VaultItem) -> Result<(), String> {
    save_or_queue(&state.0, item.id.clone(), Some(item)).await
}

#[tauri::command]
async fn trash_item(state: State<'_, AppState>, id: String) -> Result<(), String> {
    let at = Utc::now().to_rfc3339();
    write_item(&state.0, id, ItemWrite::Edit(Box::new(move |mut item| {
        item.trashed_at = Some(at);
        item
    })))
    .await
}

#[tauri::command]
async fn restore_item(state: State<'_, AppState>, id: String) -> Result<(), String> {
    write_item(&state.0, id, ItemWrite::Edit(Box::new(|mut item| {
        item.trashed_at = None;
        item
    })))
    .await
}

#[tauri::command]
async fn delete_item_permanently(state: State<'_, AppState>, id: String) -> Result<(), String> {
    save_or_queue(&state.0, id, None).await
}

#[tauri::command]
async fn empty_trash(state: State<'_, AppState>, expired_only: Option<bool>) -> Result<usize, String> {
    let (ids, cutoff) = state.0.with_session(|_, settings, sess| {
        let all = sess.all_items();
        if expired_only.unwrap_or(false) {
            if settings.trash_retention_days == 0 {
                return Ok((Vec::new(), None));
            }
            let cutoff = (Utc::now() - chrono::Duration::days(settings.trash_retention_days as i64)).to_rfc3339();
            Ok((expired_trash_item_ids(&all, &cutoff), Some(cutoff)))
        } else {
            Ok((all.iter().filter(|i| i.is_trashed()).map(|i| i.id.clone()).collect(), None))
        }
    })?;
    // Each item is deleted only if it is still trashed (and expired) in its own write turn.
    let deleted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    for id in ids {
        let (cutoff, deleted) = (cutoff.clone(), Arc::clone(&deleted));
        write_item(&state.0, id, ItemWrite::DeleteIf(Box::new(move |item| {
            let still = item.is_trashed() && cutoff.as_deref().is_none_or(|c| !expired_trash_item_ids(std::slice::from_ref(item), c).is_empty());
            if still {
                deleted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            still
        })))
        .await?;
    }
    Ok(deleted.load(std::sync::atomic::Ordering::Relaxed))
}

#[tauri::command]
fn get_health(state: State<'_, AppState>) -> Result<VaultHealthReport, String> {
    state.0.with_session(|_, _, sess| {
        let all = sess.all_items();
        Ok(analyze_vault_health_cached(&all, &mut sess.health_score_cache))
    })
}

#[tauri::command]
async fn check_breaches_hibp(state: State<'_, AppState>) -> Result<HashMap<String, u64>, String> {
    let pairs: Vec<(String, String)> = state.0.with_session(|_, _, sess| {
        Ok(sess.all_items().into_iter()
            .filter(|i| !i.is_trashed())
            .filter_map(|i| i.password.as_deref().filter(|p| !p.is_empty()).map(|p| (i.id.clone(), p.to_string())))
            .collect())
    })?;

    blocking(move || {
        let http = http_client()?;
        let (mut cache, mut breached) = (HashMap::<String, String>::new(), HashMap::new());
        for (id, pw) in pairs {
            let (prefix, suffix) = hibp_sha1_prefix_and_suffix(&pw);
            let body = match cache.get(&prefix) {
                Some(b) => b.clone(),
                None => {
                    let text = http.get(format!("https://api.pwnedpasswords.com/range/{prefix}"))
                        .header("Add-Padding", "true")
                        .send().map_err(|e| e.to_string())?
                        .text().map_err(|e| e.to_string())?;
                    cache.insert(prefix, text.clone());
                    text
                }
            };
            let count = parse_hibp_range_response(&body, &suffix);
            if count > 0 {
                breached.insert(id, count);
            }
        }
        Ok(breached)
    })
    .await
}

#[tauri::command]
async fn upload_attachment(
    state: State<'_, AppState>,
    item_id: String,
    filename: String,
    mime_type: String,
    data_b64: String,
) -> Result<AttachmentMeta, String> {
    validate_uuid(&item_id).map_err(|e| e.to_string())?;
    let plaintext = Zeroizing::new(B64.decode(&data_b64).map_err(|e| e.to_string())?);
    if plaintext.len() > 1_048_576 {
        return Err("Attachment exceeds 1 MiB limit".into());
    }
    let (att_id, created_at) = (uuid::Uuid::new_v4().to_string(), Utc::now().to_rfc3339());
    let (base, token, nonce_b64, ciphertext_b64) = state.0.with_session(|_, _, sess| {
        sess.visible_item(&item_id).ok_or("Item not found")?;
        let (n, c) = sess.keys.encrypt_attachment(&att_id, &item_id, &plaintext).map_err(|e| e.to_string())?;
        Ok((sess.server_url.clone(), sess.token.clone(), n, c))
    })?;

    let size_bytes = plaintext.len() as u64;
    let payload = serde_json::json!({
        "item_id": item_id, "version": ENVELOPE_VERSION,
        "nonce_b64": nonce_b64, "ciphertext_b64": ciphertext_b64,
        "size_bytes": size_bytes, "created_at": created_at,
    });
    let id_clone = att_id.clone();
    blocking(move || send_ok(http_client()?.put(format!("{base}/api/attachments/{id_clone}")).bearer_auth(token.as_str()).json(&payload), "Attachment upload")).await?;

    let meta = AttachmentMeta { id: att_id, filename, mime_type, size_bytes, created_at };
    // Added to the item as it is in its own write turn, not to the copy read before the upload.
    let added = meta.clone();
    let saved = write_item(&state.0, item_id.clone(), ItemWrite::Edit(Box::new(move |mut current| {
        current.attachments.push(added);
        current
    })))
    .await;
    if let Err(err) = saved {
        if err != ITEM_NOT_FOUND {
            // A lock or a network error: the item may have reached the server listing the blob,
            // so it stays (an unlisted blob is harmless, a listed one that is gone is not).
            return Err(err);
        }
        // The item was deleted meanwhile, so no saved item can list the blob: remove it.
        let (base, token) = state.0.with_session(|_, _, sess| Ok((sess.server_url.clone(), sess.token.clone()))).unwrap_or_default();
        let att = meta.id.clone();
        if !base.is_empty() {
            let _ = blocking(move || send_ok(http_client()?.delete(format!("{base}/api/attachments/{att}")).bearer_auth(token.as_str()), "Attachment delete")).await;
        }
        return Err(err);
    }
    Ok(meta)
}

#[tauri::command]
async fn download_attachment(state: State<'_, AppState>, item_id: String, att_id: String) -> Result<String, String> {
    validate_uuid(&item_id).map_err(|e| e.to_string())?;
    validate_uuid(&att_id).map_err(|e| e.to_string())?;
    let (base, token) = state.0.with_session(|_, _, sess| Ok((sess.server_url.clone(), sess.token.clone())))?;
    let id_clone = att_id.clone();
    let row: AttachmentRow = blocking(move || {
        send_json(http_client()?.get(format!("{base}/api/attachments/{id_clone}")).bearer_auth(token.as_str()), "Attachment download")
    })
    .await?;
    if row.version != ENVELOPE_VERSION {
        return Err(format!("Unsupported attachment version: {}", row.version));
    }
    state.0.with_session(|_, _, sess| {
        let pt = Zeroizing::new(
            sess.keys
                .decrypt_attachment(&att_id, &item_id, &row.nonce_b64, &row.ciphertext_b64)
                .map_err(|e| e.to_string())?,
        );
        Ok(B64.encode(&pt))
    })
}

#[tauri::command]
async fn delete_attachment(state: State<'_, AppState>, item_id: String, att_id: String) -> Result<(), String> {
    validate_uuid(&item_id).map_err(|e| e.to_string())?;
    validate_uuid(&att_id).map_err(|e| e.to_string())?;
    let (base, token) = state.0.with_session(|_, _, sess| {
        sess.visible_item(&item_id).ok_or("Item not found")?;
        Ok((sess.server_url.clone(), sess.token.clone()))
    })?;
    let id_clone = att_id.clone();
    blocking(move || send_ok(http_client()?.delete(format!("{base}/api/attachments/{id_clone}")).bearer_auth(token.as_str()), "Attachment delete")).await?;
    write_item(&state.0, item_id, ItemWrite::Edit(Box::new(move |mut current| {
        current.attachments.retain(|a| a.id != att_id);
        current
    })))
    .await
}

#[tauri::command]
async fn list_sessions(state: State<'_, AppState>) -> Result<Vec<ActiveSessionInfo>, String> {
    let (base, token) = state.0.with_session(|_, _, sess| Ok((sess.server_url.clone(), sess.token.clone())))?;
    #[derive(Deserialize)]
    struct Res { sessions: Vec<ActiveSessionInfo> }
    let res: Res = blocking(move || {
        send_json(http_client()?.get(format!("{base}/api/sessions")).bearer_auth(token.as_str()), "List sessions")
    })
    .await?;
    Ok(res.sessions)
}

#[tauri::command]
async fn revoke_session(state: State<'_, AppState>, session_id: String) -> Result<(), String> {
    let (base, token) = state.0.with_session(|_, _, sess| Ok((sess.server_url.clone(), sess.token.clone())))?;
    blocking(move || {
        send_ok(http_client()?.delete(format!("{base}/api/sessions/{session_id}")).bearer_auth(token.as_str()), "Revoke session")
    })
    .await
}

#[tauri::command]
async fn revoke_other_sessions(state: State<'_, AppState>) -> Result<u64, String> {
    let (base, token) = state.0.with_session(|_, _, sess| Ok((sess.server_url.clone(), sess.token.clone())))?;
    #[derive(Deserialize)]
    struct Res { revoked: u64 }
    let res: Res = blocking(move || {
        send_json(http_client()?.delete(format!("{base}/api/sessions")).bearer_auth(token.as_str()), "Revoke other sessions")
    })
    .await?;
    Ok(res.revoked)
}

#[tauri::command]
async fn export_backup(state: State<'_, AppState>) -> Result<String, String> {
    let (base, token) = state.0.with_session(|_, _, sess| Ok((sess.server_url.clone(), sess.token.clone())))?;
    let val: serde_json::Value = blocking(move || {
        send_json(http_client()?.get(format!("{base}/api/backup")).bearer_auth(token.as_str()), "Export backup")
    })
    .await?;
    serde_json::to_string_pretty(&val).map_err(|e| e.to_string())
}

#[tauri::command]
async fn rotate_master_password(
    state: State<'_, AppState>,
    current_password: String,
    new_password: String,
    totp_code: Option<String>,
) -> Result<(), String> {
    if new_password.len() < 12 {
        return Err("New master password must be at least 12 characters".into());
    }
    let (base, token, pinned_kdf, cur_keys) = state.0.with_session(|conn, _, sess| {
        let kdf_raw = get_cfg(conn, "kdf_json").ok_or("Missing pinned KDF params")?;
        let kdf: KdfParams = serde_json::from_str(&kdf_raw).map_err(|e| e.to_string())?;
        Ok((sess.server_url.clone(), sess.token.clone(), kdf, UnlockedKeys::from_parts(*sess.keys.auth_key_bytes(), *sess.keys.vault_key_bytes())))
    })?;

    let (new_kdf, new_keys) = blocking(move || {
        let cur_master = derive_master_key(&current_password, &pinned_kdf).map_err(|e| e.to_string())?;
        let (cur_auth, _) = split_master_key(&cur_master).map_err(|e| e.to_string())?;
        let new_kdf = KdfParams::default_secure().map_err(|e| e.to_string())?;
        let (new_keys, new_wrapped) = cur_keys.rotate_master_password(&new_password, &new_kdf).map_err(|e| e.to_string())?;
        let payload = serde_json::json!({
            "current_auth_key_b64": B64.encode(*cur_auth),
            "totp_code": totp_code.filter(|s| !s.trim().is_empty()),
            "new_kdf": new_kdf,
            "new_wrapped_vault_key": new_wrapped,
            "new_auth_key_b64": (*new_keys.auth_key_b64()).clone(),
        });
        send_ok(http_client()?.post(format!("{base}/api/rotate-master")).bearer_auth(token.as_str()).json(&payload), "Rotate master password")?;
        Ok((new_kdf, new_keys))
    })
    .await?;

    state.0.with_session(|conn, s, sess| {
        set_cfg(conn, "kdf_json", &serde_json::to_string(&new_kdf).map_err(|e| e.to_string())?)?;
        sess.keys = new_keys;
        if s.biometric_unlock_enabled {
            let _ = save_biometric_keyring_session(&sess.keys, &sess.token, &sess.server_url);
        }
        Ok(())
    })?;
    let _ = clear_pin_internal(&state.0);
    Ok(())
}

#[tauri::command]
async fn update_vault_totp(
    state: State<'_, AppState>,
    current_password: String,
    totp_secret_b32: Option<String>,
    totp_code: Option<String>,
    current_totp_code: Option<String>,
) -> Result<bool, String> {
    let (base, token, pinned_kdf) = state.0.with_session(|conn, _, sess| {
        let kdf_raw = get_cfg(conn, "kdf_json").ok_or("Missing pinned KDF params")?;
        let kdf: KdfParams = serde_json::from_str(&kdf_raw).map_err(|e| e.to_string())?;
        Ok((sess.server_url.clone(), sess.token.clone(), kdf))
    })?;
    #[derive(Deserialize)]
    struct Res { totp_required: bool }
    let res: Res = blocking(move || {
        let cur_master = derive_master_key(&current_password, &pinned_kdf).map_err(|e| e.to_string())?;
        let (cur_auth, _) = split_master_key(&cur_master).map_err(|e| e.to_string())?;
        let payload = serde_json::json!({
            "current_auth_key_b64": B64.encode(*cur_auth),
            "totp_secret_b32": totp_secret_b32,
            "totp_code": totp_code.filter(|s| !s.trim().is_empty()),
            "current_totp_code": current_totp_code.filter(|s| !s.trim().is_empty()),
        });
        send_json(http_client()?.post(format!("{base}/api/totp")).bearer_auth(token.as_str()).json(&payload), "Update 2FA")
    })
    .await?;
    Ok(res.totp_required)
}

#[derive(Serialize)]
struct ImportCounts {
    imported: usize,
    /// Left out: identical to an item already in the vault, or repeated in the export.
    skipped: usize,
}

#[tauri::command]
async fn import_bitwarden(state: State<'_, AppState>, json: String) -> Result<ImportCounts, String> {
    import_bitwarden_into(&state.0, &json).await
}

async fn import_bitwarden_into(rt: &SharedRuntime, json: &str) -> Result<ImportCounts, String> {
    let report = flarepass_core::import_export::bitwarden::import_bitwarden_json(json, &Utc::now().to_rfc3339())
        .map_err(|e| e.to_string())?;
    // Every imported item gets a fresh id, so nothing is overwritten; importing an export again
    // adds only what is not in the vault already.
    let (items, skipped) = rt.with_session(|_, _, sess| {
        let existing = sess.all_items();
        Ok(flarepass_core::import_export::skip_items_already_in_vault(report.items, &existing))
    })?;
    let mut imported = 0usize;
    for item in items {
        if save_or_queue(rt, item.id.clone(), Some(item)).await.is_ok() {
            imported += 1;
        }
    }
    Ok(ImportCounts { imported, skipped })
}

#[tauri::command]
async fn import_ente(state: State<'_, AppState>, text: String) -> Result<String, String> {
    let mut existing = state.0.with_session(|_, _, sess| Ok(sess.all_items()))?;
    let before: HashMap<String, VaultItem> = existing.iter().map(|i| (i.id.clone(), i.clone())).collect();
    // The core decides which items gain a TOTP and which are new; the counts below are what was written.
    flarepass_core::import_export::ente::merge_ente_export(&mut existing, &text, &Utc::now().to_rfc3339());
    let (mut merged, mut created) = (0usize, 0usize);
    // New items first, then the TOTPs for existing ones.
    let (new_items, changed): (Vec<_>, Vec<_>) = existing.into_iter().partition(|i| !before.contains_key(&i.id));
    for item in new_items {
        save_item(state.clone(), item).await?;
        created += 1;
    }
    for item in changed.into_iter().filter(|i| before.get(&i.id) != Some(i)) {
        // Applied to the item as it is in its own turn: a TOTP set meanwhile wins, and an item
        // deleted meanwhile is skipped.
        let totp = item.totp.clone();
        let applied = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = Arc::clone(&applied);
        let res = write_item(&state.0, item.id.clone(), ItemWrite::Edit(Box::new(move |mut current| {
            if current.totp.is_none() {
                current.totp = totp;
                flag.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            current
        })))
        .await;
        match res {
            Ok(()) => merged += usize::from(applied.load(std::sync::atomic::Ordering::Relaxed)),
            Err(e) if e == ITEM_NOT_FOUND => {}
            Err(e) => return Err(e),
        }
    }
    Ok(format!("Merged {merged}, created {created}"))
}

fn main() {
    let runtime = Arc::new(SharedRuntime {
        conn: Mutex::new(open_db()),
        unlocked: Mutex::new(None),
        ephemeral_pin: Mutex::new(None),
        gen_history: Mutex::new(Vec::new()),
        pin_unlock_lock: Mutex::new(()),
        flush_lock: tauri::async_runtime::Mutex::new(()),
        item_writes: Mutex::new(HashMap::new()),
    });
    let watchdog_rt = Arc::clone(&runtime);
    tauri::Builder::default()
        .setup(move |app| {
            spawn_system_lock_watchdog(watchdog_rt, app.handle().clone());
            Ok(())
        })
        .manage(AppState(runtime))
        .invoke_handler(tauri::generate_handler![
            vault_status, get_settings, update_settings, probe_server, init_vault, unlock, unlock_with_biometrics,
            setup_pin, clear_pin, unlock_with_pin, lock_vault, sync_vault, list_items,
            get_item, list_tags, get_totp, copy_secret, mark_used, generate_secret,
            get_generator_history, clear_generator_history, save_item, trash_item,
            restore_item, delete_item_permanently, empty_trash, get_health,
            check_breaches_hibp, upload_attachment, download_attachment, delete_attachment,
            list_sessions, revoke_session, revoke_other_sessions, export_backup,
            rotate_master_password, update_vault_totp, import_bitwarden, import_ente,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Flarepass desktop");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redteam_desktop_lock_zeroization_concealed_defaults_and_sqlite_hygiene() {
        // 1. Secure-by-default settings (concealed clipboard, lock on sleep & screen lock)
        let defaults = DesktopSettings::default();
        assert!(defaults.concealed_clipboard_enabled);
        assert!(defaults.lock_on_sleep);
        assert!(defaults.lock_on_screen_lock);
        assert!(defaults.clipboard_clear_seconds > 0);
        assert!(defaults.auto_lock_minutes > 0);

        // 2. lock_now wipes unlocked session AND generator history
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE config (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE encrypted_items (
               id TEXT PRIMARY KEY, revision INTEGER NOT NULL, version TEXT NOT NULL,
               nonce_b64 TEXT NOT NULL, ciphertext_b64 TEXT NOT NULL, deleted INTEGER NOT NULL,
               updated_at TEXT NOT NULL
             );",
        )
        .unwrap();

        let keys = UnlockedKeys::from_parts([0x33; 32], [0x44; 32]);
        let mut item = VaultItem::new_login("Desktop Secret", "2026-11-29T00:00:00Z");
        item.password = Some("CANARY_DESKTOP_PW_555".into());
        let enc = keys.encrypt_item(&item, 1, "2026-11-29T00:00:00Z").unwrap();
        upsert_encrypted_item(&conn, &enc).unwrap();

        let state = load_state(&conn, &keys).unwrap();
        assert_eq!(state.items.len(), 1);

        let rt = SharedRuntime {
            conn: Mutex::new(conn),
            unlocked: Mutex::new(Some(UnlockedSession::new(keys, "tok-abc".into(), "https://vault.example".into(), state, (HashSet::new(), HashMap::new())))),
            ephemeral_pin: Mutex::new(None),
            gen_history: Mutex::new(vec![GeneratorHistoryEntry {
                value: "CANARY_GEN_PW".into(),
                mode: "password".into(),
                created_at: "2026-11-29T00:00:00Z".into(),
            }]),
            pin_unlock_lock: Mutex::new(()),
            flush_lock: tauri::async_runtime::Mutex::new(()),
            item_writes: Mutex::new(HashMap::new()),
        };

        assert!(rt.lock_now().is_some());
        assert!(rt.unlocked.lock().unwrap().is_none());
        assert!(rt.gen_history.lock().unwrap().is_empty());

        // 3. UUID validation rejects URL path traversal
        assert!(validate_uuid("../backup").is_err());
        assert!(validate_uuid("11111111-1111-4111-8111-111111111111").is_ok());
    }
    #[test]
    fn a_queued_offline_edit_stays_visible_after_restart_and_a_pull_and_the_next_save_keeps_it() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE config (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE encrypted_items (
               id TEXT PRIMARY KEY, revision INTEGER NOT NULL, version TEXT NOT NULL,
               nonce_b64 TEXT NOT NULL, ciphertext_b64 TEXT NOT NULL, deleted INTEGER NOT NULL,
               updated_at TEXT NOT NULL
             );
             CREATE TABLE pending_ops (
               item_id TEXT PRIMARY KEY, op_id TEXT NOT NULL,
               nonce_b64 TEXT NOT NULL, ciphertext_b64 TEXT NOT NULL, queued_at TEXT NOT NULL
             );",
        )
        .unwrap();
        let keys = UnlockedKeys::from_parts([0x33; 32], [0x44; 32]);
        let server_copy = VaultItem::new_login("GitHub", "2026-12-01T00:00:00Z");
        let id = server_copy.id.clone();
        upsert_encrypted_item(&conn, &keys.encrypt_item(&server_copy, 1, "2026-12-01T00:00:00Z").unwrap()).unwrap();
        // Edited offline, then the app quit.
        let mut offline = server_copy.clone();
        offline.username = Some("new-user".into());
        pending_ops::enqueue(&conn, &keys, &id, &QueuedOp::Upsert { base_revision: 1, base: Some(server_copy.clone()), item: offline }).unwrap();

        // Reopened and unlocked while still offline.
        let state = load_state(&conn, &keys).unwrap();
        let overlay = pending_ops::hydrate_overlay(&conn, &keys);
        let rt = SharedRuntime {
            conn: Mutex::new(conn),
            unlocked: Mutex::new(Some(UnlockedSession::new(keys, "tok".into(), "https://vault.example".into(), state, overlay))),
            ephemeral_pin: Mutex::new(None),
            gen_history: Mutex::new(Vec::new()),
            pin_unlock_lock: Mutex::new(()),
            flush_lock: tauri::async_runtime::Mutex::new(()),
            item_writes: Mutex::new(HashMap::new()),
        };
        let shown = rt.with_session(|_, _, sess| Ok(sess.visible_item(&id).cloned())).unwrap().unwrap();
        assert_eq!(shown.username.as_deref(), Some("new-user"));

        // A pull of another device's rename does not hide the queued edit, and the server copy
        // stays what the server holds.
        rt.with_session(|_, _, sess| {
            let mut renamed = server_copy.clone();
            renamed.title = "Renamed on phone".into();
            sess.vault_state.items.insert(id.clone(), renamed);
            sess.vault_state.revisions.insert(id.clone(), 2);
            sess.rebuild_indexes();
            Ok(())
        })
        .unwrap();
        let shown = rt.with_session(|_, _, sess| Ok(sess.visible_item(&id).cloned())).unwrap().unwrap();
        assert_eq!(shown.username.as_deref(), Some("new-user"));
        assert_eq!(rt.with_session(|_, _, sess| Ok(sess.all_items().len())).unwrap(), 1);

        // The next save edits what is shown, so the queued op keeps the first edit, and its base
        // stays the first edit's base.
        let mut next = shown.clone();
        next.notes = Some("more".into());
        let req = rt
            .with_session(|_, _, sess| SyncEngine::prepare_put(&sess.keys, &next, 2, "2026-12-01T02:00:00Z").map_err(|e| e.to_string()))
            .unwrap();
        queue_mutation(&rt, &id, Some(next), &req).unwrap();
        let op = rt.with_session(|conn, _, sess| Ok(pending_ops::queued_op(conn, &sess.keys, &id))).unwrap();
        match op {
            Some(QueuedOp::Upsert { base_revision, base, item }) => {
                assert_eq!((item.username.as_deref(), item.notes.as_deref()), (Some("new-user"), Some("more")));
                assert_eq!((base_revision, base.map(|b| b.title.clone())), (1, Some("GitHub".to_string())));
            }
            _ => panic!("expected a queued upsert"),
        }
    }
    #[test]
    fn a_flush_push_that_fails_offline_never_replaces_what_the_user_queued_meanwhile() {
        for user_deletes in [false, true] {
            let conn = Connection::open_in_memory().unwrap();
            conn.execute_batch(
                "CREATE TABLE config (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                 CREATE TABLE encrypted_items (
                   id TEXT PRIMARY KEY, revision INTEGER NOT NULL, version TEXT NOT NULL,
                   nonce_b64 TEXT NOT NULL, ciphertext_b64 TEXT NOT NULL, deleted INTEGER NOT NULL,
                   updated_at TEXT NOT NULL
                 );
                 CREATE TABLE pending_ops (
                   item_id TEXT PRIMARY KEY, op_id TEXT NOT NULL,
                   nonce_b64 TEXT NOT NULL, ciphertext_b64 TEXT NOT NULL, queued_at TEXT NOT NULL
                 );",
            )
            .unwrap();
            let keys = UnlockedKeys::from_parts([0x33; 32], [0x44; 32]);
            let item = VaultItem::new_login("GitHub", "2026-12-01T00:00:00Z");
            let id = item.id.clone();
            upsert_encrypted_item(&conn, &keys.encrypt_item(&item, 1, "2026-12-01T00:00:00Z").unwrap()).unwrap();
            let state = load_state(&conn, &keys).unwrap();
            // Nothing listens on port 1: every push fails as offline.
            let rt = SharedRuntime {
                conn: Mutex::new(conn),
                unlocked: Mutex::new(Some(UnlockedSession::new(keys, "tok".into(), "http://127.0.0.1:1".into(), state, (HashSet::new(), HashMap::new())))),
                ephemeral_pin: Mutex::new(None),
                gen_history: Mutex::new(Vec::new()),
                pin_unlock_lock: Mutex::new(()),
                flush_lock: tauri::async_runtime::Mutex::new(()),
            item_writes: Mutex::new(HashMap::new()),
            };
            // The flush is pushing the merged item M when the user saves N (or deletes the item).
            let mut merged = item.clone();
            merged.title = "Renamed on phone".into();
            let req_m = rt.with_session(|_, _, s| SyncEngine::prepare_put(&s.keys, &merged, 1, "t").map_err(|e| e.to_string())).unwrap();
            if user_deletes {
                let req_d = rt.with_session(|_, _, s| SyncEngine::prepare_delete(&s.keys, &id, 1, "2026-12-01T01:00:00Z").map_err(|e| e.to_string())).unwrap();
                queue_mutation(&rt, &id, None, &req_d).unwrap();
            } else {
                let mut newer = item.clone();
                newer.password = Some("NEW-SECRET".into());
                let req_n = rt.with_session(|_, _, s| SyncEngine::prepare_put(&s.keys, &newer, 1, "t").map_err(|e| e.to_string())).unwrap();
                queue_mutation(&rt, &id, Some(newer), &req_n).unwrap();
            }
            let pushed = tauri::async_runtime::block_on(push_item_mutation(&rt, id.clone(), req_m, Some(merged)));
            assert_eq!(pushed, Ok(false));
            let op = rt.with_session(|conn, _, s| Ok(pending_ops::queued_op(conn, &s.keys, &id))).unwrap();
            match (user_deletes, op) {
                (true, Some(QueuedOp::Delete { .. })) => {}
                (false, Some(QueuedOp::Upsert { item, .. })) => assert_eq!(item.password.as_deref(), Some("NEW-SECRET")),
                (_, other) => panic!("the user's queued {} was replaced: {:?}", if user_deletes { "delete" } else { "edit" }, other.map(|o| matches!(o, QueuedOp::Delete { .. }))),
            }
        }
    }

    #[test]
    fn a_save_that_saw_the_item_queued_and_is_stored_after_that_edit_landed_keeps_the_phones_rename() {
        use std::io::{Read, Write};
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE config (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE encrypted_items (
               id TEXT PRIMARY KEY, revision INTEGER NOT NULL, version TEXT NOT NULL,
               nonce_b64 TEXT NOT NULL, ciphertext_b64 TEXT NOT NULL, deleted INTEGER NOT NULL,
               updated_at TEXT NOT NULL
             );
             CREATE TABLE pending_ops (
               item_id TEXT PRIMARY KEY, op_id TEXT NOT NULL,
               nonce_b64 TEXT NOT NULL, ciphertext_b64 TEXT NOT NULL, queued_at TEXT NOT NULL
             );",
        )
        .unwrap();
        let keys = UnlockedKeys::from_parts([0x33; 32], [0x44; 32]);
        let orig = VaultItem::new_login("GitHub", "2026-12-01T00:00:00Z");
        let id = orig.id.clone();
        let mut renamed = orig.clone();
        renamed.title = "Renamed on phone".into();
        renamed.updated_at = "2026-12-01T01:00:00Z".into();
        // The phone's rename is already pulled (revision 2); this device's offline edit is queued at 1.
        upsert_encrypted_item(&conn, &keys.encrypt_item(&renamed, 2, "2026-12-01T01:00:00Z").unwrap()).unwrap();
        let mut first = orig.clone();
        first.notes = Some("first".into());
        pending_ops::enqueue(&conn, &keys, &id, &QueuedOp::Upsert { base_revision: 1, base: Some(orig.clone()), item: first.clone() }).unwrap();
        let state = load_state(&conn, &keys).unwrap();
        let overlay = pending_ops::hydrate_overlay(&conn, &keys);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let rt = Arc::new(SharedRuntime {
            conn: Mutex::new(conn),
            unlocked: Mutex::new(Some(UnlockedSession::new(keys, "tok".into(), format!("http://127.0.0.1:{port}"), state, overlay))),
            ephemeral_pin: Mutex::new(None),
            gen_history: Mutex::new(Vec::new()),
            pin_unlock_lock: Mutex::new(()),
            flush_lock: tauri::async_runtime::Mutex::new(()),
            item_writes: Mutex::new(HashMap::new()),
        });
        let (rt2, id2) = (Arc::clone(&rt), id.clone());
        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = [0u8; 65536];
            let _ = sock.read(&mut buf);
            // The merged push is in flight. The user saves what is shown (the first edit) again:
            // save_item builds the request...
            let mut second = rt2.with_session(|_, _, s| Ok(s.visible_item(&id2).cloned())).unwrap().unwrap();
            assert_eq!(second.notes.as_deref(), Some("first"));
            second.notes = Some("second".into());
            second.updated_at = Utc::now().to_rfc3339(); // as save_item does
            let req = rt2.with_session(|_, _, s| {
                let expected = s.vault_state.revisions.get(&id2).copied().unwrap_or(0);
                SyncEngine::prepare_put(&s.keys, &second, expected, "2026-12-01T02:00:00Z").map_err(|e| e.to_string())
            }).unwrap();
            // ...as save_or_queue does: it reads the base and finds the item queued.
            let base = rt2.with_session(|_, _, s| Ok((s.vault_state.revisions.get(&id2).copied().unwrap_or(0), s.vault_state.items.get(&id2).cloned()))).unwrap();
            let joined = rt2
                .with_session(|c, _, s| Ok(pending_ops::queued_row(c, &s.keys, &id2).map(|(op_id, op)| Joined { op_id, op })))
                .unwrap();
            assert!(joined.is_some());
            let body = format!("{{\"id\":\"{id2}\",\"item_revision\":3,\"sync_seq\":3}}");
            let _ = sock.write_all(format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).as_bytes());
            drop(sock);
            // ...and the flush settles (on another thread) before queue_mutation runs.
            while rt2.with_session(|c, _, _| Ok(pending_ops::has(c, &id2))).unwrap() {
                std::thread::yield_now();
            }
            queue_mutation_on(&rt2, &id2, Some(second), &req, Some(base), joined).unwrap();
        });
        let _ = tauri::async_runtime::block_on(flush_pending_ops(&rt));
        server.join().unwrap();
        let out = rt
            .with_session(|conn, _, s| {
                let op = pending_ops::queued_op(conn, &s.keys, &id).unwrap();
                let plan = pending_ops::plan_pushes(&s.keys, &s.vault_state, &id, op)?;
                Ok(plan.pushes.into_iter().find(|(pid, _, _)| *pid == id).and_then(|(_, _, it)| it).unwrap())
            })
            .unwrap();
        assert_eq!(out.notes.as_deref(), Some("second"));
        assert_eq!(out.title, "Renamed on phone", "the phone's rename is lost");
    }

    fn test_runtime(port: u16, setup: impl FnOnce(&Connection, &UnlockedKeys)) -> Arc<SharedRuntime> {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE config (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE encrypted_items (
               id TEXT PRIMARY KEY, revision INTEGER NOT NULL, version TEXT NOT NULL,
               nonce_b64 TEXT NOT NULL, ciphertext_b64 TEXT NOT NULL, deleted INTEGER NOT NULL,
               updated_at TEXT NOT NULL
             );
             CREATE TABLE pending_ops (
               item_id TEXT PRIMARY KEY, op_id TEXT NOT NULL,
               nonce_b64 TEXT NOT NULL, ciphertext_b64 TEXT NOT NULL, queued_at TEXT NOT NULL
             );",
        )
        .unwrap();
        let keys = UnlockedKeys::from_parts([0x33; 32], [0x44; 32]);
        setup(&conn, &keys);
        let state = load_state(&conn, &keys).unwrap();
        let overlay = pending_ops::hydrate_overlay(&conn, &keys);
        Arc::new(SharedRuntime {
            conn: Mutex::new(conn),
            unlocked: Mutex::new(Some(UnlockedSession::new(keys, "tok".into(), format!("http://127.0.0.1:{port}"), state, overlay))),
            ephemeral_pin: Mutex::new(None),
            gen_history: Mutex::new(Vec::new()),
            pin_unlock_lock: Mutex::new(()),
            flush_lock: tauri::async_runtime::Mutex::new(()),
            item_writes: Mutex::new(HashMap::new()),
        })
    }

    #[test]
    fn a_direct_save_that_fails_after_a_pull_keeps_the_phones_rename() {
        use std::io::{Read, Write};
        let orig = VaultItem::new_login("GitHub", "2026-12-01T00:00:00Z");
        let id = orig.id.clone();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let o2 = orig.clone();
        let rt = test_runtime(port, |c, k| upsert_encrypted_item(c, &k.encrypt_item(&o2, 1, "2026-12-01T00:00:00Z").unwrap()).unwrap());
        let (rt2, id2, o3) = (Arc::clone(&rt), id.clone(), orig.clone());
        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = [0u8; 65536];
            let _ = sock.read(&mut buf);
            // While the save is in flight, sync_vault pulls the phone's rename.
            rt2.with_session(|_, _, s| {
                let mut renamed = o3.clone();
                renamed.title = "Renamed on phone".into();
                s.vault_state.items.insert(id2.clone(), renamed);
                s.vault_state.revisions.insert(id2.clone(), 2);
                Ok(())
            }).unwrap();
            let _ = sock.write_all(b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
        });
        let mut mine = orig.clone();
        mine.notes = Some("mine".into());
        let _ = tauri::async_runtime::block_on(save_or_queue(&rt, id.clone(), Some(mine)));
        server.join().unwrap();
        let out = rt.with_session(|conn, _, s| {
            let op = pending_ops::queued_op(conn, &s.keys, &id).expect("queued");
            let plan = pending_ops::plan_pushes(&s.keys, &s.vault_state, &id, op)?;
            Ok(plan.pushes.into_iter().find(|(pid, _, _)| *pid == id).and_then(|(_, _, it)| it).unwrap())
        }).unwrap();
        assert_eq!(out.notes.as_deref(), Some("mine"));
        assert_eq!(out.title, "Renamed on phone", "the phone's rename is lost");
    }

    #[test]
    fn a_delete_that_found_an_edit_queued_stored_after_it_landed_as_queued_leaves_no_copy() {
        use std::io::{Read, Write};
        let orig = VaultItem::new_login("GitHub", "2026-12-01T00:00:00Z");
        let id = orig.id.clone();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let o2 = orig.clone();
        let rt = test_runtime(port, |c, k| {
            upsert_encrypted_item(c, &k.encrypt_item(&o2, 1, "2026-12-01T00:00:00Z").unwrap()).unwrap();
            let mut first = o2.clone();
            first.notes = Some("first".into());
            pending_ops::enqueue(c, k, &o2.id, &QueuedOp::Upsert { base_revision: 1, base: Some(o2.clone()), item: first }).unwrap();
        });
        let (rt2, id2) = (Arc::clone(&rt), id.clone());
        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = [0u8; 65536];
            let _ = sock.read(&mut buf);
            // The queued edit is in flight (direct). The user deletes the item: save_or_queue_now
            // builds the request and reads the queued op...
            let req = rt2.with_session(|_, _, s| SyncEngine::prepare_delete(&s.keys, &id2, 1, "2026-12-01T02:00:00Z").map_err(|e| e.to_string())).unwrap();
            let base = rt2.with_session(|_, _, s| Ok((s.vault_state.revisions.get(&id2).copied().unwrap_or(0), s.vault_state.items.get(&id2).cloned()))).unwrap();
            let joined = rt2
                .with_session(|c, _, s| Ok(pending_ops::queued_row(c, &s.keys, &id2).map(|(op_id, op)| Joined { op_id, op })))
                .unwrap();
            assert!(joined.is_some());
            let body = format!("{{\"id\":\"{id2}\",\"item_revision\":2,\"sync_seq\":2}}");
            let _ = sock.write_all(format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).as_bytes());
            drop(sock);
            // ...and the flush settles before queue_mutation_on runs.
            while rt2.with_session(|c, _, _| Ok(pending_ops::has(c, &id2))).unwrap() {
                std::thread::yield_now();
            }
            queue_mutation_on(&rt2, &id2, None, &req, Some(base), joined).unwrap();
        });
        let _ = tauri::async_runtime::block_on(flush_pending_ops(&rt));
        server.join().unwrap();
        let ids = rt.with_session(|conn, _, s| {
            let op = pending_ops::queued_op(conn, &s.keys, &id).unwrap();
            let plan = pending_ops::plan_pushes(&s.keys, &s.vault_state, &id, op)?;
            Ok(plan.pushes.into_iter().map(|(pid, _, it)| (pid, it.map(|i| i.title.clone()))).collect::<Vec<_>>())
        }).unwrap();
        assert_eq!(ids, vec![(id.clone(), None)], "a conflict copy of the item the user deleted is pushed");
    }

    #[test]
    fn trash_applies_to_the_item_as_the_previous_save_left_it() {
        // Offline (nothing listens on port 1): the save is queued, then Trash reads the item inside
        // its write turn, so the trashed item keeps the save's edit.
        let orig = VaultItem::new_login("GitHub", "2026-12-01T00:00:00Z");
        let id = orig.id.clone();
        let o2 = orig.clone();
        let rt = test_runtime(1, |c, k| upsert_encrypted_item(c, &k.encrypt_item(&o2, 1, "2026-12-01T00:00:00Z").unwrap()).unwrap());
        let mut edited = orig.clone();
        edited.notes = Some("edited".into());
        tauri::async_runtime::block_on(save_or_queue(&rt, id.clone(), Some(edited))).unwrap();
        let at = "2026-12-01T03:00:00Z".to_string();
        tauri::async_runtime::block_on(write_item(&rt, id.clone(), ItemWrite::Edit(Box::new(move |mut item| {
            item.trashed_at = Some(at);
            item
        }))))
        .unwrap();
        match rt.with_session(|conn, _, s| Ok(pending_ops::queued_op(conn, &s.keys, &id))).unwrap() {
            Some(QueuedOp::Upsert { item, base_revision, .. }) => {
                assert_eq!((item.notes.as_deref(), item.trashed_at.is_some()), (Some("edited"), true));
                assert_eq!(base_revision, 1);
            }
            _ => panic!("expected a queued upsert"),
        }
    }

    #[test]
    fn empty_trash_after_a_restore_keeps_the_restored_item() {
        // Offline (port 1): the restore is queued; Empty Trash then checks the item in its own turn.
        let mut trashed = VaultItem::new_login("GitHub", "2026-12-01T00:00:00Z");
        trashed.trashed_at = Some("2026-12-01T01:00:00Z".into());
        let id = trashed.id.clone();
        let t2 = trashed.clone();
        let rt = test_runtime(1, |c, k| upsert_encrypted_item(c, &k.encrypt_item(&t2, 1, "2026-12-01T01:00:00Z").unwrap()).unwrap());
        tauri::async_runtime::block_on(write_item(&rt, id.clone(), ItemWrite::Edit(Box::new(|mut it| {
            it.trashed_at = None;
            it
        }))))
        .unwrap();
        tauri::async_runtime::block_on(write_item(&rt, id.clone(), ItemWrite::DeleteIf(Box::new(|it| it.is_trashed())))).unwrap();
        match rt.with_session(|conn, _, s| Ok(pending_ops::queued_op(conn, &s.keys, &id))).unwrap() {
            Some(QueuedOp::Upsert { item, .. }) => assert!(item.trashed_at.is_none()),
            _ => panic!("the restore should still be queued, not replaced by a delete"),
        }
    }

    /// Accepts one request within five seconds (None if none came); returns the socket and the body.
    fn accept_request(listener: &std::net::TcpListener) -> Option<(std::net::TcpStream, String)> {
        use std::io::Read;
        listener.set_nonblocking(true).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut sock = loop {
            match listener.accept() {
                Ok((sock, _)) => break sock,
                Err(_) if std::time::Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
                Err(_) => return None,
            }
        };
        sock.set_nonblocking(false).unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 65536];
        loop {
            let n = sock.read(&mut chunk).unwrap();
            buf.extend_from_slice(&chunk[..n]);
            let text = String::from_utf8_lossy(&buf).to_string();
            if let Some(split) = text.find("\r\n\r\n") {
                let len = text[..split]
                    .lines()
                    .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap()))
                    .unwrap_or(0);
                if buf.len() >= split + 4 + len {
                    return Some((sock, text[split + 4..split + 4 + len].to_string()));
                }
            }
            if n == 0 {
                return None;
            }
        }
    }

    fn respond_ok(mut sock: std::net::TcpStream, id: &str, revision: u64, seq: u64) {
        use std::io::Write;
        let body = format!("{{\"id\":\"{id}\",\"item_revision\":{revision},\"sync_seq\":{seq}}}");
        let _ = sock.write_all(format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).as_bytes());
    }

    #[test]
    fn a_lock_after_a_queued_edit_landed_but_before_it_was_settled_keeps_the_revert_queued_behind_it() {
        let orig = VaultItem::new_login("GitHub", "2026-12-01T00:00:00Z");
        let id = orig.id.clone();
        let mut p1 = orig.clone();
        p1.password = Some("p1".into());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let base = p1.clone();
        let rt = test_runtime(port, |c, k| {
            upsert_encrypted_item(c, &k.encrypt_item(&base, 1, "2026-12-01T00:00:00Z").unwrap()).unwrap();
            let mut p2 = base.clone();
            p2.password = Some("p2".into());
            pending_ops::enqueue(c, k, &base.id, &QueuedOp::Upsert { base_revision: 1, base: Some(base.clone()), item: p2 }).unwrap();
        });
        let (rt2, id2, revert) = (Arc::clone(&rt), id.clone(), p1.clone());
        let server = std::thread::spawn(move || {
            let (sock, _) = accept_request(&listener).unwrap();
            // The queued edit is in flight. The user changes the password back (it joins the queue)...
            let req = rt2.with_session(|_, _, s| SyncEngine::prepare_put(&s.keys, &revert, 1, "2026-12-01T02:00:00Z").map_err(|e| e.to_string())).unwrap();
            let joined = rt2.with_session(|c, _, s| Ok(pending_ops::queued_row(c, &s.keys, &id2).map(|(op_id, op)| Joined { op_id, op }))).unwrap();
            queue_mutation_on(&rt2, &id2, Some(revert), &req, None, joined).unwrap();
            // ...the vault locks, and the server accepts the edit.
            assert!(rt2.lock_now().is_some());
            respond_ok(sock, &id2, 2, 2);
            listener
        });
        let _ = tauri::async_runtime::block_on(flush_pending_ops(&rt));
        let listener = server.join().unwrap();
        assert!(rt.unlocked.lock().unwrap().is_none());

        // Unlocked again: the flush sends the revert on top of what landed.
        {
            let conn = rt.db().unwrap();
            let keys = UnlockedKeys::from_parts([0x33; 32], [0x44; 32]);
            let state = load_state(&conn, &keys).unwrap();
            let overlay = pending_ops::hydrate_overlay(&conn, &keys);
            *rt.unlocked.lock().unwrap() = Some(UnlockedSession::new(keys, "tok".into(), format!("http://127.0.0.1:{port}"), state, overlay));
        }
        let id3 = id.clone();
        let server = std::thread::spawn(move || {
            let (sock, body) = accept_request(&listener).expect("the revert is never sent");
            let req: PutItemRequest = serde_json::from_str(&body).unwrap();
            respond_ok(sock, &id3, req.item_revision, 3);
            req
        });
        let _ = tauri::async_runtime::block_on(flush_pending_ops(&rt));
        let req = server.join().unwrap();
        assert_eq!(req.expected_revision, 2);
        let keys = UnlockedKeys::from_parts([0x33; 32], [0x44; 32]);
        let enc = EncryptedItem { id: id.clone(), revision: req.item_revision, version: req.version, nonce_b64: req.nonce_b64, ciphertext_b64: req.ciphertext_b64, deleted: false, updated_at: req.updated_at };
        match keys.decrypt_entry(&enc).unwrap() {
            DecryptedEntry::Item(item) => assert_eq!(item.password.as_deref(), Some("p1")),
            DecryptedEntry::Tombstone(_) => panic!("expected the item"),
        }
        assert_eq!(rt.with_session(|c, _, _| Ok(pending_ops::count(c))).unwrap(), 0);
    }

    #[test]
    fn deleting_an_item_while_its_edit_is_being_saved_as_a_conflict_copy_deletes_the_copy_too() {
        let orig = VaultItem::new_login("GitHub", "2026-12-01T00:00:00Z");
        let id = orig.id.clone();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let o2 = orig.clone();
        let rt = test_runtime(port, |c, k| {
            // The phone deleted the item (pulled); this device's edit is still queued at revision 1.
            upsert_encrypted_item(c, &k.encrypt_tombstone(&o2.id, 2, "2026-12-01T01:00:00Z").unwrap()).unwrap();
            let mut mine = o2.clone();
            mine.notes = Some("mine".into());
            pending_ops::enqueue(c, k, &o2.id, &QueuedOp::Upsert { base_revision: 1, base: Some(o2.clone()), item: mine }).unwrap();
        });
        let (rt2, id2) = (Arc::clone(&rt), id.clone());
        let server = std::thread::spawn(move || {
            let (sock, body) = accept_request(&listener).unwrap();
            let copy: PutItemRequest = serde_json::from_str(&body).unwrap();
            // The conflict copy is in flight; the user deletes the item they see.
            let req = rt2.with_session(|_, _, s| SyncEngine::prepare_delete(&s.keys, &id2, 2, "2026-12-01T02:00:00Z").map_err(|e| e.to_string())).unwrap();
            let joined = rt2.with_session(|c, _, s| Ok(pending_ops::queued_row(c, &s.keys, &id2).map(|(op_id, op)| Joined { op_id, op }))).unwrap();
            queue_mutation_on(&rt2, &id2, None, &req, None, joined).unwrap();
            let line = body.clone();
            respond_ok(sock, "copy", copy.item_revision, 3);
            line
        });
        let _ = tauri::async_runtime::block_on(flush_pending_ops(&rt));
        server.join().unwrap();
        let (copy_id, op, shown) = rt
            .with_session(|conn, _, s| {
                let copy_id = s.vault_state.items.keys().find(|k| **k != id).cloned().expect("the copy landed");
                Ok((copy_id.clone(), pending_ops::queued_op(conn, &s.keys, &copy_id), s.visible_item(&copy_id).is_some()))
            })
            .unwrap();
        match op {
            Some(QueuedOp::Delete { base_revision, item_id, .. }) => assert_eq!((base_revision, item_id), (1, copy_id)),
            _ => panic!("the copy is not deleted"),
        }
        assert!(!shown, "the copy is still shown");
    }

    #[test]
    fn a_copy_records_a_use_on_this_device_only_and_ranks_the_item_first() {
        let mut a = VaultItem::new_login("Alpha", "2026-12-01T00:00:00Z");
        a.title = "Alpha".into();
        let mut b = VaultItem::new_login("Beta", "2026-12-01T00:00:00Z");
        b.title = "Beta".into();
        let (a2, b2) = (a.clone(), b.clone());
        let rt = test_runtime(1, |c, k| {
            upsert_encrypted_item(c, &k.encrypt_item(&a2, 1, "2026-12-01T00:00:00Z").unwrap()).unwrap();
            upsert_encrypted_item(c, &k.encrypt_item(&b2, 1, "2026-12-01T00:00:00Z").unwrap()).unwrap();
        });
        let titles = |rt: &SharedRuntime| {
            rt.with_session(|_, _, s| Ok(s.search_index.query(SmartView::All, "", None, None).into_iter().map(|i| i.title.clone()).collect::<Vec<_>>()))
                .unwrap()
        };
        assert_eq!(titles(&rt), ["Alpha", "Beta"]);
        mark_item_used(&rt, &b.id).unwrap();
        assert_eq!(titles(&rt), ["Beta", "Alpha"]);
        // Nothing queued or written into the item.
        let (queued, item_used) = rt.with_session(|c, _, s| Ok((pending_ops::count(c), s.visible_item(&b.id).unwrap().last_used_at.clone()))).unwrap();
        assert_eq!((queued, item_used), (0, None));
        // Kept across a lock: the next unlock loads it.
        let uses = rt.with_session(|c, _, _| Ok(item_uses::load(c))).unwrap();
        assert!(uses.contains_key(&b.id));
        // An unknown item records nothing.
        mark_item_used(&rt, "11111111-1111-4111-8111-111111111111").unwrap();
        assert_eq!(rt.with_session(|c, _, _| Ok(item_uses::load(c).len())).unwrap(), 1);
    }

    #[test]
    fn importing_the_same_bitwarden_export_again_adds_only_what_is_not_in_the_vault() {
        // Offline (port 1): imported items are queued and shown like any save.
        let rt = test_runtime(1, |_, _| {});
        let json = r#"{"items":[
            {"type":1,"name":"GitHub","login":{"username":"a","password":"pw","uris":[{"uri":"https://github.com"}]}},
            {"type":1,"name":"Bank","notes":"n","login":{"username":"b","password":"pw2","uris":[{"uri":"https://bank.example"}]}}
        ]}"#;
        let counts = |c: ImportCounts| (c.imported, c.skipped);
        assert_eq!(counts(tauri::async_runtime::block_on(import_bitwarden_into(&rt, json)).unwrap()), (2, 0));
        assert_eq!(counts(tauri::async_runtime::block_on(import_bitwarden_into(&rt, json)).unwrap()), (0, 2));
        // Changed since: the export's version is added as its own item, the edit is kept.
        let mut github = rt.with_session(|_, _, s| Ok(s.all_items().into_iter().find(|i| i.title == "GitHub").unwrap())).unwrap();
        github.password = Some("changed".into());
        let id = github.id.clone();
        tauri::async_runtime::block_on(save_or_queue(&rt, id.clone(), Some(github))).unwrap();
        assert_eq!(counts(tauri::async_runtime::block_on(import_bitwarden_into(&rt, json)).unwrap()), (1, 1));
        let items = rt.with_session(|_, _, s| Ok(s.all_items())).unwrap();
        assert_eq!(items.len(), 3);
        assert_eq!(items.iter().find(|i| i.id == id).unwrap().password.as_deref(), Some("changed"));
    }
}
