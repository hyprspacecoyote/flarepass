//! One JSON-in / JSON-out entry point over the whole core.
//!
//! Every non-Rust client (the browser extension through WASM, iOS through UniFFI) and the
//! differential oracle call [`call`] with `{"op": "...", ...}` and get back
//! `{"ok": true, "result": ...}` or `{"ok": false, "error": "..."}`. Keeping one dispatcher
//! means the vault format, domain matching, TOTP, generator and importers exist exactly once.

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::crypto::aead::{KEY_LEN, decrypt_aes_gcm, encrypt_aes_gcm};
use crate::crypto::kdf::{KdfParams, derive_master_key, split_master_key};
use crate::crypto::{
    DecryptedEntry, ENVELOPE_VERSION, EncryptedItem, PinWrappedKey, UnlockedKeys, WrappedVaultKey,
    unwrap_bytes_for_local_pin, validate_uuid, wrap_bytes_for_local_pin,
};
use crate::generator::{
    PassphraseGeneratorOptions, PasswordGeneratorOptions, generate_passphrase, generate_password,
};
use crate::import_export::{bitwarden::import_bitwarden_json, csv, ente::merge_ente_export, onepassword};
use crate::model::domain::{
    is_never_fill_url, is_valid_rp_id_for_origin, match_items_for_url_with_rules, match_uri_rule,
    normalize_host, normalize_host_with_port, site_group_key,
};
use crate::model::{TotpConfig, UriRule, VaultItem, search_items_with_trashed};
use crate::session::VaultSession;
use crate::sync::SyncPullResponse;
use crate::totp::{decode_base32_lenient, generate_totp_at, parse_otpauth_uri};

const VAULT_KEY_AAD: &[u8] = b"vw-v1:vault-key";

/// Unlocked vaults of this process by handle. `session_open` returns a handle that every other
/// `session_*` request names; `session_close` drops (and so zeroizes) that session.
static SESSIONS: Mutex<BTreeMap<u64, VaultSession>> = Mutex::new(BTreeMap::new());
static NEXT_HANDLE: AtomicU64 = AtomicU64::new(1);

/// Master keys derived for a login, by handle, so the master and wrap keys never leave Rust:
/// callers get the auth key (sent to the server) and, after unwrapping, the vault key.
/// `key_close` zeroizes one.
static MASTER_KEYS: Mutex<BTreeMap<u64, Zeroizing<[u8; KEY_LEN]>>> = Mutex::new(BTreeMap::new());

fn master_key(handle: u64) -> Result<Zeroizing<[u8; KEY_LEN]>, String> {
    MASTER_KEYS
        .lock()
        .map_err(|_| "key lock poisoned".to_string())?
        .get(&handle)
        .cloned()
        .ok_or_else(|| "master key was closed".to_string())
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Request {
    // ---- keys -------------------------------------------------------------------------
    DefaultKdf {},
    ValidateKdf { kdf: KdfParams },
    KdfNoDowngrade { pinned: KdfParams, incoming: KdfParams },
    KeyDerive { password: String, kdf: KdfParams },
    KeyUnwrap { key: u64, wrapped: WrappedVaultKey },
    KeyNewVault { key: u64 },
    KeyWrap { key: u64, vault_key_b64: String },
    KeyClose { key: u64 },
    SplitMasterKey { master_key_b64: String },
    WrapVaultKey { wrap_key_b64: String, vault_key_b64: String },
    UnwrapVaultKey { wrap_key_b64: String, wrapped: WrappedVaultKey },
    UnlockFromMaster { master_key_b64: String, wrapped: WrappedVaultKey },
    PinWrap { payload_b64: String, pin: String },
    PinUnwrap { pin: String, blob: PinWrappedKey },
    // ---- envelopes ----------------------------------------------------------------------
    Seal { key_b64: String, plaintext_b64: String, aad: String },
    Open { key_b64: String, nonce_b64: String, ciphertext_b64: String, aad: String },
    EncryptItem { vault_key_b64: String, item: VaultItem, revision: u64, updated_at: String },
    EncryptTombstone { vault_key_b64: String, item_id: String, revision: u64, deleted_at: String },
    DecryptEntry { vault_key_b64: String, encrypted: EncryptedItem },
    DecryptEntries { vault_key_b64: String, encrypted: Vec<EncryptedItem> },
    EncryptAttachment { vault_key_b64: String, att_id: String, item_id: String, plaintext_b64: String },
    DecryptAttachment {
        vault_key_b64: String,
        att_id: String,
        item_id: String,
        nonce_b64: String,
        ciphertext_b64: String,
    },
    ValidateUuid { id: String },
    HibpPrefix { password: String },
    HibpCount { body: String, suffix: String },
    // ---- TOTP ---------------------------------------------------------------------------
    TotpGenerate { config: TotpConfig, unix_seconds: u64, rollover_threshold: u64 },
    TotpParseUri { uri: String },
    TotpDecodeBase32 { secret: String },
    // ---- domains ------------------------------------------------------------------------
    DomainNormalize { input: String },
    DomainMatchRule { rule: UriRule, target_url: String },
    DomainNeverFill { target_url: String, never_fill_domains: Vec<String> },
    DomainMatchItems { items: Vec<VaultItem>, target_url: String, never_fill_domains: Vec<String> },
    RpIdValid { rp_id: String, origin_host: String },
    SearchItems {
        items: Vec<VaultItem>,
        query: String,
        #[serde(default)]
        include_trashed: bool,
    },
    // ---- generator ----------------------------------------------------------------------
    GeneratePassword { opts: PasswordGeneratorOptions },
    GeneratePassphrase { opts: PassphraseGeneratorOptions },
    // ---- importers ----------------------------------------------------------------------
    ImportBitwarden { json: String, now: String },
    ImportOnepassword { json: String, now: String },
    ImportCsv { csv: String, now: String },
    MergeEnte { items: Vec<VaultItem>, text: String, now: String },
    // ---- the unlocked vault (stateful) ---------------------------------------------------
    SessionOpen { vault_key_b64: String },
    SessionClose {},
    SessionLoad { entries: Vec<EncryptedItem>, last_sync_seq: u64 },
    SessionApplyPull { pull: SyncPullResponse },
    SessionEncryptItem {
        item: VaultItem,
        updated_at: String,
        #[serde(default)]
        expected_revision: Option<u64>,
    },
    SessionEncryptTombstone {
        item_id: String,
        deleted_at: String,
        #[serde(default)]
        expected_revision: Option<u64>,
    },
    SessionCommit { encrypted: EncryptedItem, item: Option<VaultItem> },
    SessionStage { item_id: String, item: Option<VaultItem> },
    SessionUnstage { item_id: String },
    SessionNoteUse { item_id: String, at: String },
    /// Imported items minus those already in the vault (`skip_items_already_in_vault`).
    SessionNewItems { items: Vec<VaultItem> },
    /// Uses recorded on the device, handed over after unlock: item id → time.
    SessionNoteUses { uses: std::collections::HashMap<String, String> },
    SessionSealPending { item_id: String, payload: String },
    SessionOpenPending { item_id: String, nonce_b64: String, ciphertext_b64: String },
    SessionEncryptAttachment { att_id: String, item_id: String, plaintext_b64: String },
    SessionDecryptAttachment { att_id: String, item_id: String, nonce_b64: String, ciphertext_b64: String },
    SessionMatch {
        url: String,
        #[serde(default)]
        never_fill: Vec<String>,
    },
    SessionSearch {
        query: String,
        #[serde(default)]
        include_trashed: bool,
    },
    SessionPasskeys {
        rp_id: String,
        #[serde(default)]
        allow: Vec<String>,
    },
    SessionRevision { item_id: String },
    SessionServerItem { item_id: String },
    SessionHealth {},
    SessionPrepareSave { item: VaultItem, now: String },
    SessionPlanFlush {
        item_id: String,
        item: Option<VaultItem>,
        base: Option<VaultItem>,
        base_revision: Option<u64>,
        deleted_at: String,
        now: String,
    },
    NormalizeServerOrigin { url: String },
    RebaseQueued {
        landed: crate::sync::Landed,
        base_revision: Option<u64>,
        base: Option<VaultItem>,
    },
    CopiesToDelete { landed: crate::sync::Landed, queued_is_delete: bool },
}

#[derive(Serialize)]
struct Response {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// Runs one request and returns the JSON response line (never panics on bad input).
pub fn call(request_json: &str) -> String {
    // One typed pass; `handle` names the session for `session_*` requests.
    #[derive(Deserialize)]
    struct Envelope {
        #[serde(flatten)]
        req: Request,
        #[serde(default)]
        handle: Option<u64>,
    }
    let parsed = crate::json::from_slice::<Envelope>(request_json.as_bytes()).map(|e| (e.req, e.handle));
    let resp = match parsed {
        Ok((req, session)) => match handle(req, session) {
            Ok(result) => Response { ok: true, result: Some(result), error: None },
            Err(e) => Response { ok: false, result: None, error: Some(e) },
        },
        Err(e) => Response { ok: false, result: None, error: Some(format!("decode request: {e}")) },
    };
    serde_json::to_string(&resp).unwrap_or_else(|_| r#"{"ok":false,"error":"encode response"}"#.into())
}

type R = Result<Value, String>;

fn err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

fn key32(b64: &str) -> Result<Zeroizing<[u8; KEY_LEN]>, String> {
    let bytes = Zeroizing::new(B64.decode(b64).map_err(err)?);
    let arr: [u8; KEY_LEN] = bytes.as_slice().try_into().map_err(|_| "key must be 32 bytes".to_string())?;
    Ok(Zeroizing::new(arr))
}

fn keys(vault_key_b64: &str) -> Result<UnlockedKeys, String> {
    Ok(UnlockedKeys::from_parts([0u8; KEY_LEN], *key32(vault_key_b64)?))
}

fn entry_json(entry: DecryptedEntry) -> Value {
    match entry {
        DecryptedEntry::Item(item) => json!({ "kind": "item", "item": item }),
        DecryptedEntry::Tombstone(t) => json!({ "kind": "tombstone", "tombstone": t }),
    }
}

fn ids(items: &[&VaultItem]) -> Value {
    json!({ "ids": items.iter().map(|i| i.id.as_str()).collect::<Vec<_>>() })
}

fn sessions() -> Result<std::sync::MutexGuard<'static, BTreeMap<u64, VaultSession>>, String> {
    SESSIONS.lock().map_err(|_| "session lock poisoned".to_string())
}

fn with_session<T>(session: Option<u64>, f: impl FnOnce(&mut VaultSession) -> Result<T, String>) -> Result<T, String> {
    let mut all = sessions()?;
    f(session.and_then(|h| all.get_mut(&h)).ok_or_else(|| "vault is locked".to_string())?)
}

fn handle(req: Request, session: Option<u64>) -> R {
    match req {
        Request::SessionOpen { vault_key_b64 } => {
            let key = key32(&vault_key_b64)?;
            let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
            sessions()?.insert(handle, VaultSession::new(*key));
            Ok(json!({ "handle": handle }))
        }
        Request::SessionClose {} => {
            // Dropping the session zeroizes the key (UnlockedKeys is ZeroizeOnDrop).
            if let Some(h) = session {
                sessions()?.remove(&h);
            }
            Ok(json!({}))
        }
        Request::SessionLoad { entries, last_sync_seq } => with_session(session, |s| {
            let (changes, failed) = s.load(&entries, last_sync_seq);
            Ok(json!({ "changes": changes, "failed": failed }))
        }),
        Request::SessionApplyPull { pull } => with_session(session, |s| {
            let changes = s.apply_pull(&pull).map_err(err)?;
            Ok(json!({ "changes": changes, "latest_sync_seq": s.last_sync_seq() }))
        }),
        Request::SessionEncryptItem { item, updated_at, expected_revision } => with_session(session, |s| {
            // A planned push states the revision it was planned at; the server refuses it (409)
            // if the item has moved since.
            let expected = expected_revision.unwrap_or_else(|| s.revision(&item.id));
            let enc = s.keys().encrypt_item(&item, expected + 1, updated_at).map_err(err)?;
            Ok(json!({ "encrypted": enc, "expected_revision": expected }))
        }),
        Request::SessionEncryptTombstone { item_id, deleted_at, expected_revision } => with_session(session, |s| {
            let expected = expected_revision.unwrap_or_else(|| s.revision(&item_id));
            let enc = s.keys().encrypt_tombstone(&item_id, expected + 1, deleted_at).map_err(err)?;
            Ok(json!({ "encrypted": enc, "expected_revision": expected }))
        }),
        Request::SessionCommit { encrypted, item } => {
            with_session(session, |s| Ok(json!({ "changes": s.commit(&encrypted, item).map_err(err)? })))
        }
        Request::SessionStage { item_id, item } => with_session(session, |s| Ok(json!({ "changes": s.stage(&item_id, item) }))),
        Request::SessionUnstage { item_id } => with_session(session, |s| Ok(json!({ "changes": s.unstage(&item_id) }))),
        Request::SessionNoteUse { item_id, at } => with_session(session, |s| Ok(json!({ "noted": s.note_use(&item_id, &at) }))),
        Request::SessionNewItems { items } => with_session(session, |s| {
            let (items, skipped) = crate::import_export::skip_items_already_in_vault(items, s.items());
            Ok(json!({ "items": items, "skipped": skipped }))
        }),
        Request::SessionNoteUses { uses } => with_session(session, |s| {
            let noted = uses.iter().filter(|(id, at)| s.note_use(id, at)).count();
            Ok(json!({ "noted": noted }))
        }),
        Request::SessionSealPending { item_id, payload } => with_session(session, |s| {
            let (nonce_b64, ciphertext_b64) = s.seal_pending(&item_id, payload.as_bytes()).map_err(err)?;
            Ok(json!({ "nonce_b64": nonce_b64, "ciphertext_b64": ciphertext_b64 }))
        }),
        Request::SessionOpenPending { item_id, nonce_b64, ciphertext_b64 } => with_session(session, |s| {
            let pt = Zeroizing::new(s.open_pending(&item_id, &nonce_b64, &ciphertext_b64).map_err(err)?);
            Ok(json!({ "payload": String::from_utf8(pt.to_vec()).map_err(err)? }))
        }),
        Request::SessionEncryptAttachment { att_id, item_id, plaintext_b64 } => with_session(session, |s| {
            let pt = Zeroizing::new(B64.decode(plaintext_b64).map_err(err)?);
            let (nonce_b64, ciphertext_b64) = s.keys().encrypt_attachment(&att_id, &item_id, &pt).map_err(err)?;
            Ok(json!({ "nonce_b64": nonce_b64, "ciphertext_b64": ciphertext_b64 }))
        }),
        Request::SessionDecryptAttachment { att_id, item_id, nonce_b64, ciphertext_b64 } => with_session(session, |s| {
            let pt = s.keys().decrypt_attachment(&att_id, &item_id, &nonce_b64, &ciphertext_b64).map_err(err)?;
            Ok(json!({ "plaintext_b64": B64.encode(&*pt) }))
        }),
        Request::SessionMatch { url, never_fill } => with_session(session, |s| Ok(ids(&s.match_url(&url, &never_fill)))),
        Request::SessionSearch { query, include_trashed } => {
            with_session(session, |s| Ok(ids(&s.search(&query, include_trashed))))
        }
        Request::SessionPasskeys { rp_id, allow } => with_session(session, |s| {
            let found: Vec<Value> = s
                .passkeys_for_rp(&rp_id, &allow)
                .into_iter()
                .map(|(item, pk)| json!({ "item_id": item.id, "credential_id": pk.credential_id }))
                .collect();
            Ok(json!({ "matches": found }))
        }),
        Request::SessionPrepareSave { item, now } => {
            with_session(session, |s| Ok(json!({ "item": s.prepare_save(item, &now) })))
        }
        Request::SessionPlanFlush { item_id, item, base, base_revision, deleted_at, now } => with_session(session, |s| {
            let direct = s.flush_is_direct(&item_id, base_revision);
            Ok(json!({ "pushes": s.plan_flush(&item_id, item, base, base_revision, &deleted_at, &now), "direct": direct }))
        }),
        Request::RebaseQueued { landed, base_revision, base } => {
            let (base_revision, base) = crate::sync::SyncEngine::rebase_queued(landed, base_revision, base);
            Ok(json!({ "base_revision": base_revision, "base": base }))
        }
        Request::CopiesToDelete { landed, queued_is_delete } => {
            Ok(json!({ "copies": crate::sync::SyncEngine::copies_to_delete(&landed, queued_is_delete) }))
        }
        Request::SessionHealth {} => with_session(session, |s| {
            let logins: Vec<VaultItem> = s.items().cloned().collect();
            let report = crate::model::organize::analyze_vault_health(&logins);
            let total = logins.iter().filter(|i| !i.is_trashed() && i.item_type == crate::model::ItemType::Login).count();
            Ok(json!({
                "total_logins": total,
                "weak_ids": report.weak_password_ids,
                "reused_groups": report.reused_password_groups,
                "no_2fa_ids": report.no_2fa_ids,
            }))
        }),
        Request::SessionServerItem { item_id } => with_session(session, |s| Ok(json!({ "item": s.server_item(&item_id) }))),
        Request::NormalizeServerOrigin { url } => {
            Ok(json!({ "origin": crate::model::domain::normalize_server_origin(&url).map_err(err)? }))
        }
        Request::SessionRevision { item_id } => with_session(session, |s| {
            Ok(json!({ "revision": s.revision(&item_id), "tombstoned": s.is_tombstoned(&item_id) }))
        }),
        Request::DefaultKdf {} => Ok(json!({ "kdf": KdfParams::default_secure().map_err(err)? })),
        Request::ValidateKdf { kdf } => kdf.validate().map(|_| json!({})).map_err(err),
        Request::KdfNoDowngrade { pinned, incoming } => {
            KdfParams::assert_no_downgrade(&pinned, &incoming).map(|_| json!({})).map_err(err)
        }
        Request::KeyDerive { password, kdf } => {
            let mk = derive_master_key(&password, &kdf).map_err(err)?;
            let (auth, _) = split_master_key(&mk).map_err(err)?;
            let key = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
            MASTER_KEYS.lock().map_err(|_| "key lock poisoned".to_string())?.insert(key, mk);
            Ok(json!({ "key": key, "auth_key_b64": B64.encode(*auth) }))
        }
        Request::KeyUnwrap { key, wrapped } => {
            let (_, wrap) = split_master_key(&*master_key(key)?).map_err(err)?;
            Ok(json!({ "vault_key_b64": B64.encode(*unwrap_vault_key(&wrap, &wrapped)?) }))
        }
        Request::KeyNewVault { key } => {
            let (_, wrap) = split_master_key(&*master_key(key)?).map_err(err)?;
            new_vault_key(&wrap)
        }
        Request::KeyWrap { key, vault_key_b64 } => {
            let (_, wrap) = split_master_key(&*master_key(key)?).map_err(err)?;
            let vk = key32(&vault_key_b64)?;
            let (nonce_b64, ciphertext_b64) = encrypt_aes_gcm(&wrap, &*vk, VAULT_KEY_AAD).map_err(err)?;
            let wrapped = WrappedVaultKey { version: ENVELOPE_VERSION.into(), nonce_b64, ciphertext_b64 };
            if *unwrap_vault_key(&wrap, &wrapped)? != *vk {
                return Err("vault key wrap self-verification failed".into());
            }
            Ok(json!({ "wrapped": wrapped }))
        }
        Request::KeyClose { key } => {
            MASTER_KEYS.lock().map_err(|_| "key lock poisoned".to_string())?.remove(&key);
            Ok(json!({}))
        }
        Request::SplitMasterKey { master_key_b64 } => {
            let (auth, wrap) = split_master_key(&*key32(&master_key_b64)?).map_err(err)?;
            Ok(json!({ "auth_key_b64": B64.encode(*auth), "wrap_key_b64": B64.encode(*wrap) }))
        }
        Request::WrapVaultKey { wrap_key_b64, vault_key_b64 } => {
            let wrap = key32(&wrap_key_b64)?;
            let vk = key32(&vault_key_b64)?;
            let (nonce_b64, ciphertext_b64) = encrypt_aes_gcm(&wrap, &*vk, VAULT_KEY_AAD).map_err(err)?;
            Ok(json!({ "wrapped": WrappedVaultKey { version: ENVELOPE_VERSION.into(), nonce_b64, ciphertext_b64 } }))
        }
        Request::UnwrapVaultKey { wrap_key_b64, wrapped } => {
            let vk = unwrap_vault_key(&*key32(&wrap_key_b64)?, &wrapped)?;
            Ok(json!({ "vault_key_b64": B64.encode(*vk) }))
        }
        Request::UnlockFromMaster { master_key_b64, wrapped } => {
            let (auth, wrap) = split_master_key(&*key32(&master_key_b64)?).map_err(err)?;
            let vk = unwrap_vault_key(&wrap, &wrapped)?;
            Ok(json!({ "auth_key_b64": B64.encode(*auth), "vault_key_b64": B64.encode(*vk) }))
        }
        Request::PinWrap { payload_b64, pin } => {
            let payload = Zeroizing::new(B64.decode(payload_b64).map_err(err)?);
            Ok(json!({ "blob": wrap_bytes_for_local_pin(&payload, &pin).map_err(err)? }))
        }
        Request::PinUnwrap { pin, blob } => {
            let raw = unwrap_bytes_for_local_pin(&pin, &blob).map_err(err)?;
            Ok(json!({ "payload_b64": B64.encode(&*raw) }))
        }
        Request::Seal { key_b64, plaintext_b64, aad } => {
            let pt = Zeroizing::new(B64.decode(plaintext_b64).map_err(err)?);
            let (nonce_b64, ciphertext_b64) = encrypt_aes_gcm(&*key32(&key_b64)?, &pt, aad.as_bytes()).map_err(err)?;
            Ok(json!({ "nonce_b64": nonce_b64, "ciphertext_b64": ciphertext_b64 }))
        }
        Request::Open { key_b64, nonce_b64, ciphertext_b64, aad } => {
            let pt = Zeroizing::new(
                decrypt_aes_gcm(&*key32(&key_b64)?, &nonce_b64, &ciphertext_b64, aad.as_bytes()).map_err(err)?,
            );
            Ok(json!({ "plaintext_b64": B64.encode(&*pt) }))
        }
        Request::EncryptItem { vault_key_b64, item, revision, updated_at } => {
            let enc = keys(&vault_key_b64)?.encrypt_item(&item, revision, updated_at).map_err(err)?;
            Ok(json!({ "encrypted": enc }))
        }
        Request::EncryptTombstone { vault_key_b64, item_id, revision, deleted_at } => {
            let enc = keys(&vault_key_b64)?.encrypt_tombstone(&item_id, revision, deleted_at).map_err(err)?;
            Ok(json!({ "encrypted": enc }))
        }
        Request::DecryptEntry { vault_key_b64, encrypted } => {
            Ok(entry_json(keys(&vault_key_b64)?.decrypt_entry(&encrypted).map_err(err)?))
        }
        Request::DecryptEntries { vault_key_b64, encrypted } => {
            // All-or-nothing: one bad envelope fails the whole batch.
            let k = keys(&vault_key_b64)?;
            let mut out = Vec::with_capacity(encrypted.len());
            for enc in &encrypted {
                out.push(entry_json(k.decrypt_entry(enc).map_err(|e| format!("{}: {e}", enc.id))?));
            }
            Ok(json!({ "entries": out }))
        }
        Request::EncryptAttachment { vault_key_b64, att_id, item_id, plaintext_b64 } => {
            let pt = Zeroizing::new(B64.decode(plaintext_b64).map_err(err)?);
            let (nonce_b64, ciphertext_b64) =
                keys(&vault_key_b64)?.encrypt_attachment(&att_id, &item_id, &pt).map_err(err)?;
            Ok(json!({ "nonce_b64": nonce_b64, "ciphertext_b64": ciphertext_b64 }))
        }
        Request::DecryptAttachment { vault_key_b64, att_id, item_id, nonce_b64, ciphertext_b64 } => {
            let pt = keys(&vault_key_b64)?
                .decrypt_attachment(&att_id, &item_id, &nonce_b64, &ciphertext_b64)
                .map_err(err)?;
            Ok(json!({ "plaintext_b64": B64.encode(&*pt) }))
        }
        Request::HibpPrefix { password } => {
            let (prefix, suffix) = crate::health::hibp_sha1_prefix_and_suffix(&password);
            Ok(json!({ "prefix": prefix, "suffix": suffix }))
        }
        Request::HibpCount { body, suffix } => {
            Ok(json!({ "count": crate::health::parse_hibp_range_response(&body, &suffix) }))
        }
        Request::ValidateUuid { id } => validate_uuid(&id).map(|_| json!({})).map_err(err),
        Request::TotpGenerate { config, unix_seconds, rollover_threshold } => {
            let res = generate_totp_at(&config, unix_seconds).map_err(err)?;
            let (eff, rolled_over) = res.effective_code(rollover_threshold);
            Ok(json!({
                "code": res.code,
                "next_code": res.next_code,
                "remaining_seconds": res.remaining_seconds,
                "period": res.period,
                "effective_code": eff,
                "rolled_over": rolled_over,
            }))
        }
        Request::TotpParseUri { uri } => Ok(json!({ "config": parse_otpauth_uri(&uri).map_err(err)? })),
        Request::TotpDecodeBase32 { secret } => {
            Ok(json!({ "bytes_b64": B64.encode(decode_base32_lenient(&secret).map_err(err)?) }))
        }
        Request::DomainNormalize { input } => Ok(json!({
            "host": normalize_host(&input),
            "host_with_port": normalize_host_with_port(&input),
            "site_group_key": site_group_key(&input),
        })),
        Request::DomainMatchRule { rule, target_url } => {
            Ok(json!({ "tier": match_uri_rule(&rule, &target_url).unwrap_or(0) }))
        }
        Request::DomainNeverFill { target_url, never_fill_domains } => {
            Ok(json!({ "blocked": is_never_fill_url(&target_url, &never_fill_domains) }))
        }
        Request::DomainMatchItems { items, target_url, never_fill_domains } => {
            Ok(ids(&match_items_for_url_with_rules(&items, &target_url, &never_fill_domains)))
        }
        Request::RpIdValid { rp_id, origin_host } => {
            Ok(json!({ "valid": is_valid_rp_id_for_origin(&rp_id, &origin_host) }))
        }
        Request::SearchItems { items, query, include_trashed } => {
            Ok(ids(&search_items_with_trashed(&items, &query, include_trashed)))
        }
        Request::GeneratePassword { opts } => {
            let g = generate_password(&opts).map_err(err)?;
            Ok(json!({ "value": g.value, "entropy_bits": g.entropy_bits }))
        }
        Request::GeneratePassphrase { opts } => {
            let g = generate_passphrase(&opts).map_err(err)?;
            Ok(json!({ "value": g.value, "entropy_bits": g.entropy_bits }))
        }
        Request::ImportBitwarden { json, now } => {
            let r = import_bitwarden_json(&json, &now).map_err(err)?;
            Ok(json!({ "items": r.items, "warnings": r.warnings }))
        }
        Request::ImportOnepassword { json, now } => {
            let r = onepassword::import_onepassword_json(&json, &now).map_err(err)?;
            Ok(json!({ "items": r.items, "warnings": r.warnings }))
        }
        Request::ImportCsv { csv, now } => {
            let r = csv::import_generic_csv(&csv, &now).map_err(err)?;
            Ok(json!({ "items": r.items, "warnings": r.warnings }))
        }
        Request::MergeEnte { mut items, text, now } => {
            let s = merge_ente_export(&mut items, &text, &now);
            Ok(json!({
                "items": items,
                "merged": s.merged_into_existing,
                "created": s.created_new + s.ambiguous_created_new,
                "warnings": s.warnings,
            }))
        }
    }
}

/// A fresh random vault key wrapped under `wrap`, verified to unwrap before it is returned so a
/// faulty wrap can never overwrite the server copy.
fn new_vault_key(wrap: &[u8; KEY_LEN]) -> R {
    let vk = Zeroizing::new(crate::crypto::aead::random_bytes::<KEY_LEN>().map_err(err)?);
    let (nonce_b64, ciphertext_b64) = encrypt_aes_gcm(wrap, &*vk, VAULT_KEY_AAD).map_err(err)?;
    let wrapped = WrappedVaultKey { version: ENVELOPE_VERSION.into(), nonce_b64, ciphertext_b64 };
    if *unwrap_vault_key(wrap, &wrapped)? != *vk {
        return Err("vault key wrap self-verification failed".into());
    }
    Ok(json!({ "vault_key_b64": B64.encode(*vk), "wrapped": wrapped }))
}

fn unwrap_vault_key(wrap: &[u8; KEY_LEN], wrapped: &WrappedVaultKey) -> Result<Zeroizing<[u8; KEY_LEN]>, String> {
    if wrapped.version != ENVELOPE_VERSION {
        return Err(format!("unsupported version: {}", wrapped.version));
    }
    let raw = Zeroizing::new(
        decrypt_aes_gcm(wrap, &wrapped.nonce_b64, &wrapped.ciphertext_b64, VAULT_KEY_AAD).map_err(err)?,
    );
    let arr: [u8; KEY_LEN] =
        raw.as_slice().try_into().map_err(|_| format!("invalid unwrapped key length: {}", raw.len()))?;
    Ok(Zeroizing::new(arr))
}
