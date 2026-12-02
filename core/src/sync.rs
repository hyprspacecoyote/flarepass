use std::collections::{HashMap, HashSet};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::crypto::{DecryptedEntry, EncryptedItem, UnlockedKeys, WrappedVaultKey, kdf::KdfParams};
use crate::error::{Result, VaultError};
use crate::model::{PasswordHistoryEntry, VaultItem};

// ---------------------------------------------------------------------------
// Wire DTOs (canonical contract shared with Flarepass/worker)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultMetaPublic {
    pub initialized: bool,
    pub version: String,
    pub kdf: Option<KdfParams>,
    pub totp_required: bool,
    /// True when the Worker has the optional SETUP_TOKEN secret, so /api/init needs it.
    #[serde(default)]
    pub setup_token_required: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultMetadata {
    pub version: String,
    pub kdf: KdfParams,
    pub wrapped_vault_key: WrappedVaultKey,
    pub latest_sync_seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitVaultRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub setup_token: Option<String>,
    pub version: String,
    pub kdf: KdfParams,
    pub wrapped_vault_key: WrappedVaultKey,
    pub auth_key_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_secret_b32: Option<String>,
    /// Required when `totp_secret_b32` is provided to prove the authenticator app is configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_code: Option<String>,
    /// Name shown in Settings → Devices for the session this creates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthSessionResponse {
    pub token: String,
    pub expires_at: u64,
    pub metadata: VaultMetadata,
    /// Present when the client passes `since` in `LoginRequest` (1-roundtrip login + delta sync).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync: Option<SyncPullResponse>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginRequest {
    pub auth_key_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_label: Option<String>,
    /// Optional local `last_sync_seq` to piggyback delta sync onto the login response.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotateMasterRequest {
    pub current_auth_key_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_code: Option<String>,
    pub new_kdf: KdfParams,
    pub new_wrapped_vault_key: WrappedVaultKey,
    pub new_auth_key_b64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncPullResponse {
    pub latest_sync_seq: u64,
    pub items: Vec<EncryptedItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PutItemRequest {
    pub expected_revision: u64,
    pub item_revision: u64,
    pub version: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub deleted: bool,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PutItemResponse {
    pub id: String,
    pub item_revision: u64,
    pub sync_seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevisionConflictResponse {
    pub code: String,
    pub error: String,
    pub current_revision: u64,
    pub server_item: Option<EncryptedItem>,
}

// ---------------------------------------------------------------------------
// Transport-Agnostic Client Sync Engine
// ---------------------------------------------------------------------------

/// Local per-item sync state tracked by every client (extension, desktop, iOS, MCP).
#[derive(Debug, Clone, Default)]
pub struct LocalVaultState {
    pub last_sync_seq: u64,
    /// Latest known revision per item ID (including tombstones) to detect server rollbacks.
    pub revisions: HashMap<String, u64>,
    /// Permanently deleted item IDs (terminal — can never be resurrected by a later pull).
    pub tombstoned: HashSet<String>,
    /// Live decrypted items indexed by item ID.
    pub items: HashMap<String, VaultItem>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PullOutcome {
    pub upserted_ids: Vec<String>,
    pub deleted_ids: Vec<String>,
    pub new_sync_seq: u64,
}

/// A local offline mutation waiting to be reconciled against a HTTP 409 conflict response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingOp {
    /// Local create or edit with optional common ancestor (`base`) snapshot.
    Upsert {
        base: Option<Box<VaultItem>>,
        local: Box<VaultItem>,
    },
    /// Local permanent deletion (tombstone) initiated at `expected_revision`.
    Delete { item_id: String, deleted_at: String },
}

/// Deterministic resolution produced by `SyncEngine::resolve_conflict` on HTTP 409.
///
/// Conflict contract (enforced identically across clients):
/// 1. **Terminal Tombstones**: Once an item UUID is tombstoned (`deleted = true`), it is NEVER
///    resurrected on that UUID.
/// 2. **Disjoint Field Edits**: Three-way merge (`base` vs `local` vs `server`) preserves both
///    devices' non-overlapping field edits with zero dropped fields.
/// 3. **Same-Field Concurrent Scalar Edits**: Deterministic LWW ordered by
///    `(updated_at, canonical_content_hash)`. When both devices changed `password` to different
///    values, the losing password is automatically preserved in `password_history`.
/// 4. **Collection Fields (`domains`, `tags`, `app_ids`, `attachments`, `password_history`)**:
///    Deterministically union-merged (deduplicated) so neither device's additions are dropped.
/// 5. **Edit-vs-Tombstone Races**: The original UUID stays tombstoned; any concurrent unseen live
///    edit is materialized as a conflict copy under a deterministic fresh UUID so 0 edits are
///    silently dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConflictResolution {
    /// Both sides deleted the item; accept the server tombstone and stop retrying.
    AcceptTombstone { item_id: String, server_revision: u64 },
    /// Server tombstoned the item while local edited it offline.
    /// Accept the terminal tombstone on `tombstone_id` AND push `conflict_copy` as a new item.
    AcceptTombstoneAndFork {
        tombstone_id: String,
        server_revision: u64,
        conflict_copy: Box<VaultItem>,
    },
    /// Both sides edited the live item; rebase and retry PUT at `server_revision + 1`.
    MergeAndRetry {
        merged_item: Box<VaultItem>,
        server_revision: u64,
    },
    /// Local deleted offline while server received a newer live edit.
    /// Preserve the unseen server edit as `conflict_copy` and rebase the tombstone at `server_revision + 1`.
    RebaseDeleteWithConflictCopy {
        tombstone_id: String,
        server_revision: u64,
        deleted_at: String,
        conflict_copy: Box<VaultItem>,
    },
}

/// Merges two versions of a collection whose entries have an identity (`keys` gives each entry's
/// key, in order). Without `base`: a union, `first`'s entry winning on a shared key. With `base`:
/// an entry either side removed stays removed, and for an entry both sides kept, the side that
/// changed it from `base` wins (`first` when both did).
fn merge_keyed<T: Clone + PartialEq, K: Eq + std::hash::Hash + Clone>(
    base: Option<&[T]>,
    first: &[T],
    second: &[T],
    keys: impl Fn(&[T]) -> Vec<K>,
) -> Vec<T> {
    let index = |list: &[T]| -> std::collections::HashMap<K, T> { keys(list).into_iter().zip(list.iter().cloned()).collect() };
    let (f, sec) = (index(first), index(second));
    let b = base.map(index);
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for k in keys(first).into_iter().chain(keys(second)) {
        if !seen.insert(k.clone()) {
            continue;
        }
        let (in_f, in_s) = (f.get(&k), sec.get(&k));
        let in_b = b.as_ref().and_then(|b| b.get(&k));
        let chosen = match (in_f, in_s) {
            (Some(x), Some(y)) if x == y => Some(x),
            (Some(x), Some(y)) => match in_b {
                Some(orig) if x == orig => Some(y),
                _ => Some(x),
            },
            // Present on one side only: removed by the other if `base` had it.
            (Some(x), None) | (None, Some(x)) => if in_b.is_some() { None } else { Some(x) },
            (None, None) => None,
        };
        if let Some(v) = chosen {
            out.push(v.clone());
        }
    }
    out
}

/// `a <= b` for two RFC 3339 timestamps, compared as instants: clients write `...Z` and
/// `...+00:00`, with and without fractions. Falls back to comparing the text when one does not parse.
pub(crate) fn not_after(a: &str, b: &str) -> bool {
    match (rfc3339_instant(a), rfc3339_instant(b)) {
        (Some(x), Some(y)) => x <= y,
        _ => a <= b,
    }
}

/// Seconds since the Unix epoch and nanoseconds, for `YYYY-MM-DDTHH:MM:SS[.frac](Z|±HH:MM)`.
pub(crate) fn rfc3339_instant(s: &str) -> Option<(i64, u32)> {
    let b = s.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't' | b' ') || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<i64> {
        let t = s.get(r)?;
        if t.bytes().all(|c| c.is_ascii_digit()) { t.parse().ok() } else { None }
    };
    let (y, mo, d, h, mi, sec) = (num(0..4)?, num(5..7)?, num(8..10)?, num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || sec > 60 {
        return None;
    }
    let mut i = 19;
    let mut nanos = 0u32;
    if b.get(i) == Some(&b'.') {
        i += 1;
        let start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        let frac = &s[start..i];
        if frac.is_empty() {
            return None;
        }
        let digits: String = frac.chars().chain(std::iter::repeat('0')).take(9).collect();
        nanos = digits.parse().ok()?;
    }
    let offset = match s.get(i..)? {
        "Z" | "z" => 0,
        tz if tz.len() == 6 && (tz.starts_with('+') || tz.starts_with('-')) && tz.as_bytes()[3] == b':' => {
            let (oh, om) = (num(i + 1..i + 3)?, num(i + 4..i + 6)?);
            let v = oh * 3600 + om * 60;
            if tz.starts_with('-') { -v } else { v }
        }
        _ => return None,
    };
    // Days from the civil date (Howard Hinnant's algorithm).
    let (y2, m2) = if mo <= 2 { (y - 1, mo + 9) } else { (y, mo - 3) };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * m2 + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some((days * 86_400 + h * 3600 + mi * 60 + sec - offset, nanos))
}

/// `secs`/`nanos` since the Unix epoch as `YYYY-MM-DDTHH:MM:SS.mmmZ` (the extension's `toISOString`).
pub(crate) fn format_instant_millis(secs: i64, nanos: u32) -> String {
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Civil date from days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60,
        nanos / 1_000_000
    )
}

/// Keys for entries identified by `id`, made unique by occurrence (two custom fields may share
/// a label; both are kept).
fn occurrence_keys<T, K: Eq + std::hash::Hash + Clone>(list: &[T], id: impl Fn(&T) -> K) -> Vec<(K, usize)> {
    let mut count: std::collections::HashMap<K, usize> = std::collections::HashMap::new();
    list.iter()
        .map(|x| {
            let k = id(x);
            let n = count.entry(k.clone()).or_default();
            *n += 1;
            (k, *n)
        })
        .collect()
}

/// A write that flushing a queued edit requires (see `SyncEngine::plan_flush`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Push {
    /// Save this item (the edit itself, a merge, or a conflict copy under a new id).
    Upsert { item: VaultItem },
    /// Delete this id.
    Delete { item_id: String, deleted_at: String },
}

/// What reached the server for an item while a newer edit of the same item stayed queued.
/// Clients may store it sealed (see the landing records in the extension and desktop queues).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Landed {
    /// The earlier edit went out exactly as queued (the server had not moved), at `revision`.
    AsQueued { revision: u64, item: Option<VaultItem> },
    /// The earlier edit went through the conflict policy (merged, copied or dropped).
    /// `predecessor` is the item it carried (`None` for a delete); `copies` are the conflict
    /// copies it was saved as, at the revision each landed.
    Resolved {
        predecessor: Option<VaultItem>,
        #[serde(default)]
        copies: Vec<LandedCopy>,
    },
}

/// A conflict copy that landed for a queued edit (see `Landed::Resolved`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LandedCopy {
    pub id: String,
    pub revision: u64,
}

pub struct SyncEngine;

impl SyncEngine {
    /// Whether `plan_flush` pushes an edit queued at `base_revision` as it is: the server has not
    /// moved since.
    pub fn unchanged_since(state: &LocalVaultState, item_id: &str, base_revision: Option<u64>) -> bool {
        base_revision == Some(state.revisions.get(item_id).copied().unwrap_or(0)) && !state.tombstoned.contains(item_id)
    }

    /// The base (`base_revision`, `base`) a queued edit continues from once the edit queued before
    /// it for the same item has landed. The newer edit was made on top of the earlier one.
    ///
    /// - The earlier edit landed as queued: the server holds this device's own write, so the newer
    ///   edit continues from it and can go out directly.
    /// - Otherwise the server holds something the newer edit never saw (another device's change,
    ///   merged in). The newer edit keeps its old `base_revision`, so the server still counts as
    ///   moved, and takes the earlier edit as its merge base: the next flush merges only this
    ///   device's newer changes into what is there.
    pub fn rebase_queued(landed: Landed, base_revision: Option<u64>, base: Option<VaultItem>) -> (Option<u64>, Option<VaultItem>) {
        match landed {
            Landed::AsQueued { revision, item } => (Some(revision), item),
            Landed::Resolved { predecessor: Some(item), .. } => (base_revision, Some(item)),
            Landed::Resolved { predecessor: None, .. } => (base_revision, base),
        }
    }

    /// The conflict copies to delete along with the item. When an edit was saved as a conflict
    /// copy (another device had deleted the item) and the edit queued after it deletes the item,
    /// the user deleted what they saw, which is now the copy: the delete applies to it too, at
    /// the revision the copy landed at (an edit of the copy elsewhere meanwhile goes through the
    /// conflict policy as usual).
    pub fn copies_to_delete(landed: &Landed, queued_is_delete: bool) -> &[LandedCopy] {
        match landed {
            Landed::Resolved { predecessor: Some(_), copies } if queued_is_delete => copies,
            _ => &[],
        }
    }

    /// What to push for a queued edit made when the server was at `base_revision` (None for an
    /// edit queued without one: always treated as a conflict). If the server has not moved, the
    /// edit itself; otherwise `resolve_conflict` against the current server state.
    pub fn plan_flush(state: &LocalVaultState, item_id: &str, pending: PendingOp, base_revision: Option<u64>, now_iso: &str) -> Vec<Push> {
        let server_rev = state.revisions.get(item_id).copied().unwrap_or(0);
        let server_tomb = state.tombstoned.contains(item_id);
        if Self::unchanged_since(state, item_id, base_revision) {
            return match pending {
                PendingOp::Upsert { local, .. } => vec![Push::Upsert { item: *local }],
                PendingOp::Delete { item_id, deleted_at } => vec![Push::Delete { item_id, deleted_at }],
            };
        }
        if let (None, PendingOp::Delete { item_id, deleted_at }) = (base_revision, &pending) {
            // Queued before revisions were recorded: delete as-is unless the item changed after the delete.
            if state.items.get(item_id.as_str()).is_some_and(|it| not_after(&it.updated_at, deleted_at)) && !server_tomb {
                return vec![Push::Delete { item_id: item_id.clone(), deleted_at: deleted_at.clone() }];
            }
        }
        let server_entry = match state.items.get(item_id).filter(|_| !server_tomb) {
            Some(item) => DecryptedEntry::Item(Box::new(item.clone())),
            None if server_rev == 0 && !server_tomb => {
                // Never on the server (a new item queued offline): nothing to conflict with.
                return match pending {
                    PendingOp::Upsert { local, .. } => vec![Push::Upsert { item: *local }],
                    PendingOp::Delete { .. } => Vec::new(),
                };
            }
            None => DecryptedEntry::Tombstone(crate::crypto::Tombstone { id: item_id.to_string(), deleted_at: now_iso.to_string() }),
        };
        match Self::resolve_conflict(pending, server_rev, &server_entry) {
            ConflictResolution::AcceptTombstone { .. } => Vec::new(),
            ConflictResolution::AcceptTombstoneAndFork { conflict_copy, .. } => vec![Push::Upsert { item: *conflict_copy }],
            ConflictResolution::MergeAndRetry { merged_item, .. } => vec![Push::Upsert { item: *merged_item }],
            ConflictResolution::RebaseDeleteWithConflictCopy { tombstone_id, deleted_at, conflict_copy, .. } => {
                vec![Push::Upsert { item: *conflict_copy }, Push::Delete { item_id: tombstone_id, deleted_at }]
            }
        }
    }

    /// Builds an encrypted `PutItemRequest` for creating or updating `item` at `expected_revision + 1`.
    pub fn prepare_put(
        keys: &UnlockedKeys,
        item: &VaultItem,
        expected_revision: u64,
        now_iso: &str,
    ) -> Result<PutItemRequest> {
        let next_rev = expected_revision + 1;
        let enc = keys.encrypt_item(item, next_rev, now_iso)?;
        Ok(PutItemRequest {
            expected_revision,
            item_revision: next_rev,
            version: enc.version,
            nonce_b64: enc.nonce_b64,
            ciphertext_b64: enc.ciphertext_b64,
            deleted: false,
            updated_at: enc.updated_at,
        })
    }

    /// Builds an authenticated encrypted tombstone `PutItemRequest` at `expected_revision + 1`.
    pub fn prepare_delete(
        keys: &UnlockedKeys,
        item_id: &str,
        expected_revision: u64,
        now_iso: &str,
    ) -> Result<PutItemRequest> {
        let next_rev = expected_revision + 1;
        let enc = keys.encrypt_tombstone(item_id, next_rev, now_iso)?;
        Ok(PutItemRequest {
            expected_revision,
            item_revision: next_rev,
            version: enc.version,
            nonce_b64: enc.nonce_b64,
            ciphertext_b64: enc.ciphertext_b64,
            deleted: true,
            updated_at: enc.updated_at,
        })
    }

    /// Applies a `SyncPullResponse` to `state`, rejecting cursor rollbacks, per-item revision
    /// rollbacks, and tombstone resurrections (all-or-nothing atomicity).
    pub fn apply_pull(
        keys: &UnlockedKeys,
        state: &mut LocalVaultState,
        pull: &SyncPullResponse,
    ) -> Result<PullOutcome> {
        if pull.latest_sync_seq < state.last_sync_seq {
            return Err(VaultError::SyncIntegrity(format!(
                "server sync_seq regressed from {} to {}",
                state.last_sync_seq, pull.latest_sync_seq
            )));
        }

        // Validate and decrypt everything before mutating local state (all-or-nothing).
        // Track per-item revisions seen within this batch too so a hostile server cannot send
        // `[rev 2 (tombstone), rev 1 (live)]` in one pull to resurrect a deleted item.
        let mut staged: Vec<(String, u64, DecryptedEntry)> = Vec::with_capacity(pull.items.len());
        let mut seen_rev: HashMap<&str, (u64, bool)> = HashMap::with_capacity(pull.items.len());

        for enc in &pull.items {
            if enc.revision == 0 {
                return Err(VaultError::SyncIntegrity(format!(
                    "server sent invalid revision 0 for item {}",
                    enc.id
                )));
            }
            if let Some(&(prev_batch_rev, _)) = seen_rev.get(enc.id.as_str()) {
                if enc.revision <= prev_batch_rev {
                    return Err(VaultError::SyncIntegrity(format!(
                        "server sent non-monotonic duplicate item {} in batch: prev {}, incoming {}",
                        enc.id, prev_batch_rev, enc.revision
                    )));
                }
            }

            let prior_local_rev = state.revisions.get(&enc.id).copied();
            let prior_local_tomb = state.tombstoned.contains(&enc.id)
                || (prior_local_rev.is_some() && !state.items.contains_key(&enc.id));

            let (effective_rev, effective_tomb) = match seen_rev.get(enc.id.as_str()).copied() {
                Some((r, t)) => (Some(r), t || prior_local_tomb),
                None => (prior_local_rev, prior_local_tomb),
            };

            if let Some(local_rev) = effective_rev {
                if enc.revision < local_rev {
                    return Err(VaultError::SyncIntegrity(format!(
                        "server revision rollback on item {}: local {}, incoming {}",
                        enc.id, local_rev, enc.revision
                    )));
                }
            }
            if effective_tomb && !enc.deleted {
                return Err(VaultError::SyncIntegrity(format!(
                    "server attempted to resurrect tombstone on item {}",
                    enc.id
                )));
            }

            let entry = keys.decrypt_entry(enc)?;
            seen_rev.insert(enc.id.as_str(), (enc.revision, enc.deleted || effective_tomb));
            staged.push((enc.id.clone(), enc.revision, entry));
        }

        let mut outcome = PullOutcome {
            upserted_ids: Vec::new(),
            deleted_ids: Vec::new(),
            new_sync_seq: pull.latest_sync_seq,
        };

        for (id, rev, entry) in staged {
            state.revisions.insert(id.clone(), rev);
            match entry {
                DecryptedEntry::Item(item) => {
                    state.items.insert(id.clone(), *item);
                    outcome.upserted_ids.push(id);
                }
                DecryptedEntry::Tombstone(_) => {
                    state.items.remove(&id);
                    state.tombstoned.insert(id.clone());
                    outcome.deleted_ids.push(id);
                }
            }
        }
        state.last_sync_seq = pull.latest_sync_seq;

        Ok(outcome)
    }

    /// Deterministically derives a canonical v4-formatted UUID for a conflict copy so retries
    /// never create duplicate conflict copies for the same `(source_id, updated_at, title)`.
    pub fn deterministic_conflict_copy_id(source_id: &str, item: &VaultItem) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"vw-v1:conflict-copy:");
        hasher.update(source_id.as_bytes());
        hasher.update(b":");
        hasher.update(item.updated_at.as_bytes());
        hasher.update(b":");
        hasher.update(serde_json::to_vec(item).unwrap_or_default());
        let hash = hasher.finalize();
        let mut b = [0u8; 16];
        b.copy_from_slice(&hash[..16]);
        b[6] = (b[6] & 0x0f) | 0x40;
        b[8] = (b[8] & 0x3f) | 0x80;
        format!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
        )
    }

    /// Deterministically merges two concurrently edited live versions of the same `VaultItem`.
    pub fn merge_conflicting_items(
        base: Option<&VaultItem>,
        local: &VaultItem,
        server: &VaultItem,
    ) -> VaultItem {
        let local_hash = Sha256::digest(serde_json::to_vec(local).unwrap_or_default());
        let server_hash = Sha256::digest(serde_json::to_vec(server).unwrap_or_default());
        let local_wins_lww = (local.updated_at.as_str(), local_hash.as_slice())
            >= (server.updated_at.as_str(), server_hash.as_slice());

        fn pick_field<T: PartialEq + Clone>(
            base: Option<&T>,
            local: &T,
            server: &T,
            local_wins: bool,
        ) -> T {
            if local == server {
                return local.clone();
            }
            if let Some(b) = base {
                if local == b {
                    return server.clone();
                }
                if server == b {
                    return local.clone();
                }
            }
            if local_wins { local.clone() } else { server.clone() }
        }

        fn merge_string_set(a: &[String], b: &[String]) -> Vec<String> {
            let mut out = Vec::new();
            let mut seen = HashSet::new();
            for s in a.iter().chain(b.iter()) {
                if seen.insert(s.as_str()) {
                    out.push(s.clone());
                }
            }
            out
        }

        let mut merged = if local_wins_lww {
            local.clone()
        } else {
            server.clone()
        };

        merged.id = server.id.clone();
        merged.item_type = pick_field(
            base.map(|b| &b.item_type),
            &local.item_type,
            &server.item_type,
            local_wins_lww,
        );
        merged.title = pick_field(
            base.map(|b| &b.title),
            &local.title,
            &server.title,
            local_wins_lww,
        );
        merged.username = pick_field(
            base.map(|b| &b.username),
            &local.username,
            &server.username,
            local_wins_lww,
        );
        merged.password = pick_field(
            base.map(|b| &b.password),
            &local.password,
            &server.password,
            local_wins_lww,
        );
        merged.totp = pick_field(
            base.map(|b| &b.totp),
            &local.totp,
            &server.totp,
            local_wins_lww,
        );
        merged.card = pick_field(
            base.map(|b| &b.card),
            &local.card,
            &server.card,
            local_wins_lww,
        );
        merged.identity = pick_field(
            base.map(|b| &b.identity),
            &local.identity,
            &server.identity,
            local_wins_lww,
        );
        merged.ssh_key = pick_field(
            base.map(|b| &b.ssh_key),
            &local.ssh_key,
            &server.ssh_key,
            local_wins_lww,
        );
        merged.favorite = pick_field(
            base.map(|b| &b.favorite),
            &local.favorite,
            &server.favorite,
            local_wins_lww,
        );
        merged.preferred_for_domain = pick_field(
            base.map(|b| &b.preferred_for_domain),
            &local.preferred_for_domain,
            &server.preferred_for_domain,
            local_wins_lww,
        );
        // Never let a concurrent edit relax a stricter `agent_policy` (Deny > Prompt > Allow).
        merged.agent_policy = match (local.agent_policy, server.agent_policy) {
            (crate::model::AgentPolicy::Deny, _) | (_, crate::model::AgentPolicy::Deny) => {
                crate::model::AgentPolicy::Deny
            }
            (crate::model::AgentPolicy::Prompt, _) | (_, crate::model::AgentPolicy::Prompt) => {
                crate::model::AgentPolicy::Prompt
            }
            _ => crate::model::AgentPolicy::Allow,
        };
        merged.notes = pick_field(
            base.map(|b| &b.notes),
            &local.notes,
            &server.notes,
            local_wins_lww,
        );
        merged.trashed_at = pick_field(
            base.map(|b| &b.trashed_at),
            &local.trashed_at,
            &server.trashed_at,
            local_wins_lww,
        );
        merged.last_used_at = match (&local.last_used_at, &server.last_used_at) {
            (Some(a), Some(b)) => Some(if not_after(a, b) { b.clone() } else { a.clone() }),
            (Some(a), None) => Some(a.clone()),
            (None, Some(b)) => Some(b.clone()),
            (None, None) => None,
        };
        merged.created_at = local
            .created_at
            .as_str()
            .min(server.created_at.as_str())
            .to_string();
        merged.updated_at = local
            .updated_at
            .as_str()
            .max(server.updated_at.as_str())
            .to_string();

        // Three-way set merge when `base` is known (respecting intentional removals on either device),
        // falling back to union merge when `base` is absent.
        let (first, second) = if local_wins_lww {
            (local, server)
        } else {
            (server, local)
        };
        let merge_str_3way = |b: Option<&[String]>, first: &[String], second: &[String]| -> Vec<String> {
            let mut out = merge_string_set(first, second);
            if let Some(base_vals) = b {
                let fset: HashSet<&str> = first.iter().map(String::as_str).collect();
                let sset: HashSet<&str> = second.iter().map(String::as_str).collect();
                let removed: HashSet<&str> = base_vals
                    .iter()
                    .map(String::as_str)
                    .filter(|v| !fset.contains(v) || !sset.contains(v))
                    .collect();
                out.retain(|v| !removed.contains(v.as_str()));
            }
            out
        };
        merged.domains = merge_str_3way(base.map(|b| b.domains.as_slice()), &first.domains, &second.domains);
        merged.app_ids = merge_str_3way(base.map(|b| b.app_ids.as_slice()), &first.app_ids, &second.app_ids);
        merged.tags = merge_str_3way(base.map(|b| b.tags.as_slice()), &first.tags, &second.tags);

        // Merge password history AND preserve any losing concurrent password so no secret is ever lost.
        let mut hist: Vec<PasswordHistoryEntry> = Vec::new();
        let mut seen_pw = HashSet::new();
        if let (Some(lp), Some(sp)) = (
            local.password.as_deref().filter(|p| !p.is_empty()),
            server.password.as_deref().filter(|p| !p.is_empty()),
        ) {
            if lp != sp {
                let (loser_pw, loser_ts) = if merged.password.as_deref() == Some(lp) {
                    (sp, server.updated_at.as_str())
                } else {
                    (lp, local.updated_at.as_str())
                };
                seen_pw.insert(loser_pw.to_string());
                hist.push(PasswordHistoryEntry {
                    password: loser_pw.to_string(),
                    changed_at: loser_ts.to_string(),
                });
            }
        }
        for entry in first
            .password_history
            .iter()
            .chain(second.password_history.iter())
        {
            if merged.password.as_deref() != Some(entry.password.as_str())
                && seen_pw.insert(entry.password.clone())
            {
                hist.push(entry.clone());
            }
        }
        hist.truncate(20);
        merged.password_history = hist;

        // Collections keyed by identity: union of both sides, minus whatever either side removed
        // from `base` (so a URI rule, passkey, attachment or custom field deleted on one device
        // stays deleted). Without `base`, a plain union.
        merged.attachments = merge_keyed(base.map(|b| b.attachments.as_slice()), &first.attachments, &second.attachments, |l| occurrence_keys(l, |a| a.id.clone()));
        merged.passkeys = merge_keyed(base.map(|b| b.passkeys.as_slice()), &first.passkeys, &second.passkeys, |l| occurrence_keys(l, |p| p.credential_id.clone()));
        merged.uris = merge_keyed(base.map(|b| b.uris.as_slice()), &first.uris, &second.uris, |l| occurrence_keys(l, |r| (r.uri.clone(), r.match_mode as u8)));
        merged.custom_fields = merge_keyed(base.map(|b| b.custom_fields.as_slice()), &first.custom_fields, &second.custom_fields, |l| occurrence_keys(l, |f| f.label.clone()));

        merged
    }

    /// Resolves a HTTP 409 conflict between a pending offline operation and the server's decrypted entry.
    pub fn resolve_conflict(
        pending: PendingOp,
        server_revision: u64,
        server_entry: &DecryptedEntry,
    ) -> ConflictResolution {
        match (pending, server_entry) {
            (PendingOp::Delete { item_id, .. }, DecryptedEntry::Tombstone(_)) => {
                ConflictResolution::AcceptTombstone {
                    item_id,
                    server_revision,
                }
            }
            (PendingOp::Upsert { local, .. }, DecryptedEntry::Tombstone(tomb)) => {
                let mut copy = *local;
                copy.id = Self::deterministic_conflict_copy_id(&tomb.id, &copy);
                if !copy.title.ends_with(" (Conflict Copy)") {
                    copy.title = format!("{} (Conflict Copy)", copy.title);
                }
                ConflictResolution::AcceptTombstoneAndFork {
                    tombstone_id: tomb.id.clone(),
                    server_revision,
                    conflict_copy: Box::new(copy),
                }
            }
            (PendingOp::Upsert { base, local }, DecryptedEntry::Item(server)) => {
                let merged = Self::merge_conflicting_items(base.as_deref(), &local, server);
                ConflictResolution::MergeAndRetry {
                    merged_item: Box::new(merged),
                    server_revision,
                }
            }
            (
                PendingOp::Delete {
                    item_id,
                    deleted_at,
                },
                DecryptedEntry::Item(server),
            ) => {
                let mut copy = (**server).clone();
                copy.id = Self::deterministic_conflict_copy_id(&item_id, &copy);
                if !copy.title.ends_with(" (Conflict Copy)") {
                    copy.title = format!("{} (Conflict Copy)", copy.title);
                }
                ConflictResolution::RebaseDeleteWithConflictCopy {
                    tombstone_id: item_id,
                    server_revision,
                    deleted_at,
                    conflict_copy: Box::new(copy),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_compare_as_instants() {
        // The extension writes `Z` with milliseconds, desktop `+00:00` with nanoseconds.
        assert!(not_after("2026-12-01T10:00:00.123Z", "2026-12-01T10:00:00.123456789+00:00"));
        assert!(!not_after("2026-12-01T10:00:00.5Z", "2026-12-01T10:00:00+00:00"));
        assert!(not_after("2026-12-01T10:00:00+00:00", "2026-12-01T10:00:00Z"));
        assert!(not_after("2026-12-01T12:00:00+02:00", "2026-12-01T10:00:00Z"));
        assert!(!not_after("2026-12-01T10:00:01-00:00", "2026-12-01T10:00:00Z"));
        assert!(not_after("2024-02-29T23:59:59Z", "2024-03-01T00:00:00Z"));
        assert!(not_after("1969-12-31T23:59:59Z", "1970-01-01T00:00:00Z"));
        assert_eq!(rfc3339_instant("1970-01-01T00:00:00Z"), Some((0, 0)));
        assert_eq!(rfc3339_instant("2000-03-01T00:00:00Z"), Some((951_868_800, 0)));
        // Text that is not RFC 3339 falls back to comparing the text.
        assert_eq!(rfc3339_instant("t"), None);
        assert!(not_after("a", "b"));
    }

    #[test]
    fn a_newer_queued_edit_continues_from_what_landed() {
        let mut mine = VaultItem::new_login("Mine", "2026-12-01T00:00:00Z");
        mine.notes = Some("first".into());
        let old_base = VaultItem::new_login("Base", "2026-11-01T00:00:00Z");

        // Landed as queued: continue from this device's own write.
        let (rev, base) = SyncEngine::rebase_queued(Landed::AsQueued { revision: 7, item: Some(mine.clone()) }, Some(5), Some(old_base.clone()));
        assert_eq!((rev, base.as_ref()), (Some(7), Some(&mine)));

        // Merged with another device's change: keep the old revision (the server still counts as
        // moved) and merge against the earlier edit.
        let (rev, base) = SyncEngine::rebase_queued(Landed::Resolved { predecessor: Some(mine.clone()), copies: vec![] }, Some(5), Some(old_base.clone()));
        assert_eq!((rev, base.as_ref()), (Some(5), Some(&mine)));

        // The earlier edit was a delete that went through the conflict policy: nothing changes.
        let (rev, base) = SyncEngine::rebase_queued(Landed::Resolved { predecessor: None, copies: vec![] }, Some(5), Some(old_base.clone()));
        assert_eq!((rev, base.as_ref()), (Some(5), Some(&old_base)));
    }

    #[test]
    fn a_delete_queued_behind_an_edit_saved_as_a_copy_deletes_the_copy() {
        let mine = VaultItem::new_login("Mine", "2026-12-01T00:00:00Z");
        let copy = LandedCopy { id: "copy".into(), revision: 1 };
        let forked = Landed::Resolved { predecessor: Some(mine.clone()), copies: vec![copy.clone()] };
        assert_eq!(SyncEngine::copies_to_delete(&forked, true), [copy]);
        // Only a delete follows the copy; a newer edit stays on the item.
        assert!(SyncEngine::copies_to_delete(&forked, false).is_empty());
        // A delete that went through the conflict policy made a copy of the other device's edit,
        // not of anything this device showed.
        let deleted = Landed::Resolved { predecessor: None, copies: vec![LandedCopy { id: "c".into(), revision: 1 }] };
        assert!(SyncEngine::copies_to_delete(&deleted, true).is_empty());
        // Sealed in the queue's landing records and read back.
        let json = serde_json::to_string(&forked).unwrap();
        assert_eq!(serde_json::from_str::<Landed>(&json).unwrap(), forked);
        assert_eq!(
            serde_json::from_str::<Landed>(r#"{"kind":"resolved","predecessor":null}"#).unwrap(),
            Landed::Resolved { predecessor: None, copies: vec![] }
        );
    }

    #[test]
    fn instants_format_like_to_iso_string() {
        for s in ["1970-01-01T00:00:00.000Z", "2026-12-02T09:07:00.209Z", "2000-02-29T23:59:59.999Z", "1969-12-31T23:59:59.500Z"] {
            let (secs, nanos) = rfc3339_instant(s).unwrap();
            assert_eq!(format_instant_millis(secs, nanos), s);
        }
        let (secs, nanos) = rfc3339_instant("2026-12-02T10:07:00.123456789+01:00").unwrap();
        assert_eq!(format_instant_millis(secs, nanos), "2026-12-02T09:07:00.123Z");
    }
}
