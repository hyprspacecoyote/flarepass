use std::collections::HashSet;

use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use flarepass_core::{
    UnlockedKeys, VaultItem,
    sync::{LocalVaultState, PendingOp, Push, PutItemRequest, SyncEngine},
};
use zeroize::Zeroizing;

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum QueuedOp {
    Upsert {
        #[serde(default)]
        base_revision: u64,
        #[serde(default)]
        base: Option<VaultItem>,
        item: VaultItem,
    },
    Delete {
        #[serde(default)]
        base_revision: u64,
        item_id: String,
        deleted_at: String,
    },
}

pub struct PendingRow {
    pub item_id: String,
    pub op_id: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

pub fn count(conn: &Connection) -> usize {
    conn.query_row("SELECT COUNT(*) FROM pending_ops", [], |r| r.get::<_, i64>(0))
        .unwrap_or(0)
        .max(0) as usize
}

pub fn load_rows(conn: &Connection) -> Result<Vec<PendingRow>, String> {
    let mut stmt = conn
        .prepare("SELECT item_id, op_id, nonce_b64, ciphertext_b64 FROM pending_ops ORDER BY queued_at ASC")
        .map_err(|e| e.to_string())?;
    let list = stmt
        .query_map([], |r| {
            Ok(PendingRow {
                item_id: r.get(0)?,
                op_id: r.get(1)?,
                nonce_b64: r.get(2)?,
                ciphertext_b64: r.get(3)?,
            })
        })
        .map_err(|e| e.to_string())?
        .filter_map(Result::ok)
        .collect();
    Ok(list)
}

pub fn decrypt_op(keys: &UnlockedKeys, row: &PendingRow) -> Option<QueuedOp> {
    let pt = keys
        .decrypt_attachment(&row.op_id, &row.item_id, &row.nonce_b64, &row.ciphertext_b64)
        .ok()?;
    serde_json::from_slice::<QueuedOp>(&pt).ok()
}

pub fn hydrate_pending_deletes(conn: &Connection, keys: &UnlockedKeys) -> HashSet<String> {
    let Ok(rows) = load_rows(conn) else {
        return HashSet::new();
    };
    rows.iter()
        .filter(|row| matches!(decrypt_op(keys, row), Some(QueuedOp::Delete { .. })))
        .map(|row| row.item_id.clone())
        .collect()
}

pub fn enqueue(conn: &Connection, keys: &UnlockedKeys, item_id: &str, op: &QueuedOp) -> Result<(), String> {
    // Preserve the original server merge base & revision if an offline op is already queued for this item.
    let existing_base: Option<(u64, Option<VaultItem>)> = conn
        .query_row(
            "SELECT op_id, nonce_b64, ciphertext_b64 FROM pending_ops WHERE item_id = ?1",
            params![item_id],
            |r| {
                Ok(PendingRow {
                    item_id: item_id.to_string(),
                    op_id: r.get(0)?,
                    nonce_b64: r.get(1)?,
                    ciphertext_b64: r.get(2)?,
                })
            },
        )
        .optional()
        .ok()
        .flatten()
        .and_then(|row| decrypt_op(keys, &row))
        .map(|prev| match prev {
            QueuedOp::Upsert { base_revision, base, .. } => (base_revision, base),
            QueuedOp::Delete { base_revision, .. } => (base_revision, None),
        });

    let effective_op = match (existing_base, op) {
        (Some((orig_rev, orig_base)), QueuedOp::Upsert { item, .. }) => QueuedOp::Upsert {
            base_revision: orig_rev,
            base: orig_base,
            item: item.clone(),
        },
        (Some((orig_rev, _)), QueuedOp::Delete { item_id: id, deleted_at, .. }) => QueuedOp::Delete {
            base_revision: orig_rev,
            item_id: id.clone(),
            deleted_at: deleted_at.clone(),
        },
        (_, other) => other.clone(),
    };

    let op_id = uuid::Uuid::new_v4().to_string();
    let pt = Zeroizing::new(serde_json::to_vec(&effective_op).map_err(|e| e.to_string())?);
    let (nonce_b64, ciphertext_b64) = keys
        .encrypt_attachment(&op_id, item_id, &pt)
        .map_err(|e| e.to_string())?;
    conn.execute(
        "INSERT INTO pending_ops (item_id, op_id, nonce_b64, ciphertext_b64, queued_at)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(item_id) DO UPDATE SET
           op_id=excluded.op_id, nonce_b64=excluded.nonce_b64,
           ciphertext_b64=excluded.ciphertext_b64, queued_at=excluded.queued_at",
        params![item_id, op_id, nonce_b64, ciphertext_b64, Utc::now().to_rfc3339()],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

/// Removes one queued op (by `op_id`), so an op queued for the same item while this one was
/// being pushed survives.
pub fn delete_op(conn: &Connection, row: &PendingRow) {
    let _ = conn.execute("DELETE FROM pending_ops WHERE item_id = ?1 AND op_id = ?2", params![row.item_id, row.op_id]);
}

/// After an earlier op for `item_id` landed, moves the base of the op still queued for it to the
/// state that now is on the server (`base_revision`, `base`), so this device's own write is not
/// later mistaken for another device's change.
pub fn rebase(conn: &Connection, keys: &UnlockedKeys, item_id: &str, base_revision: u64, base: Option<VaultItem>) -> Result<(), String> {
    let row = conn
        .query_row(
            "SELECT op_id, nonce_b64, ciphertext_b64 FROM pending_ops WHERE item_id = ?1",
            params![item_id],
            |r| {
                Ok(PendingRow {
                    item_id: item_id.to_string(),
                    op_id: r.get(0)?,
                    nonce_b64: r.get(1)?,
                    ciphertext_b64: r.get(2)?,
                })
            },
        )
        .optional()
        .map_err(|e| e.to_string())?;
    let Some(op) = row.and_then(|row| decrypt_op(keys, &row)) else { return Ok(()) };
    let rebased = match op {
        QueuedOp::Upsert { item, .. } => QueuedOp::Upsert { base_revision, base, item },
        QueuedOp::Delete { item_id, deleted_at, .. } => QueuedOp::Delete { base_revision, item_id, deleted_at },
    };
    delete_all(conn, item_id);
    enqueue(conn, keys, item_id, &rebased)
}

fn delete_all(conn: &Connection, item_id: &str) {
    let _ = conn.execute("DELETE FROM pending_ops WHERE item_id = ?1", params![item_id]);
}

/// Whether an edit to `item_id` is still queued.
pub fn has(conn: &Connection, item_id: &str) -> bool {
    conn.query_row("SELECT 1 FROM pending_ops WHERE item_id = ?1", params![item_id], |_| Ok(())).is_ok()
}

/// Plans the server PUT(s) required to flush `op` against `vault_state`: the shared
/// `SyncEngine::plan_flush` (the extension's session uses the same plan), mapped to requests.
pub fn plan_pushes(
    keys: &UnlockedKeys,
    vault_state: &LocalVaultState,
    item_id: &str,
    op: QueuedOp,
) -> Result<Vec<(String, PutItemRequest, Option<VaultItem>)>, String> {
    let now = Utc::now().to_rfc3339();
    let (base_rev, pending) = match op {
        QueuedOp::Upsert { base_revision, base, item } => (
            base_revision,
            PendingOp::Upsert { base: base.map(Box::new), local: Box::new(item) },
        ),
        QueuedOp::Delete { base_revision, item_id: id, deleted_at } => (
            base_revision,
            PendingOp::Delete { item_id: id, deleted_at },
        ),
    };
    let rev = |id: &str| vault_state.revisions.get(id).copied().unwrap_or(0);
    SyncEngine::plan_flush(vault_state, item_id, pending, Some(base_rev), &now)
        .into_iter()
        .map(|push| match push {
            Push::Upsert { mut item } => {
                item.updated_at = now.clone();
                let req = SyncEngine::prepare_put(keys, &item, rev(&item.id), &now).map_err(|e| e.to_string())?;
                Ok((item.id.clone(), req, Some(item)))
            }
            Push::Delete { item_id: id, deleted_at } => {
                let req = SyncEngine::prepare_delete(keys, &id, rev(&id), &deleted_at).map_err(|e| e.to_string())?;
                Ok((id, req, None))
            }
        })
        .collect()
}
