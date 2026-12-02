use std::collections::{HashMap, HashSet};

use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use flarepass_core::{
    UnlockedKeys, VaultItem,
    sync::{Landed, LocalVaultState, PendingOp, Push, PutItemRequest, SyncEngine},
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

/// What the queue shows on top of the server copy: items deleted offline, and the item each
/// queued edit saves.
pub fn hydrate_overlay(conn: &Connection, keys: &UnlockedKeys) -> (HashSet<String>, HashMap<String, VaultItem>) {
    let (mut deletes, mut staged) = (HashSet::new(), HashMap::new());
    for row in load_rows(conn).unwrap_or_default() {
        match decrypt_op(keys, &row) {
            Some(QueuedOp::Delete { .. }) => {
                deletes.insert(row.item_id);
            }
            Some(QueuedOp::Upsert { item, .. }) => {
                staged.insert(row.item_id, item);
            }
            None => {}
        }
    }
    (deletes, staged)
}

/// The op still queued for `item_id`, if any.
pub fn queued_op(conn: &Connection, keys: &UnlockedKeys, item_id: &str) -> Option<QueuedOp> {
    queued_row(conn, keys, item_id).map(|(_, op)| op)
}

/// The op still queued for `item_id` and its `op_id`, if any (an unreadable op counts as none).
pub fn queued_row(conn: &Connection, keys: &UnlockedKeys, item_id: &str) -> Option<(String, QueuedOp)> {
    let row = conn
        .query_row(
            "SELECT op_id, nonce_b64, ciphertext_b64 FROM pending_ops WHERE item_id = ?1",
            params![item_id],
            |r| Ok(PendingRow { item_id: item_id.to_string(), op_id: r.get(0)?, nonce_b64: r.get(1)?, ciphertext_b64: r.get(2)? }),
        )
        .optional()
        .ok()??;
    Some((row.op_id.clone(), decrypt_op(keys, &row)?))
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

/// After an earlier op for `item_id` landed, moves the base of the op still queued for it as the
/// core decides (`SyncEngine::rebase_queued`): onto this device's own write when it went out as
/// queued, otherwise onto the earlier edit, so the next flush merges with what is on the server.
pub fn rebase(conn: &Connection, keys: &UnlockedKeys, item_id: &str, landed: Landed) -> Result<(), String> {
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
        QueuedOp::Upsert { base_revision, base, item } => {
            let (rev, base) = SyncEngine::rebase_queued(landed, Some(base_revision), base);
            QueuedOp::Upsert { base_revision: rev.unwrap_or(base_revision), base, item }
        }
        QueuedOp::Delete { base_revision, item_id, deleted_at } => {
            let (rev, _) = SyncEngine::rebase_queued(landed, Some(base_revision), None);
            QueuedOp::Delete { base_revision: rev.unwrap_or(base_revision), item_id, deleted_at }
        }
    };
    // One transaction: if writing the rebased op fails, the queued op stays as it was.
    let tx = conn.unchecked_transaction().map_err(|e| e.to_string())?;
    tx.execute("DELETE FROM pending_ops WHERE item_id = ?1", params![item_id]).map_err(|e| e.to_string())?;
    enqueue(&tx, keys, item_id, &rebased)?;
    tx.commit().map_err(|e| e.to_string())
}

/// Whether an edit to `item_id` is still queued.
pub fn has(conn: &Connection, item_id: &str) -> bool {
    conn.query_row("SELECT 1 FROM pending_ops WHERE item_id = ?1", params![item_id], |_| Ok(())).is_ok()
}

/// A planned flush: the requests to send, and whether the op goes out as queued (`direct`).
pub struct FlushPlan {
    pub pushes: Vec<(String, PutItemRequest, Option<VaultItem>)>,
    pub direct: bool,
}

/// Plans the server PUT(s) required to flush `op` against `vault_state`: the shared
/// `SyncEngine::plan_flush` (the extension's session uses the same plan), mapped to requests.
pub fn plan_pushes(
    keys: &UnlockedKeys,
    vault_state: &LocalVaultState,
    item_id: &str,
    op: QueuedOp,
) -> Result<FlushPlan, String> {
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
    let direct = SyncEngine::unchanged_since(vault_state, item_id, Some(base_rev));
    let rev = |id: &str| vault_state.revisions.get(id).copied().unwrap_or(0);
    let pushes = SyncEngine::plan_flush(vault_state, item_id, pending, Some(base_rev), &now)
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
        .collect::<Result<Vec<_>, String>>()?;
    Ok(FlushPlan { pushes, direct })
}

/// What landed for `item_id` after every push of a plan succeeded.
pub fn landed(item_id: &str, predecessor: &QueuedOp, plan: &FlushPlan) -> Landed {
    let wrote = plan.pushes.iter().rev().find(|(id, _, _)| id == item_id);
    match (plan.direct, wrote) {
        (true, Some((_, req, item))) => Landed::AsQueued { revision: req.item_revision, item: item.clone() },
        _ => Landed::Resolved {
            predecessor: match predecessor {
                QueuedOp::Upsert { item, .. } => Some(item.clone()),
                QueuedOp::Delete { .. } => None,
            },
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE pending_ops (
               item_id TEXT PRIMARY KEY, op_id TEXT NOT NULL,
               nonce_b64 TEXT NOT NULL, ciphertext_b64 TEXT NOT NULL, queued_at TEXT NOT NULL
             );",
        )
        .unwrap();
        conn
    }

    fn keys() -> UnlockedKeys {
        UnlockedKeys::from_parts([0x11; 32], [0x22; 32])
    }

    fn queued(conn: &Connection, keys: &UnlockedKeys, id: &str) -> QueuedOp {
        let rows = load_rows(conn).unwrap();
        let row = rows.iter().find(|r| r.item_id == id).expect("queued");
        decrypt_op(keys, row).unwrap()
    }

    fn upsert(op: QueuedOp) -> (u64, Option<VaultItem>, VaultItem) {
        match op {
            QueuedOp::Upsert { base_revision, base, item } => (base_revision, base, item),
            QueuedOp::Delete { .. } => panic!("expected an upsert"),
        }
    }

    /// The server row is `item` at revision `rev`.
    fn server(item: &VaultItem, rev: u64) -> LocalVaultState {
        let mut state = LocalVaultState::default();
        state.revisions.insert(item.id.clone(), rev);
        state.items.insert(item.id.clone(), item.clone());
        state
    }

    #[test]
    fn a_second_edit_keeps_the_first_edits_base() {
        let (conn, keys) = (db(), keys());
        let base = VaultItem::new_login("GitHub", "2026-12-01T00:00:00Z");
        let mut first = base.clone();
        first.notes = Some("first".into());
        enqueue(&conn, &keys, &base.id, &QueuedOp::Upsert { base_revision: 1, base: Some(base.clone()), item: first.clone() }).unwrap();
        let mut second = first.clone();
        second.notes = Some("second".into());
        enqueue(&conn, &keys, &base.id, &QueuedOp::Upsert { base_revision: 2, base: Some(first.clone()), item: second.clone() }).unwrap();
        assert_eq!(count(&conn), 1);
        assert_eq!(upsert(queued(&conn, &keys, &base.id)), (1, Some(base), second));
    }

    #[test]
    fn delete_op_removes_only_the_op_that_was_pushed() {
        let (conn, keys) = (db(), keys());
        let item = VaultItem::new_login("GitHub", "2026-12-01T00:00:00Z");
        enqueue(&conn, &keys, &item.id, &QueuedOp::Upsert { base_revision: 1, base: None, item: item.clone() }).unwrap();
        let pushed = load_rows(&conn).unwrap().remove(0);
        // Queued again while the first one was being pushed.
        enqueue(&conn, &keys, &item.id, &QueuedOp::Upsert { base_revision: 1, base: None, item: item.clone() }).unwrap();
        delete_op(&conn, &pushed);
        assert!(has(&conn, &item.id));
        let newer = load_rows(&conn).unwrap().remove(0);
        delete_op(&conn, &newer);
        assert!(!has(&conn, &item.id));
    }

    #[test]
    fn a_newer_edit_goes_out_directly_after_its_predecessor_landed_as_queued() {
        let (conn, keys) = (db(), keys());
        let base = VaultItem::new_login("GitHub", "2026-12-01T00:00:00Z");
        let mut first = base.clone();
        first.notes = Some("first".into());
        let op = QueuedOp::Upsert { base_revision: 1, base: Some(base.clone()), item: first.clone() };
        let plan = plan_pushes(&keys, &server(&base, 1), &base.id, op.clone()).unwrap();
        assert!(plan.direct);
        let landed = landed(&base.id, &op, &plan);
        let (_, req, pushed) = &plan.pushes[0];
        assert_eq!(landed, Landed::AsQueued { revision: 2, item: pushed.clone() });
        assert_eq!(req.item_revision, 2);

        let mut second = first.clone();
        second.notes = Some("second".into());
        enqueue(&conn, &keys, &base.id, &QueuedOp::Upsert { base_revision: 1, base: Some(base.clone()), item: second.clone() }).unwrap();
        rebase(&conn, &keys, &base.id, landed).unwrap();
        let (rev, rebased_base, _) = upsert(queued(&conn, &keys, &base.id));
        assert_eq!((rev, rebased_base.as_ref()), (2, pushed.as_ref()));

        // The server now holds what landed: the newer edit goes out as it is.
        let next = plan_pushes(&keys, &server(pushed.as_ref().unwrap(), 2), &base.id, queued(&conn, &keys, &base.id)).unwrap();
        assert!(next.direct);
        assert_eq!(next.pushes[0].2.as_ref().unwrap().notes.as_deref(), Some("second"));
    }

    #[test]
    fn a_newer_edit_keeps_another_devices_change_merged_into_its_predecessor() {
        let (conn, keys) = (db(), keys());
        let base = VaultItem::new_login("GitHub", "2026-12-01T00:00:00Z");
        let mut first = base.clone();
        first.notes = Some("first".into());
        // Another device renamed the item: the server is at revision 2.
        let mut renamed = base.clone();
        renamed.title = "Renamed on phone".into();
        renamed.updated_at = "2026-12-01T01:00:00Z".into();
        let op = QueuedOp::Upsert { base_revision: 1, base: Some(base.clone()), item: first.clone() };
        let plan = plan_pushes(&keys, &server(&renamed, 2), &base.id, op.clone()).unwrap();
        assert!(!plan.direct);
        let merged = plan.pushes[0].2.clone().unwrap();
        assert_eq!((merged.title.as_str(), merged.notes.as_deref()), ("Renamed on phone", Some("first")));
        let landed = landed(&base.id, &op, &plan);
        assert_eq!(landed, Landed::Resolved { predecessor: Some(first.clone()) });

        // While the merge was pushed, the user edited what they saw (the first edit) again.
        let mut second = first.clone();
        second.notes = Some("second".into());
        enqueue(&conn, &keys, &base.id, &QueuedOp::Upsert { base_revision: 1, base: Some(base.clone()), item: second.clone() }).unwrap();
        rebase(&conn, &keys, &base.id, landed).unwrap();
        let (rev, rebased_base, _) = upsert(queued(&conn, &keys, &base.id));
        assert_eq!((rev, rebased_base), (1, Some(first)));

        // Flushing it against the merged server state keeps the rename.
        let next = plan_pushes(&keys, &server(&merged, 3), &base.id, queued(&conn, &keys, &base.id)).unwrap();
        assert!(!next.direct);
        let out = next.pushes[0].2.clone().unwrap();
        assert_eq!((out.title.as_str(), out.notes.as_deref()), ("Renamed on phone", Some("second")));
    }
}
