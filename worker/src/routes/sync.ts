import { errorResponse, jsonResponse, requireSession } from "../auth.js";
import type { EncryptedItem, Env, PutItemRequest, VaultMetaRow } from "../types.js";
import { isValidUuid, validatePutItemRequest } from "../validation.js";

interface ItemRow {
  id: string;
  item_revision: number;
  sync_seq: number;
  version: string;
  nonce_b64: string;
  ciphertext_b64: string;
  deleted: number;
  updated_at: string;
}

function rowToEncryptedItem(row: ItemRow): EncryptedItem {
  return {
    id: row.id,
    revision: row.item_revision,
    version: row.version,
    nonce_b64: row.nonce_b64,
    ciphertext_b64: row.ciphertext_b64,
    deleted: row.deleted === 1,
    updated_at: row.updated_at,
  };
}

function isExactIdempotentRetry(current: ItemRow, body: PutItemRequest): boolean {
  return (
    current.item_revision === body.item_revision &&
    current.version === body.version &&
    current.nonce_b64 === body.nonce_b64 &&
    current.ciphertext_b64 === body.ciphertext_b64 &&
    (current.deleted === 1) === body.deleted &&
    current.updated_at === body.updated_at
  );
}

/** GET /api/sync?since=<sync_seq> — atomic snapshot delta pull of encrypted items. */
export async function handleSyncPull(request: Request, env: Env): Promise<Response> {
  const sessionOrErr = await requireSession(request, env);
  if (sessionOrErr instanceof Response) {
    return sessionOrErr;
  }

  const url = new URL(request.url);
  const sinceRaw = url.searchParams.get("since") ?? "0";
  if (!/^\d+$/.test(sinceRaw)) {
    return errorResponse("Invalid `since` query parameter", 400, "invalid_query");
  }
  const since = Number(sinceRaw);
  if (!Number.isSafeInteger(since) || since < 0) {
    return errorResponse("Invalid `since` query parameter", 400, "invalid_query");
  }

  // Read `vault_meta.sync_seq` and changed rows atomically in one D1 batch transaction
  // so `latest_sync_seq` and `items` always come from the exact same SQLite snapshot.
  const [metaRes, itemsRes] = await env.VAULT_DB.batch([
    env.VAULT_DB.prepare("SELECT sync_seq FROM vault_meta WHERE id = 1"),
    env.VAULT_DB.prepare(
      `SELECT id, item_revision, sync_seq, version, nonce_b64, ciphertext_b64, deleted, updated_at
       FROM items
       WHERE sync_seq > ?1
       ORDER BY sync_seq ASC`,
    ).bind(since),
  ]);

  const meta = (metaRes?.results?.[0] ?? null) as { sync_seq: number } | null;
  if (!meta) {
    return errorResponse("Vault is not initialized", 404, "not_initialized");
  }

  const rows = (itemsRes?.results ?? []) as unknown as ItemRow[];
  return jsonResponse({
    latest_sync_seq: meta.sync_seq,
    items: rows.map(rowToEncryptedItem),
  });
}

/**
 * PUT /api/items/:id — atomic optimistic-locked upsert with terminal tombstones and idempotent retries.
 *
 * Invariants enforced inside a single D1 batch transaction:
 * 1. Strict optimistic locking: `item_revision == expected_revision + 1` and current row matches `expected_revision`.
 * 2. Terminal tombstones: once `deleted = 1`, an item row can NEVER transition back to `deleted = 0` or be overwritten.
 * 3. Strictly unique, monotonic `sync_seq` bumped ONLY when the write actually succeeds (no phantom seq gaps on 409).
 * 4. Idempotent HTTP retry: if the exact same `(item_revision, version, nonce_b64, ciphertext_b64, deleted, updated_at)`
 *    is already committed on the server (e.g., response dropped mid-flight), returns HTTP 200 without mutating D1.
 */
export async function handlePutItem(
  request: Request,
  env: Env,
  itemId: string,
): Promise<Response> {
  const sessionOrErr = await requireSession(request, env);
  if (sessionOrErr instanceof Response) {
    return sessionOrErr;
  }

  if (!isValidUuid(itemId)) {
    return errorResponse("Item ID must be a valid UUID", 400, "invalid_item_id");
  }

  let body: PutItemRequest;
  try {
    body = await request.json<PutItemRequest>();
  } catch {
    return errorResponse("Invalid JSON body", 400, "invalid_json");
  }

  const validationErr = validatePutItemRequest(body);
  if (validationErr) {
    return errorResponse(validationErr, 400, "invalid_payload");
  }

  const serverNowIso = new Date().toISOString();
  const deletedInt = body.deleted ? 1 : 0;

  // Guard `sync_seq` increment on the exact same precondition as the item write so failed/conflicting
  // PUTs never waste or skew `sync_seq`.
  const seqStmt =
    body.expected_revision === 0
      ? env.VAULT_DB.prepare(
          `UPDATE vault_meta
           SET sync_seq = sync_seq + 1, updated_at = ?1
           WHERE id = 1 AND NOT EXISTS (SELECT 1 FROM items WHERE id = ?2)`,
        ).bind(serverNowIso, itemId)
      : env.VAULT_DB.prepare(
          `UPDATE vault_meta
           SET sync_seq = sync_seq + 1, updated_at = ?1
           WHERE id = 1 AND EXISTS (
             SELECT 1 FROM items WHERE id = ?2 AND item_revision = ?3 AND deleted = 0
           )`,
        ).bind(serverNowIso, itemId, body.expected_revision);

  const writeStmt =
    body.expected_revision === 0
      ? env.VAULT_DB.prepare(
          `INSERT INTO items (id, item_revision, sync_seq, version, nonce_b64, ciphertext_b64, deleted, updated_at)
           SELECT ?1, ?2, sync_seq, ?3, ?4, ?5, ?6, ?7
           FROM vault_meta
           WHERE id = 1 AND NOT EXISTS (SELECT 1 FROM items WHERE id = ?1)
           RETURNING item_revision, sync_seq`,
        ).bind(
          itemId,
          body.item_revision,
          body.version,
          body.nonce_b64,
          body.ciphertext_b64,
          deletedInt,
          body.updated_at,
        )
      : env.VAULT_DB.prepare(
          `UPDATE items
           SET item_revision = ?1,
               sync_seq = (SELECT sync_seq FROM vault_meta WHERE id = 1),
               version = ?2,
               nonce_b64 = ?3,
               ciphertext_b64 = ?4,
               deleted = ?5,
               updated_at = ?6
           WHERE id = ?7 AND item_revision = ?8 AND deleted = 0
             AND EXISTS (SELECT 1 FROM vault_meta WHERE id = 1)
           RETURNING item_revision, sync_seq`,
        ).bind(
          body.item_revision,
          body.version,
          body.nonce_b64,
          body.ciphertext_b64,
          deletedInt,
          body.updated_at,
          itemId,
          body.expected_revision,
        );

  const batchStmts = [seqStmt, writeStmt];
  if (body.deleted) {
    batchStmts.push(
      env.VAULT_DB.prepare(
        "DELETE FROM attachments WHERE item_id = ?1 AND EXISTS (SELECT 1 FROM items WHERE id = ?1 AND deleted = 1)",
      ).bind(itemId),
    );
  }
  const [, writeResult] = await env.VAULT_DB.batch(batchStmts);

  const written = (writeResult?.results?.[0] ?? null) as
    | { item_revision: number; sync_seq: number }
    | null;

  if (!written) {
    const [metaRes, currentRes] = await env.VAULT_DB.batch([
      env.VAULT_DB.prepare("SELECT id FROM vault_meta WHERE id = 1"),
      env.VAULT_DB.prepare(
        "SELECT id, item_revision, sync_seq, version, nonce_b64, ciphertext_b64, deleted, updated_at FROM items WHERE id = ?1",
      ).bind(itemId),
    ]);

    if (!metaRes?.results?.[0]) {
      return errorResponse("Vault is not initialized", 404, "not_initialized");
    }

    const current = (currentRes?.results?.[0] ?? null) as unknown as ItemRow | null;

    // Exact idempotent retry (e.g., network dropped the previous HTTP 200 after commit).
    if (current && isExactIdempotentRetry(current, body)) {
      return jsonResponse({
        id: itemId,
        item_revision: current.item_revision,
        sync_seq: current.sync_seq,
      });
    }

    const isDeletedConflict = current?.deleted === 1;
    return jsonResponse(
      {
        code: isDeletedConflict ? "item_deleted" : "revision_conflict",
        error: isDeletedConflict ? "Item was permanently deleted" : "Revision conflict",
        current_revision: current ? current.item_revision : 0,
        server_item: current ? rowToEncryptedItem(current) : null,
      },
      409,
    );
  }

  return jsonResponse({
    id: itemId,
    item_revision: written.item_revision,
    sync_seq: written.sync_seq,
  });
}

/** GET /api/backup — exports raw encrypted `.fpbackup` bundle (zero plaintext on server). */
export async function handleBackupExport(request: Request, env: Env): Promise<Response> {
  const sessionOrErr = await requireSession(request, env);
  if (sessionOrErr instanceof Response) {
    return sessionOrErr;
  }

  const meta = await env.VAULT_DB.prepare("SELECT * FROM vault_meta WHERE id = 1").first<VaultMetaRow>();
  if (!meta) {
    return errorResponse("Vault is not initialized", 404, "not_initialized");
  }

  const { results } = await env.VAULT_DB.prepare(
    `SELECT id, item_revision, sync_seq, version, nonce_b64, ciphertext_b64, deleted, updated_at
     FROM items
     WHERE deleted = 0
     ORDER BY id ASC`,
  ).all<ItemRow>();

  let attachments: unknown[] = [];
  try {
    const attRes = await env.VAULT_DB.prepare(
      `SELECT id, item_id, version, nonce_b64, ciphertext_b64, size_bytes, created_at
       FROM attachments
       ORDER BY id ASC`,
    ).all();
    attachments = attRes.results ?? [];
  } catch {
    attachments = [];
  }

  return jsonResponse({
    format: "flarepass-backup-v1",
    exported_at: new Date().toISOString(),
    kdf: JSON.parse(meta.kdf_json),
    wrapped_vault_key: JSON.parse(meta.wrapped_vault_key_json),
    items: results.map(rowToEncryptedItem),
    attachments,
  });
}
