import { describe, expect, it } from "vitest";
import { base64ToBytes, bytesToBase64 } from "./crypto.js";
import worker from "./index.js";
import { createTestEnv, type SqliteD1Database } from "./test-d1.js";
import type { EncryptedItem, Env, PutItemRequest } from "./types.js";

// ---------------------------------------------------------------------------
// Deterministic Seeded PRNG (Mulberry32)
// ---------------------------------------------------------------------------
class Rng {
  private state: number;
  constructor(seed: number) {
    this.state = seed >>> 0;
  }
  nextU32(): number {
    this.state = (this.state + 0x6d2b79f5) >>> 0;
    let t = this.state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return (t ^ (t >>> 14)) >>> 0;
  }
  nextFloat(): number {
    return this.nextU32() / 0x100000000;
  }
  int(min: number, max: number): number {
    return min + (this.nextU32() % (max - min + 1));
  }
  bool(p = 0.5): boolean {
    return this.nextFloat() < p;
  }
  pick<T>(arr: readonly T[]): T {
    return arr[this.nextU32() % arr.length]!;
  }
  bytes(len: number): Uint8Array {
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) out[i] = this.nextU32() & 0xff;
    return out;
  }
  uuid(): string {
    const b = this.bytes(16);
    b[6] = (b[6]! & 0x0f) | 0x40;
    b[8] = (b[8]! & 0x3f) | 0x80;
    const hex = Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  }
}

// ---------------------------------------------------------------------------
// Real vw-v1 Client Crypto Helpers (AES-256-GCM with canonical AAD)
// ---------------------------------------------------------------------------
interface SimItem {
  id: string;
  type: "login";
  title: string;
  domains: string[];
  username: string;
  password: string;
  password_history: Array<{ password: string; changed_at: string }>;
  favorite: boolean;
  preferred_for_domain: boolean;
  tags: string[];
  agent_policy: "prompt" | "allow" | "deny";
  notes: string;
  created_at: string;
  updated_at: string;
}

interface SimTombstone {
  id: string;
  deleted_at: string;
}

type DecryptedSimEntry =
  | { kind: "item"; item: SimItem }
  | { kind: "tombstone"; tombstone: SimTombstone };

function itemAad(id: string, revision: number, deleted: boolean): Uint8Array {
  return new TextEncoder().encode(`vw-v1:item:${id}:rev:${revision}:del:${deleted ? 1 : 0}`);
}

async function importVaultCryptoKey(raw: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

async function encryptSimItem(
  key: CryptoKey,
  item: SimItem,
  revision: number,
  updatedAt: string,
  rng: Rng,
): Promise<EncryptedItem> {
  const nonce = rng.bytes(12);
  const pt = new TextEncoder().encode(JSON.stringify(item));
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: itemAad(item.id, revision, false) }, key, pt),
  );
  return {
    id: item.id,
    revision,
    version: "vw-v1",
    nonce_b64: bytesToBase64(nonce),
    ciphertext_b64: bytesToBase64(ct),
    deleted: false,
    updated_at: updatedAt,
  };
}

async function encryptSimTombstone(
  key: CryptoKey,
  itemId: string,
  revision: number,
  deletedAt: string,
  rng: Rng,
): Promise<EncryptedItem> {
  const nonce = rng.bytes(12);
  const pt = new TextEncoder().encode(JSON.stringify({ id: itemId, deleted_at: deletedAt }));
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: itemAad(itemId, revision, true) }, key, pt),
  );
  return {
    id: itemId,
    revision,
    version: "vw-v1",
    nonce_b64: bytesToBase64(nonce),
    ciphertext_b64: bytesToBase64(ct),
    deleted: true,
    updated_at: deletedAt,
  };
}

async function decryptSimEntry(key: CryptoKey, enc: EncryptedItem): Promise<DecryptedSimEntry> {
  if (enc.version !== "vw-v1") throw new Error(`Bad version: ${enc.version}`);
  const nonce = base64ToBytes(enc.nonce_b64);
  const ct = base64ToBytes(enc.ciphertext_b64);
  const pt = new Uint8Array(
    await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: nonce, additionalData: itemAad(enc.id, enc.revision, enc.deleted) },
      key,
      ct,
    ),
  );
  const parsed = JSON.parse(new TextDecoder().decode(pt));
  if (enc.deleted) {
    if (parsed.id !== enc.id) throw new Error("Tombstone ID mismatch");
    return { kind: "tombstone", tombstone: parsed as SimTombstone };
  }
  if (parsed.id !== enc.id) throw new Error("Item ID mismatch");
  return { kind: "item", item: parsed as SimItem };
}

async function sha256Hex(str: string): Promise<string> {
  const buf = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str)));
  return Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
}

/** Deterministic conflict-copy UUID matching `SyncEngine::deterministic_conflict_copy_id`. */
async function deterministicConflictCopyId(sourceId: string, item: SimItem): Promise<string> {
  const data = new TextEncoder().encode(`vw-v1:conflict-copy:${sourceId}:${item.updated_at}:${JSON.stringify(item)}`);
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", data));
  const b = new Uint8Array(hash.slice(0, 16));
  b[6] = (b[6]! & 0x0f) | 0x40;
  b[8] = (b[8]! & 0x3f) | 0x80;
  const hex = Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

/**
 * Exact Deterministic Conflict Contract (mirrors `Flarepass/core/src/sync.rs`):
 * - Disjoint field edits (3-way vs `base`): both edits preserved.
 * - Same-field concurrent scalar edits: deterministic LWW by `(updated_at, sha256(item))`.
 * - Password conflicts: losing password preserved in `password_history` (never lost).
 * - Collection fields (`domains`, `tags`, `password_history`): deterministic set-union merge.
 */
async function mergeConflictingItems(
  base: SimItem | null,
  local: SimItem,
  server: SimItem,
): Promise<SimItem> {
  const [lh, sh] = await Promise.all([sha256Hex(JSON.stringify(local)), sha256Hex(JSON.stringify(server))]);
  const localWins =
    local.updated_at > server.updated_at || (local.updated_at === server.updated_at && lh >= sh);

  function pick<T>(bVal: T | undefined, lVal: T, sVal: T): T {
    if (lVal === sVal) return lVal;
    if (bVal !== undefined) {
      if (lVal === bVal) return sVal;
      if (sVal === bVal) return lVal;
    }
    return localWins ? lVal : sVal;
  }

  function mergeSet(a: string[], b: string[]): string[] {
    const out: string[] = [];
    const seen = new Set<string>();
    for (const s of [...a, ...b]) {
      if (!seen.has(s)) {
        seen.add(s);
        out.push(s);
      }
    }
    return out;
  }

  const first = localWins ? local : server;
  const second = localWins ? server : local;

  const password = pick(base?.password, local.password, server.password);
  const hist: Array<{ password: string; changed_at: string }> = [];
  const seenPw = new Set<string>();
  if (local.password && server.password && local.password !== server.password) {
    const loserPw = password === local.password ? server.password : local.password;
    const loserTs = password === local.password ? server.updated_at : local.updated_at;
    seenPw.add(loserPw);
    hist.push({ password: loserPw, changed_at: loserTs });
  }
  for (const e of [...first.password_history, ...second.password_history]) {
    if (e.password !== password && !seenPw.has(e.password)) {
      seenPw.add(e.password);
      hist.push({ ...e });
    }
  }

  return {
    id: server.id,
    type: "login",
    title: pick(base?.title, local.title, server.title),
    domains: mergeSet(first.domains, second.domains),
    username: pick(base?.username, local.username, server.username),
    password,
    password_history: hist.slice(0, 20),
    favorite: pick(base?.favorite, local.favorite, server.favorite),
    preferred_for_domain: pick(base?.preferred_for_domain, local.preferred_for_domain, server.preferred_for_domain),
    tags: mergeSet(first.tags, second.tags),
    agent_policy: pick(base?.agent_policy, local.agent_policy, server.agent_policy),
    notes: pick(base?.notes, local.notes, server.notes),
    created_at: local.created_at <= server.created_at ? local.created_at : server.created_at,
    updated_at: local.updated_at >= server.updated_at ? local.updated_at : server.updated_at,
  };
}

// ---------------------------------------------------------------------------
// Simulated Client & Worker Harness
// ---------------------------------------------------------------------------
interface OutboxEntry {
  kind: "upsert" | "delete";
  itemId: string;
  /** The exact server revision this op was derived from (end-to-end optimistic locking). */
  baseRevision: number;
  base: SimItem | null;
  localItem?: SimItem;
  deletedAt?: string;
  /** Cached prepared PUT request so retries after dropped HTTP 200 test exact server idempotency. */
  inFlightPut?: PutItemRequest;
}

class SimDevice {
  online = true;
  lastSyncSeq = 0;
  revisions = new Map<string, number>();
  tombstoned = new Set<string>();
  /** Exact last known server-committed item at `revisions.get(id)` (never mutated by unflushed local edits). */
  serverSnapshot = new Map<string, SimItem>();
  items = new Map<string, SimItem>();
  outbox: OutboxEntry[] = [];

  constructor(
    readonly id: string,
    readonly clockSkewSec: number,
    readonly token: string,
    readonly vaultKey: CryptoKey,
  ) {}

  nowIso(serverClockSec: number): string {
    const t = Math.max(0, serverClockSec + this.clockSkewSec);
    return new Date(t * 1000).toISOString();
  }

  async applyPullResponse(
    pull: { latest_sync_seq: number; items: EncryptedItem[] },
    decrypted: DecryptedSimEntry[],
  ): Promise<void> {
    if (pull.latest_sync_seq < this.lastSyncSeq) {
      throw new Error(`Device ${this.id}: sync_seq regressed ${this.lastSyncSeq} -> ${pull.latest_sync_seq}`);
    }
    for (let i = 0; i < pull.items.length; i++) {
      const enc = pull.items[i]!;
      const entry = decrypted[i]!;
      const localRev = this.revisions.get(enc.id) ?? 0;
      if (enc.revision < localRev) {
        throw new Error(`Device ${this.id}: revision rollback on ${enc.id}: ${localRev} -> ${enc.revision}`);
      }
      if (this.tombstoned.has(enc.id) && !enc.deleted) {
        throw new Error(`Device ${this.id}: tombstone resurrection detected on ${enc.id}!`);
      }
      this.revisions.set(enc.id, enc.revision);

      // Reconcile any pending offline outbox ops for `enc.id` so a pull NEVER clobbers unflushed local edits!
      const pendingIndices: number[] = [];
      for (let j = 0; j < this.outbox.length; j++) {
        if (this.outbox[j]!.itemId === enc.id) pendingIndices.push(j);
      }

      if (entry.kind === "tombstone") {
        this.serverSnapshot.delete(enc.id);
        this.items.delete(enc.id);
        this.tombstoned.add(enc.id);
        // Convert any pending local upserts into conflict copies; drop redundant local deletes.
        for (let k = pendingIndices.length - 1; k >= 0; k--) {
          const idx = pendingIndices[k]!;
          const op = this.outbox[idx]!;
          if (op.kind === "delete") {
            this.outbox.splice(idx, 1);
          } else if (op.localItem) {
            const copy: SimItem = {
              ...op.localItem,
              id: await deterministicConflictCopyId(enc.id, op.localItem),
              title: op.localItem.title.endsWith(" (Conflict Copy)")
                ? op.localItem.title
                : `${op.localItem.title} (Conflict Copy)`,
            };
            this.outbox[idx] = { kind: "upsert", itemId: copy.id, baseRevision: 0, base: null, localItem: copy };
          }
        }
      } else {
        this.serverSnapshot.set(enc.id, entry.item);
        let currentVisible = entry.item;
        for (const idx of pendingIndices) {
          const op = this.outbox[idx]!;
          if (op.kind === "upsert" && op.localItem) {
            // If this pending op was already committed and echoed back by the pull, drop it!
            if (op.inFlightPut && op.inFlightPut.item_revision === enc.revision && op.inFlightPut.nonce_b64 === enc.nonce_b64) {
              op.localItem = undefined; // mark for removal
              continue;
            }
            const merged = await mergeConflictingItems(op.base, op.localItem, currentVisible);
            op.baseRevision = enc.revision;
            op.base = entry.item;
            op.localItem = merged;
            op.inFlightPut = undefined;
            currentVisible = merged;
          }
        }
        this.outbox = this.outbox.filter((o) => o.kind === "delete" || o.localItem !== undefined);
        this.items.set(enc.id, currentVisible);
      }
    }
    this.lastSyncSeq = pull.latest_sync_seq;
  }
}

async function callWorker(
  env: Env,
  method: string,
  urlPath: string,
  token?: string,
  body?: unknown,
): Promise<{ status: number; json: Record<string, unknown> }> {
  const headers: Record<string, string> = {};
  if (token) headers["Authorization"] = `Bearer ${token}`;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const req = new Request(`https://vault.test${urlPath}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const res = await worker.fetch(req, env);
  const text = await res.text();
  return { status: res.status, json: text ? (JSON.parse(text) as Record<string, unknown>) : {} };
}

async function bootstrapVault(env: Env, rng: Rng): Promise<{
  authKeyB64: string;
  vaultKey: CryptoKey;
  tokens: string[];
}> {
  const authKeyB64 = bytesToBase64(rng.bytes(32));
  const rawVaultKey = rng.bytes(32);
  const vaultKey = await importVaultCryptoKey(rawVaultKey);
  const initRes = await callWorker(env, "POST", "/api/init", undefined, {
    setup_token: env.SETUP_TOKEN,
    version: "vw-v1",
    kdf: {
      algorithm: "argon2id",
      memory_kib: 65_536,
      iterations: 3,
      parallelism: 1,
      salt_b64: bytesToBase64(rng.bytes(32)),
    },
    wrapped_vault_key: {
      version: "vw-v1",
      nonce_b64: bytesToBase64(rng.bytes(12)),
      ciphertext_b64: bytesToBase64(rng.bytes(48)),
    },
    auth_key_b64: authKeyB64,
  });
  if (initRes.status !== 201) {
    throw new Error(`Init failed: ${JSON.stringify(initRes)}`);
  }
  const tokens = [initRes.json.token as string];
  for (let i = 1; i < 5; i++) {
    const loginRes = await callWorker(env, "POST", "/api/login", undefined, {
      auth_key_b64: authKeyB64,
      device_label: `dev-${i}`,
    });
    if (loginRes.status !== 200) throw new Error(`Login failed: ${JSON.stringify(loginRes)}`);
    tokens.push(loginRes.json.token as string);
  }
  return { authKeyB64, vaultKey, tokens };
}

async function pullDevice(env: Env, dev: SimDevice): Promise<void> {
  const res = await callWorker(env, "GET", `/api/sync?since=${dev.lastSyncSeq}`, dev.token);
  if (res.status !== 200) throw new Error(`Pull failed: ${JSON.stringify(res)}`);
  const pull = res.json as unknown as { latest_sync_seq: number; items: EncryptedItem[] };
  const decrypted = await Promise.all(pull.items.map((enc) => decryptSimEntry(dev.vaultKey, enc)));
  await dev.applyPullResponse(pull, decrypted);
}

async function flushOneOutboxOp(
  env: Env,
  sqlite: SqliteD1Database,
  dev: SimDevice,
  rng: Rng,
  serverClockSec: number,
  allowFaults: boolean,
  everTombstoned: Set<string>,
  metrics: {
    putsSucceeded: number;
    conflictsResolved: number;
    idempotentRetries: number;
    faultsInjected: number;
    tombstonesCreated: number;
    conflictCopiesCreated: number;
  },
): Promise<boolean> {
  if (dev.outbox.length === 0) return false;
  // Optionally pick out-of-order entry from outbox under chaos to test reordered pushes.
  const idx = allowFaults && dev.outbox.length > 1 && rng.bool(0.35) ? rng.int(0, dev.outbox.length - 1) : 0;
  const op = dev.outbox[idx]!;

  // Prepare PUT request (reuse `inFlightPut` if retrying after a dropped HTTP 200!).
  let putReq = op.inFlightPut;
  const knownRev = dev.revisions.get(op.itemId) ?? 0;
  // End-to-end optimistic locking invariant: never send expected_revision > op.baseRevision
  // without first merging `op` with the newer local state at `knownRev`!
  if (!putReq && knownRev > op.baseRevision) {
    if (dev.tombstoned.has(op.itemId)) {
      if (op.kind === "delete") {
        dev.outbox.splice(idx, 1);
        return true;
      } else if (op.localItem) {
        const copy: SimItem = {
          ...op.localItem,
          id: await deterministicConflictCopyId(op.itemId, op.localItem),
          title: op.localItem.title.endsWith(" (Conflict Copy)")
            ? op.localItem.title
            : `${op.localItem.title} (Conflict Copy)`,
        };
        metrics.conflictCopiesCreated++;
        dev.outbox[idx] = { kind: "upsert", itemId: copy.id, baseRevision: 0, base: null, localItem: copy };
        return true;
      }
    } else if (op.kind === "upsert" && op.localItem) {
      const latestServer = dev.serverSnapshot.get(op.itemId);
      if (latestServer) {
        op.localItem = await mergeConflictingItems(op.base, op.localItem, latestServer);
        op.base = latestServer;
      }
      op.baseRevision = knownRev;
    }
  }
  const expectedRev = op.baseRevision;
  if (!putReq) {
    const nextRev = expectedRev + 1;
    if (op.kind === "upsert" && op.localItem) {
      const enc = await encryptSimItem(dev.vaultKey, op.localItem, nextRev, op.localItem.updated_at, rng);
      putReq = {
        expected_revision: expectedRev,
        item_revision: nextRev,
        version: enc.version,
        nonce_b64: enc.nonce_b64,
        ciphertext_b64: enc.ciphertext_b64,
        deleted: false,
        updated_at: enc.updated_at,
      };
    } else {
      const deletedAt = op.deletedAt ?? dev.nowIso(serverClockSec);
      const enc = await encryptSimTombstone(dev.vaultKey, op.itemId, nextRev, deletedAt, rng);
      putReq = {
        expected_revision: expectedRev,
        item_revision: nextRev,
        version: enc.version,
        nonce_b64: enc.nonce_b64,
        ciphertext_b64: enc.ciphertext_b64,
        deleted: true,
        updated_at: enc.updated_at,
      };
    }
    op.inFlightPut = putReq;
  }

  // Partial network failure #1: request dropped before reaching worker.
  if (allowFaults && rng.bool(0.1)) {
    metrics.faultsInjected++;
    return false;
  }

  const seqBefore = (
    sqlite.db.prepare("SELECT sync_seq FROM vault_meta WHERE id = 1").get() as { sync_seq: number }
  ).sync_seq;

  const wasRetry = Boolean(
    (
      sqlite.db
        .prepare("SELECT 1 AS ok FROM items WHERE id = ? AND item_revision = ? AND nonce_b64 = ?")
        .get(op.itemId, putReq.item_revision, putReq.nonce_b64) as { ok?: number } | undefined
    )?.ok,
  );

  const res = await callWorker(env, "PUT", `/api/items/${encodeURIComponent(op.itemId)}`, dev.token, putReq);

  const seqAfter = (
    sqlite.db.prepare("SELECT sync_seq FROM vault_meta WHERE id = 1").get() as { sync_seq: number }
  ).sync_seq;

  if (res.status === 200) {
    if (putReq.deleted) {
      everTombstoned.add(op.itemId);
      if (!wasRetry) metrics.tombstonesCreated++;
    }
    if (wasRetry) {
      // Exact idempotent retry MUST NOT bump sync_seq!
      expect(seqAfter).toBe(seqBefore);
      metrics.idempotentRetries++;
    } else {
      expect(seqAfter).toBe(seqBefore + 1);
      metrics.putsSucceeded++;
    }

    // Partial network failure #2: server committed, but HTTP 200 dropped before client received it!
    // Leave `op.inFlightPut` intact so the next flush replays the exact same PUT verbatim!
    if (allowFaults && rng.bool(0.24)) {
      metrics.faultsInjected++;
      return false;
    }

    const body = res.json as { item_revision: number; sync_seq: number };
    dev.revisions.set(op.itemId, body.item_revision);
    dev.outbox.splice(idx, 1);
    if (putReq.deleted) {
      dev.serverSnapshot.delete(op.itemId);
      dev.items.delete(op.itemId);
      dev.tombstoned.add(op.itemId);
    } else if (op.localItem) {
      dev.serverSnapshot.set(op.itemId, op.localItem);
      // Do NOT overwrite a newer pending local edit in `dev.outbox` with an older committed PUT!
      const newerPending = [...dev.outbox].reverse().find((o) => o.itemId === op.itemId && o.kind === "upsert" && o.localItem);
      dev.items.set(op.itemId, newerPending?.localItem ?? op.localItem);
    }
    if (body.sync_seq === dev.lastSyncSeq + 1) {
      dev.lastSyncSeq = body.sync_seq;
    }
    return true;
  }

  if (res.status === 409) {
    // 409 conflict MUST NEVER bump vault_meta.sync_seq!
    expect(seqAfter).toBe(seqBefore);
    metrics.conflictsResolved++;

    const serverItem = res.json.server_item as EncryptedItem | null;
    if (!serverItem) {
      // Stale delete/update for an item that never existed on server (rev 0).
      dev.outbox.splice(idx, 1);
      return true;
    }

    const decryptedServer = await decryptSimEntry(dev.vaultKey, serverItem);
    dev.revisions.set(serverItem.id, serverItem.revision);

    if (decryptedServer.kind === "tombstone") {
      everTombstoned.add(serverItem.id);
      dev.serverSnapshot.delete(serverItem.id);
      dev.items.delete(serverItem.id);
      dev.tombstoned.add(serverItem.id);

      if (op.kind === "delete") {
        // Both deleted -> accept tombstone, done!
        dev.outbox.splice(idx, 1);
      } else if (op.localItem) {
        // Edit-vs-Tombstone race: tombstone stays strictly terminal on original ID;
        // preserve local edit as a deterministic conflict copy so 0 edits are silently dropped!
        const copy: SimItem = {
          ...op.localItem,
          id: await deterministicConflictCopyId(serverItem.id, op.localItem),
          title: op.localItem.title.endsWith(" (Conflict Copy)")
            ? op.localItem.title
            : `${op.localItem.title} (Conflict Copy)`,
        };
        metrics.conflictCopiesCreated++;
        dev.outbox[idx] = {
          kind: "upsert",
          itemId: copy.id,
          baseRevision: 0,
          base: null,
          localItem: copy,
        };
      }
      return true;
    }

    // Server holds a live item at `serverItem.revision`.
    dev.serverSnapshot.set(serverItem.id, decryptedServer.item);
    if (op.kind === "upsert" && op.localItem) {
      // Deterministic 3-way + LWW + password_history + collection-union merge!
      const merged = await mergeConflictingItems(op.base, op.localItem, decryptedServer.item);
      dev.outbox[idx] = {
        kind: "upsert",
        itemId: serverItem.id,
        baseRevision: serverItem.revision,
        base: decryptedServer.item,
        localItem: merged,
      };
      const newerPending = [...dev.outbox].reverse().find((o) => o.itemId === serverItem.id && o.kind === "upsert" && o.localItem);
      dev.items.set(serverItem.id, newerPending?.localItem ?? merged);
      return true;
    }
    dev.items.set(serverItem.id, decryptedServer.item);

    // Delete-vs-LiveEdit race: server has a concurrent unseen edit -> preserve server's edit
    // as a conflict copy and rebase the tombstone onto `serverItem.revision`!
    const preservedCopy: SimItem = {
      ...decryptedServer.item,
      id: await deterministicConflictCopyId(op.itemId, decryptedServer.item),
      title: decryptedServer.item.title.endsWith(" (Conflict Copy)")
        ? decryptedServer.item.title
        : `${decryptedServer.item.title} (Conflict Copy)`,
    };
    metrics.conflictCopiesCreated++;
    dev.outbox[idx] = {
      kind: "delete",
      itemId: op.itemId,
      baseRevision: serverItem.revision,
      base: null,
      deletedAt: op.deletedAt ?? dev.nowIso(serverClockSec),
    };
    dev.outbox.push({
      kind: "upsert",
      itemId: preservedCopy.id,
      baseRevision: 0,
      base: null,
      localItem: preservedCopy,
    });
    return true;
  }

  throw new Error(`Unexpected PUT status ${res.status}: ${JSON.stringify(res.json)}`);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------
describe("worker sync engine & 1,000+ history chaos simulator", () => {
  it("enforces terminal tombstones, zero phantom sync_seq gaps on 409, idempotent retries, and atomic 1-RTT login+sync", async () => {
    const rng = new Rng(0x4348_414f);
    const { env, sqlite } = createTestEnv();
    try {
      const { authKeyB64, vaultKey, tokens } = await bootstrapVault(env, rng);
      const token = tokens[0]!;
      const itemId = rng.uuid();

      const item: SimItem = {
        id: itemId,
        type: "login",
        title: "Bank",
        domains: ["bank.example.com"],
        username: "nick",
        password: "pw1",
        password_history: [],
        favorite: false,
        preferred_for_domain: false,
        tags: ["finance"],
        agent_policy: "deny",
        notes: "initial",
        created_at: "2026-11-29T00:00:00.000Z",
        updated_at: "2026-11-29T00:00:00.000Z",
      };

      // 1. Create rev 1 -> sync_seq = 1
      const enc1 = await encryptSimItem(vaultKey, item, 1, item.updated_at, rng);
      const put1: PutItemRequest = {
        expected_revision: 0,
        item_revision: 1,
        version: "vw-v1",
        nonce_b64: enc1.nonce_b64,
        ciphertext_b64: enc1.ciphertext_b64,
        deleted: false,
        updated_at: enc1.updated_at,
      };
      const r1 = await callWorker(env, "PUT", `/api/items/${itemId}`, token, put1);
      expect(r1.status).toBe(200);
      expect(r1.json.sync_seq).toBe(1);

      // 2. Exact idempotent retry of put1 -> returns 200 with same sync_seq=1 (no bump!)
      const r1Retry = await callWorker(env, "PUT", `/api/items/${itemId}`, token, put1);
      expect(r1Retry.status).toBe(200);
      expect(r1Retry.json.sync_seq).toBe(1);

      // 3. Stale conflicting PUT -> returns 409 and MUST NOT bump sync_seq!
      const encConflict = await encryptSimItem(vaultKey, { ...item, title: "Stale" }, 1, item.updated_at, rng);
      const rConflict = await callWorker(env, "PUT", `/api/items/${itemId}`, token, {
        expected_revision: 0,
        item_revision: 1,
        version: "vw-v1",
        nonce_b64: encConflict.nonce_b64,
        ciphertext_b64: encConflict.ciphertext_b64,
        deleted: false,
        updated_at: encConflict.updated_at,
      });
      expect(rConflict.status).toBe(409);
      expect(rConflict.json.code).toBe("revision_conflict");
      const seqAfterConflict = (
        sqlite.db.prepare("SELECT sync_seq FROM vault_meta WHERE id = 1").get() as { sync_seq: number }
      ).sync_seq;
      expect(seqAfterConflict).toBe(1);

      // 4. Upload attachment + write tombstone at rev 2 -> attachment deleted, sync_seq = 2
      const attId = rng.uuid();
      const attPut = await callWorker(env, "PUT", `/api/attachments/${attId}`, token, {
        item_id: itemId,
        version: "vw-v1",
        nonce_b64: bytesToBase64(rng.bytes(12)),
        ciphertext_b64: bytesToBase64(rng.bytes(48)),
        size_bytes: 32,
        created_at: "2026-11-29T00:00:30.000Z",
      });
      expect(attPut.status).toBe(200);

      const tomb2 = await encryptSimTombstone(vaultKey, itemId, 2, "2026-11-29T00:01:00.000Z", rng);
      const r2 = await callWorker(env, "PUT", `/api/items/${itemId}`, token, {
        expected_revision: 1,
        item_revision: 2,
        version: "vw-v1",
        nonce_b64: tomb2.nonce_b64,
        ciphertext_b64: tomb2.ciphertext_b64,
        deleted: true,
        updated_at: tomb2.updated_at,
      });
      expect(r2.status).toBe(200);
      expect(r2.json.sync_seq).toBe(2);

      // Attachment must be wiped when tombstone commits.
      const attGet = await callWorker(env, "GET", `/api/attachments/${attId}`, token);
      expect(attGet.status).toBe(404);

      // 5. Adversarial tombstone resurrection attempt at expected_revision=2, deleted=false -> MUST fail 409 item_deleted!
      const encResurrect = await encryptSimItem(vaultKey, { ...item, title: "Zombie" }, 3, "2026-11-29T00:02:00.000Z", rng);
      const rZombie = await callWorker(env, "PUT", `/api/items/${itemId}`, token, {
        expected_revision: 2,
        item_revision: 3,
        version: "vw-v1",
        nonce_b64: encResurrect.nonce_b64,
        ciphertext_b64: encResurrect.ciphertext_b64,
        deleted: false,
        updated_at: encResurrect.updated_at,
      });
      expect(rZombie.status).toBe(409);
      expect(rZombie.json.code).toBe("item_deleted");
      expect((rZombie.json.server_item as EncryptedItem).deleted).toBe(true);
      expect((rZombie.json.server_item as EncryptedItem).revision).toBe(2);

      // sync_seq must still be 2!
      const seqAfterZombie = (
        sqlite.db.prepare("SELECT sync_seq FROM vault_meta WHERE id = 1").get() as { sync_seq: number }
      ).sync_seq;
      expect(seqAfterZombie).toBe(2);

      // 6. 1-RTT login with `since: 0` returns consistent snapshot sync_seq=2 and tombstone item.
      const loginSync = await callWorker(env, "POST", "/api/login", undefined, {
        auth_key_b64: authKeyB64,
        device_label: "fresh-device",
        since: 0,
      });
      expect(loginSync.status).toBe(200);
      const syncObj = loginSync.json.sync as { latest_sync_seq: number; items: EncryptedItem[] };
      expect(syncObj.latest_sync_seq).toBe(2);
      expect(syncObj.items.length).toBe(1);
      expect(syncObj.items[0]!.deleted).toBe(true);
    } finally {
      sqlite.close();
    }
  });

  it("proves strong eventual consistency across 1,050 multi-device chaos histories (0 corrupted, 0 resurrected tombstones, 0 dropped edits)", async () => {
    const historyCount = Number(process.env.VW_CHAOS_HISTORIES ?? 1050);
    const seed = Number(process.env.VW_CHAOS_SEED ?? 0x5657_c4a0);
    const masterRng = new Rng(seed);

    const metrics = {
      histories: 0,
      totalSteps: 0,
      putsSucceeded: 0,
      conflictsResolved: 0,
      idempotentRetries: 0,
      faultsInjected: 0,
      tombstonesCreated: 0,
      conflictCopiesCreated: 0,
    };

    for (let h = 0; h < historyCount; h++) {
      const rng = new Rng(masterRng.nextU32());
      const { env, sqlite } = createTestEnv();
      try {
        const { authKeyB64, vaultKey, tokens } = await bootstrapVault(env, rng);
        const deviceCount = rng.int(3, 5);
        const devices: SimDevice[] = [];
        for (let d = 0; d < deviceCount; d++) {
          // Extreme clock skew: -7200s (-2h) to +7200s (+2h), including negative & leap boundaries
          const skewSec = rng.int(-7200, 7200);
          devices.push(new SimDevice(`dev-${d}`, skewSec, tokens[d]!, vaultKey));
        }

        let serverClockSec = rng.pick([1_709_164_800, 1_764_374_400, 2_147_483_600]);
        const sharedItemIds = [rng.uuid(), rng.uuid(), rng.uuid()];
        const everTombstoned = new Set<string>();

        // Track every password & tag written by any device to prove 0 silently dropped edits.
        const writtenPasswords = new Map<string, Set<string>>();
        const writtenTags = new Map<string, Set<string>>();

        // Seed 1-2 initial items so concurrent edit & edit-vs-tombstone races happen immediately.
        const initialCount = rng.int(1, 2);
        for (let k = 0; k < initialCount; k++) {
          const id = sharedItemIds[k]!;
          const ts = devices[0]!.nowIso(serverClockSec);
          const pw = `init-pw-${h}-${k}`;
          const tag = `init-${k}`;
          const item: SimItem = {
            id,
            type: "login",
            title: `Item-${k}`,
            domains: [`site${k}.example.com`],
            username: `user${k}`,
            password: pw,
            password_history: [],
            favorite: false,
            preferred_for_domain: false,
            tags: [tag],
            agent_policy: "prompt",
            notes: `note-init-${k}`,
            created_at: ts,
            updated_at: ts,
          };
          writtenPasswords.set(id, new Set([pw]));
          writtenTags.set(id, new Set([tag]));
          devices[0]!.outbox.push({ kind: "upsert", itemId: id, baseRevision: 0, base: null, localItem: item });
          await flushOneOutboxOp(env, sqlite, devices[0]!, rng, serverClockSec, false, everTombstoned, metrics);
        }
        // Sync initial seed to most devices (leave 1 device stale on half the histories for extra races).
        for (let d = 0; d < deviceCount; d++) {
          if (d === 0 || rng.bool(0.75)) {
            await pullDevice(env, devices[d]!);
          }
        }

        const steps = rng.int(14, 24);
        for (let s = 0; s < steps; s++) {
          metrics.totalSteps++;
          serverClockSec += rng.int(1, 30);
          const dev = rng.pick(devices);
          const action = rng.int(0, 99);

          if (action < 12) {
            // Toggle offline / online partition
            dev.online = !dev.online;
          } else if (action < 48) {
            // Local edit (online or offline!) to an existing item or create on sharedItemIds
            const targetId = rng.pick(sharedItemIds);
            if (dev.tombstoned.has(targetId)) {
              // Device already knows this ID is permanently deleted; pick a fresh UUID instead.
              continue;
            }
            const latestPendingUpsert = [...dev.outbox]
              .reverse()
              .find((o) => o.itemId === targetId && o.kind === "upsert" && o.localItem);
            const existing = latestPendingUpsert?.localItem ?? dev.items.get(targetId) ?? null;
            const ts = dev.nowIso(serverClockSec);
            const editKind = rng.int(0, 3);
            let nextItem: SimItem;
            if (!existing) {
              const pw = `pw-${dev.id}-s${s}`;
              const tag = `tag-${dev.id}-s${s}`;
              nextItem = {
                id: targetId,
                type: "login",
                title: `Created-${dev.id}-${s}`,
                domains: [`${dev.id}.example.com`],
                username: `u-${dev.id}-${s}`,
                password: pw,
                password_history: [],
                favorite: rng.bool(),
                preferred_for_domain: rng.bool(),
                tags: [tag],
                agent_policy: "prompt",
                notes: `notes-${dev.id}-${s}`,
                created_at: ts,
                updated_at: ts,
              };
              if (!writtenPasswords.has(targetId)) writtenPasswords.set(targetId, new Set());
              if (!writtenTags.has(targetId)) writtenTags.set(targetId, new Set());
              writtenPasswords.get(targetId)!.add(pw);
              writtenTags.get(targetId)!.add(tag);
            } else {
              nextItem = {
                ...existing,
                domains: [...existing.domains],
                tags: [...existing.tags],
                password_history: existing.password_history.map((e) => ({ ...e })),
                updated_at: ts,
              };
              if (editKind === 0) {
                // Disjoint edit: notes + tag
                const tag = `tag-${dev.id}-s${s}`;
                nextItem.notes = `notes-${dev.id}-s${s}`;
                if (!nextItem.tags.includes(tag)) nextItem.tags.push(tag);
                if (!writtenTags.has(targetId)) writtenTags.set(targetId, new Set());
                writtenTags.get(targetId)!.add(tag);
              } else if (editKind === 1) {
                // Password rotation (adds old password to password_history!)
                const pw = `pw-${dev.id}-s${s}`;
                if (existing.password && existing.password !== pw) {
                  nextItem.password_history.unshift({ password: existing.password, changed_at: ts });
                  nextItem.password_history = nextItem.password_history.slice(0, 20);
                }
                nextItem.password = pw;
                if (!writtenPasswords.has(targetId)) writtenPasswords.set(targetId, new Set());
                writtenPasswords.get(targetId)!.add(pw);
              } else if (editKind === 2) {
                // Username + favorite edit
                nextItem.username = `user-${dev.id}-s${s}`;
                nextItem.favorite = !existing.favorite;
              } else {
                // Title + domain edit
                nextItem.title = `Title-${dev.id}-s${s}`;
                const dom = `sub-${s}.example.co.uk`;
                if (!nextItem.domains.includes(dom)) nextItem.domains.push(dom);
              }
            }

            // Coalesce into outbox if this device already has a pending offline upsert for targetId.
            const existingOutbox = dev.outbox.find((o) => o.itemId === targetId && o.kind === "upsert");
            if (existingOutbox && !existingOutbox.inFlightPut) {
              existingOutbox.localItem = nextItem;
            } else {
              dev.outbox.push({
                kind: "upsert",
                itemId: targetId,
                baseRevision: dev.revisions.get(targetId) ?? 0,
                base: existing ? { ...existing } : null,
                localItem: nextItem,
              });
            }
            dev.items.set(targetId, nextItem);
          } else if (action < 60) {
            // Offline or online permanent delete (tombstone race!)
            const targetId = rng.pick(sharedItemIds);
            if (!dev.tombstoned.has(targetId) && (dev.revisions.get(targetId) ?? 0) > 0) {
              dev.outbox.push({
                kind: "delete",
                itemId: targetId,
                baseRevision: dev.revisions.get(targetId) ?? 0,
                base: null,
                deletedAt: dev.nowIso(serverClockSec),
              });
            }
          } else if (action < 82) {
            // Flush one outbox op if online (with partial network failures & reordered pushes!)
            if (dev.online && dev.outbox.length > 0) {
              await flushOneOutboxOp(env, sqlite, dev, rng, serverClockSec, true, everTombstoned, metrics);
            }
          } else if (action < 96) {
            // Pull delta if online
            if (dev.online) {
              await pullDevice(env, dev);
            }
          } else {
            // 1-RTT login + piggybacked sync
            if (dev.online) {
              const loginRes = await callWorker(env, "POST", "/api/login", undefined, {
                auth_key_b64: authKeyB64,
                device_label: dev.id,
                since: dev.lastSyncSeq,
              });
              expect(loginRes.status).toBe(200);
              const syncPayload = loginRes.json.sync as { latest_sync_seq: number; items: EncryptedItem[] };
              const decrypted = await Promise.all(
                syncPayload.items.map((enc) => decryptSimEntry(dev.vaultKey, enc)),
              );
              await dev.applyPullResponse(syncPayload, decrypted);
            }
          }

          // Step-level invariant: 0 resurrected tombstones in D1!
          if (everTombstoned.size > 0) {
            const rows = sqlite.db
              .prepare("SELECT id, deleted FROM items")
              .all() as Array<{ id: string; deleted: number }>;
            for (const row of rows) {
              if (everTombstoned.has(row.id)) {
                expect(row.deleted, `Tombstone ${row.id} was resurrected mid-history ${h}!`).toBe(1);
              }
            }
          }
        }

        // -------------------------------------------------------------------
        // Quiescence Phase: reconnect all devices, drain all outboxes, pull to convergence
        // -------------------------------------------------------------------
        for (const dev of devices) dev.online = true;

        let guard = 0;
        while (devices.some((d) => d.outbox.length > 0)) {
          guard++;
          if (guard > 400) {
            throw new Error(`History ${h} failed to drain outboxes within 400 rounds`);
          }
          for (const dev of devices) {
            if (dev.outbox.length > 0) {
              await flushOneOutboxOp(env, sqlite, dev, rng, serverClockSec, false, everTombstoned, metrics);
            }
          }
        }
        // Final pull on every device
        for (const dev of devices) {
          await pullDevice(env, dev);
        }

        // -------------------------------------------------------------------
        // Quiescence Proof Assertions
        // -------------------------------------------------------------------
        const serverMeta = sqlite.db
          .prepare("SELECT sync_seq FROM vault_meta WHERE id = 1")
          .get() as { sync_seq: number };
        const serverRows = sqlite.db
          .prepare(
            "SELECT id, item_revision, sync_seq, version, nonce_b64, ciphertext_b64, deleted, updated_at FROM items ORDER BY id ASC",
          )
          .all() as Array<{
          id: string;
          item_revision: number;
          sync_seq: number;
          version: string;
          nonce_b64: string;
          ciphertext_b64: string;
          deleted: number;
          updated_at: string;
        }>;

        // 1. 0 Corrupted Items + 0 Resurrected Tombstones in D1
        const serverLiveItems = new Map<string, SimItem>();
        const serverTombstones = new Set<string>();
        for (const row of serverRows) {
          const enc: EncryptedItem = {
            id: row.id,
            revision: row.item_revision,
            version: row.version,
            nonce_b64: row.nonce_b64,
            ciphertext_b64: row.ciphertext_b64,
            deleted: row.deleted === 1,
            updated_at: row.updated_at,
          };
          const dec = await decryptSimEntry(vaultKey, enc);
          if (row.deleted === 1) {
            expect(dec.kind).toBe("tombstone");
            serverTombstones.add(row.id);
          } else {
            expect(dec.kind).toBe("item");
            expect(everTombstoned.has(row.id), `Tombstone ${row.id} resurrected at quiescence!`).toBe(false);
            if (dec.kind === "item") serverLiveItems.set(row.id, dec.item);
          }
        }
        for (const tid of everTombstoned) {
          expect(serverTombstones.has(tid)).toBe(true);
        }

        // 2. Strong Eventual Consistency across ALL devices
        const ref = devices[0]!;
        expect(ref.lastSyncSeq).toBe(serverMeta.sync_seq);
        expect(ref.items.size).toBe(serverLiveItems.size);
        for (const [id, sItem] of serverLiveItems) {
          expect(ref.items.get(id)).toEqual(sItem);
        }
        for (const dev of devices) {
          expect(dev.lastSyncSeq).toBe(ref.lastSyncSeq);
          expect(dev.items.size).toBe(ref.items.size);
          expect(dev.tombstoned.size).toBe(serverTombstones.size);
          for (const [id, item] of ref.items) {
            expect(dev.items.get(id)).toEqual(item);
          }
          for (const tid of serverTombstones) {
            expect(dev.tombstoned.has(tid)).toBe(true);
            expect(dev.items.has(tid)).toBe(false);
          }
        }

        // 3. 0 Silently Dropped Edits: every password written on a live item (not tombstoned)
        //    is either its final password, in password_history, or in a conflict copy!
        const allFinalPasswords = new Set<string>();
        const allFinalTags = new Set<string>();
        for (const item of serverLiveItems.values()) {
          allFinalPasswords.add(item.password);
          for (const hEntry of item.password_history) allFinalPasswords.add(hEntry.password);
          for (const tag of item.tags) allFinalTags.add(tag);
        }
        for (const [id, pws] of writtenPasswords) {
          if (serverLiveItems.has(id)) {
            const live = serverLiveItems.get(id)!;
            const livePws = new Set([live.password, ...live.password_history.map((e) => e.password)]);
            // Note: password_history caps at 20; within our 14-24 step histories, every password fits.
            if (pws.size <= 20) {
              for (const pw of pws) {
                expect(
                  livePws.has(pw) || allFinalPasswords.has(pw),
                  `History ${h}: password ${pw} on live item ${id} was silently dropped!`,
                ).toBe(true);
              }
            }
          }
        }
        for (const [id, tags] of writtenTags) {
          if (serverLiveItems.has(id)) {
            const live = serverLiveItems.get(id)!;
            for (const tag of tags) {
              expect(
                live.tags.includes(tag) || allFinalTags.has(tag),
                `History ${h}: tag ${tag} on live item ${id} was silently dropped!`,
              ).toBe(true);
            }
          }
        }

        metrics.histories++;
      } finally {
        sqlite.close();
      }
    }

    expect(metrics.histories).toBeGreaterThanOrEqual(1000);
    expect(metrics.putsSucceeded).toBeGreaterThan(5000);
    expect(metrics.conflictsResolved).toBeGreaterThan(500);
    expect(metrics.idempotentRetries).toBeGreaterThan(200);
    expect(metrics.tombstonesCreated).toBeGreaterThan(200);
    console.log("[CHAOS SYNC SUMMARY]", JSON.stringify(metrics));
  }, 120_000);
});
