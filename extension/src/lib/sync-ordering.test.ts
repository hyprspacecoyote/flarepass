// Orderings of offline edits, pulls, 409s, 503s and direct saves against a mock Worker, driving
// the real ExtensionVaultStore. From review round 4.
import { describe, expect, it } from "vitest";
import { bytesToBase64, callCore, randomBytes } from "./core.js";
import type { EncryptedItem, VaultItem } from "./types.js";
import { ExtensionVaultStore } from "./vault.js";

const enc = (key: Uint8Array, item: VaultItem, revision: number, at: string) =>
  callCore<{ encrypted: EncryptedItem }>({ op: "encrypt_item", vault_key_b64: bytesToBase64(key), item, revision, updated_at: at }).encrypted;
const tomb = (key: Uint8Array, id: string, revision: number, at: string) =>
  callCore<{ encrypted: EncryptedItem }>({ op: "encrypt_tombstone", vault_key_b64: bytesToBase64(key), item_id: id, revision, deleted_at: at }).encrypted;
const dec = (key: Uint8Array, e: EncryptedItem) => callCore<unknown>({ op: "decrypt_entry", vault_key_b64: bytesToBase64(key), encrypted: e });

function setup() {
  const local: Record<string, unknown> = {}, session: Record<string, unknown> = {};
  const area = (s: Record<string, unknown>) => ({
    get: async (k: string | string[] | null) => { if (k === null) return { ...s }; const ks = Array.isArray(k) ? k : [k]; const o: Record<string, unknown> = {}; for (const x of ks) if (x in s) o[x] = s[x]; return o; },
    set: async (i: Record<string, unknown>) => { Object.assign(s, JSON.parse(JSON.stringify(i))); },
    remove: async (k: string | string[]) => { for (const x of Array.isArray(k) ? k : [k]) delete s[x]; },
  });
  (globalThis as unknown as { chrome: unknown }).chrome = { storage: { local: area(local), session: area(session) } };
  const server = { seq: 0, rows: new Map<string, { enc: EncryptedItem; seq: number }>(), offline: false, putFails: false, puts: [] as string[], beforePut: null as null | ((id: string) => void) };
  (globalThis as unknown as { fetch: unknown }).fetch = async (url: string, init: { method?: string; body: string }) => {
    if (server.offline) throw new TypeError("Failed to fetch");
    const u = new URL(url);
    const json = (status: number, o: unknown) => ({ ok: status < 300, status, text: async () => JSON.stringify(o) });
    if (u.pathname === "/api/sync") {
      const since = Number(u.searchParams.get("since"));
      return json(200, { latest_sync_seq: server.seq, items: [...server.rows.values()].filter((r) => r.seq > since).map((r) => r.enc) });
    }
    if (u.pathname.startsWith("/api/items/") && init?.method === "PUT") {
      if (server.putFails) return json(503, { error: "unavailable" });
      if (server.beforePut) server.beforePut(decodeURIComponent(u.pathname.slice(11)));
      const id = decodeURIComponent(u.pathname.slice(11));
      const b = JSON.parse(init.body);
      const cur = server.rows.get(id);
      if ((cur?.enc.revision ?? 0) !== b.expected_revision || cur?.enc.deleted) return json(409, { error: "conflict" });
      server.seq++;
      server.rows.set(id, { enc: { id, revision: b.item_revision, version: b.version, nonce_b64: b.nonce_b64, ciphertext_b64: b.ciphertext_b64, deleted: b.deleted, updated_at: b.updated_at }, seq: server.seq });
      server.puts.push(id);
      return json(200, { id, item_revision: b.item_revision, sync_seq: server.seq });
    }
    return json(200, {});
  };
  return { local, session, server };
}

const base = (id: string, pw: string): VaultItem => ({ id, type: "login", title: "GitHub", domains: ["github.com"], username: "a", password: pw,
  favorite: false, preferred_for_domain: false, agent_policy: "prompt", created_at: "2026-01-01T00:00:00Z", updated_at: "2026-01-01T00:00:00Z" });

async function unlocked(key: Uint8Array, env: ReturnType<typeof setup>) {
  env.local["vw_meta_v2"] = { serverOrigin: "https://srv.example", pinnedKdf: null, metadata: null, lastSyncSeq: 0, lockTimeoutMinutes: 30 };
  env.session["vw_session_keys_v1"] = { vaultKeyB64: bytesToBase64(key), token: "tok", unlockedAt: Date.now() };
  const store = new ExtensionVaultStore();
  await store.hydrate();
  await store.sync();
  return store;
}
const pull = (env: ReturnType<typeof setup>, since: number) => ({ latest_sync_seq: env.server.seq, items: [...env.server.rows.values()].filter((r) => r.seq > since).map((r) => r.enc) });
const serverItem = (key: Uint8Array, env: ReturnType<typeof setup>, id: string) => dec(key, env.server.rows.get(id)!.enc) as { item: VaultItem };

describe("sync orderings", () => {
  it("S1: queued edit + pull (unlock with sync, no flush) then an online save of the same item: the phone's rename survives", async () => {
    const env = setup(); const key = randomBytes(32); const id = "11111111-1111-4111-8111-111111111111";
    env.server.seq = 1; env.server.rows.set(id, { enc: enc(key, base(id, "p1"), 1, "t"), seq: 1 });
    const store = await unlocked(key, env);
    env.server.offline = true;
    expect(await store.saveItem({ ...store.getItemById(id)!, notes: "edit 1" })).toEqual({ queued: true });
    env.server.offline = false;
    env.server.seq++; env.server.rows.set(id, { enc: enc(key, { ...base(id, "p1"), title: "Renamed on phone", updated_at: "2026-12-31T00:00:00Z" }, 2, "t2"), seq: env.server.seq });
    await store.applyPull(pull(env, 1)); // what unlockAndLogin does with loginRes.sync: no flush
    const shown = store.getItemById(id)!;
    expect(await store.saveItem({ ...shown, username: "b" })).toEqual({ queued: false });
    await store.sync();
    const s = serverItem(key, env, id);
    expect(s.item.title).toBe("Renamed on phone");
  });

  it("S2: stale queued edit flushed after a newer direct save from the same device resurrects a removed URI rule", async () => {
    const env = setup(); const key = randomBytes(32); const id = "22222222-2222-4222-8222-222222222222";
    env.server.seq = 1; env.server.rows.set(id, { enc: enc(key, base(id, "p1"), 1, "t"), seq: 1 });
    const store = await unlocked(key, env);
    env.server.offline = true;
    await store.saveItem({ ...store.getItemById(id)!, title: "Typo", uris: [{ uri: "https://evil.example", match_mode: "base_domain" }] });
    env.server.offline = false;
    // Back online before the 5-minute sync: user fixes the item (removes the URI, reverts the title).
    const cur = store.getItemById(id)!;
    expect(cur.uris?.length).toBe(1);
    expect(await store.saveItem({ ...cur, title: "GitHub", uris: [] })).toEqual({ queued: false });
    await store.sync();
    const s = serverItem(key, env, id);
    const it = s.item;
    expect(it.uris ?? []).toEqual([]);
    expect(it.title).toBe("GitHub");
  });

  it("S3: puts per flush of a clean queued edit (no double push)", async () => {
    const env = setup(); const key = randomBytes(32); const id = "33333333-3333-4333-8333-333333333333";
    env.server.seq = 1; env.server.rows.set(id, { enc: enc(key, base(id, "p1"), 1, "t"), seq: 1 });
    const store = await unlocked(key, env);
    env.server.offline = true;
    await store.saveItem({ ...store.getItemById(id)!, notes: "x" });
    await store.saveItem({ ...store.getItemById(id)!, notes: "y" });
    env.server.offline = false;
    env.server.puts = [];
    await store.sync();
    expect(env.server.puts).toEqual([id]);
    expect(env.server.rows.get(id)!.enc.revision).toBe(2);
    expect(await store.getPendingCount()).toBe(0);
  });

  it("S4: rebase-delete where the delete 409s after the copy is pushed", async () => {
    const env = setup(); const key = randomBytes(32); const id = "44444444-4444-4444-8444-444444444444";
    env.server.seq = 1; env.server.rows.set(id, { enc: enc(key, base(id, "p1"), 1, "t"), seq: 1 });
    const store = await unlocked(key, env);
    env.server.offline = true;
    await store.deleteItem(id);
    env.server.offline = false;
    env.server.seq++; env.server.rows.set(id, { enc: enc(key, { ...base(id, "p1"), title: "Phone edit 1" }, 2, "t2"), seq: env.server.seq });
    await store.applyPull(pull(env, 1));
    let injected = false;
    env.server.beforePut = (pid) => {
      if (pid === id && !injected) { injected = true; env.server.seq++; env.server.rows.set(id, { enc: enc(key, { ...base(id, "p1"), title: "Phone edit 2" }, 3, "t3"), seq: env.server.seq }); }
    };
    await store.sync();
    expect(env.server.rows.get(id)!.enc.deleted).toBe(true);
    expect(store.getItems().map((i) => i.title).sort()).toContain("Phone edit 2 (Conflict Copy)");
  });

  it("S5: merge 409 again (server moves during the merged push) — expected revisions of the replanned push", async () => {
    const env = setup(); const key = randomBytes(32); const id = "55555555-5555-4555-8555-555555555555";
    env.server.seq = 1; env.server.rows.set(id, { enc: enc(key, base(id, "p1"), 1, "t"), seq: 1 });
    const store = await unlocked(key, env);
    env.server.offline = true;
    await store.saveItem({ ...store.getItemById(id)!, notes: "mine" });
    env.server.offline = false;
    env.server.seq++; env.server.rows.set(id, { enc: enc(key, { ...base(id, "p1"), title: "T2" }, 2, "t2"), seq: env.server.seq });
    let n = 0;
    env.server.beforePut = (pid) => {
      if (pid === id && n++ === 0) { env.server.seq++; env.server.rows.set(id, { enc: enc(key, { ...base(id, "p1"), title: "T2", username: "phone-user" }, 3, "t3"), seq: env.server.seq }); }
    };
    await store.sync();
    const s = serverItem(key, env, id); const it = s.item;
    expect(it.title).toBe("T2"); expect(it.username).toBe("phone-user"); expect(it.notes).toBe("mine");
  });

  it("S6: edit enqueued during a flush survives and is pushed on the next flush", async () => {
    const env = setup(); const key = randomBytes(32); const id = "66666666-6666-4666-8666-666666666666";
    env.server.seq = 1; env.server.rows.set(id, { enc: enc(key, base(id, "p1"), 1, "t"), seq: 1 });
    const store = await unlocked(key, env);
    env.server.offline = true;
    await store.saveItem({ ...store.getItemById(id)!, notes: "first" });
    env.server.offline = false;
    let p: Promise<unknown> | null = null;
    env.server.beforePut = (pid) => {
      if (pid === id && !p) { env.server.putFails = true; p = store.saveItem({ ...store.getItemById(id)!, notes: "second" }); env.server.putFails = false; }
    };
    await store.sync(); await p;
    env.server.beforePut = null;
    await store.sync();
    const s = serverItem(key, env, id); const it = s.item;
    expect(it.notes).toBe("second");
  });

  it("S7: legacy queued delete (no baseRevision) of an item nobody else touched", async () => {
    const env = setup(); const key = randomBytes(32); const id = "77777777-7777-4777-8777-777777777777";
    env.server.seq = 1; env.server.rows.set(id, { enc: enc(key, base(id, "p1"), 1, "t"), seq: 1 });
    const store = await unlocked(key, env);
    const sealed = (store as unknown as { session: { sealPending: (id: string, p: string) => { nonce_b64: string; ciphertext_b64: string } } }).session.sealPending(id, JSON.stringify({ kind: "delete", itemId: id, deletedAt: new Date().toISOString() }));
    env.local["vw_pending_ops_v1"] = [{ itemId: id, ...sealed }];
    await store.sync();
    expect(store.getItems()).toEqual([]);
    expect(env.server.rows.get(id)!.enc.deleted).toBe(true);
  });
});
