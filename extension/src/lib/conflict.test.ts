// The offline queue against a mock Worker (409 on stale revisions, optional 503 on PUT), driving
// the real ExtensionVaultStore. Covers conflicts found at push time and conflicts already pulled
// before the flush (the common case: unlock pulls, then flushes). From review rounds 2 and 3.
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
  const server = { seq: 0, rows: new Map<string, { enc: EncryptedItem; seq: number }>(), offline: false, putFails: false, puts: [] as string[] };
  (globalThis as unknown as { fetch: unknown }).fetch = async (url: string, init: { method?: string; body: string }) => {
    if (server.offline) throw new TypeError("Failed to fetch");
    const u = new URL(url);
    const json = (status: number, o: unknown) => ({ ok: status < 300, status, text: async () => JSON.stringify(o) });
    if (u.pathname === "/api/sync") {
      const since = Number(u.searchParams.get("since"));
      return json(200, { latest_sync_seq: server.seq, items: [...server.rows.values()].filter((r) => r.seq > since).map((r) => r.enc) });
    }
    if (u.pathname.startsWith("/api/items/") && init?.method === "PUT" && server.putFails) return json(503, { error: "unavailable" });
    if (u.pathname.startsWith("/api/items/") && init?.method === "PUT") {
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

describe("offline queue on 409 (core conflict policy)", () => {
  it("offline edit to an item the server deleted becomes a conflict copy", async () => {
    const env = setup(); const key = randomBytes(32); const id = "11111111-1111-4111-8111-111111111111";
    env.server.seq = 1; env.server.rows.set(id, { enc: enc(key, base(id, "p1"), 1, "t"), seq: 1 });
    const store = await unlocked(key, env);
    env.server.offline = true;
    expect(await store.saveItem({ ...store.getItemById(id)!, title: "GitHub edited", password: "p2" })).toEqual({ queued: true });
    expect(store.getItemById(id)?.password_history?.map((h) => h.password)).toEqual(["p1"]);
    env.server.offline = false;
    env.server.seq++; env.server.rows.set(id, { enc: tomb(key, id, 2, "t2"), seq: env.server.seq });
    await store.sync();
    const items = store.getItems();
    expect(store.getItemById(id)).toBeUndefined();
    expect(items).toHaveLength(1);
    expect(items[0]!.title).toBe("GitHub edited (Conflict Copy)");
    expect(await store.getPendingCount()).toBe(0);
  });

  it("offline password edit vs a rename and password change elsewhere: both edits survive (three-way merge)", async () => {
    const env = setup(); const key = randomBytes(32); const id = "22222222-2222-4222-8222-222222222222";
    env.server.seq = 1; env.server.rows.set(id, { enc: enc(key, base(id, "p1"), 1, "t"), seq: 1 });
    const store = await unlocked(key, env);
    env.server.offline = true;
    await store.saveItem({ ...store.getItemById(id)!, password: "mine" });
    env.server.offline = false;
    env.server.seq++; env.server.rows.set(id, { enc: enc(key, { ...base(id, "theirs"), title: "Renamed on phone" }, 2, "t2"), seq: env.server.seq });
    await store.sync();
    const got = store.getItemById(id)!;
    expect(got.title).toBe("Renamed on phone");
    expect(got.password).toBe("mine");
    expect(got.password_history?.map((h) => h.password)).toContain("theirs");
    expect(env.server.rows.get(id)!.enc.revision).toBe(3);
  });

  it("offline delete of an item edited elsewhere keeps the other edit as a conflict copy", async () => {
    const env = setup(); const key = randomBytes(32); const id = "55555555-5555-4555-8555-555555555555";
    env.server.seq = 1; env.server.rows.set(id, { enc: enc(key, base(id, "p1"), 1, "t"), seq: 1 });
    const store = await unlocked(key, env);
    env.server.offline = true;
    await store.deleteItem(id);
    env.server.offline = false;
    env.server.seq++; env.server.rows.set(id, { enc: enc(key, { ...base(id, "p1"), title: "Edited on phone" }, 2, "t2"), seq: env.server.seq });
    await store.sync();
    expect(store.getItemById(id)).toBeUndefined();
    expect(env.server.rows.get(id)!.enc.deleted).toBe(true);
    expect(store.getItems().map((i) => i.title)).toEqual(["Edited on phone (Conflict Copy)"]);
    expect(await store.getPendingCount()).toBe(0);
  });

  it("offline delete of an item the server also deleted is done", async () => {
    const env = setup(); const key = randomBytes(32); const id = "33333333-3333-4333-8333-333333333333";
    env.server.seq = 1; env.server.rows.set(id, { enc: enc(key, base(id, "p1"), 1, "t"), seq: 1 });
    const store = await unlocked(key, env);
    env.server.offline = true;
    await store.deleteItem(id);
    expect(store.getItemById(id)).toBeUndefined();
    env.server.offline = false;
    env.server.seq++; env.server.rows.set(id, { enc: tomb(key, id, 2, "t2"), seq: env.server.seq });
    const r = await store.sync();
    expect(r.flushed).toBe(1);
    expect(await store.getPendingCount()).toBe(0);
  });

  it("queue survives lock: flush without session keeps entries", async () => {
    const env = setup(); const key = randomBytes(32); const id = "44444444-4444-4444-8444-444444444444";
    env.server.seq = 1; env.server.rows.set(id, { enc: enc(key, base(id, "p1"), 1, "t"), seq: 1 });
    const store = await unlocked(key, env);
    env.server.offline = true;
    await store.saveItem({ ...store.getItemById(id)!, password: "x" });
    await store.lock(false);
    expect(await store.flushPendingOps()).toBe(0);
    expect(await store.getPendingCount()).toBe(1);
    // re-unlock via session, edit should be overlaid
    env.server.offline = false;
    env.session["vw_session_keys_v1"] = { vaultKeyB64: bytesToBase64(key), token: "tok", unlockedAt: Date.now() };
    await store.hydrate();
    expect(store.getItemById(id)?.password).toBe("x");
    await store.sync();
    expect(await store.getPendingCount()).toBe(0);
    expect(dec(key, env.server.rows.get(id)!.enc)).toBeTruthy();
  });

  it("a queued edit flushed after the other device's change was already pulled still merges", async () => {
    const env = setup(); const key = randomBytes(32); const id = "77777777-7777-4777-8777-777777777777";
    env.server.seq = 1; env.server.rows.set(id, { enc: enc(key, base(id, "p1"), 1, "t"), seq: 1 });
    const store = await unlocked(key, env);
    env.server.putFails = true;
    await store.saveItem({ ...store.getItemById(id)!, notes: "edit 1" });
    env.server.seq++; env.server.rows.set(id, { enc: enc(key, { ...base(id, "phone-pw"), title: "Renamed on phone", updated_at: "2026-12-31T00:00:00Z" }, 2, "t2"), seq: env.server.seq });
    await store.sync(); // the PUT fails, the pull of the phone's edit succeeds
    env.server.putFails = false;
    await store.sync();
    const got = store.getItemById(id)!;
    expect(got.title).toBe("Renamed on phone");
    expect(got.password).toBe("phone-pw");
    expect(got.notes).toBe("edit 1");
  });

  it("a second offline edit after such a pull keeps the first edit's base", async () => {
    const env = setup(); const key = randomBytes(32); const id = "66666666-6666-4666-8666-666666666666";
    env.server.seq = 1; env.server.rows.set(id, { enc: enc(key, base(id, "p1"), 1, "t"), seq: 1 });
    const store = await unlocked(key, env);
    env.server.putFails = true;
    expect(await store.saveItem({ ...store.getItemById(id)!, notes: "edit 1" })).toEqual({ queued: true });
    env.server.seq++; env.server.rows.set(id, { enc: enc(key, { ...base(id, "phone-pw"), title: "Renamed on phone", updated_at: "2026-12-31T00:00:00Z" }, 2, "t2"), seq: env.server.seq });
    await store.sync();
    expect(await store.saveItem({ ...store.getItemById(id)!, notes: "edit 2" })).toEqual({ queued: true });
    env.server.putFails = false;
    await store.sync();
    const got = store.getItemById(id)!;
    expect(got.notes).toBe("edit 2");
    expect(got.title).toBe("Renamed on phone");
    expect(got.password).toBe("phone-pw");
  });

  it("a queued delete flushed after the other device's edit was pulled keeps that edit as a conflict copy", async () => {
    const env = setup(); const key = randomBytes(32); const id = "88888888-8888-4888-8888-888888888888";
    env.server.seq = 1; env.server.rows.set(id, { enc: enc(key, base(id, "p1"), 1, "t"), seq: 1 });
    const store = await unlocked(key, env);
    env.server.putFails = true;
    await store.deleteItem(id);
    env.server.seq++; env.server.rows.set(id, { enc: enc(key, { ...base(id, "phone-pw"), title: "Edited on phone" }, 2, "t2"), seq: env.server.seq });
    await store.sync();
    env.server.putFails = false;
    await store.sync();
    expect(store.getItems().map((i) => i.title)).toEqual(["Edited on phone (Conflict Copy)"]);
    expect(env.server.rows.get(id)!.enc.deleted).toBe(true);
    expect(await store.getPendingCount()).toBe(0);
  });

  it("removing a URI rule offline stays removed when the other device renamed the item", async () => {
    const env = setup(); const key = randomBytes(32); const id = "99999999-9999-4999-8999-999999999999";
    const withUris = { ...base(id, "p1"), uris: [{ uri: "https://github.com", match_mode: "base_domain" as const }, { uri: "https://evil-old.example", match_mode: "base_domain" as const }] };
    env.server.seq = 1; env.server.rows.set(id, { enc: enc(key, withUris, 1, "t"), seq: 1 });
    const store = await unlocked(key, env);
    env.server.offline = true;
    await store.saveItem({ ...store.getItemById(id)!, uris: [{ uri: "https://github.com", match_mode: "base_domain" }] });
    env.server.offline = false;
    env.server.seq++; env.server.rows.set(id, { enc: enc(key, { ...withUris, title: "Renamed on phone", updated_at: "2026-12-31T00:00:00Z" }, 2, "t2"), seq: env.server.seq });
    await store.sync();
    const got = store.getItemById(id)!;
    expect(got.title).toBe("Renamed on phone");
    expect(got.uris?.map((u) => u.uri)).toEqual(["https://github.com"]);
    expect(store.matchForUrl("https://evil-old.example/login")).toEqual([]);
  });
});
