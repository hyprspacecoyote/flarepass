// Orderings of offline edits, pulls, 409s, 503s and direct saves against a mock Worker, driving
// the real ExtensionVaultStore. From review round 4.
import { describe, expect, it } from "vitest";
import { bytesToBase64, callCore, importBitwardenJson, importGenericCsv, importOnePasswordJson, randomBytes } from "./core.js";
import type { EncryptedItem, VaultItem } from "./types.js";
import { ExtensionVaultStore } from "./vault.js";

const enc = (key: Uint8Array, item: VaultItem, revision: number, at: string) =>
  callCore<{ encrypted: EncryptedItem }>({ op: "encrypt_item", vault_key_b64: bytesToBase64(key), item, revision, updated_at: at }).encrypted;
const tomb = (key: Uint8Array, id: string, revision: number, at: string) =>
  callCore<{ encrypted: EncryptedItem }>({ op: "encrypt_tombstone", vault_key_b64: bytesToBase64(key), item_id: id, revision, deleted_at: at }).encrypted;
const dec = (key: Uint8Array, e: EncryptedItem) => callCore<unknown>({ op: "decrypt_entry", vault_key_b64: bytesToBase64(key), encrypted: e });

function setup() {
  const local: Record<string, unknown> = {}, session: Record<string, unknown> = {};
  const hooks = { onLocalSet: null as null | ((batch: Record<string, unknown>) => void), onLocalGet: null as null | ((k: unknown) => void) };
  const area = (s: Record<string, unknown>) => ({
    get: async (k: string | string[] | null) => { if (s === local) hooks.onLocalGet?.(k); if (k === null) return { ...s }; const ks = Array.isArray(k) ? k : [k]; const o: Record<string, unknown> = {}; for (const x of ks) if (x in s) o[x] = s[x]; return o; },
    set: async (i: Record<string, unknown>) => { Object.assign(s, JSON.parse(JSON.stringify(i))); if (s === local) hooks.onLocalSet?.(i); },
    remove: async (k: string | string[]) => { for (const x of Array.isArray(k) ? k : [k]) delete s[x]; },
  });
  (globalThis as unknown as { chrome: unknown }).chrome = { storage: { local: area(local), session: area(session) } };
  const server = { seq: 0, rows: new Map<string, { enc: EncryptedItem; seq: number }>(), offline: false, putFails: false, puts: [] as string[], held: [] as string[], beforePut: null as null | ((id: string) => void) };
  (globalThis as unknown as { __server: unknown }).__server = server;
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
  return { local, session, server, hooks };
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

/** Waits (a few event-loop turns at a time) until `cond` holds. */
async function until(cond: () => boolean | Promise<boolean>) {
  for (let i = 0; i < 500; i++) {
    if (await cond()) return;
    await new Promise((r) => setTimeout(r, 1));
  }
  throw new Error("condition never held");
}

/**
 * Holds the first PUT matching `which` (an id or a predicate) until `release()`: it reaches the
 * server only then. Held ids are listed in `server.held`.
 */
function holdFirstPut(which: string | ((id: string) => boolean)) {
  const server = (globalThis as unknown as { __server: { held: string[] } }).__server;
  const inner = (globalThis as unknown as { fetch: (u: string, i: unknown) => Promise<unknown> }).fetch;
  let release = () => {};
  const gate = new Promise<void>((r) => (release = r));
  let held = false;
  (globalThis as unknown as { fetch: unknown }).fetch = async (url: string, init: { method?: string }) => {
    const u = new URL(url);
    const id = decodeURIComponent(u.pathname.slice(11));
    if (!held && init?.method === "PUT" && u.pathname.startsWith("/api/items/") && (typeof which === "string" ? id === which : which(id))) {
      held = true;
      server.held.push(id);
      await gate;
    }
    return inner(url, init);
  };
  return { release };
}

/** Whether the queue entry for `id` is no longer the one first seen (a later edit replaced it). */
const firstSeen = new Map<string, string>();
async function queueEntryChanged(env: ReturnType<typeof setup>, id: string): Promise<boolean> {
  const entry = (env.local["vw_pending_ops_v1"] as { itemId: string; nonce_b64: string }[] | undefined)?.find((e) => e.itemId === id);
  if (!entry) return false;
  if (!firstSeen.has(id)) firstSeen.set(id, entry.nonce_b64);
  return firstSeen.get(id) !== entry.nonce_b64;
}

/** Unlocks again on the same storage (a new store, as after a service worker restart). */
async function unlockAgain(key: Uint8Array, env: ReturnType<typeof setup>) {
  env.session["vw_session_keys_v1"] = { vaultKeyB64: bytesToBase64(key), token: "tok", unlockedAt: Date.now() };
  const store = new ExtensionVaultStore();
  await store.hydrate();
  return store;
}

describe("sync orderings", () => {
  it("S1: queued edit + pull (unlock with sync, no flush) then a save of the same item (it joins the queue and flushes): the phone's rename survives", async () => {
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

  it("S8: an edit queued while an earlier one is being merged with another device's change keeps that change", async () => {
    const env = setup(); const key = randomBytes(32); const id = "88888888-8888-4888-8888-888888888888";
    env.server.seq = 1; env.server.rows.set(id, { enc: enc(key, base(id, "p1"), 1, "t"), seq: 1 });
    const store = await unlocked(key, env);
    env.server.offline = true;
    await store.saveItem({ ...store.getItemById(id)!, notes: "first" });
    env.server.offline = false;
    // The phone renames the item; this device has not pulled it yet.
    env.server.seq++; env.server.rows.set(id, { enc: enc(key, { ...base(id, "p1"), title: "Renamed on phone", updated_at: "2026-12-31T00:00:00Z" }, 2, "t2"), seq: env.server.seq });
    // The first PUT 409s; while the merged edit is pushed, the user edits the item again.
    let puts = 0; let p: Promise<unknown> | null = null;
    env.server.beforePut = (pid) => {
      if (pid !== id || ++puts !== 2) return;
      env.server.putFails = true;
      p = store.saveItem({ ...store.getItemById(id)!, notes: "second" });
      env.server.putFails = false;
    };
    await store.sync(); await p;
    env.server.beforePut = null;
    await store.sync();
    const it = serverItem(key, env, id).item;
    expect(it.title).toBe("Renamed on phone");
    expect(it.notes).toBe("second");
    expect(await store.getPendingCount()).toBe(0);
  });

  it("S9: an edit of the merged item, made once it is shown and while the rest of the queue flushes, is kept (a revert of the phone's rename)", async () => {
    const env = setup(); const key = randomBytes(32);
    const a = "a1111111-1111-4111-8111-111111111111", b = "b2222222-2222-4222-8222-222222222222";
    env.server.seq = 2;
    env.server.rows.set(a, { enc: enc(key, base(a, "p1"), 1, "t"), seq: 1 });
    env.server.rows.set(b, { enc: enc(key, base(b, "p1"), 1, "t"), seq: 2 });
    const store = await unlocked(key, env);
    env.server.offline = true;
    await store.saveItem({ ...store.getItemById(a)!, notes: "first" });
    await store.saveItem({ ...store.getItemById(b)!, notes: "b" });
    env.server.offline = false;
    env.server.seq++; env.server.rows.set(a, { enc: enc(key, { ...base(a, "p1"), title: "Renamed on phone", updated_at: "2026-02-01T00:00:00Z" }, 2, "t2"), seq: env.server.seq });
    await store.applyPull(pull(env, 2));
    let p: Promise<unknown> | null = null; let shownTitle = "";
    env.server.beforePut = (pid) => {
      if (pid !== b || p) return;
      // A's merge has landed and is shown; the user undoes the phone's rename.
      const shown = store.getItemById(a)!;
      shownTitle = shown.title;
      p = store.saveItem({ ...shown, title: "GitHub" });
    };
    await store.sync(); await p;
    env.server.beforePut = null;
    await store.sync();
    expect(shownTitle).toBe("Renamed on phone");
    const it = serverItem(key, env, a).item;
    expect(it.notes).toBe("first");
    expect(it.title).toBe("GitHub");
    expect(await store.getPendingCount()).toBe(0);
  });

  it("S10: while a merged edit is being stored, the item still shows the queued edit, not the merge", async () => {
    const env = setup(); const key = randomBytes(32); const id = "a0000000-1111-4111-8111-111111111111";
    env.server.seq = 1; env.server.rows.set(id, { enc: enc(key, base(id, "p1"), 1, "t"), seq: 1 });
    const store = await unlocked(key, env);
    env.server.offline = true;
    await store.saveItem({ ...store.getItemById(id)!, notes: "first" });
    env.server.offline = false;
    env.server.seq++; env.server.rows.set(id, { enc: enc(key, { ...base(id, "p1"), title: "Renamed on phone", updated_at: "2026-02-01T00:00:00Z" }, 2, "t2"), seq: env.server.seq });
    const seen: string[] = [];
    env.hooks.onLocalSet = (batch) => {
      const queued = Array.isArray(env.local["vw_pending_ops_v1"]) && (env.local["vw_pending_ops_v1"] as unknown[]).length > 0;
      if (queued && `vw_item:${id}` in batch) seen.push(`${store.getItemById(id)!.title}/${store.getItemById(id)!.notes}`);
    };
    await store.sync();
    env.hooks.onLocalSet = null;
    // The merged write (revision 3) is stored while the queue entry still exists: the user must not see it yet.
    expect(seen.length).toBeGreaterThan(0);
    expect(seen.every((s) => s === "GitHub/first")).toBe(true);
    expect(store.getItemById(id)!.title).toBe("Renamed on phone");
    expect(store.getItemById(id)!.notes).toBe("first");
    expect(await store.getPendingCount()).toBe(0);
  });

  it("S11: two saves of one item overlap; the older fails late (503) after the newer failed offline: the newer edit is kept", async () => {
    const env = setup(); const key = randomBytes(32); const id = "c1111111-1111-4111-8111-111111111111";
    env.server.seq = 1; env.server.rows.set(id, { enc: enc(key, base(id, "p1"), 1, "t"), seq: 1 });
    const store = await unlocked(key, env);
    const orig = globalThis.fetch as unknown as (u: string, i: unknown) => Promise<unknown>;
    let n = 0; let newer: Promise<unknown> | null = null;
    let secondPut = () => {}; const secondPutDone = new Promise<void>((r) => { secondPut = r; });
    (globalThis as unknown as { fetch: unknown }).fetch = async (url: string, init: { method?: string; body: string }) => {
      if (init?.method === "PUT") {
        n++;
        if (n === 1) {
          // The first save is in flight when the user saves again. The first answers 503 only
          // after the second has failed offline (or, when saves of one item wait for each
          // other, after a moment).
          newer = store.saveItem({ ...store.getItemById(id)!, notes: "second (newest)" });
          await Promise.race([secondPutDone, new Promise((r) => setTimeout(r, 50))]);
          return { ok: false, status: 503, text: async () => "{}" };
        }
        if (n === 2) { secondPut(); throw new TypeError("Failed to fetch"); }
      }
      return orig(url, init);
    };
    await store.saveItem({ ...store.getItemById(id)!, notes: "first (older)" });
    await newer;
    (globalThis as unknown as { fetch: unknown }).fetch = orig;
    expect(store.getItemById(id)!.notes).toBe("second (newest)");
    await store.sync();
    expect(serverItem(key, env, id).item.notes).toBe("second (newest)");
    expect(await store.getPendingCount()).toBe(0);
  });

  it("S12: move to Trash (slow, then 503) and delete forever meanwhile: the item stays deleted", async () => {
    const env = setup(); const key = randomBytes(32); const id = "c4444444-4444-4444-8444-444444444444";
    env.server.seq = 1; env.server.rows.set(id, { enc: enc(key, base(id, "p1"), 1, "t"), seq: 1 });
    const store = await unlocked(key, env);
    const orig = globalThis.fetch as unknown as (u: string, i: unknown) => Promise<unknown>;
    let n = 0; let del: Promise<unknown> | null = null;
    let secondPut = () => {}; const secondPutDone = new Promise<void>((r) => { secondPut = r; });
    (globalThis as unknown as { fetch: unknown }).fetch = async (url: string, init: { method?: string; body: string }) => {
      if (init?.method === "PUT") {
        n++;
        if (n === 1) {
          del = store.deleteItem(id);
          await Promise.race([secondPutDone, new Promise((r) => setTimeout(r, 50))]);
          return { ok: false, status: 503, text: async () => "{}" };
        }
        if (n === 2) { secondPut(); throw new TypeError("Failed to fetch"); }
      }
      return orig(url, init);
    };
    await store.trashItem(id);
    await del;
    (globalThis as unknown as { fetch: unknown }).fetch = orig;
    expect(store.getItems().map((i) => i.id)).not.toContain(id);
    await store.sync();
    expect(env.server.rows.get(id)!.enc.deleted).toBe(true);
    expect(store.getItems().map((i) => i.id)).not.toContain(id);
  });

  it("S13: a save that found the item queued, stored only after that edit landed merged, keeps the phone's rename", async () => {
    const env = setup(); const key = randomBytes(32); const id = "a0000000-2222-4111-8111-111111111111";
    env.server.seq = 1; env.server.rows.set(id, { enc: enc(key, base(id, "p1"), 1, "t"), seq: 1 });
    const store = await unlocked(key, env);
    env.server.offline = true;
    await store.saveItem({ ...store.getItemById(id)!, notes: "first" });
    env.server.offline = false;
    env.server.seq++; env.server.rows.set(id, { enc: enc(key, { ...base(id, "p1"), title: "Renamed on phone", updated_at: "2026-02-01T00:00:00Z" }, 2, "t2"), seq: env.server.seq });
    let p: Promise<unknown> | null = null; let shown = ""; let fired = false;
    env.hooks.onLocalGet = (k) => {
      if (fired || k !== "vw_pending_ops_v1" || env.server.rows.get(id)!.enc.revision !== 3) return;
      fired = true;
      const it = store.getItemById(id)!;
      shown = `${it.title}/${it.notes}`;
      p = store.saveItem({ ...it, notes: "second" });
    };
    await store.sync(); await p;
    env.hooks.onLocalGet = null;
    await store.sync();
    expect(shown).toBe("GitHub/first");
    const it = serverItem(key, env, id).item;
    expect(it.notes).toBe("second");
    expect(it.title).toBe("Renamed on phone");
    expect(await store.getPendingCount()).toBe(0);
  });

  it("S14: a direct save that fails (503) after a pull brought the phone's rename keeps the rename", async () => {
    const env = setup(); const key = randomBytes(32); const id = "a9000000-1111-4111-8111-111111111111";
    env.server.seq = 1; env.server.rows.set(id, { enc: enc(key, base(id, "p1"), 1, "t"), seq: 1 });
    const store = await unlocked(key, env);
    const orig = globalThis.fetch as unknown as (u: string, i: unknown) => Promise<unknown>;
    let n = 0;
    (globalThis as unknown as { fetch: unknown }).fetch = async (url: string, init: { method?: string; body: string }) => {
      if (init?.method === "PUT" && ++n === 1) {
        // While the save is in flight, the phone renames the item and a background sync pulls it.
        env.server.seq++; env.server.rows.set(id, { enc: enc(key, { ...base(id, "p1"), title: "Renamed on phone", updated_at: "2026-02-01T00:00:00Z" }, 2, "t2"), seq: env.server.seq });
        await store.sync();
        return { ok: false, status: 503, text: async () => "{}" };
      }
      return orig(url, init);
    };
    expect(await store.saveItem({ ...store.getItemById(id)!, notes: "mine" })).toEqual({ queued: true });
    (globalThis as unknown as { fetch: unknown }).fetch = orig;
    await store.sync();
    const it = serverItem(key, env, id).item;
    expect(it.notes).toBe("mine");
    expect(it.title).toBe("Renamed on phone");
  });

  it("S15: a delete that found an edit queued, stored after that edit landed as queued, leaves no conflict copy", async () => {
    const env = setup(); const key = randomBytes(32); const id = "a9000000-2222-4111-8111-111111111111";
    env.server.seq = 1; env.server.rows.set(id, { enc: enc(key, base(id, "p1"), 1, "t"), seq: 1 });
    const store = await unlocked(key, env);
    env.server.offline = true;
    await store.saveItem({ ...store.getItemById(id)!, notes: "first" });
    env.server.offline = false;
    let p: Promise<unknown> | null = null; let fired = false;
    env.hooks.onLocalGet = (k) => {
      if (fired || k !== "vw_pending_ops_v1" || env.server.rows.get(id)!.enc.revision !== 2) return;
      fired = true;
      p = store.deleteItem(id);
    };
    await store.sync(); await p;
    env.hooks.onLocalGet = null;
    await store.sync();
    expect(env.server.rows.get(id)!.enc.deleted).toBe(true);
    expect(store.getItems().map((i) => i.title)).toEqual([]);
    expect(await store.getPendingCount()).toBe(0);
  });

  it("S16: moving an item to Trash while a save of it is in flight keeps that save's edit", async () => {
    const env = setup(); const key = randomBytes(32); const id = "a1600000-1111-4111-8111-111111111111";
    env.server.seq = 1; env.server.rows.set(id, { enc: enc(key, base(id, "p1"), 1, "t"), seq: 1 });
    const store = await unlocked(key, env);
    let trash: Promise<unknown> | null = null;
    env.server.beforePut = (pid) => {
      if (pid === id && !trash) trash = store.trashItem(id);
    };
    await store.saveItem({ ...store.getItemById(id)!, notes: "edited" });
    await trash;
    env.server.beforePut = null;
    const it = serverItem(key, env, id).item;
    expect(it.notes).toBe("edited");
    expect(it.trashed_at).toBeTruthy();
  });

  it("S17: a favorite toggle (a one-field change) while a password save is in flight keeps the new password", async () => {
    const env = setup(); const key = randomBytes(32); const id = "b1000000-1111-4111-8111-111111111111";
    env.server.seq = 1; env.server.rows.set(id, { enc: enc(key, base(id, "p1"), 1, "t"), seq: 1 });
    const store = await unlocked(key, env);
    let fav: Promise<unknown> | null = null;
    env.server.beforePut = (pid) => {
      // What UPDATE_ITEM_META does.
      if (pid === id && !fav) fav = store.updateItem(id, (existing) => ({ ...existing, favorite: true }));
    };
    await store.saveItem({ ...store.getItemById(id)!, password: "p2-new" });
    await fav;
    env.server.beforePut = null;
    const it = serverItem(key, env, id).item;
    expect(it.favorite).toBe(true);
    expect(it.password).toBe("p2-new");
  });

  it("S18: a lock while a landed queued edit is being settled leaves no item contents in memory", async () => {
    const env = setup(); const key = randomBytes(32);
    const id = "b1000000-1111-4111-8111-111111111111", id2 = "b1000000-2222-4111-8111-111111111111";
    env.server.seq = 2;
    env.server.rows.set(id, { enc: enc(key, base(id, "p1"), 1, "t"), seq: 1 });
    env.server.rows.set(id2, { enc: enc(key, base(id2, "p2"), 1, "t"), seq: 2 });
    const store = await unlocked(key, env);
    env.server.offline = true;
    await store.saveItem({ ...store.getItemById(id)!, password: "SECRET-AFTER-LOCK" });
    await store.saveItem({ ...store.getItemById(id2)!, notes: "x" });
    env.server.offline = false;
    let locked: Promise<unknown> | null = null;
    env.hooks.onLocalSet = (batch) => {
      // The settle step of the first landed edit writes the queue (the second entry remains).
      if (!locked && "vw_pending_ops_v1" in batch && (batch["vw_pending_ops_v1"] as unknown[]).length === 1) locked = store.lock(false);
    };
    await store.sync().catch(() => 0);
    await locked;
    env.hooks.onLocalSet = null;
    expect(store.isUnlocked()).toBe(false);
    const ll = (store as unknown as { lastLanded: Map<string, unknown> }).lastLanded;
    expect(JSON.stringify([...ll.values()])).not.toContain("SECRET-AFTER-LOCK");
  });

  it("S19: Empty Trash started while a Restore of the item is in flight keeps the restored item", async () => {
    const env = setup(); const key = randomBytes(32); const id = "b2000000-1111-4111-8111-111111111111";
    env.server.seq = 1; env.server.rows.set(id, { enc: enc(key, { ...base(id, "p1"), trashed_at: "2026-01-02T00:00:00Z" }, 1, "t"), seq: 1 });
    const store = await unlocked(key, env);
    let empty: Promise<unknown> | null = null;
    env.server.beforePut = (pid) => { if (pid === id && !empty) empty = store.emptyTrash(); };
    await store.restoreItem(id);
    await empty;
    env.server.beforePut = null;
    // The user restored the item; it should not be gone for good.
    expect(env.server.rows.get(id)!.enc.deleted).toBe(false);
  });

  it("S20: an Ente Auth import adds TOTP to the matching login and creates the rest, and returns only counts", async () => {
    const env = setup(); const key = randomBytes(32); const id = "c2000000-1111-4111-8111-111111111111";
    env.server.seq = 1; env.server.rows.set(id, { enc: enc(key, base(id, "p1"), 1, "t"), seq: 1 });
    const store = await unlocked(key, env);
    const res = await store.importEnte(
      "otpauth://totp/GitHub:a?secret=JBSWY3DPEHPK3PXP&issuer=GitHub\notpauth://totp/Other:z?secret=JBSWY3DPEHPK3PXP&issuer=Other\n",
    );
    expect(Object.keys(res).sort()).toEqual(["created", "merged", "warnings"]);
    expect(JSON.stringify(res)).not.toContain("p1");
    expect(res).toMatchObject({ merged: 1, created: 1 });
    expect(serverItem(key, env, id).item.totp).toBeTruthy();
    expect(env.server.rows.size).toBe(2);
    expect(store.getItems().filter((i) => i.totp).length).toBe(2);
  });

  it("S21: a lock while an attachment's item save is in flight keeps the uploaded file the saved item lists", async () => {
    const env = setup(); const key = randomBytes(32); const id = "a1a1a1a1-1111-4111-8111-111111111111";
    env.server.seq = 1; env.server.rows.set(id, { enc: enc(key, base(id, "p1"), 1, "t"), seq: 1 });
    const store = await unlocked(key, env);
    const inner = (globalThis as unknown as { fetch: (u: string, i: { method?: string; body: string }) => Promise<unknown> }).fetch;
    const attDeletes: string[] = [];
    (globalThis as unknown as { fetch: unknown }).fetch = async (url: string, init: { method?: string; body: string }) => {
      const u = new URL(url);
      if (u.pathname.startsWith("/api/attachments/") && init?.method === "DELETE") attDeletes.push(u.pathname);
      return inner(url, init);
    };
    env.server.beforePut = (pid) => { if (pid === id) void store.lock(false); };
    let err: unknown = null;
    let meta: { id: string } | null = null;
    try { meta = await store.uploadAttachment(id, "a.txt", "text/plain", new Uint8Array([1, 2, 3])); } catch (e) { err = e; }
    const s = serverItem(key, env, id);
    void err; void meta;
    expect((s.item.attachments ?? []).length).toBe(1);
    expect(attDeletes).toEqual([]);
  });

  it("S22: importing the same Bitwarden export again adds only what is not in the vault, and never overwrites", async () => {
    const env = setup(); const key = randomBytes(32);
    const store = await unlocked(key, env);
    const json = JSON.stringify({ items: [
      { id: "0b6e2f4c-1111-4111-8111-111111111111", type: 1, name: "GitHub", login: { username: "a", password: "from-bitwarden", uris: [{ uri: "https://github.com" }] } },
      { id: "0b6e2f4c-2222-4111-8111-111111111111", type: 1, name: "Bank", notes: "n", login: { username: "b", password: "pw", totp: "JBSWY3DPEHPK3PXP", uris: [{ uri: "https://bank.example" }] } },
    ] });
    // As the background imports: only new items, then save them.
    const importOnce = async () => {
      const { items, skipped } = store.newItemsOnly(importBitwardenJson(json).items);
      await store.saveItems(items);
      return { added: items.length, skipped };
    };
    expect(await importOnce()).toEqual({ added: 2, skipped: 0 });
    const first = store.getItems().find((i) => i.title === "GitHub")!;
    expect(first.id).not.toBe("0b6e2f4c-1111-4111-8111-111111111111");
    // The same export again, after the items went through the server and back: nothing added.
    await store.sync();
    expect(await importOnce()).toEqual({ added: 0, skipped: 2 });
    expect(store.getItems().length).toBe(2);
    // An item changed since: the export's version comes back as a separate item; the edit stays.
    await store.saveItem({ ...first, password: "changed-in-flarepass" });
    expect(await importOnce()).toEqual({ added: 1, skipped: 1 });
    expect(store.getItems().length).toBe(3);
    expect(store.getItemById(first.id)!.password).toBe("changed-in-flarepass");
  });

  it("S26: importing the same CSV or 1Password file again adds only what is not in the vault", async () => {
    const env = setup(); const key = randomBytes(32);
    const store = await unlocked(key, env);
    const csv = "name,url,username,password,totp\nGitHub,https://github.com,a,pw,JBSWY3DPEHPK3PXP\nGitHub,https://github.com,a,pw,JBSWY3DPEHPK3PXP\nBank,https://bank.example,b,pw2,\n";
    const onepux = JSON.stringify({ accounts: [{ vaults: [{ attrs: { name: "Personal" }, items: [{
      uuid: "11111111-1111-4111-8111-111111111111", favIndex: 1,
      overview: { title: "Stripe", url: "https://dashboard.stripe.com/login", tags: ["work"] },
      details: { loginFields: [{ designation: "username", value: "nick@example.com" }, { designation: "password", value: "stripe-pw" }] },
    }] }] }] });
    const importOnce = async (items: VaultItem[]) => {
      const r = store.newItemsOnly(items);
      await store.saveItems(r.items);
      return { added: r.items.length, skipped: r.skipped };
    };
    // The CSV repeats GitHub: imported once.
    expect(await importOnce(importGenericCsv(csv).items)).toEqual({ added: 2, skipped: 1 });
    expect(await importOnce(importOnePasswordJson(onepux).items)).toEqual({ added: 1, skipped: 0 });
    await store.sync();
    expect(await importOnce(importGenericCsv(csv).items)).toEqual({ added: 0, skipped: 3 });
    expect(await importOnce(importOnePasswordJson(onepux).items)).toEqual({ added: 0, skipped: 1 });
    expect(store.getItems().map((i) => i.title).sort()).toEqual(["Bank", "GitHub", "Stripe"]);
  });

  it("S23: a lock after a queued edit landed but before it was settled keeps the revert queued behind it", async () => {
    const env = setup(); const key = randomBytes(32); const id = "c2300000-1111-4111-8111-111111111111";
    env.server.seq = 1; env.server.rows.set(id, { enc: enc(key, base(id, "p1"), 1, "t"), seq: 1 });
    const store = await unlocked(key, env);
    env.server.offline = true;
    await store.saveItem({ ...store.getItemById(id)!, password: "p2" });
    env.server.offline = false;
    const { release } = holdFirstPut(id);
    // While the edit's PUT is in flight the user changes the password back; once that edit is
    // queued behind it, the server accepts the PUT, and the vault locks before it is settled.
    let revert: Promise<unknown> | null = null;
    let lockedAt: Promise<unknown> | null = null;
    env.hooks.onLocalSet = (batch) => {
      const landings = batch["vw_pending_landed_v1"] as Record<string, { confirmed: boolean }> | undefined;
      if (revert && !lockedAt && landings?.[id]?.confirmed) lockedAt = store.lock(false);
    };
    const flushing = store.sync().catch(() => 0);
    await until(() => env.server.held.length === 1);
    revert = store.saveItem({ ...store.getItemById(id)!, password: "p1" }).catch(() => null);
    await until(async () => (await queueEntryChanged(env, id)));
    release();
    await flushing; await revert; await lockedAt;
    env.hooks.onLocalSet = null;
    expect(store.isUnlocked()).toBe(false);
    expect(serverItem(key, env, id).item.password).toBe("p2");
    // Nothing readable was written for the record.
    expect(JSON.stringify(env.local["vw_pending_landed_v1"])).not.toContain("p2");

    const again = await unlockAgain(key, env);
    await again.sync();
    expect(serverItem(key, env, id).item.password).toBe("p1");
    expect(await again.getPendingCount()).toBe(0);
    expect(env.local["vw_pending_landed_v1"]).toEqual({});
  });

  it("S24: deleting an item while its offline edit is being saved as a conflict copy deletes the copy too", async () => {
    const env = setup(); const key = randomBytes(32); const id = "c2400000-1111-4111-8111-111111111111";
    env.server.seq = 1; env.server.rows.set(id, { enc: enc(key, base(id, "p1"), 1, "t"), seq: 1 });
    const store = await unlocked(key, env);
    env.server.offline = true;
    await store.saveItem({ ...store.getItemById(id)!, notes: "mine" });
    env.server.offline = false;
    // The phone deletes the item; this device has not pulled that.
    env.server.seq++; env.server.rows.set(id, { enc: tomb(key, id, 2, "t2"), seq: env.server.seq });
    // The flush saves the edit as a conflict copy; while that PUT is in flight, the user deletes the item.
    const { release } = holdFirstPut((pid) => pid !== id);
    const flushing = store.sync().catch(() => 0);
    await until(() => env.server.held.length === 1);
    const copyId = env.server.held[0]!;
    const deleting = store.deleteItem(id).catch(() => null);
    await until(async () => (await queueEntryChanged(env, id)));
    release();
    await flushing; await deleting;
    await store.sync();
    expect(env.server.rows.get(copyId)!.enc.deleted).toBe(true);
    expect(store.getItems()).toEqual([]);
    expect(await store.getPendingCount()).toBe(0);
  });

  it("S25: a use ranks the item first, stays in this browser, and never reaches the server or the item", async () => {
    const env = setup(); const key = randomBytes(32);
    const a = "c2500000-1111-4111-8111-111111111111", b = "c2500000-2222-4111-8111-111111111111";
    env.server.seq = 2;
    env.server.rows.set(a, { enc: enc(key, { ...base(a, "pa"), title: "Alpha" }, 1, "t"), seq: 1 });
    env.server.rows.set(b, { enc: enc(key, { ...base(b, "pb"), title: "Beta" }, 1, "t"), seq: 2 });
    const store = await unlocked(key, env);
    expect(store.matchForUrl("https://github.com/").map((i) => i.title)).toEqual(["Alpha", "Beta"]);
    const version = store.version;
    await store.markUsed(b);
    expect(store.version).toBeGreaterThan(version);
    expect(store.matchForUrl("https://github.com/").map((i) => i.title)).toEqual(["Beta", "Alpha"]);
    expect(store.search("").map((i) => i.title)).toEqual(["Beta", "Alpha"]);
    // Nothing was sent, queued or written into the item.
    expect(env.server.puts).toEqual([]);
    expect(await store.getPendingCount()).toBe(0);
    expect(store.getItemById(b)!.last_used_at).toBeUndefined();
    // The phone deletes the used item: no conflict copy, nothing comes back.
    env.server.seq++; env.server.rows.set(b, { enc: tomb(key, b, 2, "t2"), seq: env.server.seq });
    await store.sync();
    expect(store.getItems().map((i) => i.title)).toEqual(["Alpha"]);
    // Kept for the next unlock; unknown items and a locked vault record nothing.
    await store.markUsed(a);
    await store.markUsed("c2500000-9999-4111-8111-111111111111");
    expect(Object.keys(env.local["vw_item_uses_v1"] as object).sort()).toEqual([a, b].sort());
    await store.lock(false);
    await store.markUsed(a);
    const again = await unlockAgain(key, env);
    env.server.seq++; env.server.rows.set("c2500000-3333-4111-8111-111111111111", { enc: enc(key, { ...base("c2500000-3333-4111-8111-111111111111", "pc"), title: "Gamma" }, 1, "t"), seq: env.server.seq });
    await again.sync();
    expect(again.matchForUrl("https://github.com/").map((i) => i.title)).toEqual(["Alpha", "Gamma"]);
    expect(env.server.puts).toEqual([]);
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
