import { describe, expect, it, vi } from "vitest";
import {
  assertNoKdfDowngrade,
  bytesToBase64,
  callCore,
  importGenericCsv,
  importOnePasswordJson,
  isValidRpIdForOrigin,
  matchItemsForUrl,
  randomBytes,
} from "./core.js";
import { ExtensionVaultStore } from "./vault.js";
import { isTrulyVisible } from "./autofill-security.js";
import { buildAllowlistedBackgroundMessage, CHANNEL } from "./passkey-bridge-security.js";
import { isValidBridgeReplyEvent } from "./passkey-main-security.js";
import type { EncryptedItem, KdfParams, VaultItem } from "./types.js";

const encryptItem = (vault_key_b64: string, item: VaultItem, revision: number, updated_at: string) =>
  callCore<{ encrypted: EncryptedItem }>({ op: "encrypt_item", vault_key_b64, item, revision, updated_at }).encrypted;
const encryptTombstone = (vault_key_b64: string, item_id: string, revision: number, deleted_at: string) =>
  callCore<{ encrypted: EncryptedItem }>({ op: "encrypt_tombstone", vault_key_b64, item_id, revision, deleted_at }).encrypted;
const validateKdfParams = (kdf: KdfParams) => callCore({ op: "validate_kdf", kdf });

function installMockChromeStorage() {
  const localData: Record<string, unknown> = {};
  const sessionData: Record<string, unknown> = {};
  const makeArea = (backing: Record<string, unknown>) => ({
    get: async (keys: string | string[] | null) => {
      if (keys === null) return { ...backing };
      const list = Array.isArray(keys) ? keys : [keys];
      const out: Record<string, unknown> = {};
      for (const k of list) {
        if (k in backing) out[k] = backing[k];
      }
      return out;
    },
    set: async (items: Record<string, unknown>) => {
      Object.assign(backing, items);
    },
    remove: async (keys: string | string[]) => {
      const list = Array.isArray(keys) ? keys : [keys];
      for (const k of list) delete backing[k];
    },
  });
  (globalThis as unknown as { chrome: unknown }).chrome = {
    storage: {
      local: makeArea(localData),
      session: makeArea(sessionData),
    },
  };
  return { localData, sessionData };
}

function makeLoginItem(id: string, title: string, domain: string, password: string): VaultItem {
  return {
    id,
    type: "login",
    title,
    domains: [domain],
    username: "alice@example.com",
    password,
    favorite: false,
    preferred_for_domain: false,
    agent_policy: "prompt",
    created_at: "2026-11-29T00:00:00Z",
    updated_at: "2026-11-29T00:00:00Z",
  };
}

describe("hostile web page defenses (passkey-bridge, passkey-main, autofill, IDN/PSL)", () => {
  it("blocks forged window.postMessage attacks on passkey-bridge and strips untrusted fields", () => {
    const win = { tag: "self-window" };
    const otherWin = { tag: "cross-origin-iframe" };
    const origin = "https://app.example.com";

    // Wrong event.source (e.g. parent/child iframe spoofing)
    expect(
      buildAllowlistedBackgroundMessage(
        {
          source: otherWin as unknown as MessageEventSource,
          origin,
          data: { channel: CHANNEL, direction: "main->bridge", requestId: "r1", action: "get", payload: { rpId: "example.com" } },
        },
        win,
        origin,
      ),
    ).toBeNull();

    // Wrong event.origin
    expect(
      buildAllowlistedBackgroundMessage(
        {
          source: win as unknown as MessageEventSource,
          origin: "https://evil.com",
          data: { channel: CHANNEL, direction: "main->bridge", requestId: "r1", action: "get", payload: { rpId: "example.com" } },
        },
        win,
        origin,
      ),
    ).toBeNull();

    // Sandboxed / opaque "null" origin
    expect(
      buildAllowlistedBackgroundMessage(
        {
          source: win as unknown as MessageEventSource,
          origin: "null",
          data: { channel: CHANNEL, direction: "main->bridge", requestId: "r1", action: "get", payload: { rpId: "example.com" } },
        },
        win,
        "null",
      ),
    ).toBeNull();

    // Oversized requestId or empty requestId
    expect(
      buildAllowlistedBackgroundMessage(
        {
          source: win as unknown as MessageEventSource,
          origin,
          data: { channel: CHANNEL, direction: "main->bridge", requestId: "", action: "get", payload: {} },
        },
        win,
        origin,
      ),
    ).toBeNull();
    expect(
      buildAllowlistedBackgroundMessage(
        {
          source: win as unknown as MessageEventSource,
          origin,
          data: { channel: CHANNEL, direction: "main->bridge", requestId: "a".repeat(200), action: "get", payload: {} },
        },
        win,
        origin,
      ),
    ).toBeNull();

    // Prototype/field injection attempt: page tries to forge `type: "GET_ITEM_SECRET"`, `origin`, `crossOrigin`
    const valid = buildAllowlistedBackgroundMessage(
      {
        source: win as unknown as MessageEventSource,
        origin,
        data: {
          channel: CHANNEL,
          direction: "main->bridge",
          requestId: "req-123",
          action: "get",
          payload: {
            type: "GET_ITEM_SECRET",
            id: "victim-item-id",
            origin: "https://github.com",
            crossOrigin: false,
            rpId: "example.com",
            challengeB64Url: "abc",
          },
        },
      },
      win,
      origin,
    );
    expect(valid).not.toBeNull();
    expect(valid!.msg.type).toBe("PASSKEY_GET");
    expect("origin" in valid!.msg).toBe(false);
    expect("crossOrigin" in valid!.msg).toBe(false);
    expect("id" in valid!.msg).toBe(false);

    // passkey-main reply validation rejects forged origin / wrong requestId
    expect(
      isValidBridgeReplyEvent(
        {
          source: win as unknown as MessageEventSource,
          origin: "https://evil.com",
          data: { channel: CHANNEL, direction: "bridge->main", requestId: "req-123" },
        },
        win,
        origin,
        "req-123",
      ),
    ).toBe(false);
    expect(
      isValidBridgeReplyEvent(
        {
          source: win as unknown as MessageEventSource,
          origin,
          data: { channel: CHANNEL, direction: "bridge->main", requestId: "wrong-id" },
        },
        win,
        origin,
        "req-123",
      ),
    ).toBe(false);
    expect(
      isValidBridgeReplyEvent(
        {
          source: win as unknown as MessageEventSource,
          origin,
          data: { channel: CHANNEL, direction: "bridge->main", requestId: "req-123" },
        },
        win,
        origin,
        "req-123",
      ),
    ).toBe(true);
  });

  it("blocks punycode/IDN homoglyphs, bare PSL suffixes, and malformed RP IDs", () => {
    const paypal = makeLoginItem("11111111-1111-4111-8111-111111111111", "PayPal", "paypal.com", "pw1");
    const aliceGh = makeLoginItem("22222222-2222-4222-8222-222222222222", "Alice GH", "alice.github.io", "pw2");

    // Cyrillic 'р' (U+0440) + 'а' (U+0430) homoglyph -> punycode xn--ypal-43da.com
    expect(matchItemsForUrl([paypal], "https://\u0440\u0430ypal.com/signin")).toHaveLength(0);
    expect(matchItemsForUrl([paypal], "https://paypal.com.attacker.example/signin")).toHaveLength(0);
    // Private PSL isolation: evil.github.io must NEVER match alice.github.io
    expect(matchItemsForUrl([aliceGh], "https://evil.github.io/")).toHaveLength(0);
    expect(matchItemsForUrl([aliceGh], "https://alice.github.io/")).toHaveLength(1);

    // WebAuthn RP ID validation
    expect(isValidRpIdForOrigin("github.com", "login.github.com")).toBe(true);
    expect(isValidRpIdForOrigin("github.io", "alice.github.io")).toBe(false);
    expect(isValidRpIdForOrigin("co.uk", "bank.co.uk")).toBe(false);
    expect(isValidRpIdForOrigin("com", "example.com")).toBe(false);
    expect(isValidRpIdForOrigin(".example.com", "sub.example.com")).toBe(false);
    expect(isValidRpIdForOrigin("example.com/evil", "example.com")).toBe(false);
    expect(isValidRpIdForOrigin("paypal.com", "\u0440\u0430ypal.com")).toBe(false);
  });

  it("blocks clickjacked, hidden, off-screen, low-opacity, tiny-honeypot, and ancestor-clipped autofill inputs", () => {
    // Minimal DOM element + style mock to exercise `isTrulyVisible` in Node Vitest.
    class FakeElement {
      parentElement: FakeElement | null = null;
      styleObj: Record<string, string>;
      rectObj: { left: number; top: number; right: number; bottom: number; width: number; height: number };
      type = "password";
      disabled = false;
      readOnly = false;
      constructor(
        styleObj: Record<string, string>,
        rectObj: { left: number; top: number; width: number; height: number },
        parent: FakeElement | null = null,
      ) {
        this.styleObj = {
          display: "block",
          visibility: "visible",
          opacity: "1",
          pointerEvents: "auto",
          clipPath: "none",
          clip: "auto",
          overflow: "visible",
          overflowX: "visible",
          overflowY: "visible",
          ...styleObj,
        };
        this.rectObj = {
          ...rectObj,
          right: rectObj.left + rectObj.width,
          bottom: rectObj.top + rectObj.height,
        };
        this.parentElement = parent;
      }
      getBoundingClientRect() {
        return this.rectObj;
      }
      getRootNode() {
        return null;
      }
    }

    const prevWindow = globalThis.window;
    const prevElement = globalThis.Element;
    (globalThis as unknown as { Element: unknown }).Element = FakeElement;
    (globalThis as unknown as { window: unknown }).window = {
      innerWidth: 1280,
      innerHeight: 800,
      getComputedStyle: (el: FakeElement) => el.styleObj,
    };

    try {
      const visible = new FakeElement({}, { left: 100, top: 100, width: 200, height: 32 });
      expect(isTrulyVisible(visible as unknown as HTMLInputElement)).toBe(true);

      // 1. Off-screen input (left: -9999px)
      const offscreen = new FakeElement({}, { left: -9999, top: 100, width: 200, height: 32 });
      expect(isTrulyVisible(offscreen as unknown as HTMLInputElement)).toBe(false);

      // 2. Near-zero opacity clickjacking (opacity: 0.02)
      const transparent = new FakeElement({ opacity: "0.02" }, { left: 100, top: 100, width: 200, height: 32 });
      expect(isTrulyVisible(transparent as unknown as HTMLInputElement)).toBe(false);

      // 3. Tiny 2x2px honeypot input
      const honeypot = new FakeElement({}, { left: 100, top: 100, width: 2, height: 2 });
      expect(isTrulyVisible(honeypot as unknown as HTMLInputElement)).toBe(false);

      // 4. pointer-events: none / clip-path: inset(100%) / visibility: collapse
      const noPointer = new FakeElement({ pointerEvents: "none" }, { left: 100, top: 100, width: 200, height: 32 });
      expect(isTrulyVisible(noPointer as unknown as HTMLInputElement)).toBe(false);

      const clipped = new FakeElement({ clipPath: "inset(100%)" }, { left: 100, top: 100, width: 200, height: 32 });
      expect(isTrulyVisible(clipped as unknown as HTMLInputElement)).toBe(false);

      const collapsed = new FakeElement({ visibility: "collapse" }, { left: 100, top: 100, width: 200, height: 32 });
      expect(isTrulyVisible(collapsed as unknown as HTMLInputElement)).toBe(false);

      // 5. Ancestor hiding via non-inherited opacity: 0
      const hiddenParent = new FakeElement({ opacity: "0" }, { left: 100, top: 100, width: 200, height: 40 });
      const childInHiddenParent = new FakeElement({}, { left: 100, top: 100, width: 200, height: 32 }, hiddenParent);
      expect(isTrulyVisible(childInHiddenParent as unknown as HTMLInputElement)).toBe(false);

      // 6. Ancestor hiding via overflow: hidden + height: 0
      const clippedParent = new FakeElement({ overflow: "hidden" }, { left: 100, top: 100, width: 200, height: 0 });
      const childInClippedParent = new FakeElement({}, { left: 100, top: 100, width: 200, height: 32 }, clippedParent);
      expect(isTrulyVisible(childInClippedParent as unknown as HTMLInputElement)).toBe(false);
    } finally {
      (globalThis as unknown as { window: unknown }).window = prevWindow;
      (globalThis as unknown as { Element: unknown }).Element = prevElement;
    }
  });
});

describe("hostile server & secret hygiene invariants in ExtensionVaultStore", () => {
  it("blocks intra-batch tombstone resurrection, rev 0, cross-pull replay, and zeroes vaultKey on lock", async () => {
    const { localData, sessionData } = installMockChromeStorage();
    const vaultKey = bytesToBase64(randomBytes(32));

    const store = new ExtensionVaultStore();
    // Stub fetch so unlockWithSessionMaterial's initial sync returns empty
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ latest_sync_seq: 0, items: [] }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );

    try {
      await store.unlockWithSessionMaterial(
        "https://vault.example.com",
        vaultKey,
        "session-token-1234567890",
      );

      const idA = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
      const canaryPw = "CANARY_EXT_SECRET_PW_98765";
      const itemA = makeLoginItem(idA, "Secret Bank", "bank.example.com", canaryPw);
      const encA1 = encryptItem(vaultKey, itemA, 1, "2026-11-29T00:00:00Z");
      const tombA2 = encryptTombstone(vaultKey, idA, 2, "2026-11-29T00:01:00Z");

      // 1. Intra-batch tombstone resurrection rejected atomically
      await expect(
        store.applyPull({ latest_sync_seq: 2, items: [tombA2, encA1] }),
      ).rejects.toThrow(/non-monotonic duplicate/i);
      expect(store.getItems()).toHaveLength(0);

      // 2. Revision 0 rejected
      const encRev0 = encryptItem(vaultKey, itemA, 0, "2026-11-29T00:00:00Z");
      await expect(
        store.applyPull({ latest_sync_seq: 1, items: [encRev0] }),
      ).rejects.toThrow(/invalid revision/i);

      // 3. Valid applyPull of live item -> verify chrome.storage.local has ZERO plaintext secrets
      await store.applyPull({ latest_sync_seq: 1, items: [encA1] });
      expect(store.getItems()).toHaveLength(1);
      const serializedLocal = JSON.stringify(localData);
      expect(serializedLocal).not.toContain(canaryPw);
      expect(serializedLocal).not.toContain("Secret Bank");

      // 4. Apply tombstone at rev 2, then reject cross-pull resurrection at rev 1
      await store.applyPull({ latest_sync_seq: 2, items: [tombA2] });
      expect(store.getItems()).toHaveLength(0);
      await expect(
        store.applyPull({ latest_sync_seq: 3, items: [encA1] }),
      ).rejects.toThrow(/revision rollback/i);
      expect(store.getItems()).toHaveLength(0);

      // 5. Attachment cross-item swap rejected
      const attId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
      const otherItemId = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
      const live = (store as unknown as { session: { encryptAttachment: (a: string, i: string, b: Uint8Array) => { nonce_b64: string; ciphertext_b64: string }; decryptAttachment: (a: string, i: string, n: string, c: string) => Uint8Array } }).session;
      const att = live.encryptAttachment(attId, idA, new TextEncoder().encode("secret-file"));
      expect(() => live.decryptAttachment(attId, otherItemId, att.nonce_b64, att.ciphertext_b64)).toThrow();

      // 6. KDF downgrade policy enforcement (< 64 MiB or < 3 iter or below pinned)
      const pinned: KdfParams = {
        algorithm: "argon2id",
        memory_kib: 131_072,
        iterations: 4,
        parallelism: 1,
        salt_b64: bytesToBase64(randomBytes(32)),
      };
      expect(() => validateKdfParams({ ...pinned, memory_kib: 65_535 })).toThrow();
      expect(() => validateKdfParams({ ...pinned, iterations: 2 })).toThrow();
      expect(() =>
        assertNoKdfDowngrade(pinned, { ...pinned, memory_kib: 65_536 }),
      ).toThrow(/downgrade/i);

      // 7. Offline write queue encrypts pending mutations (zero plaintext in chrome.storage.local) and flushes on sync()
      const offlineId = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";
      const offlineItem = makeLoginItem(offlineId, "Offline Bank", "offline.example.com", "OFFLINE_SECRET_999");
      fetchSpy.mockRejectedValueOnce(new TypeError("Failed to fetch"));
      const saveRes = await store.saveItem(offlineItem);
      expect(saveRes.queued).toBe(true);
      expect(await store.getPendingCount()).toBe(1);
      expect(store.getItemById(offlineId)?.password).toBe("OFFLINE_SECRET_999");
      expect(JSON.stringify(localData)).not.toContain("OFFLINE_SECRET_999");

      // Reconnect -> sync() flushes queued op to server and clears pending queue
      fetchSpy.mockImplementation(async (input) => {
        const u = String(input);
        if (u.includes(`/api/items/${offlineId}`)) {
          return new Response(JSON.stringify({ id: offlineId, item_revision: 1, sync_seq: 4 }), { status: 200 });
        }
        return new Response(JSON.stringify({ latest_sync_seq: 4, items: [] }), { status: 200 });
      });
      const syncOut = await store.sync();
      expect(syncOut.flushed).toBe(1);
      expect(await store.getPendingCount()).toBe(0);

      // 8. Lock drops the Rust session (its key is zeroized on drop) and clears session storage
      expect(store.matchForUrl("https://offline.example.com").map((i) => i.id)).toEqual([offlineId]);
      await store.lock(false);
      expect(store.matchForUrl("https://offline.example.com")).toEqual([]);
      expect((store as unknown as { vault: unknown }).vault).toBeNull();
      expect((store as unknown as { vaultKeyB64: string | null }).vaultKeyB64).toBeNull();
      expect(store.isUnlocked()).toBe(false);
      expect(store.getItems()).toHaveLength(0);
      expect(Object.keys(sessionData)).toHaveLength(0);
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it("imports generic CSV and 1Password 1PUX JSON cleanly", () => {
    const csv = `name,url,username,password,note,totp\n"GitHub, Inc.",https://github.com/login,nick,"p""w,123",dev,JBSWY3DPEHPK3PXP\n`;
    const csvRes = importGenericCsv(csv);
    expect(csvRes.items).toHaveLength(1);
    expect(csvRes.items[0]!.title).toBe("GitHub, Inc.");
    expect(csvRes.items[0]!.domains).toEqual(["github.com"]);
    expect(csvRes.items[0]!.password).toBe('p"w,123');
    expect(csvRes.items[0]!.totp?.secret).toBe("JBSWY3DPEHPK3PXP");

    const onepux = JSON.stringify({
      accounts: [{
        vaults: [{
          attrs: { name: "Personal" },
          items: [{
            uuid: "11111111-1111-4111-8111-111111111111",
            favIndex: 1,
            overview: { title: "Stripe", url: "https://dashboard.stripe.com/login", tags: ["work"] },
            details: {
              loginFields: [
                { designation: "username", value: "nick@example.com" },
                { designation: "password", value: "stripe-pw-123" },
              ],
            },
          }],
        }],
      }],
    });
    const opRes = importOnePasswordJson(onepux);
    expect(opRes.items).toHaveLength(1);
    expect(opRes.items[0]!.domains).toEqual(["dashboard.stripe.com"]);
    expect(opRes.items[0]!.favorite).toBe(true);
    expect(opRes.items[0]!.tags).toEqual(["work", "Personal"]);
  });
});
