import { describe, expect, it, vi } from "vitest";
import goldenVector from "../../../test-vectors/vw-v1-golden.json";
import {
  assertNoKdfDowngrade,
  base64ToBytes,
  bytesToBase64,
  callCore,
  defaultKdf,
  generatePassphrase,
  generatePassword,
  importGenericCsv,
  importOnePasswordJson,
  isNeverFillUrl,
  isValidRpIdForOrigin,
  matchItemsForUrl,
  normalizeHost,
  normalizeHostWithPort,
  normalizeServerOrigin,
  parseOtpauthUri,
  randomBytes,
  siteGroupKey,
  totpNow,
  VaultSession,
  MasterKey,
} from "./core.js";
import { ExtensionVaultStore } from "./vault.js";
import { isTrulyVisible } from "./autofill-security.js";
import { buildAllowlistedBackgroundMessage, CHANNEL } from "./passkey-bridge-security.js";
import { isValidBridgeReplyEvent } from "./passkey-main-security.js";
import { base64UrlToBytes, createPasskey, signPasskeyAssertion } from "./webauthn.js";
import { isPortScoped, portsOf, withPortScope } from "./item-meta.js";
import type { EncryptedItem, KdfParams, SyncPullResponse, TotpConfig, UriRule, VaultItem } from "./types.js";

const ITEM: VaultItem = {
  id: "11111111-1111-4111-8111-111111111111",
  type: "login",
  title: "X Money",
  domains: ["money.x.com"],
  username: "nick",
  password: "pw",
  favorite: true,
  preferred_for_domain: true,
  agent_policy: "prompt",
  created_at: "2026-11-29T00:00:00Z",
  updated_at: "2026-11-29T00:00:00Z",
};

const encryptItem = (key: Uint8Array | string, item: VaultItem, revision: number, updated_at: string) =>
  callCore<{ encrypted: EncryptedItem }>({
    op: "encrypt_item",
    vault_key_b64: typeof key === "string" ? key : bytesToBase64(key),
    item,
    revision,
    updated_at,
  }).encrypted;
const encryptTombstone = (key: Uint8Array | string, item_id: string, revision: number, deleted_at: string) =>
  callCore<{ encrypted: EncryptedItem }>({
    op: "encrypt_tombstone",
    vault_key_b64: typeof key === "string" ? key : bytesToBase64(key),
    item_id,
    revision,
    deleted_at,
  }).encrypted;
const validateKdfParams = (kdf: KdfParams) => callCore({ op: "validate_kdf", kdf });
const matchUriRule = (rule: UriRule, target_url: string) =>
  callCore<{ tier: number }>({ op: "domain_match_rule", rule, target_url }).tier;
const importBitwardenJson = (json: string, now: string) =>
  callCore<{ items: VaultItem[]; warnings: string[] }>({ op: "import_bitwarden", json, now });
const mergeEnteExport = (items: VaultItem[], text: string, now: string) => {
  const r = callCore<{ items: VaultItem[]; merged: number; created: number; warnings: string[] }>({ op: "merge_ente", items, text, now });
  items.splice(0, items.length, ...r.items);
  return r;
};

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

const item = (over: Partial<VaultItem>): VaultItem => ({
  id: over.title ?? "x", type: "login", title: "x", domains: [], favorite: false,
  preferred_for_domain: false, agent_policy: "prompt", created_at: "", updated_at: "", ...over,
});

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

describe("security: extension core (WebAssembly) crypto, passkeys, TOTP, golden vector and session zeroization", () => {
  it("rejects a weak KDF, round-trips items and binds the deleted flag in AAD", () => {
    const weak: KdfParams = { ...defaultKdf(), memory_kib: 1024, iterations: 1 };
    expect(() => new MasterKey("test-master", weak)).toThrow(/memory_kib/);

    const kdf = defaultKdf();
    expect(kdf.memory_kib).toBeGreaterThanOrEqual(65_536);
    const master = new MasterKey("test-master-password", kdf);
    const created = master.newVault();
    expect(master.unwrap(created.wrapped)).toBe(created.vault_key_b64);
    master.close();
    expect(() => master.unwrap(created.wrapped)).toThrow(/closed/);
    const vault_key_b64 = created.vault_key_b64;
    const { encrypted } = callCore<{ encrypted: EncryptedItem }>({
      op: "encrypt_item",
      vault_key_b64,
      item: ITEM,
      revision: 1,
      updated_at: "2026-11-29T00:01:00Z",
    });
    const dec = callCore<{ kind: string; item: VaultItem }>({ op: "decrypt_entry", vault_key_b64, encrypted });
    expect(dec).toEqual({ kind: "item", item: ITEM });
    expect(() => callCore({ op: "decrypt_entry", vault_key_b64, encrypted: { ...encrypted, deleted: true } })).toThrow();
  });

  it("creates and signs ES256 WebAuthn passkeys with strict CTAP2 CBOR and validates RP IDs", async () => {
    expect(isValidRpIdForOrigin("x.com", "money.x.com")).toBe(true);
    expect(isValidRpIdForOrigin("evil.com", "money.x.com")).toBe(false);
    expect(isValidRpIdForOrigin("co.uk", "app.co.uk")).toBe(false);
    expect(isValidRpIdForOrigin("0.0.1", "127.0.0.1")).toBe(false);

    const created = await createPasskey({
      rpId: "x.com",
      rpName: "X",
      origin: "https://money.x.com",
      crossOrigin: true,
      challengeB64Url: "dGVzdC1jaGFsbGVuZ2U",
      userIdB64Url: "dXNlci0x",
      userName: "nick@example.com",
    });
    expect(created.record.rp_id).toBe("x.com");
    expect(base64UrlToBytes(created.credentialIdB64Url).length).toBe(32);
    expect(base64UrlToBytes(created.attestationObjectB64Url)[0]).toBe(0xa3);
    expect(base64UrlToBytes(created.authenticatorDataB64Url)[87]).toBe(0xa5);

    const assertion = await signPasskeyAssertion({
      record: created.record,
      origin: "https://money.x.com",
      crossOrigin: true,
      challengeB64Url: "bG9naW4tY2hhbGxlbmdl",
    });
    expect(base64UrlToBytes(assertion.signatureB64Url)[0]).toBe(0x30);
  });

  it("matches RFC 6238 TOTP and rejects mobile app schemes in domain normalization", () => {
    const cfg = parseOtpauthUri("otpauth://totp/GitHub:nick?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30");
    expect(totpNow(cfg, 0, 59).code).toBe("94287082");
    expect(normalizeHost("androidapp://com.foo.app")).toBeNull();
    expect(matchItemsForUrl([{ ...ITEM, domains: ["x.com"] }], "https://money.x.com/pay")).toHaveLength(1);
  });

  it("decrypts the shared vw-v1 cross-platform golden vector byte-for-byte", () => {
    const g = goldenVector;
    const unlocked = callCore<{ auth_key_b64: string; vault_key_b64: string }>({
      op: "unlock_from_master",
      master_key_b64: g.master_key_b64,
      wrapped: g.wrapped_vault_key,
    });
    expect(unlocked.auth_key_b64).toBe(g.expected_auth_key_b64);
    const dec = callCore<{ item: VaultItem }>({ op: "decrypt_entry", vault_key_b64: unlocked.vault_key_b64, encrypted: g.encrypted_item });
    expect(dec.item.title).toBe(g.expected_title);
    expect(dec.item.password).toBe(g.expected_password);
  });

  it("session: indexed matching equals the stateless matcher and locking forgets the key", () => {
    const session = new VaultSession(bytesToBase64(randomBytes(32)));
    const other = new VaultSession(bytesToBase64(randomBytes(32)));
    const items: VaultItem[] = [
      { ...ITEM, id: "a1111111-1111-4111-8111-111111111111", domains: ["github.com"] },
      { ...ITEM, id: "b1111111-1111-4111-8111-111111111111", domains: ["money.x.com"] },
      {
        ...ITEM,
        id: "c1111111-1111-4111-8111-111111111111",
        domains: [],
        uris: [{ uri: "^https://money\\.x\\.com/pay", match_mode: "regex" }],
      },
    ];
    for (const item of items) session.stage(item.id, item);
    for (const url of ["https://money.x.com/pay", "https://github.com/login", "https://evil.com", "http://money.x.com/pay"]) {
      expect(session.match(url)).toEqual(matchItemsForUrl(items, url).map((i) => i.id));
    }
    // Sessions are independent: closing one never affects another.
    other.close();
    expect(session.match("https://github.com/login")).toHaveLength(1);
    session.close();
    expect(() => session.match("https://github.com")).toThrow(/locked/);
  });
});

describe("security: historical validation regressions", () => {
  it("d12fc2e7: normalizeServerOrigin rejects remote plaintext HTTP and Bitwarden normalizes passkey credential IDs", () => {
    expect(() => normalizeServerOrigin("http://vault.example.com")).toThrow();
    expect(normalizeServerOrigin("https://vault.example.com/api")).toBe("https://vault.example.com");
    expect(normalizeServerOrigin("http://localhost:8787/")).toBe("http://localhost:8787");
    expect(normalizeServerOrigin("http://127.0.0.1:8787")).toBe("http://127.0.0.1:8787");

    const bw = JSON.stringify({
      encrypted: false,
      items: [
        {
          id: "11111111-1111-4111-8111-111111111111",
          type: 1,
          name: "Passkey Site",
          login: {
            uris: [{ uri: "https://example.com" }, { uri: "androidapp://com.example.app" }],
            fido2Credentials: [
              {
                credentialId: "b64.YWJjZGVm",
                keyValue: "cGtjczg=",
                rpId: "example.com",
                userHandle: "dXNlcg==",
                userName: "nick",
                counter: "5",
              },
              {
                credentialId: "11111111-1111-4111-8111-111111111111",
                keyValue: "cGtjczg=",
                rpId: "example.com",
                userHandle: "dXNlcg==",
                userName: "nick2",
                counter: "0",
              },
            ],
          },
        },
      ],
    });
    const imported = importBitwardenJson(bw, "2026-11-29T00:00:00Z");
    expect(imported.items.length).toBe(1);
    expect(imported.items[0]!.domains).toEqual(["example.com"]);
    expect(imported.items[0]!.app_ids).toEqual(["androidapp://com.example.app"]);
    expect(imported.items[0]!.passkeys?.[0]?.credential_id).toBe("YWJjZGVm");
    expect(imported.items[0]!.passkeys?.[1]?.credential_id).toBe("ERERERERQRGBEREREREREQ");

    // Ente export skips hotp cleanly, parses hyphenated SHA-256, and never merges "X" into "Dropbox"
    const dropbox: VaultItem = {
      id: "22222222-2222-4222-8222-222222222222",
      type: "login",
      title: "Dropbox",
      domains: ["dropbox.com"],
      username: "nick",
      favorite: false,
      preferred_for_domain: false,
      agent_policy: "prompt",
      created_at: "2026-11-29T00:00:00Z",
      updated_at: "2026-11-29T00:00:00Z",
    };
    const enteItems: VaultItem[] = [dropbox];
    const ente = mergeEnteExport(
      enteItems,
      "otpauth://totp/X:nick?secret=JBSWY3DPEHPK3PXP&issuer=X&algorithm=SHA-256\notpauth://hotp/Old:nick?secret=JBSWY3DPEHPK3PXP\n",
      "2026-11-29T00:00:00Z",
    );
    expect(ente.merged).toBe(0);
    expect(ente.created).toBe(1);
    expect(ente.warnings.length).toBe(1);
    expect(enteItems[0]?.totp).toBeUndefined();
    expect(enteItems[1]?.totp?.algorithm).toBe("SHA256");
  });

  it("683217dd & e0d5d8f8: rejects bare emails, enforces StartsWith origin, ReDoS guard, IPv6 never-fill, and www.com safety", async () => {
    expect(normalizeHost("nick@example.com")).toBeNull();
    expect(normalizeHostWithPort("nick@example.com")).toBeNull();
    expect(normalizeHost("www.com")).toBe("www.com");
    expect(normalizeHost("www.localhost")).toBe("www.localhost");
    expect(siteGroupKey("www.ck")).toBe("www.ck");

    // StartsWith must check origin (never match https://example.com.evil.com!)
    expect(matchUriRule({ uri: "https://example.com", match_mode: "starts_with" }, "https://example.com/a")).toBe(4);
    expect(matchUriRule({ uri: "https://example.com", match_mode: "starts_with" }, "https://example.com.evil.com/a")).toBe(0);

    // ReDoS regex guards
    expect(matchUriRule({ uri: "(a+)+$", match_mode: "regex" }, "https://example.com/aaaa")).toBe(0);
    expect(matchUriRule({ uri: "(foo)\\1", match_mode: "regex" }, "https://example.com/foofoo")).toBe(0);
    expect(matchUriRule({ uri: "a".repeat(161), match_mode: "regex" }, "a".repeat(200))).toBe(0);

    // IPv6 never-fill and www.com safety
    expect(isNeverFillUrl("http://[::1]:8080/app", ["[::1]"])).toBe(true);
    expect(isNeverFillUrl("http://[::1]:9000/app", ["[::1]:8080"])).toBe(false);
    expect(isNeverFillUrl("https://github.com/login", ["www.com"])).toBe(false);

    // Strict base64 & TOTP validation
    expect(() => base64ToBytes(" AAAA ")).toThrow();
    expect(() => parseOtpauthUri("otpauth://totp/Test:nick?secret=JBSWY3DPEHPK3PXP&algorithm=MD5")).toThrow();
    expect(() => parseOtpauthUri("otpauth://totp/Test:nick?secret=JBSWY3DPEHPK3PXP&digits=5")).toThrow();
    expect(() => totpNow({ secret: "ßßßßßßßß", digits: 6, period: 30, algorithm: "SHA1" } as TotpConfig, 0, 59)).toThrow();
    expect(() => totpNow({ secret: "JBSWY3DPEHPK3PXP", digits: 6, period: 0, algorithm: "SHA1" } as TotpConfig, 0, 59)).toThrow();

    // Password & passphrase generators respect constraints
    const pw = generatePassword({ length: 24, minDigits: 3, minSymbols: 3, excludeAmbiguous: true });
    expect(pw.value.length).toBe(24);
    expect(/[0OIl1]/.test(pw.value)).toBe(false);
    const phrase = generatePassphrase({ wordCount: 5, separator: "-", capitalize: true, includeNumber: true });
    expect(phrase.value.split("-").length).toBe(5);
    expect(/\d/.test(phrase.value)).toBe(true);
  });

  it("e0d5d8f8 & 9bca5cb9: ExtensionVaultStore enforces atomic applyPull, blocks tombstone resurrection, and keeps O(1) domainIndex in parity", async () => {
    installMockChromeStorage();
    const vaultKey = randomBytes(32);
    const store = new ExtensionVaultStore();
    // Seed unlocked in-memory state cleanly via hydrate + session storage
    await (globalThis as unknown as { chrome: { storage: { session: { set: (x: Record<string, unknown>) => Promise<void> } } } }).chrome.storage.session.set({
      vw_session_keys_v1: {
        vaultKeyB64: bytesToBase64(vaultKey),
        token: "test-session-token-1234567890",
        unlockedAt: Date.now(),
      },
    });
    await store.hydrate();

    const id1 = "11111111-1111-4111-8111-111111111111";
    const id2 = "22222222-2222-4222-8222-222222222222";
    const item1: VaultItem = {
      id: id1,
      type: "login",
      title: "GitHub",
      domains: ["github.com"],
      favorite: true,
      preferred_for_domain: false,
      agent_policy: "prompt",
      created_at: "2026-11-29T00:00:00Z",
      updated_at: "2026-11-29T00:00:00Z",
    };
    const item2: VaultItem = {
      id: id2,
      type: "login",
      title: "Jellyfin",
      domains: ["192.168.1.50"],
      uris: [{ uri: "http://192.168.1.50:8096", match_mode: "host" }],
      favorite: false,
      preferred_for_domain: true,
      agent_policy: "prompt",
      created_at: "2026-11-29T00:00:00Z",
      updated_at: "2026-11-29T00:00:00Z",
    };

    const enc1 = encryptItem(vaultKey, item1, 1, "2026-11-29T00:00:00Z");
    const enc2 = encryptItem(vaultKey, item2, 1, "2026-11-29T00:00:00Z");
    const applyPull = (
      store as unknown as { applyPull: (p: SyncPullResponse) => Promise<{ pulled: number; latestSyncSeq: number }> }
    ).applyPull.bind(store);

    await applyPull({ latest_sync_seq: 2, items: [enc1, enc2] });

    // O(1) domainIndex parity with linear matchItemsForUrl
    for (const url of [
      "https://github.com/login",
      "https://gist.github.com/nick",
      "http://192.168.1.50:8096/web",
      "http://192.168.1.50:9000/web",
    ]) {
      expect(store.matchForUrl(url).map((i) => i.id)).toEqual(
        matchItemsForUrl(store.getItems(), url).map((i) => i.id),
      );
    }

    // Apply tombstone for id1 at rev 2
    const tomb1 = encryptTombstone(vaultKey, id1, 2, "2026-11-29T00:01:00Z");
    await applyPull({ latest_sync_seq: 3, items: [tomb1] });
    expect(store.getItemById(id1)).toBeUndefined();

    // Tombstone resurrection attempt at rev 3 MUST throw AND leave store untouched (atomicity!)
    const id3 = "33333333-3333-4333-8333-333333333333";
    const item3: VaultItem = { ...item1, id: id3, title: "Should Not Commit On Partial Fail" };
    const enc3 = encryptItem(vaultKey, item3, 1, "2026-11-29T00:02:00Z");
    const zombie1: EncryptedItem = encryptItem(vaultKey, item1, 3, "2026-11-29T00:02:00Z");

    // Put valid item3 FIRST and zombie1 SECOND across chunk boundary (> 64 items) to prove multi-batch atomicity!
    const batchItems: EncryptedItem[] = [enc3];
    for (let k = 0; k < 65; k++) {
      const uid = `44444444-4444-4444-8444-${String(k).padStart(12, "0")}`;
      batchItems.push(encryptItem(vaultKey, { ...item1, id: uid, title: `Pad ${k}` }, 1, "2026-11-29T00:02:00Z"));
    }
    batchItems.push(zombie1);

    await expect(applyPull({ latest_sync_seq: 70, items: batchItems })).rejects.toThrow(/resurrect tombstone/);
    // All-or-nothing atomicity: item3 from batch 1 MUST NOT have been partially applied!
    expect(store.getItemById(id3)).toBeUndefined();
    expect(store.getItemById(id1)).toBeUndefined();
    expect(store.getItems().length).toBe(1);
  });
});

describe("security: pre-WASM vault envelopes", () => {
  it("open when the old client wrote an unpaired UTF-16 surrogate (read as U+FFFD)", () => {
    const id = "55555555-5555-4555-8555-555555555555";
    const vault_key_b64 = bytesToBase64(randomBytes(32));
    // What the TypeScript client did before the collapse: AES-GCM over JSON.stringify(item).
    const item = { id, type: "login", title: "pass\ud83dword", domains: [], created_at: "x", updated_at: "x" };
    const sealed = callCore<{ nonce_b64: string; ciphertext_b64: string }>({
      op: "seal",
      key_b64: vault_key_b64,
      plaintext_b64: bytesToBase64(new TextEncoder().encode(JSON.stringify(item).replace("�", "\\ud83d"))),
      aad: `vw-v1:item:${id}:rev:1:del:0`,
    });
    const encrypted = { id, revision: 1, version: "vw-v1", deleted: false, updated_at: "x", ...sealed };
    const dec = callCore<{ item: VaultItem }>({ op: "decrypt_entry", vault_key_b64, encrypted });
    expect(dec.item.title).toBe("pass�word");
    // Requests carrying such strings work too.
    expect(callCore<{ ids: string[] }>({ op: "search_items", items: [], query: "\ud83d" }).ids).toEqual([]);
  });
});

describe("security: port-scoped matching for LAN items", () => {
  it("only-on-this-port stops a LAN login from appearing on other ports of the same IP", () => {
    const jelly = item({ title: "Jellyfin", uris: [{ uri: "http://192.168.8.10:8096/web", match_mode: "base_domain" }] });
    expect(portsOf(jelly)).toEqual(["8096"]);
    expect(isPortScoped(jelly)).toBe(false);
    expect(matchItemsForUrl([jelly], "http://192.168.8.10:9000/")).toHaveLength(1);

    const scoped = withPortScope(jelly, true);
    expect(isPortScoped(scoped)).toBe(true);
    expect(matchItemsForUrl([scoped], "http://192.168.8.10:9000/")).toHaveLength(0);
    expect(matchItemsForUrl([scoped], "http://192.168.8.10:8096/web/index.html")).toHaveLength(1);

    const unscoped = withPortScope(scoped, false);
    expect(matchItemsForUrl([unscoped], "http://192.168.8.10:9000/")).toHaveLength(1);

    // Items saved with only a domain list get a rule created from it.
    const domainOnly = withPortScope(item({ domains: ["192.168.8.10:8989"] }), true);
    expect(matchItemsForUrl([domainOnly], "http://192.168.8.10:8989/")).toHaveLength(1);
    expect(matchItemsForUrl([domainOnly], "http://192.168.8.10:7878/")).toHaveLength(0);
  });
});

// Harness for S18, copied from the deleted sync-ordering.test.ts (queue settling against a mock Worker).
const enc = (key: Uint8Array, item: VaultItem, revision: number, at: string) =>
  callCore<{ encrypted: EncryptedItem }>({ op: "encrypt_item", vault_key_b64: bytesToBase64(key), item, revision, updated_at: at }).encrypted;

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

const dec = (key: Uint8Array, e: EncryptedItem) => callCore<unknown>({ op: "decrypt_entry", vault_key_b64: bytesToBase64(key), encrypted: e });
const serverItem = (key: Uint8Array, env: ReturnType<typeof setup>, id: string) => dec(key, env.server.rows.get(id)!.enc) as { item: VaultItem };

describe("security: lock while queued edits settle", () => {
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
});
