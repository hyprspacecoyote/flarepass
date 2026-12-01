import { describe, expect, it } from "vitest";
import {
  base64ToBytes,
  bytesToBase64,
  callCore,
  generatePassphrase,
  generatePassword,
  isNeverFillUrl,
  matchItemsForUrl,
  normalizeHost,
  normalizeHostWithPort,
  normalizeServerOrigin,
  parseOtpauthUri,
  randomBytes,
  siteGroupKey,
  totpNow,
} from "./core.js";
import type { EncryptedItem, SyncPullResponse, TotpConfig, UriRule, VaultItem } from "./types.js";
import { ExtensionVaultStore } from "./vault.js";

const encryptItem = (key: Uint8Array, item: VaultItem, revision: number, updated_at: string) =>
  callCore<{ encrypted: EncryptedItem }>({ op: "encrypt_item", vault_key_b64: bytesToBase64(key), item, revision, updated_at })
    .encrypted;
const encryptTombstone = (key: Uint8Array, item_id: string, revision: number, deleted_at: string) =>
  callCore<{ encrypted: EncryptedItem }>({ op: "encrypt_tombstone", vault_key_b64: bytesToBase64(key), item_id, revision, deleted_at })
    .encrypted;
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
  const makeArea = (store: Record<string, unknown>) => ({
    get: async (keys: string | string[] | null) => {
      if (keys === null) return { ...store };
      if (typeof keys === "string") return keys in store ? { [keys]: store[keys] } : {};
      const out: Record<string, unknown> = {};
      for (const k of keys) if (k in store) out[k] = store[k];
      return out;
    },
    set: async (items: Record<string, unknown>) => {
      Object.assign(store, items);
    },
    remove: async (keys: string | string[]) => {
      for (const k of Array.isArray(keys) ? keys : [keys]) delete store[k];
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

describe("extension historical bug regressions", () => {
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

describe("pre-WASM vault envelopes", () => {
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
