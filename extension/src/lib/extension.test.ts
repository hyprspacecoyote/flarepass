import { describe, expect, it } from "vitest";
import goldenVector from "../../../test-vectors/vw-v1-golden.json";
import {
  bytesToBase64,
  callCore,
  defaultKdf,
  matchItemsForUrl,
  normalizeHost,
  parseOtpauthUri,
  randomBytes,
  VaultSession,
  totpNow,
  MasterKey,
} from "./core.js";
import type { EncryptedItem, KdfParams, VaultItem } from "./types.js";
import { base64UrlToBytes, createPasskey, isValidRpIdForOrigin, signPasskeyAssertion } from "./webauthn.js";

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

describe("extension core (WebAssembly) compatibility", () => {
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
