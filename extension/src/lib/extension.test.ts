import { describe, expect, it } from "vitest";
import goldenVector from "../../../test-vectors/vw-v1-golden.json";
import {
  base64ToBytes,
  bytesToBase64,
  createVaultKeys,
  decryptEntry,
  encryptItem,
  encryptTombstone,
  randomBytes,
  unlockFromMasterKey,
  unlockVaultKeys,
  validateKdfParams,
} from "./crypto.js";
import { matchItemsForUrl, normalizeHost } from "./domain.js";
import { generateTotpAt, parseOtpauthUri } from "./totp.js";
import type { KdfParams, VaultItem } from "./types.js";
import {
  base64UrlToBytes,
  createPasskey,
  isValidRpIdForOrigin,
  signPasskeyAssertion,
} from "./webauthn.js";

describe("extension core compatibility", () => {
  it("encrypts/decrypts vw-v1 items, binds deleted flag in AAD, and rejects weak KDF", async () => {
    const weakKdf: KdfParams = {
      algorithm: "argon2id",
      memory_kib: 1024,
      iterations: 1,
      parallelism: 1,
      salt_b64: bytesToBase64(randomBytes(32)),
    };
    expect(() => validateKdfParams(weakKdf)).toThrow();

    const { keys, wrappedVaultKey } = await createVaultKeys("test-master", weakKdf, true);
    const unlocked = await unlockVaultKeys("test-master", weakKdf, wrappedVaultKey, true);
    expect(unlocked.authKeyB64).toBe(keys.authKeyB64);

    const item: VaultItem = {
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

    const enc = await encryptItem(unlocked.vaultKey, item, 1, "2026-11-29T00:01:00Z");
    const dec = await decryptEntry(unlocked.vaultKey, enc);
    expect(dec.kind).toBe("item");
    if (dec.kind === "item") expect(dec.item).toEqual(item);

    // Flipping deleted must fail AAD check.
    await expect(decryptEntry(unlocked.vaultKey, { ...enc, deleted: true })).rejects.toThrow();

    const tomb = await encryptTombstone(unlocked.vaultKey, item.id, 2, "2026-11-29T00:02:00Z");
    const decTomb = await decryptEntry(unlocked.vaultKey, tomb);
    expect(decTomb.kind).toBe("tombstone");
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

    // Verify CTAP2 canonical CBOR: attestationObject starts with 0xa3 (3-entry map, no 0xb9/tags).
    const attBytes = base64UrlToBytes(created.attestationObjectB64Url);
    expect(attBytes[0]).toBe(0xa3);
    // COSE key starts at authData offset 55 + 32 = 87 and must start with 0xa5 (5-entry map, no tag 259).
    const authData = base64UrlToBytes(created.authenticatorDataB64Url);
    expect(authData[87]).toBe(0xa5);

    const assertion = await signPasskeyAssertion({
      record: created.record,
      origin: "https://money.x.com",
      crossOrigin: true,
      challengeB64Url: "bG9naW4tY2hhbGxlbmdl",
    });

    const der = base64UrlToBytes(assertion.signatureB64Url);
    expect(der[0]).toBe(0x30); // ASN.1 SEQUENCE tag
  });

  it("matches RFC 6238 TOTP and rejects mobile app schemes in domain normalization", async () => {
    const cfg = parseOtpauthUri(
      "otpauth://totp/GitHub:nick?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30",
    );
    const totp = await generateTotpAt(cfg, 59);
    expect(totp.code).toBe("94287082");

    expect(normalizeHost("androidapp://com.foo.app")).toBeNull();
    const item: VaultItem = {
      id: "22222222-2222-4222-8222-222222222222",
      type: "login",
      title: "X",
      domains: ["x.com"],
      favorite: false,
      preferred_for_domain: true,
      agent_policy: "prompt",
      created_at: "2026-11-29T00:00:00Z",
      updated_at: "2026-11-29T00:00:00Z",
    };
    expect(matchItemsForUrl([item], "https://money.x.com/pay").length).toBe(1);
  });

  it("decrypts the shared vw-v1 cross-platform golden vector byte-for-byte", async () => {
    const g = goldenVector;
    const masterKey = base64ToBytes(g.master_key_b64);
    const unlocked = await unlockFromMasterKey(masterKey, g.wrapped_vault_key);
    expect(unlocked.authKeyB64).toBe(g.expected_auth_key_b64);

    const dec = await decryptEntry(unlocked.vaultKey, g.encrypted_item);
    expect(dec.kind).toBe("item");
    if (dec.kind === "item") {
      expect(dec.item.title).toBe(g.expected_title);
      expect(dec.item.password).toBe(g.expected_password);
    }
  });
});
