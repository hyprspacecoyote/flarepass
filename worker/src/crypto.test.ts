import { describe, expect, it } from "vitest";
import {
  constantTimeEqual,
  hashAuthKey,
  randomBytesB64,
  totpForStep,
  verifyTotpCode,
} from "./crypto.js";

describe("worker crypto", () => {
  it("hashes auth keys deterministically with salt and rejects mismatches", async () => {
    const salt = randomBytesB64(32);
    const key = randomBytesB64(32);
    const h1 = await hashAuthKey(salt, key);
    const h2 = await hashAuthKey(salt, key);
    const hOther = await hashAuthKey(salt, randomBytesB64(32));

    expect(constantTimeEqual(h1, h2)).toBe(true);
    expect(constantTimeEqual(h1, hOther)).toBe(false);
  });

  it("matches RFC 6238 SHA-1 TOTP and blocks replay within the same step", async () => {
    // Secret "12345678901234567890" -> GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
    // At unix=59 (step=1), 8-digit code is 94287082 -> 6-digit code is 287082.
    const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    const code = await totpForStep(secret, 1);
    expect(code).toBe("287082");

    const matchedStep = await verifyTotpCode(secret, code, 59, 0);
    expect(matchedStep).toBe(1);

    // Replaying the same step must be rejected.
    const replay = await verifyTotpCode(secret, code, 59, 1);
    expect(replay).toBeNull();
  });
});
