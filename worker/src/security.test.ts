import { describe, expect, it } from "vitest";
import worker from "./index.js";
import { bytesToBase64, randomBytesB64 } from "./crypto.js";
import { createTestEnv } from "./test-d1.js";
import {
  validateAuthKeyB64,
  validateKdfParams,
  validatePutItemRequest,
  validateWrappedVaultKey,
} from "./validation.js";

describe("worker security & adversarial boundaries", () => {
  it("enforces KDF floor (>= 64 MiB, >= 3 iter, argon2id, >= 16B salt) and payload bounds", () => {
    const validKdf = {
      algorithm: "argon2id",
      memory_kib: 65_536,
      iterations: 3,
      parallelism: 1,
      salt_b64: randomBytesB64(32),
    };
    expect(validateKdfParams(validKdf)).toBeNull();
    expect(validateKdfParams({ ...validKdf, memory_kib: 65_535 })).not.toBeNull();
    expect(validateKdfParams({ ...validKdf, memory_kib: 262_145 })).not.toBeNull();
    expect(validateKdfParams({ ...validKdf, iterations: 2 })).not.toBeNull();
    expect(validateKdfParams({ ...validKdf, parallelism: 0 })).not.toBeNull();
    expect(validateKdfParams({ ...validKdf, algorithm: "scrypt" })).not.toBeNull();
    expect(validateKdfParams({ ...validKdf, salt_b64: randomBytesB64(8) })).not.toBeNull();

    expect(validateAuthKeyB64(randomBytesB64(32))).toBeNull();
    expect(validateAuthKeyB64(randomBytesB64(16))).not.toBeNull();

    expect(
      validateWrappedVaultKey({
        version: "vw-v1",
        nonce_b64: randomBytesB64(12),
        ciphertext_b64: randomBytesB64(48),
      }),
    ).toBeNull();
    expect(
      validateWrappedVaultKey({
        version: "vw-v1",
        nonce_b64: randomBytesB64(12),
        ciphertext_b64: randomBytesB64(32),
      }),
    ).not.toBeNull();

    expect(
      validatePutItemRequest({
        expected_revision: 1,
        item_revision: 1, // replay! must be expected + 1
        version: "vw-v1",
        nonce_b64: randomBytesB64(12),
        ciphertext_b64: randomBytesB64(32),
        deleted: false,
        updated_at: "2026-11-29T00:00:00Z",
      }),
    ).not.toBeNull();
  });

  it("blocks unauthenticated access, KDF downgrade on /api/init, optimistic lock replays, and untrusted CORS", async () => {
    const { env, sqlite } = createTestEnv({ SETUP_TOKEN: "setup-token-abcdef123456" });
    try {
    const authKey = randomBytesB64(32);
    const wrapped = {
      version: "vw-v1",
      nonce_b64: randomBytesB64(12),
      ciphertext_b64: randomBytesB64(48),
    };

    // Unauthenticated sync must 401
    const unauth = await worker.fetch(new Request("https://vault.example/api/sync?since=0"), env);
    expect(unauth.status).toBe(401);

    // Untrusted web origin must NOT receive Access-Control-Allow-Origin
    const evilCors = await worker.fetch(
      new Request("https://vault.example/api/meta", {
        headers: { Origin: "https://evil.example" },
      }),
      env,
    );
    expect(evilCors.headers.get("Access-Control-Allow-Origin")).toBeNull();

    // Weak KDF (< 64 MiB) rejected on /api/init
    const weakInit = await worker.fetch(
      new Request("https://vault.example/api/init", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          setup_token: "setup-token-abcdef123456",
          version: "vw-v1",
          kdf: {
            algorithm: "argon2id",
            memory_kib: 16_384,
            iterations: 3,
            parallelism: 1,
            salt_b64: randomBytesB64(32),
          },
          wrapped_vault_key: wrapped,
          auth_key_b64: authKey,
        }),
      }),
      env,
    );
    expect(weakInit.status).toBe(400);

    // Valid init succeeds
    const okInit = await worker.fetch(
      new Request("https://vault.example/api/init", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          setup_token: "setup-token-abcdef123456",
          version: "vw-v1",
          kdf: {
            algorithm: "argon2id",
            memory_kib: 65_536,
            iterations: 3,
            parallelism: 1,
            salt_b64: randomBytesB64(32),
          },
          wrapped_vault_key: wrapped,
          auth_key_b64: authKey,
        }),
      }),
      env,
    );
    expect(okInit.status).toBe(201);
    const { token } = (await okInit.json()) as { token: string };

    // Path traversal / non-UUID item ID rejected with 400
    const badId = await worker.fetch(
      new Request("https://vault.example/api/items/..%2Fbackup", {
        method: "PUT",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          expected_revision: 0,
          item_revision: 1,
          version: "vw-v1",
          nonce_b64: randomBytesB64(12),
          ciphertext_b64: randomBytesB64(40),
          deleted: false,
          updated_at: "2026-11-29T00:00:00Z",
        }),
      }),
      env,
    );
    expect(badId.status).toBe(400);

    // Optimistic locking: create rev 1 succeeds, replay expected_revision=0 returns 409
    const itemId = "11111111-1111-4111-8111-111111111111";
    const put1 = await worker.fetch(
      new Request(`https://vault.example/api/items/${itemId}`, {
        method: "PUT",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          expected_revision: 0,
          item_revision: 1,
          version: "vw-v1",
          nonce_b64: randomBytesB64(12),
          ciphertext_b64: bytesToBase64(new Uint8Array(40)),
          deleted: false,
          updated_at: "2026-11-29T00:00:00Z",
        }),
      }),
      env,
    );
    expect(put1.status).toBe(200);

    const replayPut = await worker.fetch(
      new Request(`https://vault.example/api/items/${itemId}`, {
        method: "PUT",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          expected_revision: 0,
          item_revision: 1,
          version: "vw-v1",
          nonce_b64: randomBytesB64(12),
          ciphertext_b64: bytesToBase64(new Uint8Array(40)),
          deleted: false,
          updated_at: "2026-11-29T00:00:01Z",
        }),
      }),
      env,
    );
    expect(replayPut.status).toBe(409);

    // Brute-force lockout after 5 bad logins -> 6th attempt returns 429
    for (let i = 0; i < 5; i++) {
      const badLogin = await worker.fetch(
        new Request("https://vault.example/api/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ auth_key_b64: randomBytesB64(32) }),
        }),
        env,
      );
      expect(badLogin.status).toBe(401);
    }
    const locked = await worker.fetch(
      new Request("https://vault.example/api/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ auth_key_b64: authKey }),
      }),
      env,
    );
    expect(locked.status).toBe(429);
    } finally {
      sqlite.close();
    }
  });

  it("supports active session listing/revocation and TOTP 2FA enable/disable with confirmation", async () => {
    const { env, sqlite } = createTestEnv({ SETUP_TOKEN: "setup-token-sessions-123" });
    try {
      const authKey = randomBytesB64(32);
      const wrapped = { version: "vw-v1", nonce_b64: randomBytesB64(12), ciphertext_b64: randomBytesB64(48) };
      const initRes = await worker.fetch(
        new Request("https://vault.example/api/init", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            setup_token: "setup-token-sessions-123",
            version: "vw-v1",
            kdf: { algorithm: "argon2id", memory_kib: 65_536, iterations: 3, parallelism: 1, salt_b64: randomBytesB64(32) },
            wrapped_vault_key: wrapped,
            auth_key_b64: authKey,
          }),
        }),
        env,
      );
      expect(initRes.status).toBe(201);
      const { token: tok1 } = (await initRes.json()) as { token: string };

      // Login a second device
      const login2 = await worker.fetch(
        new Request("https://vault.example/api/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ auth_key_b64: authKey, device_label: "Lost Laptop" }),
        }),
        env,
      );
      expect(login2.status).toBe(200);
      const { token: tok2 } = (await login2.json()) as { token: string };

      // List sessions
      const listRes = await worker.fetch(
        new Request("https://vault.example/api/sessions", { headers: { Authorization: `Bearer ${tok1}` } }),
        env,
      );
      expect(listRes.status).toBe(200);
      const { sessions } = (await listRes.json()) as {
        sessions: Array<{ id: string; device_label: string; is_current: boolean }>;
      };
      expect(sessions).toHaveLength(2);
      const other = sessions.find((s) => !s.is_current)!;
      expect(other.device_label).toBe("Lost Laptop");

      // Revoke other session specifically -> tok2 immediately gets 401
      const delRes = await worker.fetch(
        new Request(`https://vault.example/api/sessions/${other.id}`, {
          method: "DELETE",
          headers: { Authorization: `Bearer ${tok1}` },
        }),
        env,
      );
      expect(delRes.status).toBe(200);
      const afterRevoke = await worker.fetch(
        new Request("https://vault.example/api/sync?since=0", { headers: { Authorization: `Bearer ${tok2}` } }),
        env,
      );
      expect(afterRevoke.status).toBe(401);

      // TOTP enable rejects invalid confirmation code
      const secret32 = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
      const badTotp = await worker.fetch(
        new Request("https://vault.example/api/totp", {
          method: "POST",
          headers: { Authorization: `Bearer ${tok1}`, "Content-Type": "application/json" },
          body: JSON.stringify({ current_auth_key_b64: authKey, totp_secret_b32: secret32, totp_code: "000000" }),
        }),
        env,
      );
      expect(badTotp.status).toBe(401);
    } finally {
      sqlite.close();
    }
  });

  it("init: first claim wins without SETUP_TOKEN; when SETUP_TOKEN is set it is required", async () => {
    const initBody = (setup_token?: string) =>
      JSON.stringify({
        setup_token,
        version: "vw-v1",
        kdf: { algorithm: "argon2id", memory_kib: 65_536, iterations: 3, parallelism: 1, salt_b64: randomBytesB64(32) },
        wrapped_vault_key: { version: "vw-v1", nonce_b64: randomBytesB64(12), ciphertext_b64: randomBytesB64(48) },
        auth_key_b64: randomBytesB64(32),
      });
    const post = (env: Parameters<typeof worker.fetch>[1], body: string) =>
      worker.fetch(new Request("https://vault.example/api/init", { method: "POST", headers: { "Content-Type": "application/json" }, body }), env);
    const meta = async (env: Parameters<typeof worker.fetch>[1]) =>
      (await (await worker.fetch(new Request("https://vault.example/api/meta"), env)).json()) as Record<string, unknown>;

    const open = createTestEnv({ SETUP_TOKEN: undefined });
    try {
      expect(await meta(open.env)).toMatchObject({ initialized: false, setup_token_required: false });
      expect((await post(open.env, initBody())).status).toBe(201);
      // The server is claimed: a second init (with or without any token) is refused.
      expect((await post(open.env, initBody())).status).toBe(409);
      expect((await post(open.env, initBody("anything"))).status).toBe(409);
      expect(await meta(open.env)).toMatchObject({ initialized: true });
    } finally {
      open.sqlite.close();
    }

    const guarded = createTestEnv({ SETUP_TOKEN: "setup-token-guarded-123" });
    try {
      expect(await meta(guarded.env)).toMatchObject({ initialized: false, setup_token_required: true });
      expect((await post(guarded.env, initBody())).status).toBe(403);
      expect((await post(guarded.env, initBody("wrong-token"))).status).toBe(403);
      expect((await post(guarded.env, initBody("setup-token-guarded-123"))).status).toBe(201);
    } finally {
      guarded.sqlite.close();
    }
  });
});
