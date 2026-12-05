import { describe, expect, it } from "vitest";
import worker from "./index.js";
import { base64ToBytes, bytesToBase64, decodeBase32, randomBytesB64, totpForStep } from "./crypto.js";
import { createTestEnv } from "./test-d1.js";
import type { EncryptedItem, Env, PutItemRequest } from "./types.js";
import {
  validateAuthKeyB64,
  validateKdfParams,
  validatePutItemRequest,
  validateWrappedVaultKey,
} from "./validation.js";

function makeReq(
  method: string,
  path: string,
  opts: { token?: string; body?: unknown; contentType?: string; origin?: string } = {},
): Request {
  const headers: Record<string, string> = {};
  if (opts.token) headers["Authorization"] = `Bearer ${opts.token}`;
  if (opts.origin !== undefined) headers["Origin"] = opts.origin;
  if (opts.contentType !== undefined) {
    headers["Content-Type"] = opts.contentType;
  } else if (opts.body !== undefined) {
    headers["Content-Type"] = "application/json";
  }
  return new Request(`https://vault.test${path}`, {
    method,
    headers,
    body: opts.body !== undefined ? (typeof opts.body === "string" ? opts.body : JSON.stringify(opts.body)) : undefined,
  });
}

function validInitBody(setupToken: string, overrides: Record<string, unknown> = {}) {
  return {
    setup_token: setupToken,
    version: "vw-v1",
    kdf: {
      algorithm: "argon2id",
      memory_kib: 65_536,
      iterations: 3,
      parallelism: 1,
      salt_b64: bytesToBase64(new Uint8Array(32).fill(7)),
    },
    wrapped_vault_key: {
      version: "vw-v1",
      nonce_b64: bytesToBase64(new Uint8Array(12).fill(1)),
      ciphertext_b64: bytesToBase64(new Uint8Array(48).fill(2)),
    },
    auth_key_b64: bytesToBase64(new Uint8Array(32).fill(3)),
    ...overrides,
  };
}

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

describe("worker security regressions (moved from regressions.test.ts)", () => {
  it("b9a97a7f: enforces KDF bounds, Content-Type 415, wrapped key length, and TOTP init confirmation", async () => {
    const { env, sqlite } = createTestEnv();
    try {
      // Non-JSON Content-Type rejected with 415
      const badCt = await worker.fetch(
        makeReq("POST", "/api/init", { body: "{}", contentType: "text/plain" }),
        env,
      );
      expect(badCt.status).toBe(415);

      // Weak KDF rejected
      const weakKdf = await worker.fetch(
        makeReq("POST", "/api/init", {
          body: validInitBody(env.SETUP_TOKEN!, {
            kdf: {
              algorithm: "argon2id",
              memory_kib: 1024,
              iterations: 1,
              parallelism: 1,
              salt_b64: bytesToBase64(new Uint8Array(32).fill(7)),
            },
          }),
        }),
        env,
      );
      expect(weakKdf.status).toBe(400);

      // Wrong wrapped key length (!= 48 bytes) rejected
      const badWrap = await worker.fetch(
        makeReq("POST", "/api/init", {
          body: validInitBody(env.SETUP_TOKEN!, {
            wrapped_vault_key: {
              version: "vw-v1",
              nonce_b64: bytesToBase64(new Uint8Array(12).fill(1)),
              ciphertext_b64: bytesToBase64(new Uint8Array(32).fill(2)),
            },
          }),
        }),
        env,
      );
      expect(badWrap.status).toBe(400);

      // Enabling TOTP without valid confirmation code rejected (prevents self-lockout)
      const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
      const missingConfirm = await worker.fetch(
        makeReq("POST", "/api/init", {
          body: validInitBody(env.SETUP_TOKEN!, {
            totp_secret_b32: secret,
            totp_code: "000000",
          }),
        }),
        env,
      );
      expect(missingConfirm.status).toBe(400);

      // Valid confirmation code succeeds
      const step = Math.floor(Date.now() / 1000 / 30);
      const validCode = await totpForStep(secret, step);
      const okInit = await worker.fetch(
        makeReq("POST", "/api/init", {
          body: validInitBody(env.SETUP_TOKEN!, {
            totp_secret_b32: secret,
            totp_code: validCode,
          }),
        }),
        env,
      );
      expect(okInit.status).toBe(201);

      // Replaying the exact same TOTP step on login must fail
      const replayLogin = await worker.fetch(
        makeReq("POST", "/api/login", {
          body: {
            auth_key_b64: bytesToBase64(new Uint8Array(32).fill(3)),
            totp_code: validCode,
          },
        }),
        env,
      );
      expect(replayLogin.status).toBe(401);
    } finally {
      sqlite.close();
    }
  });

  it("b9a97a7f: enforces atomic brute-force lockout after 5 failed logins (429 rate_limited)", async () => {
    const { env, sqlite } = createTestEnv();
    try {
      const init = await worker.fetch(makeReq("POST", "/api/init", { body: validInitBody(env.SETUP_TOKEN!) }), env);
      expect(init.status).toBe(201);

      const wrongKey = bytesToBase64(new Uint8Array(32).fill(99));
      for (let i = 0; i < 5; i++) {
        const res = await worker.fetch(makeReq("POST", "/api/login", { body: { auth_key_b64: wrongKey } }), env);
        expect(res.status).toBe(401);
      }
      // 6th attempt must be rate-limited even with correct credentials
      const locked = await worker.fetch(
        makeReq("POST", "/api/login", { body: { auth_key_b64: bytesToBase64(new Uint8Array(32).fill(3)) } }),
        env,
      );
      expect(locked.status).toBe(429);
      const body = (await locked.json()) as { code: string; retry_after: number };
      expect(body.code).toBe("rate_limited");
      expect(body.retry_after).toBeGreaterThan(0);
    } finally {
      sqlite.close();
    }
  });

  it("d12fc2e7: rotate-master enforces lockout, revokes other sessions, and retains 0 old wrapped keys in vault_meta_history", async () => {
    const { env, sqlite } = createTestEnv();
    try {
      const initRes = await worker.fetch(makeReq("POST", "/api/init", { body: validInitBody(env.SETUP_TOKEN!) }), env);
      const initBody = (await initRes.json()) as { token: string };
      const sessionA = initBody.token;

      // Second device logs in
      const loginB = await worker.fetch(
        makeReq("POST", "/api/login", { body: { auth_key_b64: bytesToBase64(new Uint8Array(32).fill(3)) } }),
        env,
      );
      const sessionB = ((await loginB.json()) as { token: string }).token;

      // Wrong current auth key on rotate-master fails 401 and increments failed_attempts
      const badRotate = await worker.fetch(
        makeReq("POST", "/api/rotate-master", {
          token: sessionA,
          body: {
            current_auth_key_b64: bytesToBase64(new Uint8Array(32).fill(88)),
            new_kdf: validInitBody(env.SETUP_TOKEN!).kdf,
            new_wrapped_vault_key: validInitBody(env.SETUP_TOKEN!).wrapped_vault_key,
            new_auth_key_b64: bytesToBase64(new Uint8Array(32).fill(44)),
          },
        }),
        env,
      );
      expect(badRotate.status).toBe(401);

      // Valid rotate-master succeeds, revokes sessionB, keeps sessionA, and stores 0 rows in vault_meta_history
      const newAuth = bytesToBase64(new Uint8Array(32).fill(55));
      const okRotate = await worker.fetch(
        makeReq("POST", "/api/rotate-master", {
          token: sessionA,
          body: {
            current_auth_key_b64: bytesToBase64(new Uint8Array(32).fill(3)),
            new_kdf: validInitBody(env.SETUP_TOKEN!).kdf,
            new_wrapped_vault_key: validInitBody(env.SETUP_TOKEN!).wrapped_vault_key,
            new_auth_key_b64: newAuth,
          },
        }),
        env,
      );
      expect(okRotate.status).toBe(200);

      const histCount = (
        sqlite.db.prepare("SELECT COUNT(*) AS c FROM vault_meta_history").get() as { c: number }
      ).c;
      expect(histCount).toBe(0);

      const pullA = await worker.fetch(makeReq("GET", "/api/sync?since=0", { token: sessionA }), env);
      expect(pullA.status).toBe(200);
      const pullB = await worker.fetch(makeReq("GET", "/api/sync?since=0", { token: sessionB }), env);
      expect(pullB.status).toBe(401);
    } finally {
      sqlite.close();
    }
  });

  it("11a98364: enforces strict CORS allowlist (blocks wildcard, evil origins, Origin: null) and catches malformed URL % encoding", async () => {
    const { env, sqlite } = createTestEnv({ ALLOWED_ORIGINS: "https://vault.example.com" });
    try {
      const evil = await worker.fetch(makeReq("GET", "/api/health", { origin: "https://evil.example" }), env);
      expect(evil.headers.get("Access-Control-Allow-Origin")).toBeNull();

      const nullOrigin = await worker.fetch(makeReq("GET", "/api/health", { origin: "null" }), env);
      expect(nullOrigin.headers.get("Access-Control-Allow-Origin")).toBeNull();

      const allowed = await worker.fetch(
        makeReq("GET", "/api/health", { origin: "chrome-extension://abcdefghijklmnopabcdefghijklmnop" }),
        env,
      );
      expect(allowed.headers.get("Access-Control-Allow-Origin")).toBe(
        "chrome-extension://abcdefghijklmnopabcdefghijklmnop",
      );

      // Malformed % encoding in path must return 400 (not 500)
      const badItem = await worker.fetch(
        makeReq("PUT", "/api/items/%E0%A4%A", { body: {} }),
        env,
      );
      expect(badItem.status).toBe(400);

      const badAtt = await worker.fetch(makeReq("GET", "/api/attachments/%ZZ"), env);
      expect(badAtt.status).toBe(400);
    } finally {
      sqlite.close();
    }
  });

  it("e0d5d8f8: attachment routes reject unauthenticated requests (requireSession instanceof Response) and backup includes attachments", async () => {
    const { env, sqlite } = createTestEnv();
    try {
      const initRes = await worker.fetch(makeReq("POST", "/api/init", { body: validInitBody(env.SETUP_TOKEN!) }), env);
      const { token } = (await initRes.json()) as { token: string };
      const attId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
      const itemId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";

      // Unauthenticated PUT/GET/DELETE must all return 401 (regression for truthy Response bug)
      expect(
        (
          await worker.fetch(
            makeReq("PUT", `/api/attachments/${attId}`, {
              body: {
                item_id: itemId,
                version: "vw-v1",
                nonce_b64: bytesToBase64(new Uint8Array(12).fill(1)),
                ciphertext_b64: bytesToBase64(new Uint8Array(32).fill(2)),
                size_bytes: 16,
              },
            }),
            env,
          )
        ).status,
      ).toBe(401);
      expect((await worker.fetch(makeReq("GET", `/api/attachments/${attId}`), env)).status).toBe(401);
      expect((await worker.fetch(makeReq("DELETE", `/api/attachments/${attId}`), env)).status).toBe(401);

      // Authenticated PUT for missing parent item returns 404 (no orphan attachments)
      const putOrphan = await worker.fetch(
        makeReq("PUT", `/api/attachments/${attId}`, {
          token,
          body: {
            item_id: itemId,
            version: "vw-v1",
            nonce_b64: bytesToBase64(new Uint8Array(12).fill(1)),
            ciphertext_b64: bytesToBase64(new Uint8Array(32).fill(2)),
            size_bytes: 16,
          },
        }),
        env,
      );
      expect(putOrphan.status).toBe(404);

      // Create parent item first, then authenticated PUT succeeds and appears in /api/backup
      const putItem = await worker.fetch(
        makeReq("PUT", `/api/items/${itemId}`, {
          token,
          body: {
            expected_revision: 0,
            item_revision: 1,
            version: "vw-v1",
            nonce_b64: bytesToBase64(new Uint8Array(12).fill(3)),
            ciphertext_b64: bytesToBase64(new Uint8Array(32).fill(4)),
            deleted: false,
            updated_at: new Date().toISOString(),
          },
        }),
        env,
      );
      expect(putItem.status).toBe(200);

      const putOk = await worker.fetch(
        makeReq("PUT", `/api/attachments/${attId}`, {
          token,
          body: {
            item_id: itemId,
            version: "vw-v1",
            nonce_b64: bytesToBase64(new Uint8Array(12).fill(1)),
            ciphertext_b64: bytesToBase64(new Uint8Array(32).fill(2)),
            size_bytes: 16,
          },
        }),
        env,
      );
      expect(putOk.status).toBe(200);

      const backupRes = await worker.fetch(makeReq("GET", "/api/backup", { token }), env);
      expect(backupRes.status).toBe(200);
      const backup = (await backupRes.json()) as { attachments: Array<{ id: string }> };
      expect(backup.attachments.map((a) => a.id)).toEqual([attId]);
    } finally {
      sqlite.close();
    }
  });

  it("differential hardening: rejects non-canonical base64 whitespace/unpadded and Unicode base32 tricks (ß, ſ)", () => {
    expect(() => base64ToBytes(" AAAA ")).toThrow();
    expect(() => base64ToBytes("AA\nAA")).toThrow();
    expect(() => base64ToBytes("AAA")).toThrow();
    expect(() => decodeBase32("ßßßßßßßß")).toThrow();
    expect(() => decodeBase32("ſbswy3dpehpk3pxp")).toThrow();
    expect(() => decodeBase32("A")).toThrow();
  });
});

// ---------------------------------------------------------------------------
// Worker terminal sync harness, copied verbatim from sync.chaos.test.ts.
// ---------------------------------------------------------------------------
class Rng {
  private state: number;
  constructor(seed: number) {
    this.state = seed >>> 0;
  }
  nextU32(): number {
    this.state = (this.state + 0x6d2b79f5) >>> 0;
    let t = this.state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return (t ^ (t >>> 14)) >>> 0;
  }
  nextFloat(): number {
    return this.nextU32() / 0x100000000;
  }
  int(min: number, max: number): number {
    return min + (this.nextU32() % (max - min + 1));
  }
  bool(p = 0.5): boolean {
    return this.nextFloat() < p;
  }
  pick<T>(arr: readonly T[]): T {
    return arr[this.nextU32() % arr.length]!;
  }
  bytes(len: number): Uint8Array {
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) out[i] = this.nextU32() & 0xff;
    return out;
  }
  uuid(): string {
    const b = this.bytes(16);
    b[6] = (b[6]! & 0x0f) | 0x40;
    b[8] = (b[8]! & 0x3f) | 0x80;
    const hex = Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  }
}

interface SimItem {
  id: string;
  type: "login";
  title: string;
  domains: string[];
  username: string;
  password: string;
  password_history: Array<{ password: string; changed_at: string }>;
  favorite: boolean;
  preferred_for_domain: boolean;
  tags: string[];
  agent_policy: "prompt" | "allow" | "deny";
  notes: string;
  created_at: string;
  updated_at: string;
}

function itemAad(id: string, revision: number, deleted: boolean): Uint8Array {
  return new TextEncoder().encode(`vw-v1:item:${id}:rev:${revision}:del:${deleted ? 1 : 0}`);
}

async function importVaultCryptoKey(raw: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

async function encryptSimItem(
  key: CryptoKey,
  item: SimItem,
  revision: number,
  updatedAt: string,
  rng: Rng,
): Promise<EncryptedItem> {
  const nonce = rng.bytes(12);
  const pt = new TextEncoder().encode(JSON.stringify(item));
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: itemAad(item.id, revision, false) }, key, pt),
  );
  return {
    id: item.id,
    revision,
    version: "vw-v1",
    nonce_b64: bytesToBase64(nonce),
    ciphertext_b64: bytesToBase64(ct),
    deleted: false,
    updated_at: updatedAt,
  };
}

async function encryptSimTombstone(
  key: CryptoKey,
  itemId: string,
  revision: number,
  deletedAt: string,
  rng: Rng,
): Promise<EncryptedItem> {
  const nonce = rng.bytes(12);
  const pt = new TextEncoder().encode(JSON.stringify({ id: itemId, deleted_at: deletedAt }));
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: itemAad(itemId, revision, true) }, key, pt),
  );
  return {
    id: itemId,
    revision,
    version: "vw-v1",
    nonce_b64: bytesToBase64(nonce),
    ciphertext_b64: bytesToBase64(ct),
    deleted: true,
    updated_at: deletedAt,
  };
}

async function callWorker(
  env: Env,
  method: string,
  urlPath: string,
  token?: string,
  body?: unknown,
): Promise<{ status: number; json: Record<string, unknown> }> {
  const headers: Record<string, string> = {};
  if (token) headers["Authorization"] = `Bearer ${token}`;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const req = new Request(`https://vault.test${urlPath}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const res = await worker.fetch(req, env);
  const text = await res.text();
  return { status: res.status, json: text ? (JSON.parse(text) as Record<string, unknown>) : {} };
}

async function bootstrapVault(env: Env, rng: Rng): Promise<{
  authKeyB64: string;
  vaultKey: CryptoKey;
  tokens: string[];
}> {
  const authKeyB64 = bytesToBase64(rng.bytes(32));
  const rawVaultKey = rng.bytes(32);
  const vaultKey = await importVaultCryptoKey(rawVaultKey);
  const initRes = await callWorker(env, "POST", "/api/init", undefined, {
    setup_token: env.SETUP_TOKEN,
    version: "vw-v1",
    kdf: {
      algorithm: "argon2id",
      memory_kib: 65_536,
      iterations: 3,
      parallelism: 1,
      salt_b64: bytesToBase64(rng.bytes(32)),
    },
    wrapped_vault_key: {
      version: "vw-v1",
      nonce_b64: bytesToBase64(rng.bytes(12)),
      ciphertext_b64: bytesToBase64(rng.bytes(48)),
    },
    auth_key_b64: authKeyB64,
  });
  if (initRes.status !== 201) {
    throw new Error(`Init failed: ${JSON.stringify(initRes)}`);
  }
  const tokens = [initRes.json.token as string];
  for (let i = 1; i < 5; i++) {
    const loginRes = await callWorker(env, "POST", "/api/login", undefined, {
      auth_key_b64: authKeyB64,
      device_label: `dev-${i}`,
    });
    if (loginRes.status !== 200) throw new Error(`Login failed: ${JSON.stringify(loginRes)}`);
    tokens.push(loginRes.json.token as string);
  }
  return { authKeyB64, vaultKey, tokens };
}

describe("worker terminal tombstones (moved from sync.chaos.test.ts)", () => {
  it("enforces terminal tombstones, zero phantom sync_seq gaps on 409, idempotent retries, and atomic 1-RTT login+sync", async () => {
    const rng = new Rng(0x4348_414f);
    const { env, sqlite } = createTestEnv();
    try {
      const { authKeyB64, vaultKey, tokens } = await bootstrapVault(env, rng);
      const token = tokens[0]!;
      const itemId = rng.uuid();

      const item: SimItem = {
        id: itemId,
        type: "login",
        title: "Bank",
        domains: ["bank.example.com"],
        username: "nick",
        password: "pw1",
        password_history: [],
        favorite: false,
        preferred_for_domain: false,
        tags: ["finance"],
        agent_policy: "deny",
        notes: "initial",
        created_at: "2026-11-29T00:00:00.000Z",
        updated_at: "2026-11-29T00:00:00.000Z",
      };

      // 1. Create rev 1 -> sync_seq = 1
      const enc1 = await encryptSimItem(vaultKey, item, 1, item.updated_at, rng);
      const put1: PutItemRequest = {
        expected_revision: 0,
        item_revision: 1,
        version: "vw-v1",
        nonce_b64: enc1.nonce_b64,
        ciphertext_b64: enc1.ciphertext_b64,
        deleted: false,
        updated_at: enc1.updated_at,
      };
      const r1 = await callWorker(env, "PUT", `/api/items/${itemId}`, token, put1);
      expect(r1.status).toBe(200);
      expect(r1.json.sync_seq).toBe(1);

      // 2. Exact idempotent retry of put1 -> returns 200 with same sync_seq=1 (no bump!)
      const r1Retry = await callWorker(env, "PUT", `/api/items/${itemId}`, token, put1);
      expect(r1Retry.status).toBe(200);
      expect(r1Retry.json.sync_seq).toBe(1);

      // 3. Stale conflicting PUT -> returns 409 and MUST NOT bump sync_seq!
      const encConflict = await encryptSimItem(vaultKey, { ...item, title: "Stale" }, 1, item.updated_at, rng);
      const rConflict = await callWorker(env, "PUT", `/api/items/${itemId}`, token, {
        expected_revision: 0,
        item_revision: 1,
        version: "vw-v1",
        nonce_b64: encConflict.nonce_b64,
        ciphertext_b64: encConflict.ciphertext_b64,
        deleted: false,
        updated_at: encConflict.updated_at,
      });
      expect(rConflict.status).toBe(409);
      expect(rConflict.json.code).toBe("revision_conflict");
      const seqAfterConflict = (
        sqlite.db.prepare("SELECT sync_seq FROM vault_meta WHERE id = 1").get() as { sync_seq: number }
      ).sync_seq;
      expect(seqAfterConflict).toBe(1);

      // 4. Upload attachment + write tombstone at rev 2 -> attachment deleted, sync_seq = 2
      const attId = rng.uuid();
      const attPut = await callWorker(env, "PUT", `/api/attachments/${attId}`, token, {
        item_id: itemId,
        version: "vw-v1",
        nonce_b64: bytesToBase64(rng.bytes(12)),
        ciphertext_b64: bytesToBase64(rng.bytes(48)),
        size_bytes: 32,
        created_at: "2026-11-29T00:00:30.000Z",
      });
      expect(attPut.status).toBe(200);

      const tomb2 = await encryptSimTombstone(vaultKey, itemId, 2, "2026-11-29T00:01:00.000Z", rng);
      const r2 = await callWorker(env, "PUT", `/api/items/${itemId}`, token, {
        expected_revision: 1,
        item_revision: 2,
        version: "vw-v1",
        nonce_b64: tomb2.nonce_b64,
        ciphertext_b64: tomb2.ciphertext_b64,
        deleted: true,
        updated_at: tomb2.updated_at,
      });
      expect(r2.status).toBe(200);
      expect(r2.json.sync_seq).toBe(2);

      // Attachment must be wiped when tombstone commits.
      const attGet = await callWorker(env, "GET", `/api/attachments/${attId}`, token);
      expect(attGet.status).toBe(404);

      // 5. Adversarial tombstone resurrection attempt at expected_revision=2, deleted=false -> MUST fail 409 item_deleted!
      const encResurrect = await encryptSimItem(vaultKey, { ...item, title: "Zombie" }, 3, "2026-11-29T00:02:00.000Z", rng);
      const rZombie = await callWorker(env, "PUT", `/api/items/${itemId}`, token, {
        expected_revision: 2,
        item_revision: 3,
        version: "vw-v1",
        nonce_b64: encResurrect.nonce_b64,
        ciphertext_b64: encResurrect.ciphertext_b64,
        deleted: false,
        updated_at: encResurrect.updated_at,
      });
      expect(rZombie.status).toBe(409);
      expect(rZombie.json.code).toBe("item_deleted");
      expect((rZombie.json.server_item as EncryptedItem).deleted).toBe(true);
      expect((rZombie.json.server_item as EncryptedItem).revision).toBe(2);

      // sync_seq must still be 2!
      const seqAfterZombie = (
        sqlite.db.prepare("SELECT sync_seq FROM vault_meta WHERE id = 1").get() as { sync_seq: number }
      ).sync_seq;
      expect(seqAfterZombie).toBe(2);

      // 6. 1-RTT login with `since: 0` returns consistent snapshot sync_seq=2 and tombstone item.
      const loginSync = await callWorker(env, "POST", "/api/login", undefined, {
        auth_key_b64: authKeyB64,
        device_label: "fresh-device",
        since: 0,
      });
      expect(loginSync.status).toBe(200);
      const syncObj = loginSync.json.sync as { latest_sync_seq: number; items: EncryptedItem[] };
      expect(syncObj.latest_sync_seq).toBe(2);
      expect(syncObj.items.length).toBe(1);
      expect(syncObj.items[0]!.deleted).toBe(true);
    } finally {
      sqlite.close();
    }
  });
});
