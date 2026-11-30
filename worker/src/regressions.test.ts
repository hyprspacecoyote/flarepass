import { describe, expect, it } from "vitest";
import { base64ToBytes, bytesToBase64, decodeBase32, totpForStep } from "./crypto.js";
import worker from "./index.js";
import { createTestEnv } from "./test-d1.js";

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

describe("worker historical bug regressions", () => {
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
