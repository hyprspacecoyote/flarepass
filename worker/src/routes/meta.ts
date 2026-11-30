import { createSession, errorResponse, jsonResponse, prepareNewSession, requireSession } from "../auth.js";
import {
  constantTimeEqual,
  constantTimeEqualHashed,
  hashAuthKey,
  randomBytesB64,
  sha256B64,
  verifyTotpCode,
} from "../crypto.js";
import type {
  Env,
  InitVaultRequest,
  LoginRequest,
  RotateMasterRequest,
  VaultMetaRow,
} from "../types.js";
import {
  ENVELOPE_VERSION,
  validateAuthKeyB64,
  validateKdfParams,
  validateTotpSecret,
  validateWrappedVaultKey,
} from "../validation.js";

const MAX_ATTEMPTS_BEFORE_LOCKOUT = 5;
const BASE_LOCKOUT_SECONDS = 60;
const MAX_LOCKOUT_SECONDS = 3600;

async function readJsonObject<T>(request: Request): Promise<T | Response> {
  try {
    const val = await request.json();
    if (!val || typeof val !== "object" || Array.isArray(val)) {
      return errorResponse("Invalid JSON body", 400, "invalid_json");
    }
    return val as T;
  } catch {
    return errorResponse("Invalid JSON body", 400, "invalid_json");
  }
}

async function getVaultMeta(env: Env): Promise<VaultMetaRow | null> {
  return env.VAULT_DB.prepare("SELECT * FROM vault_meta WHERE id = 1").first<VaultMetaRow>();
}

/**
 * Atomically reserves an auth attempt slot AND sets exponential lockout inside the same SQL
 * statement (eliminates parallel-request TOCTOU lockout bypass). Cleared only on success.
 */
async function reserveAttemptOrError(env: Env, nowSec: number): Promise<VaultMetaRow | Response> {
  const reserved = await env.VAULT_DB.prepare(
    `UPDATE vault_meta
     SET failed_attempts = failed_attempts + 1,
         locked_until = CASE
           WHEN failed_attempts + 1 >= ?2
           THEN MAX(locked_until, ?1 + MIN(?3 * (1 << MIN(failed_attempts + 1 - ?2, 6)), ?4))
           ELSE locked_until
         END
     WHERE id = 1 AND locked_until <= ?1
     RETURNING *`,
  )
    .bind(nowSec, MAX_ATTEMPTS_BEFORE_LOCKOUT, BASE_LOCKOUT_SECONDS, MAX_LOCKOUT_SECONDS)
    .first<VaultMetaRow>();
  if (reserved) return reserved;
  const meta = await getVaultMeta(env);
  if (!meta) return errorResponse("Vault is not initialized", 404, "not_initialized");
  return jsonResponse(
    {
      code: "rate_limited",
      error: "Too many failed attempts",
      retry_after: Math.max(1, meta.locked_until - nowSec),
    },
    429,
  );
}

/** GET /api/meta — public bootstrap info (KDF params, initialized flag, TOTP requirement). */
export async function handleGetMeta(env: Env): Promise<Response> {
  const meta = await getVaultMeta(env);
  if (!meta) {
    return jsonResponse({
      initialized: false,
      version: ENVELOPE_VERSION,
      kdf: null,
      totp_required: false,
      setup_token_required: Boolean(env.SETUP_TOKEN),
    });
  }
  return jsonResponse({
    initialized: true,
    version: meta.version,
    kdf: JSON.parse(meta.kdf_json),
    totp_required: Boolean(meta.totp_secret_b32),
  });
}

/**
 * POST /api/init — one-time singleton vault setup.
 *
 * The first successful init claims the Worker; every later call gets 409. When the optional
 * SETUP_TOKEN secret is set, init also requires it. Without it, the worst a stranger who finds the
 * URL first can do is claim an empty server (denial of service): vault data is encrypted on the
 * client with the owner's master password, so nothing of the owner's is exposed.
 */
export async function handleInit(request: Request, env: Env): Promise<Response> {
  const existing = await getVaultMeta(env);
  if (existing) {
    return errorResponse("Vault is already initialized", 409, "already_initialized");
  }

  const body = await readJsonObject<InitVaultRequest>(request);
  if (body instanceof Response) return body;

  if (env.SETUP_TOKEN && !(await constantTimeEqualHashed(body.setup_token ?? "", env.SETUP_TOKEN))) {
    return errorResponse("Invalid setup token", 403, "invalid_setup_token");
  }

  if (body.version !== ENVELOPE_VERSION) {
    return errorResponse(`Unsupported version; expected ${ENVELOPE_VERSION}`, 400, "invalid_payload");
  }
  const kdfErr = validateKdfParams(body.kdf);
  if (kdfErr) return errorResponse(kdfErr, 400, "invalid_kdf");
  const wrapErr = validateWrappedVaultKey(body.wrapped_vault_key);
  if (wrapErr) return errorResponse(wrapErr, 400, "invalid_wrapped_key");
  const authErr = validateAuthKeyB64(body.auth_key_b64);
  if (authErr) return errorResponse(authErr, 400, "invalid_auth_key");

  const nowSec = Math.floor(Date.now() / 1000);
  let initialTotpStep = 0;
  if (body.totp_secret_b32 !== undefined && body.totp_secret_b32 !== null) {
    const totpErr = validateTotpSecret(body.totp_secret_b32);
    if (totpErr) return errorResponse(totpErr, 400, "invalid_totp");
    // Require a valid confirmation TOTP code so a broken secret can never lock out the owner.
    const verifiedStep = await verifyTotpCode(body.totp_secret_b32, body.totp_code ?? "", nowSec, 0);
    if (verifiedStep === null) {
      return errorResponse("Valid totp_code confirmation required when enabling TOTP", 400, "invalid_totp");
    }
    initialTotpStep = verifiedStep;
  }

  const authSalt = randomBytesB64(32);
  const authHash = await hashAuthKey(authSalt, body.auth_key_b64);
  const nowIso = new Date().toISOString();

  try {
    await env.VAULT_DB.prepare(
      `INSERT INTO vault_meta (
        id, version, kdf_json, wrapped_vault_key_json, auth_salt_b64, auth_hash_b64,
        totp_secret_b32, last_totp_step, sync_seq, failed_attempts, locked_until, created_at, updated_at
      ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, 0, 0, ?8, ?8)`,
    )
      .bind(
        body.version,
        JSON.stringify(body.kdf),
        JSON.stringify(body.wrapped_vault_key),
        authSalt,
        authHash,
        body.totp_secret_b32 ?? null,
        initialTotpStep,
        nowIso,
      )
      .run();
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (msg.includes("UNIQUE") || msg.includes("PRIMARY KEY") || msg.includes("CONSTRAINT")) {
      return errorResponse("Vault is already initialized", 409, "already_initialized");
    }
    throw err;
  }

  const session = await createSession(env, typeof body.device_label === "string" ? body.device_label : undefined);
  return jsonResponse(
    {
      token: session.token,
      expires_at: session.expiresAt,
      metadata: {
        version: body.version,
        kdf: body.kdf,
        wrapped_vault_key: body.wrapped_vault_key,
        latest_sync_seq: 0,
      },
    },
    201,
  );
}

/** POST /api/login — verifies AuthKey + optional TOTP with atomic lockout & replay protection. */
export async function handleLogin(request: Request, env: Env): Promise<Response> {
  const body = await readJsonObject<LoginRequest>(request);
  if (body instanceof Response) return body;

  const authErr = validateAuthKeyB64(body.auth_key_b64);
  if (authErr) return errorResponse(authErr, 400, "invalid_auth_key");

  const nowSec = Math.floor(Date.now() / 1000);
  const reserved = await reserveAttemptOrError(env, nowSec);
  if (reserved instanceof Response) return reserved;

  const providedHash = await hashAuthKey(reserved.auth_salt_b64, body.auth_key_b64);
  const authOk = constantTimeEqual(providedHash, reserved.auth_hash_b64);

  let matchedTotpStep = reserved.last_totp_step;
  let totpOk = true;
  const totpEnabled = Boolean(reserved.totp_secret_b32);

  if (authOk && reserved.totp_secret_b32) {
    const step = await verifyTotpCode(
      reserved.totp_secret_b32,
      body.totp_code ?? "",
      nowSec,
      reserved.last_totp_step,
    );
    if (step === null) {
      totpOk = false;
    } else {
      matchedTotpStep = step;
    }
  }

  if (!authOk || !totpOk) {
    return errorResponse("Invalid credentials", 401, "invalid_credentials");
  }

  // Atomically consume TOTP step, verify auth_hash_b64 & TOTP state didn't change concurrently,
  // and create the session in ONE transaction (prevents login racing rotate-master or 2FA enable).
  const s = await prepareNewSession(body.device_label);
  const totpWasNull = totpEnabled ? 0 : 1;
  const [successUpdate, , insertRes] = await env.VAULT_DB.batch([
    env.VAULT_DB.prepare(
      `UPDATE vault_meta
       SET failed_attempts = 0, locked_until = 0, last_totp_step = ?1
       WHERE id = 1 AND auth_hash_b64 = ?3 AND (totp_secret_b32 IS NULL) = ?4
         AND (?2 = 0 OR last_totp_step < ?1)`,
    ).bind(matchedTotpStep, totpEnabled ? 1 : 0, reserved.auth_hash_b64, totpWasNull),
    env.VAULT_DB.prepare("DELETE FROM sessions WHERE expires_at <= ?1").bind(s.now),
    env.VAULT_DB.prepare(
      `INSERT INTO sessions (token_hash_b64, device_label, created_at, expires_at)
       SELECT ?1, ?2, ?3, ?4
       WHERE EXISTS (
         SELECT 1 FROM vault_meta
         WHERE id = 1 AND auth_hash_b64 = ?5 AND (totp_secret_b32 IS NULL) = ?6
           AND failed_attempts = 0 AND locked_until = 0
       )`,
    ).bind(s.tokenHash, s.safeLabel, s.now, s.expiresAt, reserved.auth_hash_b64, totpWasNull),
  ]);

  if ((successUpdate?.meta.changes ?? 0) !== 1 || (insertRes?.meta.changes ?? 0) !== 1) {
    if ((insertRes?.meta.changes ?? 0) === 1) {
      await env.VAULT_DB.prepare("DELETE FROM sessions WHERE token_hash_b64 = ?1").bind(s.tokenHash).run();
    }
    return errorResponse("Login superseded or TOTP code already used", 401, "totp_replayed");
  }

  const session = { token: s.token, expiresAt: s.expiresAt };

  // Optional 1-roundtrip piggybacked delta sync when client supplies `since`.
  // Fetch `vault_meta.sync_seq` and changed items atomically in one batch transaction so
  // concurrent writes during login can never produce `item.sync_seq > latest_sync_seq`.
  let latestSyncSeq = reserved.sync_seq;
  let sync: { latest_sync_seq: number; items: unknown[] } | undefined;
  const rawSince = (body as { since?: unknown }).since;
  if (typeof rawSince === "number" && Number.isInteger(rawSince) && rawSince >= 0) {
    const [seqRes, itemsRes] = await env.VAULT_DB.batch([
      env.VAULT_DB.prepare("SELECT sync_seq FROM vault_meta WHERE id = 1"),
      env.VAULT_DB.prepare(
        `SELECT id, item_revision, sync_seq, version, nonce_b64, ciphertext_b64, deleted, updated_at
         FROM items
         WHERE sync_seq > ?1
         ORDER BY sync_seq ASC`,
      ).bind(rawSince),
    ]);
    const freshMeta = (seqRes?.results?.[0] ?? null) as { sync_seq: number } | null;
    if (freshMeta) {
      latestSyncSeq = freshMeta.sync_seq;
    }
    const rows = (itemsRes?.results ?? []) as unknown as Array<{
      id: string;
      item_revision: number;
      sync_seq: number;
      version: string;
      nonce_b64: string;
      ciphertext_b64: string;
      deleted: number;
      updated_at: string;
    }>;
    sync = {
      latest_sync_seq: latestSyncSeq,
      items: rows.map((r) => ({
        id: r.id,
        revision: r.item_revision,
        version: r.version,
        nonce_b64: r.nonce_b64,
        ciphertext_b64: r.ciphertext_b64,
        deleted: r.deleted !== 0,
        updated_at: r.updated_at,
      })),
    };
  }

  return jsonResponse({
    token: session.token,
    expires_at: session.expiresAt,
    metadata: {
      version: reserved.version,
      kdf: JSON.parse(reserved.kdf_json),
      wrapped_vault_key: JSON.parse(reserved.wrapped_vault_key_json),
      latest_sync_seq: latestSyncSeq,
    },
    ...(sync ? { sync } : {}),
  });
}

/** POST /api/logout — revokes the current session token. */
export async function handleLogout(request: Request, env: Env): Promise<Response> {
  const sessionOrErr = await requireSession(request, env);
  if (sessionOrErr instanceof Response) {
    return sessionOrErr;
  }
  await env.VAULT_DB.prepare("DELETE FROM sessions WHERE token_hash_b64 = ?1")
    .bind(sessionOrErr)
    .run();
  return jsonResponse({ ok: true });
}

/**
 * POST /api/rotate-master — validates new KDF/wrapped key/auth key, verifies current auth + TOTP,
 * updates metadata atomically, and revokes other sessions.
 */
export async function handleRotateMaster(request: Request, env: Env): Promise<Response> {
  const sessionOrErr = await requireSession(request, env);
  if (sessionOrErr instanceof Response) {
    return sessionOrErr;
  }

  const body = await readJsonObject<RotateMasterRequest>(request);
  if (body instanceof Response) return body;

  const curAuthErr = validateAuthKeyB64(body.current_auth_key_b64);
  if (curAuthErr) return errorResponse(curAuthErr, 400, "invalid_auth_key");
  const newKdfErr = validateKdfParams(body.new_kdf);
  if (newKdfErr) return errorResponse(newKdfErr, 400, "invalid_kdf");
  const newWrapErr = validateWrappedVaultKey(body.new_wrapped_vault_key);
  if (newWrapErr) return errorResponse(newWrapErr, 400, "invalid_wrapped_key");
  const newAuthErr = validateAuthKeyB64(body.new_auth_key_b64);
  if (newAuthErr) return errorResponse(newAuthErr, 400, "invalid_auth_key");

  const nowSec = Math.floor(Date.now() / 1000);
  const reserved = await reserveAttemptOrError(env, nowSec);
  if (reserved instanceof Response) return reserved;

  const currentHash = await hashAuthKey(reserved.auth_salt_b64, body.current_auth_key_b64);
  const authOk = constantTimeEqual(currentHash, reserved.auth_hash_b64);

  let nextTotpStep = reserved.last_totp_step;
  let totpOk = true;
  const totpEnabled = Boolean(reserved.totp_secret_b32);
  if (authOk && reserved.totp_secret_b32) {
    const step = await verifyTotpCode(
      reserved.totp_secret_b32,
      body.totp_code ?? "",
      nowSec,
      reserved.last_totp_step,
    );
    if (step === null) {
      totpOk = false;
    } else {
      nextTotpStep = step;
    }
  }

  if (!authOk || !totpOk) {
    return errorResponse(
      authOk ? "Valid TOTP code required for master password rotation" : "Current credentials invalid",
      401,
      authOk ? "invalid_totp" : "invalid_credentials",
    );
  }

  const newSalt = randomBytesB64(32);
  const newHash = await hashAuthKey(newSalt, body.new_auth_key_b64);
  const nowIso = new Date().toISOString();

  // Do NOT retain old wrapped_vault_key_json in history (retaining it lets an attacker with an old password
  // unwrap the current VaultKey from a DB dump). Full compromise recovery uses core `rekey_vault`.
  const [updateRes] = await env.VAULT_DB.batch([
    env.VAULT_DB.prepare(
      `UPDATE vault_meta
       SET kdf_json = ?1, wrapped_vault_key_json = ?2, auth_salt_b64 = ?3, auth_hash_b64 = ?4,
           last_totp_step = ?5, failed_attempts = 0, locked_until = 0, updated_at = ?6
       WHERE id = 1 AND auth_hash_b64 = ?7 AND (?8 = 0 OR last_totp_step < ?5)`,
    ).bind(
      JSON.stringify(body.new_kdf),
      JSON.stringify(body.new_wrapped_vault_key),
      newSalt,
      newHash,
      nextTotpStep,
      nowIso,
      reserved.auth_hash_b64,
      totpEnabled ? 1 : 0,
    ),
    env.VAULT_DB.prepare(
      `DELETE FROM sessions
       WHERE token_hash_b64 != ?1
         AND EXISTS (SELECT 1 FROM vault_meta WHERE id = 1 AND auth_hash_b64 = ?2)`,
    ).bind(sessionOrErr, newHash),
  ]);

  if ((updateRes?.meta.changes ?? 0) !== 1) {
    return errorResponse("Concurrent master rotation conflict — retry", 409, "retry");
  }

  return jsonResponse({ ok: true });
}

interface SessionRow {
  token_hash_b64: string;
  device_label: string | null;
  created_at: number;
  expires_at: number;
}

/** Derives a URL-safe opaque session identifier without exposing `token_hash_b64`. */
async function opaqueSessionId(tokenHashB64: string): Promise<string> {
  const b64 = await sha256B64(new TextEncoder().encode(`vw-session-id:${tokenHashB64}`));
  return b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "").slice(0, 24);
}

/** GET /api/sessions — list active sessions for this vault. */
export async function handleListSessions(request: Request, env: Env): Promise<Response> {
  const sessionOrErr = await requireSession(request, env);
  if (sessionOrErr instanceof Response) return sessionOrErr;

  const nowSec = Math.floor(Date.now() / 1000);
  await env.VAULT_DB.prepare("DELETE FROM sessions WHERE expires_at <= ?1").bind(nowSec).run();
  const rows = await env.VAULT_DB.prepare(
    "SELECT token_hash_b64, device_label, created_at, expires_at FROM sessions ORDER BY created_at DESC",
  ).all<SessionRow>();

  const sessions = await Promise.all(
    (rows.results ?? []).map(async (r) => ({
      id: await opaqueSessionId(r.token_hash_b64),
      device_label: r.device_label ?? "Unknown device",
      created_at: r.created_at,
      expires_at: r.expires_at,
      is_current: constantTimeEqual(r.token_hash_b64, sessionOrErr),
    })),
  );
  return jsonResponse({ sessions });
}

/** DELETE /api/sessions — revoke all sessions except the caller's current session. */
export async function handleRevokeOtherSessions(request: Request, env: Env): Promise<Response> {
  const sessionOrErr = await requireSession(request, env);
  if (sessionOrErr instanceof Response) return sessionOrErr;

  const res = await env.VAULT_DB.prepare("DELETE FROM sessions WHERE token_hash_b64 != ?1")
    .bind(sessionOrErr)
    .run();
  return jsonResponse({ ok: true, revoked: res.meta.changes ?? 0 });
}

/** DELETE /api/sessions/:id — revoke one specific session by its opaque session ID. */
export async function handleRevokeSession(
  request: Request,
  env: Env,
  sessionId: string,
): Promise<Response> {
  const sessionOrErr = await requireSession(request, env);
  if (sessionOrErr instanceof Response) return sessionOrErr;

  if (!/^[A-Za-z0-9_-]{16,48}$/.test(sessionId)) {
    return errorResponse("Invalid session ID", 400, "invalid_session_id");
  }

  const rows = await env.VAULT_DB.prepare("SELECT token_hash_b64 FROM sessions").all<{
    token_hash_b64: string;
  }>();
  let targetHash: string | null = null;
  for (const r of rows.results ?? []) {
    const id = await opaqueSessionId(r.token_hash_b64);
    if (constantTimeEqual(id, sessionId)) {
      targetHash = r.token_hash_b64;
      break;
    }
  }
  if (!targetHash) {
    return errorResponse("Session not found", 404, "not_found");
  }
  await env.VAULT_DB.prepare("DELETE FROM sessions WHERE token_hash_b64 = ?1")
    .bind(targetHash)
    .run();
  return jsonResponse({ ok: true });
}

interface UpdateTotpRequest {
  current_auth_key_b64: string;
  /** New Base32 secret to enable 2FA, or null to disable 2FA. */
  totp_secret_b32: string | null;
  /** Required when enabling (confirms new secret) or disabling (confirms existing 2FA). */
  totp_code?: string;
  /** Required when replacing an already-enabled 2FA secret. */
  current_totp_code?: string;
}

/** POST /api/totp — enable or disable vault-login TOTP 2FA. */
export async function handleUpdateTotp(request: Request, env: Env): Promise<Response> {
  const sessionOrErr = await requireSession(request, env);
  if (sessionOrErr instanceof Response) return sessionOrErr;

  const body = await readJsonObject<UpdateTotpRequest>(request);
  if (body instanceof Response) return body;

  const authErr = validateAuthKeyB64(body.current_auth_key_b64);
  if (authErr) return errorResponse(authErr, 400, "invalid_auth_key");

  const enabling = body.totp_secret_b32 !== null && body.totp_secret_b32 !== undefined;
  if (enabling) {
    const totpErr = validateTotpSecret(body.totp_secret_b32!);
    if (totpErr) return errorResponse(totpErr, 400, "invalid_totp");
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const reserved = await reserveAttemptOrError(env, nowSec);
  if (reserved instanceof Response) return reserved;

  const expectedHash = await hashAuthKey(reserved.auth_salt_b64, body.current_auth_key_b64);
  const authOk = constantTimeEqual(expectedHash, reserved.auth_hash_b64);
  let totpOk = true;
  let nextStep = reserved.last_totp_step;
  let requiredCurrentStep = 0;

  if (enabling) {
    // If TOTP was already enabled, verify current_totp_code first.
    if (reserved.totp_secret_b32) {
      const curVerified = await verifyTotpCode(
        reserved.totp_secret_b32,
        body.current_totp_code ?? "",
        nowSec,
        reserved.last_totp_step,
      );
      if (curVerified === null) totpOk = false;
      else requiredCurrentStep = curVerified;
    }
    if (totpOk) {
      const newVerified = await verifyTotpCode(body.totp_secret_b32!, body.totp_code ?? "", nowSec, 0);
      if (newVerified === null) totpOk = false;
      else nextStep = newVerified;
    }
  } else if (reserved.totp_secret_b32) {
    const curVerified = await verifyTotpCode(
      reserved.totp_secret_b32,
      body.totp_code ?? "",
      nowSec,
      reserved.last_totp_step,
    );
    if (curVerified === null) totpOk = false;
    else {
      requiredCurrentStep = curVerified;
      nextStep = curVerified;
    }
  }

  if (!authOk || !totpOk) {
    return errorResponse(
      authOk ? "Valid TOTP code required" : "Current credentials invalid",
      401,
      authOk ? "invalid_totp" : "invalid_credentials",
    );
  }

  const nowIso = new Date().toISOString();
  const stmts = [
    env.VAULT_DB.prepare(
      `UPDATE vault_meta
       SET totp_secret_b32 = ?1, last_totp_step = ?2, failed_attempts = 0, locked_until = 0, updated_at = ?3
       WHERE id = 1 AND ((?4 = 0 AND totp_secret_b32 IS NULL) OR (?4 > 0 AND last_totp_step < ?4))`,
    ).bind(enabling ? body.totp_secret_b32 : null, nextStep, nowIso, requiredCurrentStep),
  ];
  if (enabling) {
    stmts.push(
      env.VAULT_DB.prepare(
        `DELETE FROM sessions
         WHERE token_hash_b64 != ?1
           AND EXISTS (SELECT 1 FROM vault_meta WHERE id = 1 AND totp_secret_b32 = ?2)`,
      ).bind(sessionOrErr, body.totp_secret_b32!),
    );
  }
  const [updateRes] = await env.VAULT_DB.batch(stmts);
  if ((updateRes?.meta.changes ?? 0) !== 1) {
    return errorResponse("TOTP code already used or concurrent update — retry", 409, "retry");
  }

  return jsonResponse({ ok: true, totp_required: enabling });
}
