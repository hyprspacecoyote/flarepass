import { randomBytesB64, sha256B64 } from "./crypto.js";
import type { Env } from "./types.js";

export const SESSION_TTL_SECONDS = 30 * 24 * 60 * 60; // 30 days
const MAX_DEVICE_LABEL_LEN = 120;

export function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    },
  });
}

export function errorResponse(message: string, status: number, code?: string): Response {
  return jsonResponse(code ? { code, error: message } : { error: message }, status);
}

/** Extracts Bearer token and validates it against hashed `sessions` in D1. */
export async function requireSession(request: Request, env: Env): Promise<string | Response> {
  const header = request.headers.get("Authorization");
  if (!header || !header.startsWith("Bearer ")) {
    return errorResponse("Missing bearer token", 401, "unauthorized");
  }
  const token = header.slice("Bearer ".length).trim();
  if (token.length < 16) {
    return errorResponse("Invalid bearer token", 401, "unauthorized");
  }

  const tokenHash = await sha256B64(new TextEncoder().encode(token));
  const now = Math.floor(Date.now() / 1000);
  const row = await env.VAULT_DB.prepare(
    "SELECT token_hash_b64, expires_at FROM sessions WHERE token_hash_b64 = ?1",
  )
    .bind(tokenHash)
    .first<{ token_hash_b64: string; expires_at: number }>();

  if (!row || row.expires_at <= now) {
    if (row) {
      await env.VAULT_DB.prepare("DELETE FROM sessions WHERE token_hash_b64 = ?1")
        .bind(tokenHash)
        .run();
    }
    return errorResponse("Session expired or invalid", 401, "unauthorized");
  }

  // Sessions in active use renew themselves, so a device that stays unlocked keeps syncing.
  // Revoking a device still deletes its row immediately.
  if (row.expires_at - now < SESSION_TTL_SECONDS / 2) {
    await env.VAULT_DB.prepare("UPDATE sessions SET expires_at = ?1 WHERE token_hash_b64 = ?2")
      .bind(now + SESSION_TTL_SECONDS, tokenHash)
      .run();
  }

  return tokenHash;
}

export async function prepareNewSession(deviceLabel?: string): Promise<{
  token: string;
  tokenHash: string;
  safeLabel: string | null;
  now: number;
  expiresAt: number;
}> {
  const token = randomBytesB64(32);
  const tokenHash = await sha256B64(new TextEncoder().encode(token));
  const now = Math.floor(Date.now() / 1000);
  const expiresAt = now + SESSION_TTL_SECONDS;
  const safeLabel =
    typeof deviceLabel === "string" ? deviceLabel.trim().slice(0, MAX_DEVICE_LABEL_LEN) || null : null;
  return { token, tokenHash, safeLabel, now, expiresAt };
}

export async function createSession(
  env: Env,
  deviceLabel?: string,
): Promise<{ token: string; expiresAt: number }> {
  const s = await prepareNewSession(deviceLabel);

  await env.VAULT_DB.batch([
    env.VAULT_DB.prepare("DELETE FROM sessions WHERE expires_at <= ?1").bind(s.now),
    env.VAULT_DB.prepare(
      "INSERT INTO sessions (token_hash_b64, device_label, created_at, expires_at) VALUES (?1, ?2, ?3, ?4)",
    ).bind(s.tokenHash, s.safeLabel, s.now, s.expiresAt),
  ]);

  return { token: s.token, expiresAt: s.expiresAt };
}
