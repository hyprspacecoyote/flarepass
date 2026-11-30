const B32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary);
}

const STRICT_B64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

export function base64ToBytes(b64: string): Uint8Array {
  if (!STRICT_B64_RE.test(b64)) {
    throw new Error("Invalid standard base64 encoding");
  }
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function randomBytesB64(len = 32): string {
  const buf = new Uint8Array(len);
  crypto.getRandomValues(buf);
  return bytesToBase64(buf);
}

export async function sha256B64(data: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", data);
  return bytesToBase64(new Uint8Array(digest));
}

/** Computes server-side salted verifier: SHA-256(salt_bytes || auth_key_bytes). */
export async function hashAuthKey(saltB64: string, authKeyB64: string): Promise<string> {
  const salt = base64ToBytes(saltB64);
  const authKey = base64ToBytes(authKeyB64);
  const combined = new Uint8Array(salt.length + authKey.length);
  combined.set(salt, 0);
  combined.set(authKey, salt.length);
  return sha256B64(combined);
}

/** Constant-time comparison for fixed-length strings (e.g. SHA-256 digests, 6-digit TOTP). */
export function constantTimeEqual(a: string, b: string): boolean {
  const enc = new TextEncoder();
  const ba = enc.encode(a);
  const bb = enc.encode(b);
  if (ba.length !== bb.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < ba.length; i++) {
    diff |= ba[i]! ^ bb[i]!;
  }
  return diff === 0;
}

/** Length-hiding constant-time comparison for arbitrary-length secrets (e.g. SETUP_TOKEN). */
export async function constantTimeEqualHashed(a: string, b: string): Promise<boolean> {
  const enc = new TextEncoder();
  const [ha, hb] = await Promise.all([sha256B64(enc.encode(a)), sha256B64(enc.encode(b))]);
  return constantTimeEqual(ha, hb);
}

function toAsciiUpper(input: string): string {
  let out = "";
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    out += code >= 0x61 && code <= 0x7a ? String.fromCharCode(code - 32) : input[i]!;
  }
  return out;
}

export function decodeBase32(input: string): Uint8Array {
  const clean = toAsciiUpper(input.replace(/[\s=-]/g, ""));
  if (clean.length === 0) {
    throw new Error("Empty base32 secret");
  }
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of clean) {
    const idx = B32_ALPHABET.indexOf(ch);
    if (idx === -1) {
      throw new Error(`Invalid base32 character: ${ch}`);
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  if (out.length === 0) {
    throw new Error("Base32 secret decoded to 0 bytes");
  }
  return new Uint8Array(out);
}

/** Generates a 6-digit RFC 6238 SHA-1 TOTP code for a given 30-second time step. */
export async function totpForStep(secretB32: string, step: number): Promise<string> {
  const keyBytes = decodeBase32(secretB32);
  const counter = new Uint8Array(8);
  const view = new DataView(counter.buffer);
  view.setUint32(0, Math.floor(step / 0x100000000), false);
  view.setUint32(4, step >>> 0, false);

  const key = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-1" },
    false,
    ["sign"],
  );
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, counter));
  const offset = sig[sig.length - 1]! & 0x0f;
  const binary =
    ((sig[offset]! & 0x7f) << 24) |
    ((sig[offset + 1]! & 0xff) << 16) |
    ((sig[offset + 2]! & 0xff) << 8) |
    (sig[offset + 3]! & 0xff);

  return String(binary % 1_000_000).padStart(6, "0");
}

/**
 * Verifies a 6-digit TOTP code within ±1 time step (30s) and ensures `step > lastUsedStep`
 * to prevent replay attacks within the same window.
 * Returns the matched time step on success, or `null` on failure.
 */
export async function verifyTotpCode(
  secretB32: string,
  code: string,
  nowUnixSec: number,
  lastUsedStep: number,
): Promise<number | null> {
  const trimmed = code.trim();
  if (!/^\d{6}$/.test(trimmed)) {
    return null;
  }
  const currentStep = Math.floor(nowUnixSec / 30);
  for (const delta of [-1, 0, 1]) {
    const step = currentStep + delta;
    if (step <= lastUsedStep) {
      continue;
    }
    const expected = await totpForStep(secretB32, step);
    if (constantTimeEqual(trimmed, expected)) {
      return step;
    }
  }
  return null;
}
