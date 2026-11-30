import { base64ToBytes, decodeBase32 } from "./crypto.js";
import type { KdfParams, PutItemRequest, WrappedVaultKey } from "./types.js";

export const ENVELOPE_VERSION = "vw-v1";
export const MIN_MEMORY_KIB = 65_536;
export const MAX_MEMORY_KIB = 262_144;
export const MIN_ITERATIONS = 3;
export const MAX_ITERATIONS = 20;
export const MIN_PARALLELISM = 1;
export const MAX_PARALLELISM = 4;
export const MIN_TOTP_SECRET_BYTES = 16;
export const MAX_CIPHERTEXT_B64_LEN = 350_000; // ~256 KiB raw ciphertext

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function isValidUuid(id: string): boolean {
  return UUID_RE.test(id);
}

export function isValidBase64(b64: unknown, minBytes: number, maxBytes?: number): boolean {
  if (typeof b64 !== "string" || b64.length === 0) return false;
  try {
    const bytes = base64ToBytes(b64);
    if (bytes.length < minBytes) return false;
    if (maxBytes !== undefined && bytes.length > maxBytes) return false;
    return true;
  } catch {
    return false;
  }
}

export function validateKdfParams(kdf: unknown): string | null {
  if (!kdf || typeof kdf !== "object") {
    return "Missing kdf object";
  }
  const k = kdf as Partial<KdfParams>;
  if (k.algorithm !== "argon2id") {
    return "kdf.algorithm must be argon2id";
  }
  if (
    !Number.isInteger(k.memory_kib) ||
    (k.memory_kib as number) < MIN_MEMORY_KIB ||
    (k.memory_kib as number) > MAX_MEMORY_KIB
  ) {
    return `kdf.memory_kib must be between ${MIN_MEMORY_KIB} and ${MAX_MEMORY_KIB}`;
  }
  if (
    !Number.isInteger(k.iterations) ||
    (k.iterations as number) < MIN_ITERATIONS ||
    (k.iterations as number) > MAX_ITERATIONS
  ) {
    return `kdf.iterations must be between ${MIN_ITERATIONS} and ${MAX_ITERATIONS}`;
  }
  if (
    !Number.isInteger(k.parallelism) ||
    (k.parallelism as number) < MIN_PARALLELISM ||
    (k.parallelism as number) > MAX_PARALLELISM
  ) {
    return `kdf.parallelism must be between ${MIN_PARALLELISM} and ${MAX_PARALLELISM}`;
  }
  if (typeof k.salt_b64 !== "string") {
    return "kdf.salt_b64 must be a string";
  }
  try {
    const salt = base64ToBytes(k.salt_b64);
    if (salt.length < 16) {
      return "kdf.salt_b64 must decode to at least 16 bytes";
    }
  } catch {
    return "kdf.salt_b64 is not valid base64";
  }
  return null;
}

export function validateWrappedVaultKey(wrapped: unknown): string | null {
  if (!wrapped || typeof wrapped !== "object") {
    return "Missing wrapped_vault_key";
  }
  const w = wrapped as Partial<WrappedVaultKey>;
  if (w.version !== ENVELOPE_VERSION) {
    return `wrapped_vault_key.version must be ${ENVELOPE_VERSION}`;
  }
  if (typeof w.nonce_b64 !== "string" || typeof w.ciphertext_b64 !== "string") {
    return "wrapped_vault_key requires nonce_b64 and ciphertext_b64";
  }
  try {
    const nonce = base64ToBytes(w.nonce_b64);
    const ct = base64ToBytes(w.ciphertext_b64);
    if (nonce.length !== 12) {
      return "wrapped_vault_key.nonce_b64 must decode to 12 bytes";
    }
    // 32-byte VaultKey + 16-byte AES-GCM tag = 48 bytes.
    if (ct.length !== 48) {
      return "wrapped_vault_key.ciphertext_b64 must decode to 48 bytes";
    }
  } catch {
    return "wrapped_vault_key contains invalid base64";
  }
  return null;
}

export function validateAuthKeyB64(authKey: unknown): string | null {
  if (typeof authKey !== "string") {
    return "auth_key_b64 must be a string";
  }
  try {
    const bytes = base64ToBytes(authKey);
    if (bytes.length !== 32) {
      return "auth_key_b64 must decode to 32 bytes";
    }
  } catch {
    return "auth_key_b64 is not valid base64";
  }
  return null;
}

export function validateTotpSecret(secret: string): string | null {
  try {
    const bytes = decodeBase32(secret);
    if (bytes.length < MIN_TOTP_SECRET_BYTES) {
      return `totp_secret_b32 must decode to at least ${MIN_TOTP_SECRET_BYTES} bytes`;
    }
  } catch {
    return "Invalid base32 totp_secret_b32";
  }
  return null;
}

export function validatePutItemRequest(body: unknown): string | null {
  if (!body || typeof body !== "object") {
    return "Invalid item payload";
  }
  const b = body as Partial<PutItemRequest>;
  if (
    !Number.isInteger(b.expected_revision) ||
    (b.expected_revision as number) < 0 ||
    b.item_revision !== (b.expected_revision as number) + 1
  ) {
    return "item_revision must equal expected_revision + 1";
  }
  if (b.version !== ENVELOPE_VERSION) {
    return `version must be ${ENVELOPE_VERSION}`;
  }
  if (typeof b.deleted !== "boolean") {
    return "deleted must be a boolean";
  }
  if (typeof b.updated_at !== "string" || b.updated_at.length === 0 || b.updated_at.length > 64) {
    return "updated_at must be a non-empty ISO timestamp string";
  }
  if (typeof b.nonce_b64 !== "string" || typeof b.ciphertext_b64 !== "string") {
    return "nonce_b64 and ciphertext_b64 must be strings";
  }
  if (b.ciphertext_b64.length === 0 || b.ciphertext_b64.length > MAX_CIPHERTEXT_B64_LEN) {
    return "ciphertext_b64 exceeds size limit";
  }
  try {
    const nonce = base64ToBytes(b.nonce_b64);
    if (nonce.length !== 12) {
      return "nonce_b64 must decode to 12 bytes";
    }
    const ct = base64ToBytes(b.ciphertext_b64);
    if (ct.length < 16) {
      return "ciphertext_b64 too short for AES-GCM tag";
    }
  } catch {
    return "nonce_b64 or ciphertext_b64 is not valid base64";
  }
  return null;
}
