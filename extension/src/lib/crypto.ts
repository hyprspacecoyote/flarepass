import { argon2id } from "hash-wasm";
import type { EncryptedItem, KdfParams, Tombstone, VaultItem, WrappedVaultKey } from "./types.js";

export const ENVELOPE_VERSION = "vw-v1";
export const MIN_MEMORY_KIB = 65_536;
export const MAX_MEMORY_KIB = 262_144;
export const MIN_ITERATIONS = 3;
export const MAX_ITERATIONS = 20;
export const MIN_PARALLELISM = 1;
export const MAX_PARALLELISM = 4;

const AUTH_KEY_INFO = new TextEncoder().encode("vaultworker-v1-auth-key");
const WRAP_KEY_INFO = new TextEncoder().encode("vaultworker-v1-wrap-key");
const VAULT_KEY_AAD = new TextEncoder().encode("vw-v1:vault-key");
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function assertValidUuid(id: string): void {
  if (!UUID_RE.test(id)) {
    throw new Error(`Invalid item ID (must be UUID): ${id}`);
  }
}

export function bytesToBase64(bytes: Uint8Array): string {
  const CHUNK = 0x8000;
  let binary = "";
  for (let i = 0; i < bytes.length; i += CHUNK) {
    const slice = bytes.subarray(i, Math.min(i + CHUNK, bytes.length));
    binary += String.fromCharCode(...slice);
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

export function randomBytes(len: number): Uint8Array {
  const buf = new Uint8Array(len);
  crypto.getRandomValues(buf);
  return buf;
}

export function validateKdfParams(kdf: KdfParams): void {
  if (kdf.algorithm !== "argon2id") {
    throw new Error(`Unsupported KDF algorithm: ${kdf.algorithm}`);
  }
  if (kdf.memory_kib < MIN_MEMORY_KIB || kdf.memory_kib > MAX_MEMORY_KIB) {
    throw new Error(`KDF memory_kib ${kdf.memory_kib} out of policy bounds`);
  }
  if (kdf.iterations < MIN_ITERATIONS || kdf.iterations > MAX_ITERATIONS) {
    throw new Error(`KDF iterations ${kdf.iterations} out of policy bounds`);
  }
  if (kdf.parallelism < MIN_PARALLELISM || kdf.parallelism > MAX_PARALLELISM) {
    throw new Error(`KDF parallelism ${kdf.parallelism} out of policy bounds`);
  }
  if (base64ToBytes(kdf.salt_b64).length < 16) {
    throw new Error("KDF salt must be at least 16 bytes");
  }
}

export function assertNoKdfDowngrade(pinned: KdfParams, incoming: KdfParams): void {
  validateKdfParams(incoming);
  if (incoming.memory_kib < pinned.memory_kib || incoming.iterations < pinned.iterations) {
    throw new Error("Server attempted to downgrade KDF parameters below pinned values");
  }
}

export function createDefaultKdfParams(): KdfParams {
  return {
    algorithm: "argon2id",
    memory_kib: MIN_MEMORY_KIB,
    iterations: MIN_ITERATIONS,
    parallelism: 1,
    salt_b64: bytesToBase64(randomBytes(32)),
  };
}

export async function deriveMasterKey(
  password: string,
  kdf: KdfParams,
  skipPolicyCheckForTests = false,
): Promise<Uint8Array> {
  if (!skipPolicyCheckForTests) {
    validateKdfParams(kdf);
  }
  const salt = base64ToBytes(kdf.salt_b64);
  return argon2id({
    password,
    salt,
    parallelism: kdf.parallelism,
    iterations: kdf.iterations,
    memorySize: kdf.memory_kib,
    hashLength: 32,
    outputType: "binary",
  });
}

export async function splitMasterKey(
  masterKey: Uint8Array,
): Promise<{ authKey: Uint8Array<ArrayBuffer>; wrapKey: Uint8Array<ArrayBuffer> }> {
  const baseKey = await crypto.subtle.importKey(
    "raw",
    masterKey as BufferSource,
    "HKDF",
    false,
    ["deriveBits"],
  );
  const [authBits, wrapBits] = await Promise.all([
    crypto.subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: AUTH_KEY_INFO },
      baseKey,
      256,
    ),
    crypto.subtle.deriveBits(
      { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: WRAP_KEY_INFO },
      baseKey,
      256,
    ),
  ]);
  return { authKey: new Uint8Array(authBits), wrapKey: new Uint8Array(wrapBits) };
}

async function importAesKey(raw: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", raw as BufferSource, { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

export async function encryptAesGcm(
  keyBytes: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array,
): Promise<{ nonce_b64: string; ciphertext_b64: string }> {
  const nonce = randomBytes(12);
  const key = await importAesKey(keyBytes);
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce as BufferSource, additionalData: aad as BufferSource },
    key,
    plaintext as BufferSource,
  );
  return {
    nonce_b64: bytesToBase64(nonce),
    ciphertext_b64: bytesToBase64(new Uint8Array(ct)),
  };
}

export async function decryptAesGcm(
  keyBytes: Uint8Array,
  nonce_b64: string,
  ciphertext_b64: string,
  aad: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  const nonce = base64ToBytes(nonce_b64);
  if (nonce.length !== 12) {
    throw new Error("Invalid nonce length");
  }
  const ct = base64ToBytes(ciphertext_b64);
  const key = await importAesKey(keyBytes);
  const pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: nonce as BufferSource, additionalData: aad as BufferSource },
    key,
    ct as BufferSource,
  );
  return new Uint8Array(pt);
}

export interface UnlockedKeys {
  authKeyB64: string;
  vaultKey: Uint8Array;
}

export async function wrapVaultKey(
  wrapKey: Uint8Array,
  vaultKey: Uint8Array,
): Promise<WrappedVaultKey> {
  if (vaultKey.length !== 32) throw new Error("Invalid vault key length");
  const { nonce_b64, ciphertext_b64 } = await encryptAesGcm(wrapKey, vaultKey, VAULT_KEY_AAD);
  // Self-verify unwrap locally before returning so a buggy key never overwrites the server.
  const verified = await decryptAesGcm(wrapKey, nonce_b64, ciphertext_b64, VAULT_KEY_AAD);
  try {
    if (verified.length !== 32 || verified.some((b, i) => b !== vaultKey[i])) {
      throw new Error("VaultKey wrap self-verification failed");
    }
  } finally {
    verified.fill(0);
  }
  return { version: ENVELOPE_VERSION, nonce_b64, ciphertext_b64 };
}

export async function createVaultKeys(
  password: string,
  kdf: KdfParams,
  skipPolicyCheckForTests = false,
): Promise<{ keys: UnlockedKeys; wrappedVaultKey: WrappedVaultKey }> {
  const masterKey = await deriveMasterKey(password, kdf, skipPolicyCheckForTests);
  try {
    const { authKey, wrapKey } = await splitMasterKey(masterKey);
    try {
      const vaultKey = randomBytes(32);
      const { nonce_b64, ciphertext_b64 } = await encryptAesGcm(wrapKey, vaultKey, VAULT_KEY_AAD);
      return {
        keys: { authKeyB64: bytesToBase64(authKey), vaultKey },
        wrappedVaultKey: { version: ENVELOPE_VERSION, nonce_b64, ciphertext_b64 },
      };
    } finally {
      authKey.fill(0);
      wrapKey.fill(0);
    }
  } finally {
    masterKey.fill(0);
  }
}

export async function unlockFromMasterKey(
  masterKey: Uint8Array,
  wrapped: WrappedVaultKey,
): Promise<UnlockedKeys> {
  if (wrapped.version !== ENVELOPE_VERSION) {
    throw new Error(`Unsupported vault key version: ${wrapped.version}`);
  }
  const { authKey, wrapKey } = await splitMasterKey(masterKey);
  try {
    const vaultKey = await decryptAesGcm(
      wrapKey,
      wrapped.nonce_b64,
      wrapped.ciphertext_b64,
      VAULT_KEY_AAD,
    );
    if (vaultKey.length !== 32) {
      vaultKey.fill(0);
      throw new Error("Invalid unwrapped vault key length");
    }
    return { authKeyB64: bytesToBase64(authKey), vaultKey };
  } finally {
    authKey.fill(0);
    wrapKey.fill(0);
  }
}

export async function unlockVaultKeys(
  password: string,
  kdf: KdfParams,
  wrapped: WrappedVaultKey,
  skipPolicyCheckForTests = false,
): Promise<UnlockedKeys> {
  const masterKey = await deriveMasterKey(password, kdf, skipPolicyCheckForTests);
  try {
    return await unlockFromMasterKey(masterKey, wrapped);
  } finally {
    masterKey.fill(0);
  }
}

function itemAad(id: string, revision: number, deleted: boolean): Uint8Array {
  assertValidUuid(id);
  const del = deleted ? 1 : 0;
  return new TextEncoder().encode(`${ENVELOPE_VERSION}:item:${id}:rev:${revision}:del:${del}`);
}

export async function encryptItem(
  vaultKey: Uint8Array,
  item: VaultItem,
  revision: number,
  envelopeUpdatedAt: string,
): Promise<EncryptedItem> {
  const plaintext = new TextEncoder().encode(JSON.stringify(item));
  try {
    const { nonce_b64, ciphertext_b64 } = await encryptAesGcm(
      vaultKey,
      plaintext,
      itemAad(item.id, revision, false),
    );
    return {
      id: item.id,
      revision,
      version: ENVELOPE_VERSION,
      nonce_b64,
      ciphertext_b64,
      deleted: false,
      updated_at: envelopeUpdatedAt,
    };
  } finally {
    plaintext.fill(0);
  }
}

export async function encryptTombstone(
  vaultKey: Uint8Array,
  itemId: string,
  revision: number,
  deletedAt: string,
): Promise<EncryptedItem> {
  const tombstone: Tombstone = { id: itemId, deleted_at: deletedAt };
  const plaintext = new TextEncoder().encode(JSON.stringify(tombstone));
  try {
    const { nonce_b64, ciphertext_b64 } = await encryptAesGcm(
      vaultKey,
      plaintext,
      itemAad(itemId, revision, true),
    );
    return {
      id: itemId,
      revision,
      version: ENVELOPE_VERSION,
      nonce_b64,
      ciphertext_b64,
      deleted: true,
      updated_at: deletedAt,
    };
  } finally {
    plaintext.fill(0);
  }
}

export type DecryptedEntry =
  | { kind: "item"; item: VaultItem }
  | { kind: "tombstone"; tombstone: Tombstone };

export async function decryptEntry(
  vaultKey: Uint8Array,
  enc: EncryptedItem,
): Promise<DecryptedEntry> {
  if (enc.version !== ENVELOPE_VERSION) {
    throw new Error(`Unsupported item version: ${enc.version}`);
  }
  const plaintext = await decryptAesGcm(
    vaultKey,
    enc.nonce_b64,
    enc.ciphertext_b64,
    itemAad(enc.id, enc.revision, enc.deleted),
  );
  let parsed: { id?: unknown };
  try {
    parsed = JSON.parse(new TextDecoder().decode(plaintext)) as { id?: unknown };
  } finally {
    plaintext.fill(0);
  }
  if (enc.deleted) {
    if (parsed.id !== enc.id) throw new Error("Tombstone ID mismatch");
    return { kind: "tombstone", tombstone: parsed as Tombstone };
  }
  if (parsed.id !== enc.id) throw new Error("Item ID mismatch");
  return { kind: "item", item: parsed as VaultItem };
}

function attachmentAad(attId: string, itemId: string): Uint8Array {
  assertValidUuid(attId);
  assertValidUuid(itemId);
  return new TextEncoder().encode(`${ENVELOPE_VERSION}:att:${attId}:item:${itemId}`);
}

export async function encryptAttachment(
  vaultKey: Uint8Array,
  attId: string,
  itemId: string,
  plaintext: Uint8Array,
): Promise<{ nonce_b64: string; ciphertext_b64: string }> {
  return encryptAesGcm(vaultKey, plaintext, attachmentAad(attId, itemId));
}

export async function decryptAttachment(
  vaultKey: Uint8Array,
  attId: string,
  itemId: string,
  nonce_b64: string,
  ciphertext_b64: string,
): Promise<Uint8Array> {
  return decryptAesGcm(vaultKey, nonce_b64, ciphertext_b64, attachmentAad(attId, itemId));
}

const PIN_WRAP_AAD = new TextEncoder().encode(`${ENVELOPE_VERSION}:pin-wrap`);

export async function wrapPinPayload(
  payload: Uint8Array,
  pin: string,
): Promise<{ version: string; kdf: KdfParams; nonce_b64: string; ciphertext_b64: string }> {
  if (pin.trim().length < 4) {
    throw new Error("PIN must be at least 4 characters");
  }
  const kdf: KdfParams = {
    algorithm: "argon2id",
    memory_kib: 65_536,
    iterations: 3,
    parallelism: 1,
    salt_b64: bytesToBase64(randomBytes(16)),
  };
  const pinMaster = await deriveMasterKey(pin, kdf);
  try {
    const { nonce_b64, ciphertext_b64 } = await encryptAesGcm(pinMaster, payload, PIN_WRAP_AAD);
    return { version: ENVELOPE_VERSION, kdf, nonce_b64, ciphertext_b64 };
  } finally {
    pinMaster.fill(0);
  }
}

export async function unwrapPinPayload(
  pin: string,
  blob: { version: string; kdf: KdfParams; nonce_b64: string; ciphertext_b64: string },
): Promise<Uint8Array> {
  if (blob.version !== ENVELOPE_VERSION) {
    throw new Error(`Unsupported PIN blob version: ${blob.version}`);
  }
  const pinMaster = await deriveMasterKey(pin, blob.kdf);
  try {
    return await decryptAesGcm(pinMaster, blob.nonce_b64, blob.ciphertext_b64, PIN_WRAP_AAD);
  } finally {
    pinMaster.fill(0);
  }
}
