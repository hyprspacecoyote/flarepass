// The gauntlets seed and inspect vaults with the same Rust core the extension ships (WebAssembly).
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { bytesToBase64, callCore, deriveMasterKey, initCoreSync, newVaultKey, splitMasterKey } from "../src/lib/core.js";
import type { EncryptedItem, KdfParams, VaultItem, WrappedVaultKey } from "../src/lib/types.js";

initCoreSync(readFileSync(resolve(import.meta.dirname, "../src/core-wasm/flarepass_wasm_bg.wasm")) as Uint8Array<ArrayBuffer>);

export { bytesToBase64, totpNow } from "../src/lib/core.js";

export function encryptItem(vaultKey: Uint8Array, item: VaultItem, revision: number, updatedAt: string): EncryptedItem {
  return callCore<{ encrypted: EncryptedItem }>({
    op: "encrypt_item",
    vault_key_b64: bytesToBase64(vaultKey),
    item,
    revision,
    updated_at: updatedAt,
  }).encrypted;
}

export function decryptEntry(vaultKey: Uint8Array, encrypted: EncryptedItem): { kind: "item"; item: VaultItem } | { kind: "tombstone" } {
  return callCore({ op: "decrypt_entry", vault_key_b64: bytesToBase64(vaultKey), encrypted });
}

/** A new vault for `password`: its auth key, raw vault key and the wrapped copy the server stores. */
export function createVaultKeys(password: string, kdf: KdfParams): { authKeyB64: string; vaultKey: Uint8Array; wrappedVaultKey: WrappedVaultKey } {
  const { auth_key_b64, wrap_key_b64 } = splitMasterKey(deriveMasterKey(password, kdf));
  const { vault_key_b64, wrapped } = newVaultKey(wrap_key_b64);
  return { authKeyB64: auth_key_b64, vaultKey: Uint8Array.from(atob(vault_key_b64), (c) => c.charCodeAt(0)), wrappedVaultKey: wrapped };
}
