/**
 * The extension's only route into vault logic: typed wrappers over `flarepass-core`
 * (`core/src/bridge.rs`) compiled to WebAssembly. Crypto, the vault format, the unlocked
 * vault's state, login matching, search, TOTP, the generator and importers all live in Rust;
 * this file only converts arguments and results.
 */
import init, { call as wasmCall, initSync } from "../core-wasm/flarepass_wasm.js";
import type {
  EncryptedItem,
  KdfParams,
  PinWrappedKey,
  SyncPullResponse,
  TotpConfig,
  VaultItem,
  WrappedVaultKey,
} from "./types.js";

export const ENVELOPE_VERSION = "vw-v1";

let ready: Promise<void> | null = null;
let initialized = false;

/** Loads the WebAssembly core once; every other export throws until this resolves. */
export function initCore(): Promise<void> {
  ready ??= init({ module_or_path: new URL("../core-wasm/flarepass_wasm_bg.wasm", import.meta.url) }).then(() => {
    initialized = true;
  });
  return ready;
}

/** Synchronous load from bytes (tests and Node tooling). */
export function initCoreSync(wasm: BufferSource): void {
  initSync({ module: wasm });
  initialized = true;
  ready = Promise.resolve();
}

function op<T>(req: Record<string, unknown>): T {
  if (!initialized) throw new Error("Flarepass core is not loaded yet");
  const res = JSON.parse(wasmCall(JSON.stringify(req))) as { ok: boolean; result?: T; error?: string };
  if (!res.ok) throw new Error(res.error ?? "Flarepass core error");
  return res.result as T;
}

/** Raw `bridge::call` (tests and tooling; app code uses the typed exports below). */
export const callCore = op;

/** `bridge::call` on JSON text, unparsed (the differential oracle compares these byte for byte). */
export function callCoreJson(request: string): string {
  if (!initialized) throw new Error("Flarepass core is not loaded yet");
  return wasmCall(request);
}

// ---- bytes (platform glue) -----------------------------------------------------------------

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary);
}

export function base64ToBytes(b64: string): Uint8Array {
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(b64)) {
    throw new Error("Invalid standard base64 encoding");
  }
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}

export function randomBytes(len: number): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(len));
}

// ---- keys ----------------------------------------------------------------------------------

export const defaultKdf = () => op<{ kdf: KdfParams }>({ op: "default_kdf" }).kdf;

/** What reached the server for an item while a newer edit of it stayed queued (`sync::Landed`). */
export type Landed =
  | { kind: "as_queued"; revision: number; item: VaultItem | null }
  | { kind: "resolved"; predecessor: VaultItem | null; copies: LandedCopy[] };

/** A conflict copy that landed for a queued edit, at its revision. */
export type LandedCopy = { id: string; revision: number };

/** The base a queued edit continues from once the edit queued before it landed (`SyncEngine::rebase_queued`). */
export function rebaseQueued(landed: Landed, baseRevision: number | null, base: VaultItem | null) {
  return op<{ base_revision: number | null; base: VaultItem | null }>({ op: "rebase_queued", landed, base_revision: baseRevision, base });
}

/** The conflict copies a delete queued behind `landed` also deletes (`SyncEngine::copies_to_delete`). */
export function copiesToDelete(landed: Landed, queuedIsDelete: boolean): LandedCopy[] {
  return op<{ copies: LandedCopy[] }>({ op: "copies_to_delete", landed, queued_is_delete: queuedIsDelete }).copies;
}

export function assertNoKdfDowngrade(pinned: KdfParams, incoming: KdfParams): void {
  op({ op: "kdf_no_downgrade", pinned, incoming });
}

/**
 * A master key derived (Argon2id) inside the Rust core and kept there: only the auth key (sent to
 * the server) and, once unwrapped, the vault key ever reach JavaScript. `close()` zeroizes it.
 */
export class MasterKey {
  readonly authKeyB64: string;
  private readonly key: number;

  constructor(password: string, kdf: KdfParams) {
    const r = op<{ key: number; auth_key_b64: string }>({ op: "key_derive", password, kdf });
    this.key = r.key;
    this.authKeyB64 = r.auth_key_b64;
  }

  /** The vault key inside `wrapped` (the server's copy). */
  unwrap(wrapped: WrappedVaultKey): string {
    return op<{ vault_key_b64: string }>({ op: "key_unwrap", key: this.key, wrapped }).vault_key_b64;
  }

  /** A new random vault key and its wrapped copy for the server. */
  newVault(): { vault_key_b64: string; wrapped: WrappedVaultKey } {
    return op({ op: "key_new_vault", key: this.key });
  }

  /** `vaultKeyB64` wrapped under this master key (master password rotation). */
  wrap(vaultKeyB64: string): WrappedVaultKey {
    return op<{ wrapped: WrappedVaultKey }>({ op: "key_wrap", key: this.key, vault_key_b64: vaultKeyB64 }).wrapped;
  }

  close(): void {
    op({ op: "key_close", key: this.key });
  }
}

export const pinWrap = (payloadB64: string, pin: string) =>
  op<{ blob: PinWrappedKey }>({ op: "pin_wrap", payload_b64: payloadB64, pin }).blob;

export const pinUnwrap = (pin: string, blob: PinWrappedKey) =>
  op<{ payload_b64: string }>({ op: "pin_unwrap", pin, blob }).payload_b64;

// ---- the unlocked vault -------------------------------------------------------------------

/** Items the session added, changed or removed; the extension mirrors these for its UI. */
export interface Changes {
  upserted: VaultItem[];
  removed: string[];
}

/**
 * One unlocked vault inside the Rust core (key, server-confirmed state, queued edits, site
 * index). `close()` drops it, which zeroizes its key.
 */
export class VaultSession {
  private readonly handle: number;

  constructor(vaultKeyB64: string) {
    this.handle = op<{ handle: number }>({ op: "session_open", vault_key_b64: vaultKeyB64 }).handle;
  }

  private op<T>(req: Record<string, unknown>): T {
    return op<T>({ ...req, handle: this.handle });
  }

  close(): void {
    if (initialized) this.op({ op: "session_close" });
  }

  load(entries: EncryptedItem[], lastSyncSeq: number) {
    return this.op<{ changes: Changes; failed: string[] }>({ op: "session_load", entries, last_sync_seq: lastSyncSeq });
  }

  applyPull(pull: SyncPullResponse) {
    return this.op<{ changes: Changes; latest_sync_seq: number }>({ op: "session_apply_pull", pull });
  }

  /** Encrypts `item` for a PUT at `expectedRevision` (default: the session's current revision). */
  encryptItem(item: VaultItem, updatedAt: string, expectedRevision?: number) {
    return this.op<{ encrypted: EncryptedItem; expected_revision: number }>({
      op: "session_encrypt_item",
      item,
      updated_at: updatedAt,
      expected_revision: expectedRevision,
    });
  }

  encryptTombstone(itemId: string, deletedAt: string, expectedRevision?: number) {
    return this.op<{ encrypted: EncryptedItem; expected_revision: number }>({
      op: "session_encrypt_tombstone",
      item_id: itemId,
      deleted_at: deletedAt,
      expected_revision: expectedRevision,
    });
  }

  commit(encrypted: EncryptedItem, item: VaultItem | null) {
    return this.op<{ changes: Changes }>({ op: "session_commit", encrypted, item }).changes;
  }

  stage(itemId: string, item: VaultItem | null) {
    return this.op<{ changes: Changes }>({ op: "session_stage", item_id: itemId, item }).changes;
  }

  unstage(itemId: string) {
    return this.op<{ changes: Changes }>({ op: "session_unstage", item_id: itemId }).changes;
  }

  /** Records a use for ranking only (never part of the item or synced); true if it moved forward. */
  noteUse(itemId: string, at: string) {
    return this.op<{ noted: boolean }>({ op: "session_note_use", item_id: itemId, at }).noted;
  }

  /** Imported items minus those already in the vault, and how many were left out (`skip_items_already_in_vault`). */
  newItems(items: VaultItem[]) {
    return this.op<{ items: VaultItem[]; skipped: number }>({ op: "session_new_items", items });
  }

  /** `noteUse` for many (item id → time), as stored on the device; returns how many moved forward. */
  noteUses(uses: Record<string, string>) {
    return this.op<{ noted: number }>({ op: "session_note_uses", uses }).noted;
  }

  sealPending(itemId: string, payload: string) {
    return this.op<{ nonce_b64: string; ciphertext_b64: string }>({ op: "session_seal_pending", item_id: itemId, payload });
  }

  openPending(itemId: string, nonceB64: string, ciphertextB64: string) {
    return this.op<{ payload: string }>({ op: "session_open_pending", item_id: itemId, nonce_b64: nonceB64, ciphertext_b64: ciphertextB64 })
      .payload;
  }

  encryptAttachment(attId: string, itemId: string, bytes: Uint8Array) {
    return this.op<{ nonce_b64: string; ciphertext_b64: string }>({
      op: "session_encrypt_attachment",
      att_id: attId,
      item_id: itemId,
      plaintext_b64: bytesToBase64(bytes),
    });
  }

  decryptAttachment(attId: string, itemId: string, nonceB64: string, ciphertextB64: string) {
    return base64ToBytes(
      this.op<{ plaintext_b64: string }>({
        op: "session_decrypt_attachment",
        att_id: attId,
        item_id: itemId,
        nonce_b64: nonceB64,
        ciphertext_b64: ciphertextB64,
      }).plaintext_b64,
    );
  }

  /** Ids of the logins to offer on `url`, best first (never-fill list applied). */
  match(url: string, neverFill: string[] = []) {
    return this.op<{ ids: string[] }>({ op: "session_match", url, never_fill: neverFill }).ids;
  }

  search(query: string, includeTrashed = false) {
    return this.op<{ ids: string[] }>({ op: "session_search", query, include_trashed: includeTrashed }).ids;
  }

  passkeys(rpId: string, allow: string[] = []) {
    return this.op<{ matches: Array<{ item_id: string; credential_id: string }> }>({ op: "session_passkeys", rp_id: rpId, allow })
      .matches;
  }


  /** `item` with its previous password recorded in password_history when the password changed. */
  prepareSave(item: VaultItem, now: string) {
    return this.op<{ item: VaultItem }>({ op: "session_prepare_save", item, now }).item;
  }

  /** The writes for a queued edit, and whether it goes out as queued (`direct`: the server has not moved). */
  planFlush(itemId: string, item: VaultItem | null, base: VaultItem | null, baseRevision: number | null, deletedAt: string, now: string) {
    return this.op<{
      pushes: Array<{ kind: "upsert"; item: VaultItem } | { kind: "delete"; item_id: string; deleted_at: string }>;
      direct: boolean;
    }>({ op: "session_plan_flush", item_id: itemId, item, base, base_revision: baseRevision, deleted_at: deletedAt, now });
  }

  /** The server revision of an item (0 if never saved) and whether it is deleted for good. */
  revision(itemId: string) {
    return this.op<{ revision: number; tombstoned: boolean }>({ op: "session_revision", item_id: itemId });
  }

  /** Weak (< 12 characters), reused and no-2FA logins. */
  health() {
    return this.op<{ total_logins: number; weak_ids: string[]; reused_groups: string[][]; no_2fa_ids: string[] }>({
      op: "session_health",
    });
  }

  /** The server-confirmed copy of an item, ignoring queued offline edits. */
  serverItem(itemId: string) {
    return this.op<{ item: VaultItem | null }>({ op: "session_server_item", item_id: itemId }).item;
  }
}

/** Canonical origin of a Flarepass server address (bare hosts get https://, localhost http://). */
export const normalizeServerOrigin = (url: string) => op<{ origin: string }>({ op: "normalize_server_origin", url }).origin;

// ---- domains -------------------------------------------------------------------------------

const normalized = (input: string) =>
  op<{ host: string | null; host_with_port: string | null; site_group_key: string | null }>({
    op: "domain_normalize",
    input,
  });

/** Lower-case host of an http(s) URL or bare host, `www.` and trailing dots removed. */
export const normalizeHost = (input: string) => normalized(input).host;
/** Like `normalizeHost`, keeping an explicit non-default port (`192.168.1.50:8096`). */
export const normalizeHostWithPort = (input: string) => normalized(input).host_with_port;
/** eTLD+1 by the Public Suffix List (the host itself for IPs, localhost and bare suffixes). */
export const siteGroupKey = (input: string) => normalized(input).site_group_key;

export const isNeverFillUrl = (url: string, neverFill: string[]) =>
  op<{ blocked: boolean }>({ op: "domain_never_fill", target_url: url, never_fill_domains: neverFill }).blocked;

/** Ranks `items` for `url` without a session (the session's `match` is the same matcher plus an index). */
export const matchItemsForUrl = (items: VaultItem[], url: string, neverFill: string[] = []) => {
  const ids = op<{ ids: string[] }>({ op: "domain_match_items", items, target_url: url, never_fill_domains: neverFill }).ids;
  const byId = new Map(items.map((i) => [i.id, i]));
  return ids.flatMap((id) => byId.get(id) ?? []);
};

/** WebAuthn §5.1.3: may `originHost` use credentials for `rpId`? */
export const isValidRpIdForOrigin = (rpId: string, originHost: string) =>
  op<{ valid: boolean }>({ op: "rp_id_valid", rp_id: rpId, origin_host: originHost }).valid;

// ---- TOTP ----------------------------------------------------------------------------------

export interface TotpNow {
  code: string;
  next_code: string;
  remaining_seconds: number;
  period: number;
  /** The code to fill or copy: `next_code` within `rollover` seconds of the step change. */
  effective_code: string;
  rolled_over: boolean;
}

export const totpNow = (config: TotpConfig, rolloverSeconds: number, unixSeconds = Math.floor(Date.now() / 1000)) =>
  op<TotpNow>({ op: "totp_generate", config, unix_seconds: unixSeconds, rollover_threshold: Math.max(0, rolloverSeconds) });

export const parseOtpauthUri = (uri: string) => op<{ config: TotpConfig }>({ op: "totp_parse_uri", uri }).config;

// ---- generator -----------------------------------------------------------------------------

const snake = (opts: Record<string, unknown> = {}) =>
  Object.fromEntries(
    Object.entries(opts)
      .filter(([, v]) => v !== undefined)
      .map(([k, v]) => [k.replace(/[A-Z]/g, (c) => `_${c.toLowerCase()}`), v]),
  );

export const generatePassword = (opts?: Record<string, unknown>) => {
  const r = op<{ value: string; entropy_bits: number }>({ op: "generate_password", opts: snake(opts) });
  return { value: r.value, entropyBits: r.entropy_bits };
};

export const generatePassphrase = (opts?: Record<string, unknown>) => {
  const r = op<{ value: string; entropy_bits: number }>({ op: "generate_passphrase", opts: snake(opts) });
  return { value: r.value, entropyBits: r.entropy_bits };
};

// ---- importers -----------------------------------------------------------------------------

type Imported = { items: VaultItem[]; warnings: string[] };
const nowIso = () => new Date().toISOString();

export const importBitwardenJson = (json: string) => op<Imported>({ op: "import_bitwarden", json, now: nowIso() });
export const importOnePasswordJson = (json: string) => op<Imported>({ op: "import_onepassword", json, now: nowIso() });
export const importGenericCsv = (csv: string) => op<Imported>({ op: "import_csv", csv, now: nowIso() });
export const mergeEnteExport = (items: VaultItem[], text: string) =>
  op<{ items: VaultItem[]; merged: number; created: number; warnings: string[] }>({
    op: "merge_ente",
    items,
    text,
    now: nowIso(),
  });
