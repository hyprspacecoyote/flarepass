import { ApiError, WorkerApiClient, type ActiveSessionInfo } from "./api.js";
import {
  assertNoKdfDowngrade,
  base64ToBytes,
  bytesToBase64,
  defaultKdf,
  ENVELOPE_VERSION,
  MasterKey,
  mergeEnteExport,
  normalizeServerOrigin,
  pinUnwrap,
  pinWrap,
  rebaseQueued,
  copiesToDelete,
  VaultSession,
  type Changes,
  type Landed,
} from "./core.js";
import type {
  AttachmentMeta,
  EncryptedItem,
  KdfParams,
  PasskeyRecord,
  PinWrappedKey,
  SyncPullResponse,
  VaultItem,
  VaultMetadata,
  WrappedVaultKey,
} from "./types.js";

const LEGACY_LOCAL_KEY = "vw_local_cache_v1";
const META_KEY = "vw_meta_v2";
const ITEM_KEY_PREFIX = "vw_item:";
const SESSION_KEY = "vw_session_keys_v1";
/** Copy of the unlocked session kept on disk only while auto-lock is set to Never. */
const NEVER_LOCK_SESSION_KEY = "vw_never_lock_session_v1";
/** Opaque id (not a credential) of this browser's latest server session, so the next sign-in can retire it. */
const LAST_SESSION_ID_KEY = "vw_last_session_id_v1";

/** Mirrors the Worker's session id: base64url(SHA-256("vw-session-id:" + base64(SHA-256(token))))[0..24]. */
async function sessionIdForToken(token: string): Promise<string> {
  const sha = async (s: string) => bytesToBase64(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s))));
  const id = await sha(`vw-session-id:${await sha(token)}`);
  return id.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "").slice(0, 24);
}
/** lockTimeoutMinutes value meaning: stay unlocked across browser restarts. */
export const NEVER_LOCK = -1;
const PIN_KEY = "vw_pin_blob_v1";
const PENDING_OPS_KEY = "vw_pending_ops_v1";
/** Per item: what a queued edit's flush wrote, so it is settled even if the vault locked first (`LandingRecord`). */
const LANDINGS_KEY = "vw_pending_landed_v1";
/** Item id → time of its last use in this browser (`markUsed`). No names, sites or secrets. */
const USES_KEY = "vw_item_uses_v1";
const MAX_USES = 2000;
const MAX_PIN_ATTEMPTS = 5;

interface EncryptedPendingOp {
  itemId: string;
  nonce_b64: string;
  ciphertext_b64: string;
}

/**
 * What a queued entry's flush wrote: the `Landed` it settles with, sealed like the queue, written
 * before the last request goes out and `confirmed` once the server accepted it (that step needs
 * no key, so it happens even if the vault locks while the request is in flight). A confirmed
 * record settles the entry on the next flush when locking prevented settling it then.
 */
interface LandingRecord {
  key: string;
  nonce_b64: string;
  ciphertext_b64: string;
  confirmed: boolean;
}

/** The item to change does not exist (any more). */
class ItemNotFoundError extends Error {
  constructor() {
    super("Item not found");
  }
}

/** A queued edit a later write found and joins (`queuedOp`); `op` is null when it cannot be read. */
type Joined = { key: string; op: PendingOpPayload | null };

/**
 * A queued offline edit. `baseRevision` and `base` are the server's revision and copy when the
 * item was first queued: at flush time the core compares them with the server (`plan_flush`)
 * and runs the conflict policy if the server moved on. Entries queued before these existed are
 * treated as conflicts.
 */
type PendingOpPayload =
  | { kind: "upsert"; item: VaultItem; base?: VaultItem | null; baseRevision?: number }
  | { kind: "delete"; itemId: string; deletedAt: string; baseRevision?: number };

function isOfflineOrTransientError(err: unknown): boolean {
  if (err instanceof ApiError) {
    return err.status >= 500 || err.status === 401 || err.status === 403 || err.status === 408 || err.status === 429;
  }
  return true; // TypeError: Failed to fetch / network unreachable
}
const DEFAULT_LOCK_TIMEOUT_MINUTES = 30;

export interface LocalEncryptedCache {
  serverOrigin: string;
  pinnedKdf: KdfParams | null;
  metadata: VaultMetadata | null;
  lastSyncSeq: number;
  /** Auto-lock timeout in minutes (0 = never auto-lock until browser closes). */
  lockTimeoutMinutes: number;
  encryptedItems: Record<string, EncryptedItem>;
}

interface SessionState {
  vaultKeyB64: string;
  token: string;
  unlockedAt: number;
}

const EMPTY_CACHE: LocalEncryptedCache = {
  serverOrigin: "",
  pinnedKdf: null,
  metadata: null,
  lastSyncSeq: 0,
  lockTimeoutMinutes: DEFAULT_LOCK_TIMEOUT_MINUTES,
  encryptedItems: {},
};

/** Readable name for this browser in Settings → Devices, e.g. "Brave · Windows". */
export function deviceLabel(): string {
  const ua = navigator.userAgent;
  const uaData = (navigator as Navigator & { userAgentData?: { brands?: Array<{ brand: string }>; platform?: string } }).userAgentData;
  const brands = (uaData?.brands ?? []).map((b) => b.brand);
  const browser =
    brands.find((b) => /Brave|Edge|Opera|Vivaldi|Arc/.test(b)) ??
    (/Firefox\//.test(ua) ? "Firefox" : /Edg\//.test(ua) ? "Edge" : brands.includes("Google Chrome") ? "Chrome" : "Chromium");
  const p = uaData?.platform || ua;
  const os = /Win/i.test(p) ? "Windows" : /Mac/i.test(p) ? "macOS" : /CrOS/i.test(p) ? "ChromeOS" : /Linux/i.test(p) ? "Linux" : "";
  return os ? `${browser} · ${os}` : browser;
}

function kdfEqual(a: KdfParams, b: KdfParams): boolean {
  return (
    a.algorithm === b.algorithm &&
    a.memory_kib === b.memory_kib &&
    a.iterations === b.iterations &&
    a.parallelism === b.parallelism &&
    a.salt_b64 === b.salt_b64
  );
}

export class ExtensionVaultStore {
  private cache: LocalEncryptedCache = { ...EMPTY_CACHE };
  /** Base64 vault key, kept only to persist the session; the key in use lives in the Rust session. */
  private vaultKeyB64: string | null = null;
  private token: string | null = null;
  private unlockedAt = 0;
  /** The unlocked vault in the Rust core (null while locked). */
  private vault: VaultSession | null = null;
  /** Read-only mirror of the session's visible items, for the UI. Rust decides what is in it. */
  private decryptedItems = new Map<string, VaultItem>();

  /** Bumped whenever the visible items change, so callers can memoize views of them. */
  version = 0;
  /** Called on lock and on every unlock, so callers can drop anything derived from decrypted items. */
  onReset: (() => void) | null = null;

  private mirror(changes: Changes): void {
    if (changes.removed.length || changes.upserted.length) this.version++;
    for (const id of changes.removed) this.decryptedItems.delete(id);
    for (const item of changes.upserted) this.decryptedItems.set(item.id, item);
  }

  private get session(): VaultSession {
    if (!this.vault) throw new Error("Vault is locked");
    return this.vault;
  }

  private resetUnlocked(): void {
    this.version++;
    this.onReset?.();
    this.vault?.close();
    this.vault = null;
    this.vaultKeyB64 = null;
    this.decryptedItems.clear();
    this.lastLanded.clear();
    this.usesApplied = false;
  }

  /** Logins to offer on `targetUrl`, best first (decided by the Rust core). */
  matchForUrl(targetUrl: string, neverFillDomains: string[] = []): VaultItem[] {
    if (!this.vault) return [];
    return this.session.match(targetUrl, neverFillDomains).flatMap((id) => this.decryptedItems.get(id) ?? []);
  }

  /** Vault health from the Rust core (weak, reused and no-2FA logins). */
  health() {
    return this.session.health();
  }

  /** Would the Rust matcher offer `itemId` on `url`? (The only test used before filling.) */
  offers(itemId: string, url: string, neverFillDomains: string[] = []): boolean {
    return Boolean(this.vault) && this.session.match(url, neverFillDomains).includes(itemId);
  }

  /** Items matching `query`, ranked (all items for an empty query). */
  search(query: string, includeTrashed = false): VaultItem[] {
    if (!this.vault) return [];
    return this.session.search(query, includeTrashed).flatMap((id) => this.decryptedItems.get(id) ?? []);
  }

  private isSessionExpired(unlockedAt: number): boolean {
    const mins = this.cache.lockTimeoutMinutes;
    if (mins <= 0) return false; // 0 = until browser closes, NEVER_LOCK = never
    return Date.now() - unlockedAt > mins * 60 * 1000;
  }

  getLockTimeoutMinutes(): number {
    return this.cache.lockTimeoutMinutes;
  }

  async setLockTimeoutMinutes(minutes: number): Promise<void> {
    if (!Number.isFinite(minutes) || (minutes !== NEVER_LOCK && (minutes < 0 || minutes > 1440))) {
      throw new Error("Lock timeout must be -1 (never), 0 (browser close), or 1-1440 minutes");
    }
    this.cache.lockTimeoutMinutes = Math.floor(minutes);
    await this.persistMeta();
    // Adds or removes the on-disk copy so it exists only while Never is selected.
    if (this.vaultKeyB64 && this.token) await this.persistSession();
    else await chrome.storage.local.remove(NEVER_LOCK_SESSION_KEY);
  }

  /** Saves the unlocked session for this browser session, and to disk too when auto-lock is Never. */
  private async persistSession(): Promise<void> {
    if (!this.vaultKeyB64 || !this.token) return;
    const state: SessionState = {
      vaultKeyB64: this.vaultKeyB64,
      token: this.token,
      unlockedAt: this.unlockedAt,
    };
    await chrome.storage.session.set({ [SESSION_KEY]: state });
    if (this.cache.lockTimeoutMinutes === NEVER_LOCK) {
      await chrome.storage.local.set({ [NEVER_LOCK_SESSION_KEY]: state });
    } else {
      await chrome.storage.local.remove(NEVER_LOCK_SESSION_KEY);
    }
  }

  async hydrate(): Promise<void> {
    const allLocal = await chrome.storage.local.get(null);
    if (allLocal[META_KEY]) {
      const meta = allLocal[META_KEY] as Omit<LocalEncryptedCache, "encryptedItems">;
      const encryptedItems: Record<string, EncryptedItem> = {};
      for (const [k, v] of Object.entries(allLocal)) {
        if (k.startsWith(ITEM_KEY_PREFIX) && v) {
          encryptedItems[k.slice(ITEM_KEY_PREFIX.length)] = v as EncryptedItem;
        }
      }
      this.cache = { ...EMPTY_CACHE, ...meta, encryptedItems };
    } else if (allLocal[LEGACY_LOCAL_KEY]) {
      // Auto-migrate legacy monolithic cache blob to per-item keys.
      this.cache = { ...EMPTY_CACHE, ...(allLocal[LEGACY_LOCAL_KEY] as LocalEncryptedCache) };
      await this.persistAllMigrated();
      await chrome.storage.local.remove(LEGACY_LOCAL_KEY);
    }

    const sess = await chrome.storage.session.get(SESSION_KEY);
    let s = sess[SESSION_KEY] as SessionState | undefined;
    // After a browser restart the session store is empty; with Never, restore from disk.
    if (!s && this.cache.lockTimeoutMinutes === NEVER_LOCK) {
      s = allLocal[NEVER_LOCK_SESSION_KEY] as SessionState | undefined;
      if (s?.vaultKeyB64 && s.token) await chrome.storage.session.set({ [SESSION_KEY]: s });
    } else if (allLocal[NEVER_LOCK_SESSION_KEY] && this.cache.lockTimeoutMinutes !== NEVER_LOCK) {
      await chrome.storage.local.remove(NEVER_LOCK_SESSION_KEY);
    }
    if (s?.vaultKeyB64 && s.token) {
      if (this.isSessionExpired(s.unlockedAt)) {
        await this.lock();
        return;
      }
      this.adoptVaultKey(s.vaultKeyB64);
      this.token = s.token;
      this.unlockedAt = s.unlockedAt;
      await this.overlayPendingOps();
    }
  }

  private async persistMeta(): Promise<void> {
    const { encryptedItems: _omit, ...meta } = this.cache;
    await chrome.storage.local.set({ [META_KEY]: meta });
  }

  private async persistEncryptedItems(items: EncryptedItem[]): Promise<void> {
    const batch: Record<string, unknown> = {};
    const { encryptedItems: _omit, ...meta } = this.cache;
    batch[META_KEY] = meta;
    for (const enc of items) {
      batch[`${ITEM_KEY_PREFIX}${enc.id}`] = enc;
    }
    await chrome.storage.local.set(batch);
  }

  private async persistAllMigrated(): Promise<void> {
    await this.persistEncryptedItems(Object.values(this.cache.encryptedItems));
  }

  /** Forgets the cached items of a vault being replaced (another server or account), with this browser's uses of them. */
  private async clearPersistedItems(): Promise<void> {
    await chrome.storage.local.remove(USES_KEY);
    const keys = Object.keys(this.cache.encryptedItems).map((id) => `${ITEM_KEY_PREFIX}${id}`);
    if (keys.length > 0) {
      await chrome.storage.local.remove(keys);
    }
  }

  private async persistLocal(): Promise<void> {
    await this.persistMeta();
  }

  isUnlocked(): boolean {
    if (!this.vaultKeyB64 || !this.token) return false;
    if (this.isSessionExpired(this.unlockedAt)) {
      void this.lock();
      return false;
    }
    return true;
  }

  getServerUrl(): string {
    return this.cache.serverOrigin;
  }

  getItems(): VaultItem[] {
    return Array.from(this.decryptedItems.values());
  }

  getItemById(id: string): VaultItem | undefined {
    return this.decryptedItems.get(id);
  }

  async lock(revokeServerSession = true): Promise<void> {
    const prevToken = this.token;
    const prevOrigin = this.cache.serverOrigin;
    this.resetUnlocked();
    this.token = null;
    this.unlockedAt = 0;
    await chrome.storage.session.remove(SESSION_KEY);
    await chrome.storage.local.remove(NEVER_LOCK_SESSION_KEY);
    if (revokeServerSession && prevToken && prevOrigin) {
      await new WorkerApiClient(prevOrigin, prevToken).logout().catch(() => {});
    }
  }

  async initAndUnlock(
    rawServerUrl: string,
    setupToken: string,
    masterPassword: string,
  ): Promise<void> {
    const serverOrigin = normalizeServerOrigin(rawServerUrl);
    if (masterPassword.length < 12) throw new Error("Master password must be at least 12 characters.");

    const kdf = defaultKdf();
    const master = new MasterKey(masterPassword, kdf);
    let created: { vault_key_b64: string; wrapped: WrappedVaultKey };
    try {
      created = master.newVault();
    } finally {
      master.close();
    }
    const { vault_key_b64, wrapped: wrappedVaultKey } = created;

    const api = new WorkerApiClient(serverOrigin);
    const res = await api.initVault({
      setup_token: setupToken.trim() || undefined,
      version: ENVELOPE_VERSION,
      kdf,
      wrapped_vault_key: wrappedVaultKey,
      auth_key_b64: master.authKeyB64,
      device_label: deviceLabel(),
    });

    await this.clearPersistedItems();
    this.cache = {
      ...EMPTY_CACHE,
      lockTimeoutMinutes: this.cache.lockTimeoutMinutes,
      serverOrigin,
      pinnedKdf: res.metadata.kdf,
      metadata: res.metadata,
      lastSyncSeq: res.metadata.latest_sync_seq,
    };
    this.adoptVaultKey(vault_key_b64);
    this.token = res.token;
    this.unlockedAt = Date.now();
    await this.persistMeta();
    await this.persistSession();
    await this.retirePreviousSession();
  }

  /**
   * A browser restart drops the in-memory session without signing out, which would leave a stale
   * entry in Devices after every restart. After each new sign-in, sign out this browser's previous
   * session. Skipped while a PIN is set up, because the PIN unlocks with the session it was made with.
   */
  private async retirePreviousSession(): Promise<void> {
    if (!this.token || !this.cache.serverOrigin) return;
    try {
      const id = await sessionIdForToken(this.token);
      const prev = (await chrome.storage.local.get(LAST_SESSION_ID_KEY))[LAST_SESSION_ID_KEY];
      await chrome.storage.local.set({ [LAST_SESSION_ID_KEY]: id });
      if (typeof prev === "string" && prev !== id && !(await this.hasPin())) {
        await new WorkerApiClient(this.cache.serverOrigin, this.token).revokeSession(prev).catch(() => {});
      }
    } catch {
      /* best effort: a leftover session only clutters the Devices list */
    }
  }

  async unlockAndLogin(
    rawServerUrl: string,
    masterPassword: string,
    totpCode?: string,
  ): Promise<void> {
    const serverOrigin = normalizeServerOrigin(rawServerUrl);
    const switchingServer = Boolean(this.cache.serverOrigin && this.cache.serverOrigin !== serverOrigin);
    const api = new WorkerApiClient(serverOrigin);
    const localSince = switchingServer ? 0 : this.cache.lastSyncSeq;

    let loginRes: Awaited<ReturnType<WorkerApiClient["login"]>> | null = null;
    let master: MasterKey | null = null;
    let vaultKeyB64: string;
    try {
      // Fast 1-roundtrip path: if pinnedKdf is cached for this server, skip GET /api/meta
      // and piggyback delta sync (`since`) onto POST /api/login.
      if (!switchingServer && this.cache.pinnedKdf) {
        const candidate = new MasterKey(masterPassword, this.cache.pinnedKdf);
        try {
          const res = await api.login({
            auth_key_b64: candidate.authKeyB64,
            totp_code: totpCode,
            device_label: deviceLabel(),
            since: localSince,
          });
          assertNoKdfDowngrade(this.cache.pinnedKdf, res.metadata.kdf);
          if (kdfEqual(this.cache.pinnedKdf, res.metadata.kdf)) {
            master = candidate;
            loginRes = res;
          }
        } catch {
          // Fall through to standard /meta + /login flow (e.g., if server rotated KDF).
        }
        if (master !== candidate) candidate.close();
      }

      if (!loginRes || !master) {
        const metaPublic = await api.getMeta();
        if (!metaPublic.initialized || !metaPublic.kdf) {
          throw new Error("Vault is not initialized on this server yet.");
        }
        if (!switchingServer && this.cache.pinnedKdf) {
          assertNoKdfDowngrade(this.cache.pinnedKdf, metaPublic.kdf);
        }

        master = new MasterKey(masterPassword, metaPublic.kdf);
        loginRes = await api.login({
          auth_key_b64: master.authKeyB64,
          totp_code: totpCode,
          device_label: deviceLabel(),
          since: localSince,
        });

        if (!kdfEqual(metaPublic.kdf, loginRes.metadata.kdf)) {
          throw new Error("Server returned mismatched KDF parameters between /meta and /login");
        }
      }
      vaultKeyB64 = master.unwrap(loginRes.metadata.wrapped_vault_key);
    } finally {
      master?.close();
    }

    if (switchingServer) {
      await this.clearPersistedItems();
      this.cache = { ...EMPTY_CACHE, lockTimeoutMinutes: this.cache.lockTimeoutMinutes };
    }

    this.adoptVaultKey(vaultKeyB64);
    this.token = loginRes.token;
    this.unlockedAt = Date.now();
    this.cache.serverOrigin = serverOrigin;
    this.cache.pinnedKdf = loginRes.metadata.kdf;
    this.cache.metadata = loginRes.metadata;
    await this.persistMeta();
    await this.persistSession();
    await this.retirePreviousSession();

    await this.overlayPendingOps();
    if (loginRes.sync) {
      await this.applyPull(loginRes.sync);
      // Push what was queued while locked now, before the user can edit on top of it.
      await this.flushPendingOps().catch(() => 0);
    } else {
      await this.sync();
    }
  }

  /**
   * Applies a `SyncPullResponse` atomically (all-or-nothing), rejecting sync_seq rollbacks,
   * invalid revision 0, intra-batch non-monotonic duplicates (tombstone resurrection / rollback),
   * and cross-pull revision rollbacks before mutating any local state.
   */
  async applyPull(pull: SyncPullResponse): Promise<{ pulled: number; latestSyncSeq: number }> {
    if (!this.vaultKeyB64) throw new Error("Vault is locked");
    const { changes } = this.session.applyPull(pull);
    for (const enc of pull.items) this.cache.encryptedItems[enc.id] = enc;
    this.mirror(changes);
    this.cache.lastSyncSeq = pull.latest_sync_seq;
    await this.persistEncryptedItems(pull.items);
    return { pulled: pull.items.length, latestSyncSeq: pull.latest_sync_seq };
  }

  async sync(): Promise<{ pulled: number; latestSyncSeq: number; flushed?: number }> {
    if (!this.isUnlocked() || !this.cache.serverOrigin || !this.token) {
      throw new Error("Vault is locked or not configured");
    }
    const flushed = await this.flushPendingOps();
    if (!this.isUnlocked() || !this.token) {
      throw new Error("Vault is locked");
    }
    const api = new WorkerApiClient(this.cache.serverOrigin, this.token);
    const pull = await api.syncPull(this.cache.lastSyncSeq);
    const res = await this.applyPull(pull);
    return { ...res, flushed };
  }

  /** The edit queued for `itemId`, if any: a save or delete that finds it joins it (`enqueuePendingOp`). */
  private async queuedOp(itemId: string): Promise<Joined | null> {
    const encOp = (await this.loadEncryptedPendingOps()).find((op) => op.itemId === itemId);
    if (!encOp) return null;
    let op: PendingOpPayload | null = null;
    try {
      op = this.openPendingOp(encOp);
    } catch {
      // unreadable: the joining write keeps its own base
    }
    return { key: `${encOp.itemId}:${encOp.nonce_b64}`, op };
  }

  /** What landed for each item's last settled queued edit, by queue key (see `enqueuePendingOp`). */
  private lastLanded = new Map<string, { key: string; landed: Landed }>();

  private async isQueued(itemId: string): Promise<boolean> {
    return (await this.loadEncryptedPendingOps()).some((op) => op.itemId === itemId);
  }

  async getPendingCount(): Promise<number> {
    const raw = await chrome.storage.local.get(PENDING_OPS_KEY);
    const arr = raw[PENDING_OPS_KEY];
    return Array.isArray(arr) ? arr.length : 0;
  }

  private async loadEncryptedPendingOps(): Promise<EncryptedPendingOp[]> {
    const raw = await chrome.storage.local.get(PENDING_OPS_KEY);
    return Array.isArray(raw[PENDING_OPS_KEY]) ? (raw[PENDING_OPS_KEY] as EncryptedPendingOp[]) : [];
  }

  /** Serializes all reads/writes to `PENDING_OPS_KEY` so concurrent enqueues are never clobbered by flushes. */
  private pendingOpsChain: Promise<unknown> = Promise.resolve();

  private withPendingOpsLock<T>(fn: () => Promise<T>): Promise<T> {
    const next = this.pendingOpsChain.then(fn, fn);
    this.pendingOpsChain = next.catch(() => {});
    return next;
  }

  /**
   * Queues `payload`. A later edit to an item already queued keeps the first edit's base (as
   * desktop does): a pull in between must not turn the other device's changes into this device's.
   * `joined` is the queued edit the write found when it started: if that edit has landed since,
   * the write continues from what landed exactly as if it had been queued first
   * (`SyncEngine::rebase_queued`).
   */
  private async enqueuePendingOp(payload: PendingOpPayload, joined?: Joined): Promise<void> {
    const itemId = payload.kind === "upsert" ? payload.item.id : payload.itemId;
    let copyDeletes: EncryptedPendingOp[] = [];
    await this.withPendingOpsLock(async () => {
      const queued = await this.loadEncryptedPendingOps();
      const inherit = (first: PendingOpPayload) => {
        payload.baseRevision = first.baseRevision;
        if (payload.kind === "upsert") payload.base = first.kind === "upsert" ? first.base : null;
      };
      const previous = queued.find((op) => op.itemId === itemId);
      if (previous) {
        try {
          inherit(this.openPendingOp(previous));
        } catch {
          // unreadable: keep this op's own base
        }
      } else if (joined?.op) {
        inherit(joined.op);
        const last = this.lastLanded.get(itemId);
        const landed: Landed =
          last && last.key === joined.key
            ? last.landed
            : { kind: "resolved", predecessor: joined.op.kind === "upsert" ? joined.op.item : null, copies: [] };
        const next = rebaseQueued(landed, payload.baseRevision ?? null, payload.kind === "upsert" ? (payload.base ?? null) : null);
        if (next.base_revision === null) delete payload.baseRevision;
        else payload.baseRevision = next.base_revision;
        if (payload.kind === "upsert") payload.base = next.base;
        copyDeletes = this.copyDeletes(landed, payload, queued);
      }
      const { nonce_b64, ciphertext_b64 } = this.session.sealPending(itemId, JSON.stringify(payload));
      await chrome.storage.local.set({
        [PENDING_OPS_KEY]: [...queued.filter((op) => op.itemId !== itemId), { itemId, nonce_b64, ciphertext_b64 }, ...copyDeletes],
      });
    });
    this.mirror(this.session.stage(itemId, payload.kind === "upsert" ? payload.item : null));
    for (const d of copyDeletes) this.mirror(this.session.stage(d.itemId, null));
  }

  /**
   * Queue entries deleting the conflict copies `landed` made, when `next` (the edit queued behind
   * it) deletes the item: the user deleted what they saw, which became the copy
   * (`SyncEngine::copies_to_delete`). A copy that already has an entry of its own keeps it.
   */
  private copyDeletes(landed: Landed, next: PendingOpPayload | null, queued: EncryptedPendingOp[]): EncryptedPendingOp[] {
    if (next?.kind !== "delete") return [];
    return copiesToDelete(landed, true)
      .filter((copy) => !queued.some((op) => op.itemId === copy.id))
      .map((copy) => {
        const del: PendingOpPayload = { kind: "delete", itemId: copy.id, deletedAt: next.deletedAt, baseRevision: copy.revision };
        return { itemId: copy.id, ...this.session.sealPending(copy.id, JSON.stringify(del)) };
      });
  }

  private async loadLandings(): Promise<Record<string, LandingRecord>> {
    const raw = await chrome.storage.local.get(LANDINGS_KEY);
    const v = raw[LANDINGS_KEY];
    return v && typeof v === "object" ? (v as Record<string, LandingRecord>) : {};
  }

  private async saveLandings(records: Record<string, LandingRecord>): Promise<void> {
    await chrome.storage.local.set({ [LANDINGS_KEY]: records });
  }

  /** Records what queue entry `key` lands as (sealed; `confirmed` once the server accepted it). Returns the record's nonce. */
  private async writeLanding(itemId: string, key: string, landed: Landed, confirmed: boolean): Promise<string> {
    // Sealed under its own name, so a record can never pass for a queue entry or the reverse.
    const sealed = this.session.sealPending(`landed:${itemId}`, JSON.stringify(landed));
    const records = await this.loadLandings();
    records[itemId] = { key, ...sealed, confirmed };
    await this.saveLandings(records);
    return sealed.nonce_b64;
  }

  /** Marks the record written as `nonce` accepted by the server. Needs no key: works while locked. */
  private async confirmLanding(itemId: string, nonce: string): Promise<void> {
    const records = await this.loadLandings();
    const record = records[itemId];
    if (record?.nonce_b64 !== nonce) return;
    record.confirmed = true;
    await this.saveLandings(records);
  }

  /** The confirmed landing recorded for `itemId`, if any; unreadable records are dropped. */
  private async confirmedLanding(itemId: string): Promise<{ key: string; landed: Landed } | null> {
    const records = await this.loadLandings();
    const record = records[itemId];
    if (!record?.confirmed) return null;
    try {
      const landed = JSON.parse(this.session.openPending(`landed:${itemId}`, record.nonce_b64, record.ciphertext_b64)) as Landed;
      return { key: record.key, landed };
    } catch {
      if (!this.vault) return null;
      delete records[itemId];
      await this.saveLandings(records);
      return null;
    }
  }

  /** Drops landing records of items with nothing queued (their entry was settled or removed). */
  private async pruneLandings(queue: EncryptedPendingOp[]): Promise<void> {
    await this.withPendingOpsLock(async () => {
      const records = await this.loadLandings();
      const stale = Object.keys(records).filter((id) => !queue.some((op) => op.itemId === id));
      if (stale.length === 0) return;
      for (const id of stale) delete records[id];
      await this.saveLandings(records);
    });
  }

  /**
   * Once a queued edit has landed: removes it from the queue, moves the base of any edit queued
   * for the item meanwhile as the core decides (`SyncEngine::rebase_queued`), and shows that edit
   * or what landed. All in one step under the queue lock, so an edit made on the item shown
   * afterwards never joins a stale entry.
   */
  private async settleLanded(key: string, itemId: string, landed: Landed): Promise<void> {
    let copyDeletes: EncryptedPendingOp[] = [];
    await this.withPendingOpsLock(async () => {
      // Locked (or locked and unlocked again) meanwhile: change nothing here. The landing record
      // the flush confirmed settles the entry on the next flush (`flushPendingOpsNow`).
      const session = this.vault;
      if (!session) return;
      const latest = await this.loadEncryptedPendingOps();
      const records = await this.loadLandings();
      if (this.vault !== session) return;
      let next: PendingOpPayload | null = null;
      const remaining = latest
        .filter((op) => `${op.itemId}:${op.nonce_b64}` !== key)
        .map((encOp) => {
          if (encOp.itemId !== itemId) return encOp;
          try {
            const op = this.openPendingOp(encOp);
            const rebased = rebaseQueued(landed, op.baseRevision ?? null, op.kind === "upsert" ? (op.base ?? null) : null);
            if (rebased.base_revision === null) delete op.baseRevision;
            else op.baseRevision = rebased.base_revision;
            if (op.kind === "upsert") op.base = rebased.base;
            next = op;
            return { itemId, ...this.session.sealPending(itemId, JSON.stringify(op)) };
          } catch {
            return encOp;
          }
        });
      copyDeletes = this.copyDeletes(landed, next, remaining);
      remaining.push(...copyDeletes);
      // The queue and the entry's landing record change in one write, so neither outlives the other.
      if (records[itemId]?.key === key) delete records[itemId];
      await chrome.storage.local.set({ [PENDING_OPS_KEY]: remaining, [LANDINGS_KEY]: records });
      if (this.vault !== session) return; // locked during the write: keep no item contents
      this.lastLanded.set(itemId, { key, landed });
      const shown = next as PendingOpPayload | null;
      this.mirror(shown ? this.session.stage(itemId, shown.kind === "upsert" ? shown.item : null) : this.session.unstage(itemId));
      for (const d of copyDeletes) this.mirror(this.session.stage(d.itemId, null));
    });
  }

  private openPendingOp(encOp: EncryptedPendingOp): PendingOpPayload {
    return JSON.parse(this.session.openPending(encOp.itemId, encOp.nonce_b64, encOp.ciphertext_b64)) as PendingOpPayload;
  }

  private flushChain: Promise<unknown> = Promise.resolve();

  /** Flushes encrypted offline mutations to the Worker, auto-resolving 409 conflicts. One at a time. */
  flushPendingOps(): Promise<number> {
    const run = this.flushChain.then(() => this.flushPendingOpsNow());
    this.flushChain = run.catch(() => {});
    return run;
  }

  private async flushPendingOpsNow(): Promise<number> {
    // Without an open session nothing can be read; never treat that as a corrupt entry.
    if (!this.isUnlocked() || !this.vault || !this.cache.serverOrigin || !this.token) return 0;
    const queue = await this.withPendingOpsLock(() => this.loadEncryptedPendingOps());
    if (queue.length === 0) return 0;

    const api = new WorkerApiClient(this.cache.serverOrigin, this.token);
    const doneKeys = new Set<string>();
    let flushed = 0;
    let revoked = false;

    await this.pruneLandings(queue);
    let pulledSinceLanding = false;
    for (let encOp of queue) {
      let key = `${encOp.itemId}:${encOp.nonce_b64}`;
      // An entry landed before, but the vault locked before it was settled: settle it now.
      const landing = await this.confirmedLanding(encOp.itemId);
      if (landing) {
        await this.settleLanded(landing.key, encOp.itemId, landing.landed);
        if (!this.vault) break;
        if (landing.key === key) {
          flushed++;
          continue;
        }
        // What landed was never committed here: pull it before planning against it.
        if (!pulledSinceLanding) {
          try {
            await this.applyPull(await api.syncPull(this.cache.lastSyncSeq));
            pulledSinceLanding = true;
          } catch (err) {
            if (err instanceof ApiError && err.status === 401) revoked = true;
            break;
          }
        }
        // This entry was queued behind the one that landed and has just been rebased onto it.
        const current = (await this.withPendingOpsLock(() => this.loadEncryptedPendingOps())).find((op) => op.itemId === encOp.itemId);
        if (!current) continue;
        encOp = current;
        key = `${encOp.itemId}:${encOp.nonce_b64}`;
      }
      let payload: PendingOpPayload;
      try {
        payload = this.openPendingOp(encOp);
      } catch {
        if (!this.vault) break; // locked mid-flush: keep the queue as it is
        // Corrupt/unreadable entry — remove rather than wedging the queue forever.
        doneKeys.add(key);
        continue;
      }

      try {
        await this.settleLanded(key, encOp.itemId, await this.pushOpWithConflictRetry(api, payload, key));
        flushed++;
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) {
          revoked = true;
          break;
        }
        if (isOfflineOrTransientError(err)) {
          break;
        }
        // Keep failed 4xx op parked in queue rather than silently dropping user edits.
      }
    }

    if (doneKeys.size > 0) {
      // Unreadable entries.
      await this.withPendingOpsLock(async () => {
        const latest = await this.loadEncryptedPendingOps();
        const remaining = latest.filter((op) => !doneKeys.has(`${op.itemId}:${op.nonce_b64}`));
        if (remaining.length === 0) {
          await chrome.storage.local.remove(PENDING_OPS_KEY);
        } else {
          await chrome.storage.local.set({ [PENDING_OPS_KEY]: remaining });
        }
      });
    }
    if (flushed > 0 || doneKeys.size > 0) await this.overlayPendingOps();
    if (revoked) {
      await this.lock();
    }
    return flushed;
  }

  /**
   * PUTs at `expectedRevision` (default: the current revision), commits once the server accepts,
   * and returns the new revision. `landing` (the last write of a queued entry's flush): records
   * what the entry lands as before sending, and confirms it as soon as the server accepts.
   */
  private async putAndCommit(
    api: WorkerApiClient,
    item: VaultItem | null,
    itemId: string,
    nowIso: string,
    expectedRevision?: number,
    keepShown = false,
    landing?: { entryItemId: string; key: string; landed: (revision: number) => Landed },
  ): Promise<number> {
    const { encrypted: enc, expected_revision } = item
      ? this.session.encryptItem(item, nowIso, expectedRevision)
      : this.session.encryptTombstone(itemId, nowIso, expectedRevision);
    const record = landing && (await this.writeLanding(landing.entryItemId, landing.key, landing.landed(enc.revision), false));
    await api.putItem(itemId, {
      expected_revision,
      item_revision: enc.revision,
      version: enc.version,
      nonce_b64: enc.nonce_b64,
      ciphertext_b64: enc.ciphertext_b64,
      deleted: enc.deleted,
      updated_at: enc.updated_at,
    });
    if (landing && record) await this.confirmLanding(landing.entryItemId, record);
    // `keepShown` (a queued edit landing): committing drops what is staged for the item, so stage
    // what was shown again in the same step; `settleLanded` decides what is shown next.
    const shown = keepShown ? (this.decryptedItems.get(itemId) ?? null) : undefined;
    this.mirror(this.session.commit(enc, item));
    if (shown !== undefined) this.mirror(this.session.stage(itemId, shown));
    this.cache.encryptedItems[itemId] = enc;
    await this.persistEncryptedItems([enc]);
    return enc.revision;
  }

  /** Pushes a planned write at the revision it was planned against (if the server moved since, it answers 409); returns what landed. */
  private async pushOp(
    api: WorkerApiClient,
    op: PendingOpPayload,
    nowIso: string,
    keepShown = false,
    landing?: { entryItemId: string; key: string; landed: (revision: number, item: VaultItem | null) => Landed },
  ): Promise<{ revision: number; item: VaultItem | null }> {
    const item = op.kind === "upsert" ? { ...op.item, updated_at: nowIso } : null;
    const hook = landing && { ...landing, landed: (revision: number) => landing.landed(revision, item) };
    const revision =
      op.kind === "upsert"
        ? await this.putAndCommit(api, item, op.item.id, nowIso, op.baseRevision, keepShown, hook)
        : await this.putAndCommit(api, null, op.itemId, op.deletedAt, op.baseRevision, keepShown, hook);
    return { revision, item };
  }

  /** The writes the core plans for `op` against the current server state (`SyncEngine::plan_flush`), and whether it goes out as queued. */
  private planFlush(op: PendingOpPayload, nowIso: string): { pushes: PendingOpPayload[]; direct: boolean } {
    const itemId = op.kind === "upsert" ? op.item.id : op.itemId;
    const plan = this.session.planFlush(itemId, op.kind === "upsert" ? op.item : null, op.kind === "upsert" ? (op.base ?? null) : null, op.baseRevision ?? null, op.kind === "delete" ? op.deletedAt : nowIso, nowIso);
    const pushes = plan.pushes.map((p): PendingOpPayload => {
      const id = p.kind === "upsert" ? p.item.id : p.item_id;
      const baseRevision = this.session.revision(id).revision;
      return p.kind === "upsert"
        ? { kind: "upsert", item: p.item, base: this.session.serverItem(id), baseRevision }
        : { kind: "delete", itemId: p.item_id, deletedAt: p.deleted_at, baseRevision };
    });
    return { pushes, direct: plan.direct };
  }

  /**
   * Flushes one queued edit. The core plans the writes: the edit itself if the server has not
   * moved since it was queued, otherwise the shared conflict policy (three-way merge, a conflict
   * copy under a deterministic id, or nothing). A 409 (the server moved again meanwhile) pulls
   * and plans again, at most twice.
   */
  private async pushOpWithConflictRetry(api: WorkerApiClient, op: PendingOpPayload, key: string): Promise<Landed> {
    const originalId = op.kind === "upsert" ? op.item.id : op.itemId;
    const predecessor = op.kind === "upsert" ? op.item : null;
    const copies: { id: string; revision: number }[] = [];
    const stagedCopies = new Set<string>();
    const stageCopies = (ops: PendingOpPayload[]) => {
      for (const d of ops) {
        if (d.kind === "upsert" && d.item.id !== originalId) {
          stagedCopies.add(d.item.id);
          this.mirror(this.session.stage(d.item.id, d.item)); // keep conflict copies visible while they are pushed
        }
      }
    };
    const first = this.planFlush(op, new Date().toISOString());
    let pushes = first.pushes;
    let direct = first.direct;
    let wrote: { revision: number; item: VaultItem | null } | null = null;
    stageCopies(pushes);
    try {
      for (let conflicts = 0; pushes.length > 0; ) {
        const next = pushes[0]!;
        const nowIso = new Date().toISOString();
        try {
          const targetId = next.kind === "upsert" ? next.item.id : next.itemId;
          const isOriginal = targetId === originalId;
          // The last write records what the entry lands as, in case the vault locks before it is settled.
          const landing =
            pushes.length === 1
              ? {
                  entryItemId: originalId,
                  key,
                  landed: (revision: number, item: VaultItem | null): Landed =>
                    direct && isOriginal
                      ? { kind: "as_queued", revision, item }
                      : { kind: "resolved", predecessor, copies: isOriginal || next.kind !== "upsert" ? [...copies] : [...copies, { id: targetId, revision }] },
                }
              : undefined;
          const landed = await this.pushOp(api, next, nowIso, isOriginal, landing);
          if (isOriginal) wrote = landed;
          else if (next.kind === "upsert") copies.push({ id: targetId, revision: landed.revision });
          if (next.kind === "upsert") stagedCopies.delete(next.item.id);
          pushes = pushes.slice(1);
        } catch (err) {
          if (!(err instanceof ApiError && err.status === 409) || ++conflicts > 2) throw err;
          direct = false;
          await this.applyPull(await api.syncPull(this.cache.lastSyncSeq));
          const replanned = this.planFlush(next, nowIso).pushes;
          stageCopies(replanned);
          pushes = [...replanned, ...pushes.slice(1)];
        }
      }
    } finally {
      // Copies that never reached the server are not shown (the queue entry replays them).
      for (const id of stagedCopies) this.mirror(this.session.unstage(id));
    }
    // Everything planned for the edit is on the server; `settleLanded` updates what is shown.
    const landed: Landed =
      direct && wrote ? { kind: "as_queued", revision: wrote.revision, item: wrote.item } : { kind: "resolved", predecessor, copies };
    // Nothing went out (the conflict policy dropped the edit): record that too, while unlocked.
    if (this.vault) await this.writeLanding(originalId, key, landed, true);
    return landed;
  }

  /**
   * One write per item at a time: a save or delete starts only after the previous one for the
   * item has landed or been queued, so an older write that fails late can never replace a newer
   * edit or delete queued meanwhile (the newer one finds the older queued and joins it).
   */
  private itemWrites = new Map<string, Promise<unknown>>();

  private withItemWrite<T>(itemId: string, fn: () => Promise<T>): Promise<T> {
    const run = (this.itemWrites.get(itemId) ?? Promise.resolve()).then(fn, fn);
    const settled = run.catch(() => {});
    this.itemWrites.set(itemId, settled);
    void settled.then(() => {
      if (this.itemWrites.get(itemId) === settled) this.itemWrites.delete(itemId);
    });
    return run;
  }

  saveItem(item: VaultItem): Promise<{ queued?: boolean }> {
    return this.withItemWrite(item.id, () => this.saveItemNow(item));
  }

  private async saveItemNow(item: VaultItem): Promise<{ queued?: boolean }> {
    if (!this.isUnlocked() || !this.cache.serverOrigin || !this.token) {
      throw new Error("Vault is locked");
    }
    const nowIso = new Date().toISOString();

    // The core records the previous password in password_history when it changed.
    item = this.session.prepareSave(item, nowIso);
    item.updated_at = nowIso;
    const joined = await this.queuedOp(item.id);
    // What this edit was made against, read before anything is sent: a pull while the PUT is in
    // flight must not become this edit's base if it fails and is queued.
    const base = this.session.serverItem(item.id);
    const baseRevision = this.session.revision(item.id).revision;
    if (joined) {
      // An earlier edit of this item is still queued: this one joins it (keeping its base) and goes
      // out through plan_flush, so it never overwrites another device's change pulled meanwhile.
      await this.enqueuePendingOp({ kind: "upsert", item, base, baseRevision }, joined);
      await this.flushPendingOps().catch(() => 0);
      return { queued: await this.isQueued(item.id) };
    }
    const api = new WorkerApiClient(this.cache.serverOrigin, this.token);
    try {
      await this.putAndCommit(api, item, item.id, nowIso);
      return { queued: false };
    } catch (err) {
      if (isOfflineOrTransientError(err)) {
        await this.enqueuePendingOp({ kind: "upsert", item, base, baseRevision });
        if (err instanceof ApiError && err.status === 401) {
          await this.lock();
        }
        return { queued: true };
      }
      throw err;
    }
  }

  /**
   * The imported items that are not in the vault yet: one identical to a live item (only id and
   * times may differ), or to an earlier one of the same import, is left out.
   */
  newItemsOnly(items: VaultItem[]): { items: VaultItem[]; skipped: number } {
    return this.session.newItems(items);
  }

  /** Saves many new items (imports) a few at a time, so a large vault doesn't take one round trip per item. */
  async saveItems(items: VaultItem[], concurrency = 8): Promise<void> {
    let next = 0;
    const worker = async () => {
      while (next < items.length) await this.saveItem(items[next++]!);
    };
    await Promise.all(Array.from({ length: Math.min(concurrency, items.length) }, worker));
  }

  /**
   * Changes one item as it is once its earlier writes are done (read inside the item's write
   * turn), so a change of one field never carries a stale copy of the rest over a save that was
   * in flight. Use it for every change that is not a whole edited item from a form. Returning the
   * item unchanged (the same object) writes nothing.
   */
  updateItem(itemId: string, edit: (item: VaultItem) => VaultItem): Promise<{ queued?: boolean }> {
    return this.withItemWrite(itemId, async () => {
      const item = this.decryptedItems.get(itemId);
      if (!item) throw new ItemNotFoundError();
      const next = edit(item);
      if (next === item) return { queued: false }; // nothing to change
      return this.saveItemNow(next);
    });
  }

  /**
   * Records a use of the item (a fill, a copied password or code, a passkey sign-in), so it ranks
   * first among matches and in the list. Kept in this browser only and handed to the core for
   * ranking (`VaultSession::note_use`): never written into the item or synced, so the server
   * does not learn when an item is used and a use never conflicts with a change made elsewhere.
   */
  async markUsed(itemId: string): Promise<void> {
    if (!this.vault || !this.isUnlocked()) return;
    const at = new Date().toISOString();
    if (!this.session.noteUse(itemId, at)) return;
    this.version++; // lists ranked before this use are stale
    // One stored write at a time, so two uses at once both reach storage.
    const write = this.usesWrite.then(async () => {
      const uses = await this.loadUses();
      if (uses[itemId] && uses[itemId] >= at) return;
      uses[itemId] = at;
      const kept = Object.entries(uses).sort((a, b) => (a[1] < b[1] ? 1 : -1)).slice(0, MAX_USES);
      await chrome.storage.local.set({ [USES_KEY]: Object.fromEntries(kept) });
    });
    // Ranking only: a use that is not stored is forgotten at the next unlock.
    this.usesWrite = write.catch(() => {});
    await this.usesWrite;
  }

  private usesWrite: Promise<void> = Promise.resolve();

  private async loadUses(): Promise<Record<string, string>> {
    const raw = (await chrome.storage.local.get(USES_KEY))[USES_KEY];
    return raw && typeof raw === "object" ? (raw as Record<string, string>) : {};
  }

  /**
   * Imports an Ente Auth export: new items are saved whole; an existing login the core matched
   * only gains its TOTP, applied to the item as it is in its own write turn (a TOTP set meanwhile
   * wins, an item deleted meanwhile is skipped). Returns counts of what was written.
   */
  async importEnte(text: string): Promise<{ merged: number; created: number; warnings: string[] }> {
    const before = this.getItems();
    const hadTotp = new Map(before.map((i) => [i.id, Boolean(i.totp)]));
    const result = mergeEnteExport(before, text);
    const created = result.items.filter((i) => !hadTotp.has(i.id));
    await this.saveItems(created);
    let merged = 0;
    for (const item of result.items.filter((i) => hadTotp.get(i.id) === false && i.totp)) {
      try {
        let applied = false;
        await this.updateItem(item.id, (current) => {
          if (current.totp) return current;
          applied = true;
          return { ...current, totp: item.totp };
        });
        if (applied) merged++;
      } catch (err) {
        if (!(err instanceof ItemNotFoundError)) throw err;
      }
    }
    return { merged, created: created.length, warnings: result.warnings };
  }

  /** Soft-deletes an item into Trash (recoverable for 30 days by default). */
  async trashItem(itemId: string): Promise<void> {
    await this.updateItem(itemId, (item) => ({ ...item, trashed_at: new Date().toISOString() }));
  }

  /** Restores a soft-deleted item from Trash. */
  async restoreItem(itemId: string): Promise<void> {
    await this.updateItem(itemId, (item) => {
      const restored: VaultItem = { ...item };
      delete restored.trashed_at;
      return restored;
    });
  }

  /** Permanently deletes all trashed items (writes authenticated tombstones). */
  async emptyTrash(): Promise<number> {
    const trashed = this.getItems().filter((i) => Boolean(i.trashed_at));
    let deleted = 0;
    for (const item of trashed) {
      if (await this.deleteItemIf(item.id, (current) => Boolean(current.trashed_at))) deleted++;
    }
    return deleted;
  }

  /** Auto-purges trashed items older than `retentionDays` (0 = disabled). */
  async purgeExpiredTrash(retentionDays: number): Promise<number> {
    if (retentionDays <= 0 || !this.isUnlocked()) return 0;
    const cutoff = new Date(Date.now() - retentionDays * 86_400_000).toISOString();
    const isExpired = (i: VaultItem) => Boolean(i.trashed_at && i.trashed_at < cutoff);
    let deleted = 0;
    for (const item of this.getItems().filter(isExpired)) {
      if (await this.deleteItemIf(item.id, isExpired)) deleted++;
    }
    return deleted;
  }

  /**
   * Deletes the item for good only if `still` holds for it as it is in its own write turn: a
   * restore that landed after the caller picked it (Empty Trash, the purge) keeps it.
   */
  private deleteItemIf(itemId: string, still: (item: VaultItem) => boolean): Promise<boolean> {
    return this.withItemWrite(itemId, async () => {
      const item = this.decryptedItems.get(itemId);
      if (!item || !still(item)) return false;
      await this.deleteItemNow(itemId);
      return true;
    });
  }

  async uploadAttachment(
    itemId: string,
    filename: string,
    mimeType: string,
    bytes: Uint8Array,
  ): Promise<AttachmentMeta> {
    if (!this.isUnlocked() || !this.cache.serverOrigin || !this.token) {
      throw new Error("Vault is locked");
    }
    const item = this.decryptedItems.get(itemId);
    if (!item) throw new Error("Item not found");
    if (bytes.byteLength > 1_048_576) {
      throw new Error("Attachment exceeds 1 MiB limit");
    }
    const attId = crypto.randomUUID();
    const createdAt = new Date().toISOString();
    const { nonce_b64, ciphertext_b64 } = this.session.encryptAttachment(attId, itemId, bytes);
    const api = new WorkerApiClient(this.cache.serverOrigin, this.token);
    await api.putAttachment(attId, {
      item_id: itemId,
      version: ENVELOPE_VERSION,
      nonce_b64,
      ciphertext_b64,
      size_bytes: bytes.byteLength,
      created_at: createdAt,
    });
    const meta: AttachmentMeta = {
      id: attId,
      filename,
      mime_type: mimeType || "application/octet-stream",
      size_bytes: bytes.byteLength,
      created_at: createdAt,
    };
    try {
      await this.updateItem(itemId, (current) => ({ ...current, attachments: [...(current.attachments ?? []), meta] }));
    } catch (err) {
      // The item was deleted meanwhile, so no saved item can list the blob: remove it. On any
      // other failure (a lock, a network error) the item may have reached the server listing it,
      // so it stays; an unlisted blob is harmless, a listed one that is gone is not.
      if (err instanceof ItemNotFoundError) await api.deleteAttachment(attId).catch(() => {});
      throw err;
    }
    return meta;
  }

  async downloadAttachment(itemId: string, attId: string): Promise<Uint8Array> {
    if (!this.isUnlocked() || !this.cache.serverOrigin || !this.token) {
      throw new Error("Vault is locked");
    }
    const api = new WorkerApiClient(this.cache.serverOrigin, this.token);
    const row = await api.getAttachment(attId);
    if (row.version !== ENVELOPE_VERSION) {
      throw new Error(`Unsupported attachment version: ${row.version}`);
    }
    if (row.id !== attId || row.item_id !== itemId) {
      throw new Error("Attachment metadata mismatch");
    }
    return this.session.decryptAttachment(attId, itemId, row.nonce_b64, row.ciphertext_b64);
  }

  async removeAttachment(itemId: string, attId: string): Promise<void> {
    if (!this.isUnlocked() || !this.cache.serverOrigin || !this.token) {
      throw new Error("Vault is locked");
    }
    const item = this.decryptedItems.get(itemId);
    if (!item) throw new Error("Item not found");
    const api = new WorkerApiClient(this.cache.serverOrigin, this.token);
    await api.deleteAttachment(attId);
    await this.updateItem(itemId, (current) => ({ ...current, attachments: (current.attachments ?? []).filter((a) => a.id !== attId) }));
  }

  /** Unlocks directly using key/token delivered by the local Native Messaging biometric host. */
  async unlockWithSessionMaterial(
    rawServerUrl: string,
    vaultKeyB64: string,
    token: string,
  ): Promise<void> {
    const serverOrigin = normalizeServerOrigin(rawServerUrl);
    if (base64ToBytes(vaultKeyB64).length !== 32) throw new Error("Invalid vault key from native host");
    if (this.cache.serverOrigin && this.cache.serverOrigin !== serverOrigin) {
      await this.clearPersistedItems();
      this.cache = { ...EMPTY_CACHE, lockTimeoutMinutes: this.cache.lockTimeoutMinutes };
    }
    this.adoptVaultKey(vaultKeyB64);
    this.token = token;
    this.unlockedAt = Date.now();
    this.cache.serverOrigin = serverOrigin;
    await this.persistLocal();
    await this.persistSession();
    await this.overlayPendingOps();
    await this.sync();
  }

  async setupPin(pin: string, persistAcrossRestart: boolean): Promise<void> {
    if (!this.isUnlocked() || !this.vaultKeyB64 || !this.token) {
      throw new Error("Unlock vault before setting up a PIN");
    }
    if (persistAcrossRestart && pin.trim().length < 6) {
      throw new Error("Persisted PIN must be at least 6 characters");
    }
    const secret = JSON.stringify({ vaultKeyB64: this.vaultKeyB64, token: this.token });
    const blob: PinWrappedKey = pinWrap(bytesToBase64(new TextEncoder().encode(secret)), pin);
    const payload = { blob, failedAttempts: 0 };
    if (persistAcrossRestart) {
      await chrome.storage.local.set({ [PIN_KEY]: payload });
      await chrome.storage.session.remove(PIN_KEY);
    } else {
      await chrome.storage.session.set({ [PIN_KEY]: payload });
      await chrome.storage.local.remove(PIN_KEY);
    }
  }

  async clearPin(): Promise<void> {
    await Promise.all([chrome.storage.local.remove(PIN_KEY), chrome.storage.session.remove(PIN_KEY)]);
  }

  async clearPersistedPinOnly(): Promise<void> {
    await chrome.storage.local.remove(PIN_KEY);
  }

  async hasPin(): Promise<boolean> {
    const [s, l] = await Promise.all([
      chrome.storage.session.get(PIN_KEY),
      chrome.storage.local.get(PIN_KEY),
    ]);
    return Boolean(s[PIN_KEY] || l[PIN_KEY]);
  }

  private pinUnlockInFlight = false;

  async unlockWithPin(pin: string): Promise<void> {
    if (this.pinUnlockInFlight) {
      throw new Error("PIN unlock already in progress");
    }
    this.pinUnlockInFlight = true;
    try {
      const sess = await chrome.storage.session.get(PIN_KEY);
      const useSession = Boolean(sess[PIN_KEY]);
      const local = useSession ? null : await chrome.storage.local.get(PIN_KEY);
      const rec = (useSession ? sess[PIN_KEY] : local?.[PIN_KEY]) as
        | { blob: PinWrappedKey; failedAttempts: number }
        | undefined;
      if (!rec?.blob) {
        throw new Error("Quick-Unlock PIN is not configured (or requires master password after restart)");
      }
      const storage = useSession ? chrome.storage.session : chrome.storage.local;
      // Increment attempt counter BEFORE running Argon2id to eliminate concurrent brute-force races.
      const nextFails = (rec.failedAttempts ?? 0) + 1;
      if (nextFails > MAX_PIN_ATTEMPTS) {
        await this.clearPin();
        throw new Error("Too many incorrect PIN attempts; PIN cleared. Use your master password.");
      }
      await storage.set({ [PIN_KEY]: { ...rec, failedAttempts: nextFails } });

      try {
        const parsed = JSON.parse(new TextDecoder().decode(base64ToBytes(pinUnwrap(pin, rec.blob)))) as {
          vaultKeyB64: string;
          token: string;
        };
        if (base64ToBytes(parsed.vaultKeyB64).length !== 32 || !parsed.token) {
          throw new Error("Corrupt PIN payload");
        }
        await storage.set({ [PIN_KEY]: { ...rec, failedAttempts: 0 } });
        this.adoptVaultKey(parsed.vaultKeyB64);
        this.token = parsed.token;
        this.unlockedAt = Date.now();
        await this.persistSession();
        await this.overlayPendingOps();
        await this.sync().catch(() => {});
      } catch {
        if (nextFails >= MAX_PIN_ATTEMPTS) {
          await this.clearPin();
          throw new Error("Too many incorrect PIN attempts; PIN cleared. Use your master password.");
        }
        throw new Error(`Incorrect PIN (${MAX_PIN_ATTEMPTS - nextFails} attempts remaining)`);
      }
    } finally {
      this.pinUnlockInFlight = false;
    }
  }

  deleteItem(itemId: string): Promise<void> {
    return this.withItemWrite(itemId, () => this.deleteItemNow(itemId));
  }

  private async deleteItemNow(itemId: string): Promise<void> {
    if (!this.isUnlocked() || !this.cache.serverOrigin || !this.token) {
      throw new Error("Vault is locked");
    }
    const nowIso = new Date().toISOString();
    const joined = await this.queuedOp(itemId);
    const baseRevision = this.session.revision(itemId).revision; // read before anything is sent
    if (joined) {
      await this.enqueuePendingOp({ kind: "delete", itemId, deletedAt: nowIso, baseRevision }, joined);
      await this.flushPendingOps().catch(() => 0);
      return;
    }
    const api = new WorkerApiClient(this.cache.serverOrigin, this.token);
    try {
      await this.putAndCommit(api, null, itemId, nowIso);
    } catch (err) {
      if (isOfflineOrTransientError(err)) {
        await this.enqueuePendingOp({ kind: "delete", itemId, deletedAt: nowIso, baseRevision });
        if (err instanceof ApiError && err.status === 401) {
          await this.lock();
        }
        return;
      }
      throw err;
    }
  }

  async listSessions(): Promise<ActiveSessionInfo[]> {
    if (!this.isUnlocked() || !this.cache.serverOrigin || !this.token) throw new Error("Vault is locked");
    const res = await new WorkerApiClient(this.cache.serverOrigin, this.token).listSessions();
    return res.sessions;
  }

  async revokeSession(sessionId: string): Promise<void> {
    if (!this.isUnlocked() || !this.cache.serverOrigin || !this.token) throw new Error("Vault is locked");
    await new WorkerApiClient(this.cache.serverOrigin, this.token).revokeSession(sessionId);
  }

  async revokeOtherSessions(): Promise<number> {
    if (!this.isUnlocked() || !this.cache.serverOrigin || !this.token) throw new Error("Vault is locked");
    const res = await new WorkerApiClient(this.cache.serverOrigin, this.token).revokeOtherSessions();
    return res.revoked;
  }

  async exportEncryptedBackup(): Promise<Record<string, unknown>> {
    if (!this.isUnlocked() || !this.cache.serverOrigin || !this.token) throw new Error("Vault is locked");
    return new WorkerApiClient(this.cache.serverOrigin, this.token).exportBackup();
  }

  async rotateMasterPassword(currentPassword: string, newPassword: string, totpCode?: string): Promise<void> {
    if (!this.isUnlocked() || !this.vaultKeyB64 || !this.cache.serverOrigin || !this.token || !this.cache.pinnedKdf) {
      throw new Error("Vault is locked");
    }
    if (newPassword.length < 12) throw new Error("New master password must be at least 12 characters");
    const current = new MasterKey(currentPassword, this.cache.pinnedKdf);
    current.close(); // only its auth key is needed
    const newKdf = defaultKdf();
    const next = new MasterKey(newPassword, newKdf);
    let wrapped: WrappedVaultKey;
    try {
      wrapped = next.wrap(this.vaultKeyB64);
    } finally {
      next.close();
    }
    await new WorkerApiClient(this.cache.serverOrigin, this.token).rotateMaster({
      current_auth_key_b64: current.authKeyB64,
      totp_code: totpCode || undefined,
      new_kdf: newKdf,
      new_wrapped_vault_key: wrapped,
      new_auth_key_b64: next.authKeyB64,
    });
    this.cache.pinnedKdf = newKdf;
    if (this.cache.metadata) {
      this.cache.metadata = { ...this.cache.metadata, kdf: newKdf, wrapped_vault_key: wrapped };
    }
    await this.persistMeta();
    await this.clearPin();
  }

  async updateVaultTotp(
    currentPassword: string,
    totpSecretB32: string | null,
    totpCode?: string,
    currentTotpCode?: string,
  ): Promise<boolean> {
    if (!this.isUnlocked() || !this.cache.serverOrigin || !this.token || !this.cache.pinnedKdf) {
      throw new Error("Vault is locked");
    }
    const current = new MasterKey(currentPassword, this.cache.pinnedKdf);
    current.close(); // only its auth key is needed
    const res = await new WorkerApiClient(this.cache.serverOrigin, this.token).updateTotp({
      current_auth_key_b64: current.authKeyB64,
      totp_secret_b32: totpSecretB32,
      totp_code: totpCode || undefined,
      current_totp_code: currentTotpCode || undefined,
    });
    return res.totp_required;
  }

  findPasskeysForRp(
    rpId: string,
    allowCredentialIds?: string[],
  ): Array<{ item: VaultItem; passkey: PasskeyRecord }> {
    if (!this.vault) return [];
    return this.session.passkeys(rpId, allowCredentialIds ?? []).flatMap(({ item_id, credential_id }) => {
      const item = this.decryptedItems.get(item_id);
      const passkey = item?.passkeys?.find((pk) => pk.credential_id === credential_id);
      return item && passkey ? [{ item, passkey }] : [];
    });
  }

  /**
   * Makes `vaultKeyB64` the unlocked key and opens its Rust session from the cached envelopes in
   * the same synchronous step, so the store is never "unlocked" without a session (a sync in that
   * window would find no key to read the offline queue with).
   */
  private adoptVaultKey(vaultKeyB64: string): void {
    this.resetUnlocked();
    this.vault = new VaultSession(vaultKeyB64);
    this.vaultKeyB64 = vaultKeyB64;
    this.mirror(this.vault.load(Object.values(this.cache.encryptedItems), this.cache.lastSyncSeq).changes);
  }

  /**
   * After unlock: shows queued offline edits on top of the server state (they survive
   * service-worker restarts), and hands the core the uses recorded in this browser.
   */
  private async overlayPendingOps(): Promise<void> {
    for (const encOp of await this.loadEncryptedPendingOps()) {
      if (!this.vault) return;
      try {
        const payload = this.openPendingOp(encOp);
        this.mirror(this.session.stage(encOp.itemId, payload.kind === "upsert" ? payload.item : null));
      } catch {
        // Ignore unreadable entries; flushPendingOps will prune them.
      }
    }
    if (this.usesApplied) return; // once per unlock: the session keeps them across pulls
    const session = this.vault;
    const uses = await this.loadUses();
    // Locked (or locked and unlocked again) meanwhile: that unlock hands them over itself.
    if (!session || this.vault !== session || this.usesApplied) return;
    this.usesApplied = true;
    if (session.noteUses(uses) > 0) this.version++;
  }

  /** Whether the uses stored in this browser were handed to the current session. */
  private usesApplied = false;
}
