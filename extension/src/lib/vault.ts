import { ApiError, WorkerApiClient, type ActiveSessionInfo } from "./api.js";
import {
  assertNoKdfDowngrade,
  base64ToBytes,
  bytesToBase64,
  defaultKdf,
  deriveMasterKey,
  ENVELOPE_VERSION,
  newVaultKey,
  normalizeServerOrigin,
  pinUnwrap,
  pinWrap,
  VaultSession,
  splitMasterKey,
  unlockFromMaster,
  wrapVaultKey,
  type Changes,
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
const MAX_PIN_ATTEMPTS = 5;

interface EncryptedPendingOp {
  itemId: string;
  nonce_b64: string;
  ciphertext_b64: string;
}

type PendingOpPayload =
  | { kind: "upsert"; item: VaultItem }
  | { kind: "delete"; itemId: string; deletedAt: string };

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
    this.vault?.close();
    this.vault = null;
    this.vaultKeyB64 = null;
    this.decryptedItems.clear();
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
      this.vaultKeyB64 = s.vaultKeyB64;
      this.token = s.token;
      this.unlockedAt = s.unlockedAt;
      await this.rebuildDecryptedIndex();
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

  private async clearPersistedItems(): Promise<void> {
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
    const { auth_key_b64, wrap_key_b64 } = splitMasterKey(deriveMasterKey(masterPassword, kdf));
    const { vault_key_b64, wrapped: wrappedVaultKey } = newVaultKey(wrap_key_b64);

    const api = new WorkerApiClient(serverOrigin);
    const res = await api.initVault({
      setup_token: setupToken.trim() || undefined,
      version: ENVELOPE_VERSION,
      kdf,
      wrapped_vault_key: wrappedVaultKey,
      auth_key_b64,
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
    this.resetUnlocked();
    this.vault = new VaultSession(vault_key_b64);
    this.vaultKeyB64 = vault_key_b64;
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
    let masterKeyB64: string | null = null;

    // Fast 1-roundtrip path: if pinnedKdf is cached for this server, skip GET /api/meta
    // and piggyback delta sync (`since`) onto POST /api/login.
    if (!switchingServer && this.cache.pinnedKdf) {
      try {
        const candidate = deriveMasterKey(masterPassword, this.cache.pinnedKdf);
        const res = await api.login({
          auth_key_b64: splitMasterKey(candidate).auth_key_b64,
          totp_code: totpCode,
          device_label: deviceLabel(),
          since: localSince,
        });
        assertNoKdfDowngrade(this.cache.pinnedKdf, res.metadata.kdf);
        if (kdfEqual(this.cache.pinnedKdf, res.metadata.kdf)) {
          masterKeyB64 = candidate;
          loginRes = res;
        }
      } catch {
        // Fall through to standard /meta + /login flow (e.g., if server rotated KDF).
      }
    }

    if (!loginRes || !masterKeyB64) {
      const metaPublic = await api.getMeta();
      if (!metaPublic.initialized || !metaPublic.kdf) {
        throw new Error("Vault is not initialized on this server yet.");
      }
      if (!switchingServer && this.cache.pinnedKdf) {
        assertNoKdfDowngrade(this.cache.pinnedKdf, metaPublic.kdf);
      }

      masterKeyB64 = deriveMasterKey(masterPassword, metaPublic.kdf);
      loginRes = await api.login({
        auth_key_b64: splitMasterKey(masterKeyB64).auth_key_b64,
        totp_code: totpCode,
        device_label: deviceLabel(),
        since: localSince,
      });

      if (!kdfEqual(metaPublic.kdf, loginRes.metadata.kdf)) {
        throw new Error("Server returned mismatched KDF parameters between /meta and /login");
      }
    }

    const unlocked = unlockFromMaster(masterKeyB64, loginRes.metadata.wrapped_vault_key);

    if (switchingServer) {
      await this.clearPersistedItems();
      this.cache = { ...EMPTY_CACHE, lockTimeoutMinutes: this.cache.lockTimeoutMinutes };
    }

    this.resetUnlocked();
    this.vaultKeyB64 = unlocked.vault_key_b64;
    this.token = loginRes.token;
    this.unlockedAt = Date.now();
    this.cache.serverOrigin = serverOrigin;
    this.cache.pinnedKdf = loginRes.metadata.kdf;
    this.cache.metadata = loginRes.metadata;
    await this.persistMeta();
    await this.persistSession();
    await this.retirePreviousSession();

    await this.rebuildDecryptedIndex();
    if (loginRes.sync) {
      await this.applyPull(loginRes.sync);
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

  private async enqueuePendingOp(payload: PendingOpPayload): Promise<void> {
    const itemId = payload.kind === "upsert" ? payload.item.id : payload.itemId;
    const { nonce_b64, ciphertext_b64 } = this.session.sealPending(itemId, JSON.stringify(payload));
    await this.withPendingOpsLock(async () => {
      const list = (await this.loadEncryptedPendingOps()).filter((op) => op.itemId !== itemId);
      list.push({ itemId, nonce_b64, ciphertext_b64 });
      await chrome.storage.local.set({ [PENDING_OPS_KEY]: list });
    });
    this.mirror(this.session.stage(itemId, payload.kind === "upsert" ? payload.item : null));
  }

  private openPendingOp(encOp: EncryptedPendingOp): PendingOpPayload {
    return JSON.parse(this.session.openPending(encOp.itemId, encOp.nonce_b64, encOp.ciphertext_b64)) as PendingOpPayload;
  }

  /** Flushes encrypted offline mutations to the Worker, auto-resolving 409 conflicts. */
  async flushPendingOps(): Promise<number> {
    if (!this.isUnlocked() || !this.cache.serverOrigin || !this.token) return 0;
    const queue = await this.withPendingOpsLock(() => this.loadEncryptedPendingOps());
    if (queue.length === 0) return 0;

    const api = new WorkerApiClient(this.cache.serverOrigin, this.token);
    const doneKeys = new Set<string>();
    let flushed = 0;
    let revoked = false;

    for (const encOp of queue) {
      const key = `${encOp.itemId}:${encOp.nonce_b64}`;
      let payload: PendingOpPayload;
      try {
        payload = this.openPendingOp(encOp);
      } catch {
        // Corrupt/unreadable entry — remove rather than wedging the queue forever.
        doneKeys.add(key);
        continue;
      }

      try {
        await this.pushOpWithConflictRetry(api, payload);
        doneKeys.add(key);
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
    if (revoked) {
      await this.lock();
    }
    return flushed;
  }

  /** PUTs an envelope at the session's next revision and commits it once the server accepts it. */
  private async putAndCommit(api: WorkerApiClient, item: VaultItem | null, itemId: string, nowIso: string): Promise<void> {
    const { encrypted: enc, expected_revision } = item
      ? this.session.encryptItem(item, nowIso)
      : this.session.encryptTombstone(itemId, nowIso);
    await api.putItem(itemId, {
      expected_revision,
      item_revision: enc.revision,
      version: enc.version,
      nonce_b64: enc.nonce_b64,
      ciphertext_b64: enc.ciphertext_b64,
      deleted: enc.deleted,
      updated_at: enc.updated_at,
    });
    this.mirror(this.session.commit(enc, item));
    this.cache.encryptedItems[itemId] = enc;
    await this.persistEncryptedItems([enc]);
  }

  private async pushOpWithConflictRetry(api: WorkerApiClient, op: PendingOpPayload): Promise<void> {
    const tryPush = async (attempt: number): Promise<void> => {
      const itemId = op.kind === "upsert" ? op.item.id : op.itemId;
      const nowIso = new Date().toISOString();
      try {
        if (op.kind === "upsert") {
          await this.putAndCommit(api, { ...op.item, updated_at: nowIso }, itemId, nowIso);
        } else {
          await this.putAndCommit(api, null, itemId, op.deletedAt);
        }
      } catch (err) {
        if (err instanceof ApiError && err.status === 409 && attempt < 2) {
          // Pull latest state, check if server tombstoned our item -> fork conflict copy, else retry at new revision.
          const pull = await api.syncPull(this.cache.lastSyncSeq);
          await this.applyPull(pull);
          const { tombstoned } = this.session.revision(itemId);
          if (op.kind === "upsert" && tombstoned) {
            this.mirror(this.session.unstage(itemId));
            const copy: VaultItem = {
              ...op.item,
              id: crypto.randomUUID(),
              title: op.item.title.endsWith(" (Conflict Copy)") ? op.item.title : `${op.item.title} (Conflict Copy)`,
            };
            op = { kind: "upsert", item: copy };
          } else if (op.kind === "upsert") {
            // Preserve the server's password in password_history if it diverged from our offline edit.
            const serverItem = this.session.serverItem(itemId);
            const serverPassword = serverItem?.password;
            if (serverPassword && serverPassword !== (op.item.password ?? "")) {
              const history = [...(op.item.password_history ?? serverItem?.password_history ?? [])];
              if (!history.some((h) => h.password === serverPassword)) {
                history.unshift({ password: serverPassword, changed_at: nowIso });
              }
              op = { kind: "upsert", item: { ...op.item, password_history: history.slice(0, 20) } };
            }
          } else if (op.kind === "delete" && tombstoned) {
            this.mirror(this.session.unstage(itemId));
            return; // Already deleted on server.
          }
          return tryPush(attempt + 1);
        }
        throw err;
      }
    };
    await tryPush(0);
  }

  async saveItem(item: VaultItem): Promise<{ queued?: boolean }> {
    if (!this.isUnlocked() || !this.cache.serverOrigin || !this.token) {
      throw new Error("Vault is locked");
    }
    const nowIso = new Date().toISOString();

    // Automatically record previous password into password_history when password changes.
    const existing = this.decryptedItems.get(item.id);
    if (
      existing?.password &&
      existing.password.length > 0 &&
      existing.password !== (item.password ?? "")
    ) {
      const history = [...(item.password_history ?? existing.password_history ?? [])];
      if (history[0]?.password !== existing.password) {
        history.unshift({ password: existing.password, changed_at: nowIso });
        item.password_history = history.slice(0, 20);
      }
    }

    item.updated_at = nowIso;
    const api = new WorkerApiClient(this.cache.serverOrigin, this.token);
    try {
      await this.putAndCommit(api, item, item.id, nowIso);
      return { queued: false };
    } catch (err) {
      if (isOfflineOrTransientError(err)) {
        await this.enqueuePendingOp({ kind: "upsert", item });
        if (err instanceof ApiError && err.status === 401) {
          await this.lock();
        }
        return { queued: true };
      }
      throw err;
    }
  }

  /** Saves many new items (imports) a few at a time, so a large vault doesn't take one round trip per item. */
  async saveItems(items: VaultItem[], concurrency = 8): Promise<void> {
    let next = 0;
    const worker = async () => {
      while (next < items.length) await this.saveItem(items[next++]!);
    };
    await Promise.all(Array.from({ length: Math.min(concurrency, items.length) }, worker));
  }

  /** Soft-deletes an item into Trash (recoverable for 30 days by default). */
  async trashItem(itemId: string): Promise<void> {
    const item = this.decryptedItems.get(itemId);
    if (!item) throw new Error("Item not found");
    await this.saveItem({ ...item, trashed_at: new Date().toISOString() });
  }

  /** Restores a soft-deleted item from Trash. */
  async restoreItem(itemId: string): Promise<void> {
    const item = this.decryptedItems.get(itemId);
    if (!item) throw new Error("Item not found");
    const restored: VaultItem = { ...item };
    delete restored.trashed_at;
    await this.saveItem(restored);
  }

  /** Permanently deletes all trashed items (writes authenticated tombstones). */
  async emptyTrash(): Promise<number> {
    const trashed = this.getItems().filter((i) => Boolean(i.trashed_at));
    for (const item of trashed) {
      await this.deleteItem(item.id);
    }
    return trashed.length;
  }

  /** Auto-purges trashed items older than `retentionDays` (0 = disabled). */
  async purgeExpiredTrash(retentionDays: number): Promise<number> {
    if (retentionDays <= 0 || !this.isUnlocked()) return 0;
    const cutoff = new Date(Date.now() - retentionDays * 86_400_000).toISOString();
    const expired = this.getItems().filter((i) => i.trashed_at && i.trashed_at < cutoff);
    for (const item of expired) {
      await this.deleteItem(item.id);
    }
    return expired.length;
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
    const nextAttachments = [...(item.attachments ?? []), meta];
    await this.saveItem({ ...item, attachments: nextAttachments });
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
    await this.saveItem({
      ...item,
      attachments: (item.attachments ?? []).filter((a) => a.id !== attId),
    });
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
    this.resetUnlocked();
    this.vaultKeyB64 = vaultKeyB64;
    this.token = token;
    this.unlockedAt = Date.now();
    this.cache.serverOrigin = serverOrigin;
    await this.persistLocal();
    await this.persistSession();
    await this.rebuildDecryptedIndex();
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
        this.resetUnlocked();
        this.vaultKeyB64 = parsed.vaultKeyB64;
        this.token = parsed.token;
        this.unlockedAt = Date.now();
        await this.persistSession();
        await this.rebuildDecryptedIndex();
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

  async deleteItem(itemId: string): Promise<void> {
    if (!this.isUnlocked() || !this.cache.serverOrigin || !this.token) {
      throw new Error("Vault is locked");
    }
    const nowIso = new Date().toISOString();
    const api = new WorkerApiClient(this.cache.serverOrigin, this.token);
    try {
      await this.putAndCommit(api, null, itemId, nowIso);
    } catch (err) {
      if (isOfflineOrTransientError(err)) {
        await this.enqueuePendingOp({ kind: "delete", itemId, deletedAt: nowIso });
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
    const curAuth = splitMasterKey(deriveMasterKey(currentPassword, this.cache.pinnedKdf)).auth_key_b64;
    const newKdf = defaultKdf();
    const next = splitMasterKey(deriveMasterKey(newPassword, newKdf));
    const wrapped = wrapVaultKey(next.wrap_key_b64, this.vaultKeyB64);
    await new WorkerApiClient(this.cache.serverOrigin, this.token).rotateMaster({
      current_auth_key_b64: curAuth,
      totp_code: totpCode || undefined,
      new_kdf: newKdf,
      new_wrapped_vault_key: wrapped,
      new_auth_key_b64: next.auth_key_b64,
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
    const res = await new WorkerApiClient(this.cache.serverOrigin, this.token).updateTotp({
      current_auth_key_b64: splitMasterKey(deriveMasterKey(currentPassword, this.cache.pinnedKdf)).auth_key_b64,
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

  /** Opens the Rust session from the cached envelopes, then re-applies queued offline edits. */
  private async rebuildDecryptedIndex(): Promise<void> {
    this.decryptedItems.clear();
    this.version++;
    this.vault?.close();
    this.vault = null;
    if (!this.vaultKeyB64) return;
    this.vault = new VaultSession(this.vaultKeyB64);
    this.mirror(this.session.load(Object.values(this.cache.encryptedItems), this.cache.lastSyncSeq).changes);
    for (const encOp of await this.loadEncryptedPendingOps()) {
      try {
        const payload = this.openPendingOp(encOp);
        this.mirror(this.session.stage(encOp.itemId, payload.kind === "upsert" ? payload.item : null));
      } catch {
        // Ignore unreadable entries; flushPendingOps will prune them.
      }
    }
  }
}
