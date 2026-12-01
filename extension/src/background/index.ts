import {
  generatePassphrase,
  generatePassword,
  importBitwardenJson,
  importGenericCsv,
  importOnePasswordJson,
  initCore,
  isNeverFillUrl,
  isValidRpIdForOrigin,
  mergeEnteExport,
  normalizeHost,
  normalizeHostWithPort,
  normalizeServerOrigin,
  parseOtpauthUri,
  totpNow,
} from "../lib/core.js";
import { checkPasswordsBreachedHibp } from "../lib/hibp.js";
import {
  clearGeneratorHistory,
  loadGeneratorHistory,
  loadSettings,
  recordGeneratorHistory,
  saveSettings,
} from "../lib/settings.js";
import type { ExtensionSettings, VaultItem } from "../lib/types.js";
import { WorkerApiClient } from "../lib/api.js";
import { detectCategory } from "../../../ui/categories.js";
import { folderOf, groupOf, isPortScoped, portsOf, withFolder, withPortScope } from "../lib/item-meta.js";
import { ExtensionVaultStore } from "../lib/vault.js";
import { createPasskey, signPasskeyAssertion } from "../lib/webauthn.js";

const NATIVE_HOST_NAME = "com.flarepass.host";
const CLIPBOARD_CLEAR_ALARM = "vw-clipboard-clear";
const LAST_CLIPBOARD_KEY = "vw_last_clipboard_secret";

const store = new ExtensionVaultStore();
let readyPromise: Promise<void> | null = null;
const tabCycleIndex = new Map<number, { url: string; index: number }>();

function ensureReady(): Promise<void> {
  if (!readyPromise) {
    readyPromise = initCore().then(() => store.hydrate());
  }
  return readyPromise;
}

interface PendingPrompt {
  windowId?: number;
  prompt: {
    kind: "create" | "get" | "fill";
    rpId: string;
    origin: string;
    userName?: string;
    fieldsSummary?: string;
    candidates?: Array<{ credentialId: string; title: string; userName: string }>;
  };
  resolve: (decision: { approved: boolean; selectedCredentialId?: string }) => void;
}

const pendingPrompts = new Map<string, PendingPrompt>();

chrome.windows.onRemoved.addListener((closedWindowId) => {
  for (const [id, pending] of pendingPrompts.entries()) {
    if (pending.windowId === closedWindowId) {
      pending.resolve({ approved: false });
      pendingPrompts.delete(id);
    }
  }
});

// ---------------------------------------------------------------------------
// Reliable MV3 Clipboard Copy + Auto-Clear (survives popup close)
// ---------------------------------------------------------------------------
async function ensureOffscreenClipboard(): Promise<boolean> {
  if (!chrome.offscreen?.createDocument) return false;
  try {
    const existing = await chrome.runtime.getContexts?.({
      contextTypes: ["OFFSCREEN_DOCUMENT" as chrome.runtime.ContextType],
    });
    if (existing && existing.length > 0) return true;
  } catch {
    // getContexts not available on older builds; attempt createDocument safely.
  }
  try {
    await chrome.offscreen.createDocument({
      url: "src/offscreen/clipboard.html",
      reasons: ["CLIPBOARD" as chrome.offscreen.Reason],
      justification: "Copy and auto-clear Flarepass secrets reliably after popup closes.",
    });
    return true;
  } catch {
    return false;
  }
}

async function sha256Hex(text: string): Promise<string> {
  const bytes = new TextEncoder().encode(text);
  try {
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
    return Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("");
  } finally {
    bytes.fill(0);
  }
}

async function copySecretWithAutoClear(text: string, clearSeconds?: number): Promise<void> {
  const settings = await loadSettings();
  const delaySec = clearSeconds ?? settings.clipboard_clear_seconds;

  const hasOffscreen = await ensureOffscreenClipboard();
  if (hasOffscreen) {
    await chrome.runtime.sendMessage({
      target: "offscreen-clipboard",
      type: "WRITE_CLIPBOARD",
      text,
    });
  } else if (globalThis.navigator?.clipboard?.writeText) {
    await globalThis.navigator.clipboard.writeText(text);
  }

  await chrome.alarms.clear(CLIPBOARD_CLEAR_ALARM);
  if (delaySec > 0) {
    // Store only a salted SHA-256 digest in chrome.storage.session — NEVER plaintext secrets.
    const salt = crypto.randomUUID();
    const hash = await sha256Hex(`${salt}:${text}`);
    await chrome.storage.session.set({ [LAST_CLIPBOARD_KEY]: { salt, hash } });
    chrome.alarms.create(CLIPBOARD_CLEAR_ALARM, {
      delayInMinutes: Math.max(delaySec / 60, 0.15),
    });
  } else {
    await chrome.storage.session.remove(LAST_CLIPBOARD_KEY);
  }
}

async function clearClipboardIfUnchanged(): Promise<void> {
  const sess = await chrome.storage.session.get(LAST_CLIPBOARD_KEY);
  const rec = sess[LAST_CLIPBOARD_KEY] as { salt?: string; hash?: string } | undefined;
  await chrome.storage.session.remove(LAST_CLIPBOARD_KEY);
  if (!rec?.salt || !rec?.hash) return;

  const hasOffscreen = await ensureOffscreenClipboard();
  if (hasOffscreen) {
    await chrome.runtime.sendMessage({
      target: "offscreen-clipboard",
      type: "CLEAR_CLIPBOARD",
    });
  } else if (globalThis.navigator?.clipboard?.writeText) {
    try {
      const cur = await globalThis.navigator.clipboard.readText?.();
      if (!cur || (await sha256Hex(`${rec.salt}:${cur}`)) === rec.hash) {
        await globalThis.navigator.clipboard.writeText("");
      }
    } catch {
      await globalThis.navigator.clipboard.writeText("").catch(() => {});
    }
  }
}

/** The ranked list for one query, kept until the vault changes (pages of one list share it). */
let lastList: { query: string; version: number; all: ReturnType<typeof summaryOf>[]; groups: Record<string, number>; favorites: ReturnType<typeof summaryOf>[] } | null = null;
function rankedList(query: string) {
  if (lastList?.query === query && lastList.version === store.version) return lastList;
  const all = store.search(query).map(summaryOf);
  const groups: Record<string, number> = {};
  const favorites: ReturnType<typeof summaryOf>[] = [];
  for (const i of all) {
    groups[i.group] = (groups[i.group] ?? 0) + 1;
    if (i.favorite) favorites.push(i);
  }
  lastList = { query, version: store.version, all, groups, favorites };
  return lastList;
}

// Decrypted summaries must not outlive the unlocked vault.
store.onReset = () => {
  lastList = null;
};

/** Summaries are cached per item object: the store replaces an item's object whenever it changes. */
const summaryCache = new WeakMap<VaultItem, ReturnType<typeof summarize>>();
function summaryOf(item: VaultItem) {
  let s = summaryCache.get(item);
  if (!s) summaryCache.set(item, (s = summarize(item)));
  return s;
}

function summarize(item: VaultItem) {
  return {
    id: item.id,
    type: item.type,
    title: item.title,
    domains: item.domains,
    uris: item.uris ?? [],
    username: item.username,
    has_password: Boolean(item.password),
    has_totp: Boolean(item.totp),
    passkey_count: item.passkeys?.length ?? 0,
    attachment_count: item.attachments?.length ?? 0,
    favorite: item.favorite,
    preferred_for_domain: item.preferred_for_domain,
    tags: item.tags ?? [],
    folder: folderOf(item),
    icon: item.icon ?? null,
    group: groupOf(item),
    category: detectCategory(item),
    ports: portsOf(item),
    port_scoped: isPortScoped(item),
    agent_policy: item.agent_policy,
    trashed_at: item.trashed_at ?? null,
    updated_at: item.updated_at,
  };
}

function isTrustedExtensionPage(sender: chrome.runtime.MessageSender): boolean {
  const extPrefix = chrome.runtime.getURL("");
  return (
    sender.id === chrome.runtime.id &&
    typeof sender.url === "string" &&
    sender.url.startsWith(extPrefix)
  );
}

function isPrivateLanOrLoopbackIpv4(host: string): boolean {
  if (host === "localhost") return true;
  const parts = host.split(".");
  if (parts.length !== 4) return false;
  const octets = parts.map((p) => (/^\d{1,3}$/.test(p) ? Number(p) : -1));
  if (octets.some((n) => n < 0 || n > 255)) return false;
  const [a, b] = octets as [number, number, number, number];
  return (
    a === 127 || // loopback
    a === 10 || // RFC1918 10.0.0.0/8
    (a === 192 && b === 168) || // RFC1918 192.168.0.0/16
    (a === 172 && b >= 16 && b <= 31) || // RFC1918 172.16.0.0/12
    (a === 100 && b >= 64 && b <= 127) // Tailscale/CGNAT 100.64.0.0/10
  );
}

function isAllowedWebProtocol(url: URL): boolean {
  if (url.protocol === "https:") return true;
  if (url.protocol !== "http:") return false;
  return isPrivateLanOrLoopbackIpv4(url.hostname.toLowerCase());
}

function extractTrustedWebSender(
  sender: chrome.runtime.MessageSender,
): { originUrl: URL; crossOrigin: boolean } | null {
  if (sender.id !== chrome.runtime.id || !sender.tab) return null;
  const raw = sender.origin ?? sender.url;
  if (!raw || raw === "null") return null;
  let originUrl: URL;
  try {
    originUrl = new URL(raw);
  } catch {
    return null;
  }
  if (!isAllowedWebProtocol(originUrl)) return null;

  let crossOrigin = false;
  if (sender.frameId && sender.frameId !== 0) {
    try {
      const topOrigin = sender.tab.url ? new URL(sender.tab.url).origin : null;
      crossOrigin = topOrigin !== originUrl.origin;
    } catch {
      crossOrigin = true;
    }
  }
  return { originUrl, crossOrigin };
}

/** Set only by the toolbar popup's "Fill anyway (this site doesn't match)" button. */
const USER_FORCED_FILL = Symbol("user pressed Fill anyway in the toolbar popup");

/**
 * The only place a page receives a saved item (the only sender of FILL_CREDENTIALS).
 * A login goes only where flarepass-core's matcher offers it (`store.offers`); cards and
 * identities are not tied to a site and always need a click in extension UI. The single
 * exception is a login the user explicitly forced from the toolbar popup.
 */
async function fillItemIntoTab(
  tabId: number,
  tabUrl: string,
  item: VaultItem,
  frameId = 0,
  confirmedFullForm = false,
  override?: typeof USER_FORCED_FILL,
): Promise<{ filled: boolean; totpCopied: boolean; totpRolledOver: boolean }> {
  const refused = { filled: false, totpCopied: false, totpRolledOver: false };
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(tabUrl);
  } catch {
    return refused;
  }
  if (!isAllowedWebProtocol(parsedUrl)) {
    return refused;
  }
  const settings = await loadSettings();
  const isLogin = item.type !== "card" && item.type !== "identity";
  if (isLogin && override !== USER_FORCED_FILL && !store.offers(item.id, tabUrl, settings.never_fill_domains)) {
    return refused;
  }
  const expectedOrigin = parsedUrl.origin;

  let totpCodeToUse: string | undefined;
  let totpRolledOver = false;
  if (item.totp) {
    const t = totpNow(item.totp, settings.totp_rollover_seconds);
    totpCodeToUse = t.effective_code;
    totpRolledOver = t.rolled_over;
  }

  const isCard = item.type === "card";
  const isIdentity = item.type === "identity";
  const payload = isCard
    ? { type: "FILL_CREDENTIALS", expectedOrigin, card: item.card, confirmedFullForm }
    : isIdentity
      ? { type: "FILL_CREDENTIALS", expectedOrigin, identity: item.identity, confirmedFullForm }
      : {
          type: "FILL_CREDENTIALS",
          expectedOrigin,
          username: item.username,
          password: item.password,
          totp: totpCodeToUse,
          card: item.card,
          identity: item.identity,
          custom_fields: item.custom_fields?.map((f) => ({ label: f.label, value: f.value })),
          confirmedFullForm,
        };

  const res = (await chrome.tabs.sendMessage(
    tabId,
    payload,
    { frameId },
  )) as { ok?: boolean; filled?: boolean } | undefined;

  let totpCopied = false;
  if (totpCodeToUse && settings.auto_copy_totp_on_fill) {
    await copySecretWithAutoClear(totpCodeToUse).catch(() => {});
    totpCopied = true;
  }

  return { filled: Boolean(res?.filled), totpCopied, totpRolledOver };
}

const activePasskeyPromptTabs = new Set<number>();

async function requestPasskeyConfirmation(
  prompt: PendingPrompt["prompt"],
  tabId?: number,
): Promise<{ approved: boolean; selectedCredentialId?: string }> {
  if (tabId !== undefined) {
    if (activePasskeyPromptTabs.has(tabId)) {
      return { approved: false };
    }
    activePasskeyPromptTabs.add(tabId);
  }
  const release = () => {
    if (tabId !== undefined) activePasskeyPromptTabs.delete(tabId);
  };
  const promptId = crypto.randomUUID();
  return new Promise((resolve) => {
    let settled = false;
    const finish = (decision: { approved: boolean; selectedCredentialId?: string }) => {
      if (settled) return;
      settled = true;
      clearTimeout(timeout);
      pendingPrompts.delete(promptId);
      release();
      resolve(decision);
    };
    const timeout = setTimeout(() => finish({ approved: false }), 55_000);
    pendingPrompts.set(promptId, { prompt, resolve: finish });

    chrome.windows
      .create({
        url: chrome.runtime.getURL(`src/popup/confirm.html?id=${encodeURIComponent(promptId)}`),
        type: "popup",
        width: 340,
        height: 390,
        focused: true,
      })
      .then((win) => {
        const entry = pendingPrompts.get(promptId);
        if (entry && win?.id !== undefined) entry.windowId = win.id;
      })
      .catch(() => finish({ approved: false }));
  });
}

// ---------------------------------------------------------------------------
// Keyboard Shortcut Command: Cmd/Ctrl+Shift+L (cycle matching logins + Ente TOTP copy)
// ---------------------------------------------------------------------------
chrome.commands?.onCommand.addListener(async (command) => {
  if (command !== "autofill-login") return;
  await ensureReady();
  if (!store.isUnlocked()) return;
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.id || !tab.url) return;

  const settings = await loadSettings();
  const matches = store.matchForUrl(tab.url, settings.never_fill_domains);
  if (matches.length === 0) return;

  const prev = tabCycleIndex.get(tab.id);
  const idx = prev && prev.url === tab.url ? (prev.index + 1) % matches.length : 0;
  tabCycleIndex.set(tab.id, { url: tab.url, index: idx });
  await fillItemIntoTab(tab.id, tab.url, matches[idx]!).catch(() => {});
});

// Background delta sync + trash auto-purge every 5 minutes, plus clipboard clear alarm.
chrome.alarms.create("vw-bg-sync", { periodInMinutes: 5 });
chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name === CLIPBOARD_CLEAR_ALARM) {
    await clearClipboardIfUnchanged();
    return;
  }
  if (alarm.name !== "vw-bg-sync") return;
  await ensureReady();
  if (store.isUnlocked()) {
    await store.sync().catch(() => {});
    const settings = await loadSettings();
    await store.purgeExpiredTrash(settings.trash_retention_days).catch(() => {});
  } else {
    await clearGeneratorHistory().catch(() => {});
  }
});


/** fetch() rejects with a TypeError ("Failed to fetch" / "NetworkError when attempting…") when the server is unreachable. */
function errorText(err: unknown): string {
  if (err instanceof TypeError && /fetch|network/i.test(err.message)) return "Can't reach the server. Check your connection.";
  return err instanceof Error ? err.message : String(err);
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  handleMessage(msg, sender)
    .then(sendResponse)
    .catch((err) => sendResponse({ ok: false, error: errorText(err) }));
  return true;
});

function itemMatchesExactHost(item: VaultItem, pageUrl: string, neverFillDomains: string[]): boolean {
  if (!store.offers(item.id, pageUrl, neverFillDomains)) return false;
  const pageHost = normalizeHost(pageUrl);
  if (!pageHost) return false;
  return (
    item.domains.some((d) => normalizeHost(d) === pageHost) ||
    (item.uris ?? []).some((u) => u.match_mode !== "never" && normalizeHost(u.uri) === pageHost)
  );
}

function structuredFieldsSummary(item: VaultItem): string {
  const parts: string[] = [];
  if (item.card) {
    if (item.card.number) parts.push("Card number");
    if (item.card.cardholder_name) parts.push("Name");
    if (item.card.exp_month || item.card.exp_year) parts.push("Expiry");
    if (item.card.code) parts.push("CVV");
  }
  if (item.identity) {
    if (item.identity.full_name) parts.push("Name");
    if (item.identity.email) parts.push("Email");
    if (item.identity.phone) parts.push("Phone");
    if (item.identity.address1) parts.push("Address");
    if (item.identity.city || item.identity.postal_code) parts.push("City/Postal");
  }
  return parts.join(", ") || "form fields";
}

async function authorizeAndFillItem(
  tabId: number,
  tabUrl: string,
  itemId: string,
  neverFillDomains: string[],
  opts: { frameId?: number; fromPopup?: boolean; forceDomainMismatch?: boolean; ioV2Verified?: boolean } = {},
): Promise<Record<string, unknown>> {
  if (!store.isUnlocked()) return { ok: false, error: "Locked" };
  const item = store.getItemById(itemId);
  if (!item || item.trashed_at) return { ok: false, error: "Item not found" };
  const isStructured = item.type === "card" || item.type === "identity";
  if (
    !isStructured &&
    !(opts.fromPopup && opts.forceDomainMismatch) &&
    !store.offers(item.id, tabUrl, neverFillDomains)
  ) {
    return { ok: false, error: "Item does not match this site" };
  }
  let confirmedFullForm = Boolean(opts.fromPopup);
  // On engines without IntersectionObserver v2 (Firefox), confirm inline card/identity fills
  // via the un-clickjackable extension window so the user gets 1-click full-form fill safely.
  if (isStructured && !opts.fromPopup && opts.ioV2Verified !== true) {
    let origin = tabUrl;
    try { origin = new URL(tabUrl).origin; } catch {}
    const decision = await requestPasskeyConfirmation(
      {
        kind: "fill",
        rpId: item.title,
        origin,
        fieldsSummary: structuredFieldsSummary(item),
      },
      tabId,
    );
    if (!decision.approved) return { ok: false, error: "Cancelled" };
    confirmedFullForm = true;
  }
  const forced = opts.fromPopup && opts.forceDomainMismatch ? USER_FORCED_FILL : undefined;
  const res = await fillItemIntoTab(tabId, tabUrl, item, opts.frameId ?? 0, confirmedFullForm, forced);
  return { ok: true, ...res };
}

async function handleContentAutofillMessage(
  msg: Record<string, unknown>,
  sender: chrome.runtime.MessageSender,
): Promise<unknown> {
  const trusted = extractTrustedWebSender(sender);
  // Top frame, or a subframe whose origin equals the tab's top-level origin. Never cross-origin
  // iframes (the content script additionally refuses frames with any cross-origin ancestor).
  if (!trusted || !sender.tab?.id || trusted.crossOrigin) {
    return { ok: false, error: "Untrusted sender frame" };
  }
  const frameId = sender.frameId ?? 0;
  const settings = await loadSettings();
  const pageUrl = trusted.originUrl.href;

  if (msg.type === "GET_INLINE_MATCHES") {
    if (!settings.inline_overlay_enabled || isNeverFillUrl(pageUrl, settings.never_fill_domains)) {
      return { ok: true, enabled: false, unlocked: store.isUnlocked(), candidates: [] };
    }
    if (!store.isUnlocked()) {
      return { ok: true, enabled: false, unlocked: false, candidates: [] };
    }
    const kind = msg.kind === "card" || msg.kind === "identity" ? msg.kind : "login";
    if (kind === "card") {
      const cards = store.getItems().filter((i) => !i.trashed_at && i.type === "card" && i.card);
      return {
        ok: true,
        enabled: true,
        unlocked: true,
        candidates: cards.slice(0, 5).map((i) => {
          const digits = (i.card?.number ?? "").replace(/\D/g, "");
          const last4 = digits.length >= 4 ? `•••• ${digits.slice(-4)}` : "";
          const brand = i.card?.brand || "Card";
          return { id: i.id, title: i.title, username: [brand, last4].filter(Boolean).join(" ") };
        }),
      };
    }
    if (kind === "identity") {
      const ids = store.getItems().filter((i) => !i.trashed_at && i.type === "identity" && i.identity);
      return {
        ok: true,
        enabled: true,
        unlocked: true,
        candidates: ids.slice(0, 5).map((i) => ({
          id: i.id,
          title: i.title,
          username: i.identity?.full_name || i.identity?.email || i.identity?.address1 || "",
        })),
      };
    }
    const matches = store.matchForUrl(pageUrl, settings.never_fill_domains);
    return {
      ok: true,
      enabled: true,
      unlocked: true,
      candidates: matches.slice(0, 5).map((i) => ({
        id: i.id,
        title: i.title,
        username: i.username,
        has_totp: Boolean(i.totp),
      })),
    };
  }

  if (msg.type === "INLINE_FILL") {
    return authorizeAndFillItem(sender.tab.id, pageUrl, String(msg.itemId ?? ""), settings.never_fill_domains, {
      frameId,
      ioV2Verified: msg.ioV2Verified === true,
    });
  }

  if (msg.type === "INLINE_GENERATE_PASSWORD") {
    if (!store.isUnlocked()) return { ok: false, error: "Locked" };
    const gen = generatePassword();
    await recordGeneratorHistory(gen.value, "password");
    return { ok: true, password: gen.value, entropyBits: gen.entropyBits };
  }

  if (msg.type === "CREDENTIAL_SUBMITTED") {
    if (
      !store.isUnlocked() ||
      !settings.save_prompt_enabled ||
      isNeverFillUrl(pageUrl, settings.never_fill_domains)
    ) {
      return { ok: true, prompt: null };
    }
    const username = String(msg.username ?? "").trim();
    const password = String(msg.password ?? "");
    if (!password) return { ok: true, prompt: null };

    const currentPassword = String(msg.currentPassword ?? "");
    const matches = store.matchForUrl(pageUrl, settings.never_fill_domains);
    let sameUser = username
      ? matches.find((i) => (i.username ?? "").toLowerCase() === username.toLowerCase())
      : undefined;
    if (!sameUser && !username) {
      // Password-only re-auth / change form without a visible username.
      if (!currentPassword && matches.some((i) => i.password === password)) {
        return { ok: true, prompt: null };
      }
      sameUser = currentPassword
        ? matches.find((i) => i.password === currentPassword)
        : matches.length === 1
          ? matches[0]
          : undefined;
    }
    if (sameUser && itemMatchesExactHost(sameUser, pageUrl, settings.never_fill_domains)) {
      if (sameUser.password === password) return { ok: true, prompt: null };
      return {
        ok: true,
        prompt: {
          mode: "update",
          existingId: sameUser.id,
          title: sameUser.title,
          username: username || sameUser.username || "",
          password,
          url: pageUrl,
        },
      };
    }

    const host = normalizeHost(pageUrl) ?? trusted.originUrl.hostname;
    return {
      ok: true,
      prompt: {
        mode: "save",
        title: String(msg.title ?? host).slice(0, 80) || host,
        username,
        password,
        url: pageUrl,
      },
    };
  }

  if (msg.type === "CONFIRM_SAVE_CREDENTIAL") {
    if (!store.isUnlocked()) return { ok: false, error: "Locked" };
    const nowIso = new Date().toISOString();
    const password = String(msg.password ?? "");
    const username = String(msg.username ?? "").trim();
    if (!password) return { ok: false, error: "Missing password" };

    if (msg.mode === "update" && typeof msg.existingId === "string") {
      const existing = store.getItemById(msg.existingId);
      // Require full matchItemsForUrl (scheme/never-fill/trashed) AND exact host match for updates.
      if (existing && itemMatchesExactHost(existing, pageUrl, settings.never_fill_domains)) {
        await store.saveItem({ ...existing, username: username || existing.username, password });
        return { ok: true };
      }
      return { ok: false, error: "Item does not match exact host" };
    }

    const host = normalizeHost(pageUrl) ?? trusted.originUrl.hostname;
    const hostPort = normalizeHostWithPort(pageUrl);
    const hasExplicitPort = Boolean(hostPort && hostPort.includes(":"));
    await store.saveItem({
      id: crypto.randomUUID(),
      type: "login",
      title: String(msg.title ?? host).slice(0, 80) || host,
      domains: [host],
      uris: [
        {
          uri: hasExplicitPort ? trusted.originUrl.origin : host,
          match_mode: hasExplicitPort ? "host" : "base_domain",
        },
      ],
      username: username || undefined,
      password,
      favorite: false,
      preferred_for_domain: false,
      agent_policy: "prompt",
      created_at: nowIso,
      updated_at: nowIso,
    });
    return { ok: true };
  }

  if (msg.type === "ADD_NEVER_FILL_DOMAIN") {
    const hp = normalizeHostWithPort(pageUrl) ?? normalizeHost(pageUrl);
    if (hp && !settings.never_fill_domains.includes(hp)) {
      await saveSettings({ never_fill_domains: [...settings.never_fill_domains, hp] });
    }
    return { ok: true };
  }

  return { ok: false, error: "Unsupported content message" };
}

async function handleMessage(
  msg: Record<string, unknown>,
  sender: chrome.runtime.MessageSender,
): Promise<unknown> {
  await ensureReady();

  if (msg.type === "PASSKEY_CREATE" || msg.type === "PASSKEY_GET" || msg.type === "PASSKEY_CONDITIONAL_LIST") {
    return handlePasskeyMessage(msg, sender);
  }

  if (
    msg.type === "GET_INLINE_MATCHES" ||
    msg.type === "INLINE_FILL" ||
    msg.type === "INLINE_GENERATE_PASSWORD" ||
    msg.type === "CREDENTIAL_SUBMITTED" ||
    msg.type === "CONFIRM_SAVE_CREDENTIAL" ||
    msg.type === "ADD_NEVER_FILL_DOMAIN"
  ) {
    return handleContentAutofillMessage(msg, sender);
  }

  if (!isTrustedExtensionPage(sender)) {
    return { ok: false, error: "Forbidden sender" };
  }

  switch (msg.type) {
    case "STATUS": {
      const [settings, pendingCount, hasPin] = await Promise.all([loadSettings(), store.getPendingCount(), store.hasPin()]);
      const all = store.getItems();
      const activeCount = all.filter((i) => !i.trashed_at).length;
      const trashCount = all.length - activeCount;
      return {
        ok: true,
        unlocked: store.isUnlocked(),
        serverUrl: store.getServerUrl(),
        itemCount: activeCount,
        trashCount,
        pendingCount,
        lockTimeoutMinutes: store.getLockTimeoutMinutes(),
        hasPin,
        settings,
      };
    }

    case "GET_SETTINGS":
      return { ok: true, settings: await loadSettings() };

    case "UPDATE_SETTINGS": {
      const patch = (msg.patch ?? {}) as Partial<ExtensionSettings>;
      const next = await saveSettings(patch);
      if (typeof patch.auto_lock_minutes === "number") {
        await store.setLockTimeoutMinutes(patch.auto_lock_minutes);
      }
      if (patch.pin_unlock_enabled === false) {
        await store.clearPin();
      } else if (patch.pin_require_master_on_restart === true) {
        await store.clearPersistedPinOnly();
      }
      return { ok: true, settings: next };
    }

    case "SET_LOCK_TIMEOUT": {
      const mins = Number(msg.minutes ?? 30);
      await store.setLockTimeoutMinutes(mins);
      await saveSettings({ auto_lock_minutes: mins });
      return { ok: true, lockTimeoutMinutes: store.getLockTimeoutMinutes() };
    }

    case "NATIVE_PING": {
      // Biometric unlock goes through the flarepass app on this computer; check it answers.
      if (!chrome.runtime.sendNativeMessage) return { ok: false, error: "Native messaging unavailable" };
      try {
        const resp = (await chrome.runtime.sendNativeMessage(NATIVE_HOST_NAME, { action: "ping" })) as { ok?: boolean };
        return { ok: Boolean(resp?.ok) };
      } catch {
        return { ok: false };
      }
    }

    case "PROBE_SERVER": {
      const origin = normalizeServerOrigin(String(msg.serverUrl ?? ""));
      let meta;
      try {
        meta = await new WorkerApiClient(origin).getMeta();
      } catch {
        throw new Error(`Couldn't reach a Flarepass server at ${origin}`);
      }
      if (!meta || typeof meta.initialized !== "boolean") {
        throw new Error(`${origin} isn't a Flarepass server`);
      }
      return {
        ok: true,
        origin,
        initialized: meta.initialized,
        totpRequired: Boolean(meta.totp_required),
        setupTokenRequired: Boolean(meta.setup_token_required),
      };
    }

    case "INIT_VAULT":
      await store.initAndUnlock(
        String(msg.serverUrl ?? ""),
        String(msg.setupToken ?? ""),
        String(msg.masterPassword ?? ""),
      );
      return { ok: true, itemCount: 0 };

    case "UNLOCK":
      await store.unlockAndLogin(
        String(msg.serverUrl ?? ""),
        String(msg.masterPassword ?? ""),
        msg.totpCode ? String(msg.totpCode) : undefined,
      );
      return { ok: true, itemCount: store.getItems().filter((i) => !i.trashed_at).length };

    case "UNLOCK_WITH_BIOMETRICS": {
      const settings = await loadSettings();
      if (!settings.biometric_unlock_enabled) {
        return { ok: false, error: "Biometric unlock is disabled in Settings" };
      }
      if (!chrome.runtime.sendNativeMessage) {
        return {
          ok: false,
          error: "Turn on Biometric unlock in Settings first",
        };
      }
      const resp = (await chrome.runtime.sendNativeMessage(NATIVE_HOST_NAME, {
        action: "unlock_with_biometrics",
        reason: "Unlock Flarepass browser extension",
      })) as {
        ok?: boolean;
        error?: string;
        data?: { server_url: string; token: string; vault_key_b64: string };
      };
      if (!resp?.ok || !resp.data) {
        return { ok: false, error: resp?.error ?? "Native biometric host rejected request" };
      }
      await store.unlockWithSessionMaterial(
        resp.data.server_url,
        resp.data.vault_key_b64,
        resp.data.token,
      );
      return { ok: true, itemCount: store.getItems().filter((i) => !i.trashed_at).length };
    }

    case "SETUP_PIN": {
      const settings = await loadSettings();
      await store.setupPin(String(msg.pin ?? ""), !settings.pin_require_master_on_restart);
      await saveSettings({ pin_unlock_enabled: true });
      return { ok: true };
    }

    case "UNLOCK_WITH_PIN": {
      await store.unlockWithPin(String(msg.pin ?? ""));
      return { ok: true, itemCount: store.getItems().filter((i) => !i.trashed_at).length };
    }

    case "CLEAR_PIN": {
      await store.clearPin();
      await saveSettings({ pin_unlock_enabled: false });
      return { ok: true };
    }

    case "LOCK": {
      const settings = await loadSettings();
      const hasQuickUnlock = settings.biometric_unlock_enabled || (await store.hasPin());
      await store.lock(!hasQuickUnlock);
      await clearGeneratorHistory();
      await clearClipboardIfUnchanged().catch(() => {});
      return { ok: true };
    }

    case "SYNC": {
      const res = await store.sync();
      return { ok: true, ...res };
    }

    case "COPY_SECRET": {
      await copySecretWithAutoClear(String(msg.text ?? ""));
      return { ok: true };
    }

    case "FILL_ITEM": {
      const tabId = Number(msg.tabId);
      // Match against what the tab shows now, not the URL the popup saw when it opened.
      const tabUrl = tabId ? ((await chrome.tabs.get(tabId).catch(() => null))?.url ?? "") : "";
      if (!tabId || !tabUrl) return { ok: false, error: "Missing active tab" };
      const settings = await loadSettings();
      return authorizeAndFillItem(tabId, tabUrl, String(msg.id ?? ""), settings.never_fill_domains, {
        fromPopup: true,
        forceDomainMismatch: msg.forceDomainMismatch === true,
      });
    }

    case "QUERY_ITEMS": {
      // One page of the list (offset/limit) with the counts the filter row needs, so opening
      // the popup or typing never ships the whole vault to the popup.
      if (!store.isUnlocked()) return { ok: false, error: "Locked" };
      const settings = await loadSettings();
      const page = <T>(list: T[]) => {
        const offset = Math.max(0, Number(msg.offset) || 0);
        return msg.limit === undefined ? list.slice(offset) : list.slice(offset, offset + Math.max(0, Number(msg.limit) || 0));
      };
      if (msg.trashed) {
        const trashed = store.getItems().filter((i) => Boolean(i.trashed_at)).map(summaryOf);
        return { ok: true, matched: [], results: page(trashed), total: trashed.length };
      }
      // A later page of a list that has since changed would skip or repeat rows: tell the popup to start over.
      if (msg.offset && msg.version !== store.version) return { ok: false, stale: true };
      const url = typeof msg.url === "string" ? msg.url : "";
      const query = typeof msg.query === "string" ? msg.query : "";
      const filter = typeof msg.filter === "string" ? msg.filter : "all";
      const matched = url && !query && !msg.offset ? store.matchForUrl(url, settings.never_fill_domains).map(summaryOf) : [];
      const { all, groups, favorites } = rankedList(query);
      const shown = filter === "all" ? all : filter === "fav" ? favorites : all.filter((i) => i.group === filter);
      return {
        ok: true,
        matched: msg.offset ? [] : matched,
        favorites: msg.offset || filter !== "all" || query ? [] : favorites,
        results: page(shown),
        total: shown.length,
        groups,
        favCount: favorites.length,
        version: store.version,
      };
    }

    case "GET_ITEM_FULL": {
      if (!store.isUnlocked()) return { ok: false, error: "Locked" };
      const item = store.getItemById(String(msg.id ?? ""));
      if (!item) return { ok: false, error: "Item not found" };
      const settings = await loadSettings();
      let totp:
        | { code: string; next_code: string; remaining_seconds: number; period: number; rolledOver: boolean; effectiveCode: string }
        | undefined;
      if (item.totp) {
        const t = totpNow(item.totp, settings.totp_rollover_seconds);
        totp = {
          code: t.code,
          next_code: t.next_code,
          remaining_seconds: t.remaining_seconds,
          period: t.period,
          rolledOver: t.rolled_over,
          effectiveCode: t.effective_code,
        };
      }
      return { ok: true, item, totp };
    }

    case "GET_ITEM_SECRET": {
      if (!store.isUnlocked()) return { ok: false, error: "Locked" };
      const item = store.getItemById(String(msg.id ?? ""));
      if (!item) return { ok: false, error: "Item not found" };
      const settings = await loadSettings();
      let totp: { code: string; next_code: string; effective_code: string; rolled_over: boolean; remaining_seconds: number } | undefined;
      if (item.totp) {
        const t = totpNow(item.totp, settings.totp_rollover_seconds);
        totp = {
          code: t.code,
          next_code: t.next_code,
          effective_code: t.effective_code,
          rolled_over: t.rolled_over,
          remaining_seconds: t.remaining_seconds,
        };
      }
      return {
        ok: true,
        username: item.username,
        password: item.password,
        totp,
      };
    }

    case "SAVE_SCANNED_TOTP": {
      if (!store.isUnlocked()) return { ok: false, error: "Locked" };
      const totp = parseOtpauthUri(String(msg.uri ?? ""));
      const host = typeof msg.url === "string" && msg.url ? normalizeHost(msg.url) ?? "" : "";
      const now = new Date().toISOString();
      await store.saveItem({
        id: crypto.randomUUID(),
        type: "login",
        title: totp.issuer || host || "Scanned 2FA",
        domains: host ? [host] : [],
        username: totp.account,
        totp,
        favorite: false,
        preferred_for_domain: false,
        agent_policy: "prompt",
        created_at: now,
        updated_at: now,
      });
      return { ok: true, label: totp.issuer || totp.account || host };
    }

    case "GET_TOTP": {
      if (!store.isUnlocked()) return { ok: false, error: "Locked" };
      const item = store.getItemById(String(msg.id ?? ""));
      if (!item?.totp) return { ok: false, error: "No TOTP configured" };
      const settings = await loadSettings();
      const t = totpNow(item.totp, settings.totp_rollover_seconds);
      const totp = { code: t.code, next_code: t.next_code, remaining_seconds: t.remaining_seconds, period: t.period };
      return { ok: true, totp, effective_code: t.effective_code, rolled_over: t.rolled_over };
    }

    case "UPDATE_ITEM_META": {
      // Changes only organization fields, so the popup never handles secrets to edit them.
      if (!store.isUnlocked()) return { ok: false, error: "Locked" };
      const existing = store.getItemById(String(msg.id ?? ""));
      if (!existing) return { ok: false, error: "Item not found" };
      let next: VaultItem = { ...existing };
      if (typeof msg.favorite === "boolean") next.favorite = msg.favorite;
      if (msg.folder === null || typeof msg.folder === "string") next = withFolder(next, msg.folder || null);
      if (typeof msg.portOnly === "boolean") next = withPortScope(next, msg.portOnly);
      if (msg.icon === null || (typeof msg.icon === "string" && /^[a-z]{2,12}$/.test(msg.icon))) {
        if (msg.icon) next.icon = msg.icon; else delete next.icon;
      }
      await store.saveItem(next);
      return { ok: true, item: summaryOf(store.getItemById(next.id) ?? next) };
    }

    case "LIST_FOLDERS": {
      if (!store.isUnlocked()) return { ok: false, error: "Locked" };
      const folders = new Set<string>();
      for (const i of store.getItems()) {
        const f = folderOf(i);
        if (f && !i.trashed_at) folders.add(f);
      }
      return { ok: true, folders: [...folders].sort((a, b) => a.localeCompare(b)) };
    }

    case "SAVE_ITEM": {
      if (!store.isUnlocked()) return { ok: false, error: "Locked" };
      await store.saveItem(msg.item as VaultItem);
      return { ok: true };
    }

    case "TRASH_ITEM": {
      if (!store.isUnlocked()) return { ok: false, error: "Locked" };
      await store.trashItem(String(msg.id ?? ""));
      return { ok: true };
    }

    case "RESTORE_ITEM": {
      if (!store.isUnlocked()) return { ok: false, error: "Locked" };
      await store.restoreItem(String(msg.id ?? ""));
      return { ok: true };
    }

    case "DELETE_ITEM": {
      if (!store.isUnlocked()) return { ok: false, error: "Locked" };
      await store.deleteItem(String(msg.id ?? ""));
      return { ok: true };
    }

    case "EMPTY_TRASH": {
      if (!store.isUnlocked()) return { ok: false, error: "Locked" };
      const purged = await store.emptyTrash();
      return { ok: true, purged };
    }

    case "GENERATE_SECRET": {
      const mode = msg.mode === "passphrase" ? "passphrase" : "password";
      const out =
        mode === "passphrase"
          ? generatePassphrase(msg.options as Record<string, unknown>)
          : generatePassword(msg.options as Record<string, unknown>);
      const history = await recordGeneratorHistory(out.value, mode);
      return { ok: true, ...out, mode, history };
    }

    case "GET_GENERATOR_HISTORY":
      if (!store.isUnlocked()) return { ok: false, error: "Locked" };
      return { ok: true, history: await loadGeneratorHistory() };

    case "CLEAR_GENERATOR_HISTORY":
      await clearGeneratorHistory();
      return { ok: true, history: [] };

    case "GET_HEALTH": {
      if (!store.isUnlocked()) return { ok: false, error: "Locked" };
      const h = store.health();
      return { ok: true, totalLogins: h.total_logins, weakIds: h.weak_ids, reusedGroups: h.reused_groups, no2faIds: h.no_2fa_ids };
    }

    case "RUN_HIBP_CHECK": {
      if (!store.isUnlocked()) return { ok: false, error: "Locked" };
      const active = store
        .getItems()
        .filter((i) => !i.trashed_at && i.type === "login" && i.password);
      const breached = await checkPasswordsBreachedHibp(
        active.map((i) => ({ id: i.id, password: i.password! })),
      );
      return { ok: true, breached };
    }

    case "CAPTURE_TAB_QR": {
      const dataUrl = await chrome.tabs.captureVisibleTab({ format: "png" });
      return { ok: true, dataUrl };
    }

    case "UPLOAD_ATTACHMENT": {
      if (!store.isUnlocked()) return { ok: false, error: "Locked" };
      const bytes = Uint8Array.from(atob(String(msg.dataB64 ?? "")), (c) => c.charCodeAt(0));
      const meta = await store.uploadAttachment(
        String(msg.itemId ?? ""),
        String(msg.filename ?? "file.bin"),
        String(msg.mimeType ?? "application/octet-stream"),
        bytes,
      );
      return { ok: true, meta };
    }

    case "DOWNLOAD_ATTACHMENT": {
      if (!store.isUnlocked()) return { ok: false, error: "Locked" };
      const bytes = await store.downloadAttachment(String(msg.itemId ?? ""), String(msg.attId ?? ""));
      let bin = "";
      for (const b of bytes) bin += String.fromCharCode(b);
      return { ok: true, dataB64: btoa(bin) };
    }

    case "DELETE_ATTACHMENT": {
      if (!store.isUnlocked()) return { ok: false, error: "Locked" };
      await store.removeAttachment(String(msg.itemId ?? ""), String(msg.attId ?? ""));
      return { ok: true };
    }

    case "IMPORT_BITWARDEN": {
      if (!store.isUnlocked()) return { ok: false, error: "Locked" };
      const report = importBitwardenJson(String(msg.json ?? ""));
      await store.saveItems(report.items);
      return { ok: true, imported: report.items.length, warnings: report.warnings };
    }

    case "IMPORT_CSV": {
      if (!store.isUnlocked()) return { ok: false, error: "Locked" };
      const report = importGenericCsv(String(msg.text ?? ""));
      await store.saveItems(report.items);
      return { ok: true, imported: report.items.length, warnings: report.warnings };
    }

    case "IMPORT_ONEPASSWORD": {
      if (!store.isUnlocked()) return { ok: false, error: "Locked" };
      const report = importOnePasswordJson(String(msg.json ?? ""));
      await store.saveItems(report.items);
      return { ok: true, imported: report.items.length, warnings: report.warnings };
    }

    case "EXPORT_BACKUP": {
      if (!store.isUnlocked()) return { ok: false, error: "Locked" };
      const backup = await store.exportEncryptedBackup();
      return { ok: true, backup };
    }

    case "LIST_SESSIONS": {
      if (!store.isUnlocked()) return { ok: false, error: "Locked" };
      const sessions = await store.listSessions();
      return { ok: true, sessions };
    }

    case "REVOKE_SESSION": {
      if (!store.isUnlocked()) return { ok: false, error: "Locked" };
      await store.revokeSession(String(msg.id ?? ""));
      return { ok: true };
    }

    case "REVOKE_OTHER_SESSIONS": {
      if (!store.isUnlocked()) return { ok: false, error: "Locked" };
      const revoked = await store.revokeOtherSessions();
      return { ok: true, revoked };
    }

    case "ROTATE_MASTER": {
      if (!store.isUnlocked()) return { ok: false, error: "Locked" };
      await store.rotateMasterPassword(
        String(msg.currentPassword ?? ""),
        String(msg.newPassword ?? ""),
        msg.totpCode ? String(msg.totpCode) : undefined,
      );
      return { ok: true };
    }

    case "UPDATE_VAULT_TOTP": {
      if (!store.isUnlocked()) return { ok: false, error: "Locked" };
      const totpRequired = await store.updateVaultTotp(
        String(msg.currentPassword ?? ""),
        msg.totpSecretB32 === null ? null : String(msg.totpSecretB32 ?? ""),
        msg.totpCode ? String(msg.totpCode) : undefined,
        msg.currentTotpCode ? String(msg.currentTotpCode) : undefined,
      );
      return { ok: true, totpRequired };
    }

    case "IMPORT_ENTE": {
      if (!store.isUnlocked()) return { ok: false, error: "Locked" };
      const items = store.getItems().map((i) => ({ ...i }));
      const beforeIds = new Set(items.map((i) => i.id));
      const beforeTotp = new Map(items.map((i) => [i.id, Boolean(i.totp)]));
      const summary = mergeEnteExport(items, String(msg.text ?? ""));
      await store.saveItems(items.filter((item) => !beforeIds.has(item.id) || (item.totp && !beforeTotp.get(item.id))));
      return { ok: true, ...summary };
    }

    case "PASSKEY_PROMPT_INFO": {
      const pending = pendingPrompts.get(String(msg.promptId ?? ""));
      return pending ? { ok: true, prompt: pending.prompt } : { ok: false, error: "Prompt expired" };
    }

    case "PASSKEY_PROMPT_DECISION": {
      const pending = pendingPrompts.get(String(msg.promptId ?? ""));
      if (pending) {
        pending.resolve({
          approved: Boolean(msg.approved),
          selectedCredentialId:
            typeof msg.selectedCredentialId === "string" ? msg.selectedCredentialId : undefined,
        });
      }
      return { ok: true };
    }

    default:
      return { ok: false, error: `Unknown message type: ${String(msg.type)}` };
  }
}

const conditionalGrants = new Map<string, { tabId: number; frameId: number; rpId: string; expiresAt: number }>();

function issueConditionalGrant(tabId: number | undefined, frameId: number, rpId: string): string | undefined {
  if (tabId === undefined) return undefined;
  const now = Date.now();
  for (const [k, v] of conditionalGrants) {
    if (v.expiresAt <= now) conditionalGrants.delete(k);
  }
  const token = crypto.randomUUID();
  conditionalGrants.set(token, { tabId, frameId, rpId, expiresAt: now + 60_000 });
  return token;
}

function consumeConditionalGrant(
  token: unknown,
  tabId: number | undefined,
  frameId: number,
  rpId: string,
): boolean {
  if (typeof token !== "string" || tabId === undefined) return false;
  const grant = conditionalGrants.get(token);
  conditionalGrants.delete(token);
  return Boolean(grant && grant.expiresAt > Date.now() && grant.tabId === tabId && grant.frameId === frameId && grant.rpId === rpId);
}

async function handlePasskeyMessage(
  msg: Record<string, unknown>,
  sender: chrome.runtime.MessageSender,
): Promise<unknown> {
  if (!store.isUnlocked()) return { ok: true, fallback: true };

  const trusted = extractTrustedWebSender(sender);
  if (!trusted) return { ok: true, fallback: true };

  const { originUrl, crossOrigin } = trusted;
  // WebAuthn requires a secure context: never offer passkeys on plain-HTTP LAN IPs.
  if (
    originUrl.protocol !== "https:" &&
    originUrl.hostname !== "localhost" &&
    originUrl.hostname !== "127.0.0.1"
  ) {
    return { ok: true, fallback: true };
  }
  const rawRpId = typeof msg.rpId === "string" && msg.rpId ? msg.rpId : originUrl.hostname;
  if (!isValidRpIdForOrigin(rawRpId, originUrl.hostname)) {
    return { ok: false, error: "RP ID does not match origin" };
  }
  const rpId = rawRpId.toLowerCase().replace(/\.+$/, "");

  if (msg.userVerification === "required") {
    return { ok: true, fallback: true };
  }

  const asIdList = (v: unknown): string[] | undefined =>
    Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : undefined;

  if (msg.type === "PASSKEY_CONDITIONAL_LIST") {
    // WebAuthn §5.1.4: conditional mediation is discoverable-only (allowCredentials must be empty).
    const found = store.findPasskeysForRp(rpId, undefined);
    const conditionalToken = found.length > 0 ? issueConditionalGrant(sender.tab?.id, sender.frameId ?? 0, rpId) : undefined;
    return {
      ok: true,
      conditionalToken,
      candidates: found.slice(0, 5).map((c) => ({
        credentialId: c.passkey.credential_id,
        title: c.item.title,
        userName: c.passkey.user_name || c.item.username || "",
      })),
    };
  }

  if (msg.type === "PASSKEY_CREATE") {
    const exclude = asIdList(msg.excludeCredentialIds) ?? [];
    const hasExcluded = exclude.length > 0 && store.findPasskeysForRp(rpId, exclude).length > 0;
    // WebAuthn §6.3.2 step 3: always require user consent BEFORE revealing InvalidStateError.
    const decision = await requestPasskeyConfirmation(
      {
        kind: "create",
        rpId,
        origin: originUrl.origin,
        userName: hasExcluded
          ? `${typeof msg.userName === "string" && msg.userName ? msg.userName : rpId} (already registered)`
          : typeof msg.userName === "string"
            ? msg.userName
            : undefined,
      },
      sender.tab?.id,
    );
    if (!decision.approved) return { ok: true, fallback: true };
    if (hasExcluded) {
      return { ok: false, error: "InvalidStateError" };
    }

    const created = await createPasskey({
      rpId,
      rpName: typeof msg.rpName === "string" ? msg.rpName : undefined,
      origin: originUrl.origin,
      crossOrigin,
      challengeB64Url: String(msg.challengeB64Url ?? ""),
      userIdB64Url: String(msg.userIdB64Url ?? ""),
      userName: String(msg.userName ?? ""),
      userDisplayName: typeof msg.userDisplayName === "string" ? msg.userDisplayName : undefined,
      userVerified: false,
    });

    const userNameStr = typeof msg.userName === "string" ? msg.userName.trim() : "";
    const existing = userNameStr
      ? store.matchForUrl(`https://${rpId}`).find(
          (i) => i.username?.toLowerCase() === userNameStr.toLowerCase(),
        )
      : undefined;

    const nowIso = new Date().toISOString();
    if (existing) {
      await store.saveItem({
        ...existing,
        passkeys: [...(existing.passkeys ?? []), created.record],
        updated_at: nowIso,
      });
    } else {
      await store.saveItem({
        id: crypto.randomUUID(),
        type: "login",
        title: created.record.rp_name || rpId,
        domains: [rpId],
        username: userNameStr || undefined,
        passkeys: [created.record],
        favorite: false,
        preferred_for_domain: false,
        agent_policy: "prompt",
        created_at: nowIso,
        updated_at: nowIso,
      });
    }

    return {
      ok: true,
      fallback: false,
      response: {
        credentialIdB64Url: created.credentialIdB64Url,
        clientDataJsonB64Url: created.clientDataJsonB64Url,
        attestationObjectB64Url: created.attestationObjectB64Url,
        publicKeySpkiB64Url: created.publicKeySpkiB64Url,
        authenticatorDataB64Url: created.authenticatorDataB64Url,
      },
    };
  }

  const allowIds = asIdList(msg.allowCredentialIds);
  const candidates = store.findPasskeysForRp(rpId, allowIds);
  if (candidates.length === 0) {
    return { ok: true, fallback: true };
  }

  // Conditional mediation: only short-circuit confirmation when IntersectionObserver v2 proved the
  // inline menu was unoccluded AND the single-use background grant matches this (tab, frame, rpId).
  // On engines without IOv2 (Firefox), always fall through to the dedicated confirmation window.
  if (
    typeof msg.conditionalCredentialId === "string" &&
    msg.ioV2Verified === true &&
    consumeConditionalGrant(msg.conditionalToken, sender.tab?.id, sender.frameId ?? 0, rpId)
  ) {
    const picked = candidates.find((c) => c.passkey.credential_id === msg.conditionalCredentialId);
    if (!picked) return { ok: true, fallback: true };
    const assertion = await signPasskeyAssertion({
      record: picked.passkey,
      origin: originUrl.origin,
      crossOrigin,
      challengeB64Url: String(msg.challengeB64Url ?? ""),
      userVerified: false,
    });
    return { ok: true, fallback: false, response: assertion };
  }

  const decision = await requestPasskeyConfirmation(
    {
      kind: "get",
      rpId,
      origin: originUrl.origin,
      candidates: candidates.map((c) => ({
        credentialId: c.passkey.credential_id,
        title: c.item.title,
        userName: c.passkey.user_name || c.item.username || "",
      })),
    },
    sender.tab?.id,
  );
  if (!decision.approved) return { ok: true, fallback: true };

  const chosen =
    (decision.selectedCredentialId
      ? candidates.find((c) => c.passkey.credential_id === decision.selectedCredentialId)
      : undefined) ?? candidates[0]!;

  const assertion = await signPasskeyAssertion({
    record: chosen.passkey,
    origin: originUrl.origin,
    crossOrigin,
    challengeB64Url: String(msg.challengeB64Url ?? ""),
    userVerified: false,
  });

  return { ok: true, fallback: false, response: assertion };
}
