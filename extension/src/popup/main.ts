import { ITEM_SYMBOLS, flashCheck, iconSvg, itemBadge, monogram, setIcon, type IconName } from "../../../ui/components.js";
import { CATEGORIES } from "../../../ui/categories.js";
import type { ExtensionSettings, GeneratorHistoryEntry } from "../lib/types.js";

interface ItemSummary {
  id: string; type: string; title: string; domains: string[]; username?: string;
  has_password: boolean; has_totp: boolean; passkey_count: number;
  favorite: boolean; preferred_for_domain: boolean; trashed_at?: string | null;
  folder: string | null; icon: string | null; uris?: Array<{ uri: string }>; group: string; category: string; ports: string[]; port_scoped: boolean;
}

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const el = <K extends keyof HTMLElementTagNameMap>(tag: K, cls?: string, text?: string) => {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined) n.textContent = text;
  return n;
};
const chip = (text: string, onclick: (b: HTMLButtonElement) => void, cls = "btn-ghost danger", title = "") => {
  const b = el("button", cls, text);
  if (title) b.title = title;
  b.onclick = () => onclick(b);
  return b;
};
const iconChip = (icon: IconName, label: string, onclick: (b: HTMLButtonElement) => void, cls = "icon-chip") => {
  const b = el("button", cls);
  b.type = "button";
  setIcon(b, icon, label);
  b.onclick = () => onclick(b);
  return b;
};
const flash = (b: HTMLButtonElement, label: string, ms = 1000) => {
  const orig = b.textContent;
  b.textContent = label;
  setTimeout(() => { b.textContent = orig; }, ms);
};

const views = {
  unlock: $("view-unlock"), vault: $("view-vault"), generate: $("view-generate"),
  health: $("view-health"), trash: $("view-trash"), settings: $("view-settings"),
  item: $("view-item"),
};
const topbarActions = $("topbar-actions"), tabbar = $("tabbar");
const unlockError = $("unlock-error"), vaultStatus = $("vault-status");
const settingsStatus = $("settings-status"), healthStatus = $("health-status");

let currentTabUrl = "", currentTabId: number | null = null;
let currentSettings: ExtensionSettings | null = null;
let genMode: "password" | "passphrase" = "password", lastGenerated = "";

const sendBg = <T = Record<string, unknown>>(payload: Record<string, unknown>): Promise<T> =>
  new Promise((resolve, reject) =>
    chrome.runtime.sendMessage(payload, (r) => (chrome.runtime.lastError ? reject(new Error(chrome.runtime.lastError.message)) : resolve(r as T))),
  );
const copyBg = (text: string) => sendBg({ type: "COPY_SECRET", text });

function showTab(name: keyof typeof views) {
  for (const [k, v] of Object.entries(views)) v.hidden = k !== name;
  topbarActions.hidden = tabbar.hidden = name === "unlock";
  const activeTab = name === "item" ? "vault" : name;
  tabbar.querySelectorAll<HTMLButtonElement>(".tab-btn").forEach((b) => b.classList.toggle("active", b.dataset.tab === activeTab));
}

let toastTimer: ReturnType<typeof setTimeout> | undefined;
function showVaultToast(msg: string) {
  vaultStatus.textContent = msg;
  vaultStatus.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { vaultStatus.hidden = true; }, 2200);
}

function makeCard(titleText: string, subText: string, actions: Node[], preferred = false, badge?: HTMLElement) {
  const card = el("div", `item-card${preferred ? " preferred" : ""}`);
  if (badge) card.append(badge);
  const meta = el("div", "item-meta");
  if (titleText) meta.append(el("div", "item-title", titleText));
  if (subText) meta.append(el("div", "item-sub", subText));
  const act = el("div", "item-actions");
  act.append(...actions);
  card.append(meta, act);
  return card;
}

function renderItemCard(item: ItemSummary, fillMode: "match" | "force" | "none"): HTMLElement {
  const actions: Node[] = [];
  if (fillMode !== "none" && currentTabId !== null && currentTabUrl) {
    const isForce = fillMode === "force";
    actions.push(iconChip("fill", isForce ? "Fill anyway (this site doesn't match)" : "Fill", async () => {
      const res = await sendBg<{ ok: boolean; totpCopied?: boolean; totpRolledOver?: boolean; error?: string }>({
        type: "FILL_ITEM",
        id: item.id,
        tabId: currentTabId,
        tabUrl: currentTabUrl,
        ...(isForce ? { forceDomainMismatch: true } : {}),
      });
      if (!res.ok) return showVaultToast(res.error || "Fill failed");
      if (res.totpCopied) showVaultToast(res.totpRolledOver ? "Filled + next TOTP copied" : "Filled + TOTP copied");
      else window.close();
    }, isForce ? "icon-chip" : "icon-chip primary"));
  }
  if (item.has_totp) {
    actions.push(iconChip("code", "Copy 2FA code", async (b) => {
      const r = await sendBg<{ ok: boolean; effective_code?: string; rolled_over?: boolean }>({ type: "GET_TOTP", id: item.id });
      if (r.ok && r.effective_code) { await copyBg(r.effective_code); flashCheck(b, 1200); showVaultToast(r.rolled_over ? "Next 2FA code copied" : "2FA code copied"); }
    }));
  }
  if (item.has_password) {
    actions.push(iconChip("key", "Copy password", async (b) => {
      const r = await sendBg<{ ok: boolean; password?: string }>({ type: "GET_ITEM_SECRET", id: item.id });
      if (r.ok && r.password) { await copyBg(r.password); flashCheck(b); showVaultToast("Password copied"); }
    }));
  }
  actions.push(iconChip("star", item.favorite ? "Remove from favorites" : "Add to favorites", async () => {
    await sendBg({ type: "UPDATE_ITEM_META", id: item.id, favorite: !item.favorite });
    await refreshItems();
  }, `icon-chip star${item.favorite ? " on" : ""}`));
  actions.push(iconChip("trash", "Move to trash", async () => { await sendBg({ type: "TRASH_ITEM", id: item.id }); await refreshItems(); }, "icon-chip danger"));
  const card = makeCard(item.title + (item.passkey_count > 0 ? " · passkey" : ""), item.username || item.domains[0] || item.type, actions, item.preferred_for_domain, itemBadge(item));
  card.tabIndex = 0;
  card.classList.add("vault-row");
  card.onclick = (e) => { if (!(e.target as HTMLElement).closest("button")) void openItem(item); };
  return card;
}

// Filter row: All, Favorites, then folders and detected categories that have items.
const FILTER_KEY = "fp_vault_filter";
let activeFilter = (() => { try { return localStorage.getItem(FILTER_KEY) || "all"; } catch { return "all"; } })();
function setFilter(f: string) {
  activeFilter = f;
  try { localStorage.setItem(FILTER_KEY, f); } catch { /* per-viewer convenience only */ }
  void refreshItems();
}
function renderFilterRow(groupCounts: Record<string, number>, favCount: number, total: number) {
  const counts = new Map(Object.entries(groupCounts));
  const groups = [...counts.keys()].sort((a, b) =>
    a === "Other" ? 1 : b === "Other" ? -1 : (counts.get(b)! - counts.get(a)!) || a.localeCompare(b));
  if (activeFilter !== "all" && !(activeFilter === "fav" ? favCount : counts.has(activeFilter))) activeFilter = "all";
  const chipFor = (key: string, label: string, n?: number) => {
    const b = el("button", `filter-chip${activeFilter === key ? " active" : ""}`);
    b.type = "button";
    b.setAttribute("role", "tab");
    b.setAttribute("aria-selected", String(activeFilter === key));
    b.append(label);
    if (n !== undefined) b.append(el("span", "count", String(n)));
    b.onclick = () => setFilter(key);
    return b;
  };
  const chips = [chipFor("all", "All")];
  if (favCount) chips.push(chipFor("fav", "★ Favorites", favCount));
  for (const g of groups) chips.push(chipFor(g, g, counts.get(g)));
  $("filter-row").replaceChildren(...chips);
  $("filter-row").hidden = total === 0;
  chips.find((c) => c.classList.contains("active"))?.scrollIntoView({ block: "nearest", inline: "nearest" });
}

// A regular mouse wheel scrolls the filter row sideways.
$("filter-row").addEventListener("wheel", (e) => {
  if (Math.abs(e.deltaY) > Math.abs(e.deltaX)) { $("filter-row").scrollLeft += e.deltaY; e.preventDefault(); }
}, { passive: false });

// Item sheet: organize a login (favorite, folder, port) without touching its secrets.
let sheetItem: ItemSummary | null = null;
async function updateMeta(patch: Record<string, unknown>) {
  if (!sheetItem) return;
  const r = await sendBg<{ ok: boolean; item?: ItemSummary; error?: string }>({ type: "UPDATE_ITEM_META", id: sheetItem.id, ...patch });
  if (r.ok && r.item) fillSheet(r.item);
  else showVaultToast(r.error || "Couldn't save");
}
let knownFolders: string[] = [];
function fillSheet(item: ItemSummary) {
  sheetItem = item;
  $("item-avatar").replaceChildren(itemBadge(item, "lg"));
  renderIconPicker(item);
  $("item-title").textContent = item.title;
  const site = item.domains[0] ? item.domains[0] + (item.ports.length === 1 && !item.domains[0].includes(":") ? `:${item.ports[0]}` : "") : "";
  $("item-sub").textContent = [item.username, site].filter(Boolean).join(" · ");
  $<HTMLInputElement>("item-fav").checked = item.favorite;
  const sel = $<HTMLSelectElement>("item-folder");
  const opt = (value: string, label: string) => { const o = el("option", undefined, label); o.value = value; return o; };
  const folderNames = [...new Set([...CATEGORIES, ...knownFolders, ...(item.folder ? [item.folder] : [])])];
  sel.replaceChildren(opt("", `Automatic · ${item.category}`), ...folderNames.map((f) => opt(f, f)), opt("__new", "New folder…"));
  sel.value = item.folder ?? "";
  $("item-new-folder-row").hidden = true;
  $("item-port-row").hidden = item.ports.length === 0;
  $("item-port-label").textContent = `Only on port ${item.ports.join(", ")}`;
  $<HTMLInputElement>("item-port").checked = item.port_scoped;
}
function renderIconPicker(item: ItemSummary) {
  const choice = (value: string | null, label: string, content: string | HTMLElement) => {
    const b = el("button", `icon-choice${(item.icon ?? null) === value ? " active" : ""}`);
    b.type = "button";
    b.title = label;
    b.setAttribute("aria-label", label);
    b.setAttribute("aria-pressed", String((item.icon ?? null) === value));
    if (typeof content === "string") b.innerHTML = content; else b.append(content);
    b.onclick = () => void updateMeta({ icon: value });
    return b;
  };
  const mono = el("span", "mono-text", monogram(item.title));
  $("item-icons").replaceChildren(
    choice(null, "Monogram", mono),
    choice("site", "Site icon", iconSvg("globe")),
    ...ITEM_SYMBOLS.map((s) => choice(s, s, iconSvg(s as IconName))),
  );
}

async function openItem(item: ItemSummary) {
  const r = await sendBg<{ ok: boolean; folders?: string[] }>({ type: "LIST_FOLDERS" });
  knownFolders = r.folders ?? [];
  fillSheet(item);
  showTab("item");
}
$<HTMLInputElement>("item-fav").onchange = (e) => void updateMeta({ favorite: (e.target as HTMLInputElement).checked });
$<HTMLInputElement>("item-port").onchange = (e) => void updateMeta({ portOnly: (e.target as HTMLInputElement).checked });
$<HTMLSelectElement>("item-folder").onchange = (e) => {
  const v = (e.target as HTMLSelectElement).value;
  if (v === "__new") { $("item-new-folder-row").hidden = false; $("item-new-folder").focus(); return; }
  void updateMeta({ folder: v || null });
};
const addFolder = () => {
  const name = $<HTMLInputElement>("item-new-folder").value.trim();
  if (!name) return;
  knownFolders = [...new Set([...knownFolders, name])];
  $<HTMLInputElement>("item-new-folder").value = "";
  void updateMeta({ folder: name });
};
$("btn-item-new-folder").onclick = addFolder;
$("item-new-folder").addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); addFolder(); } });
$("btn-item-back").onclick = () => { showTab("vault"); void refreshItems(); };

let renderGeneration = 0;
interface ItemPage {
  ok: boolean;
  error?: string;
  /** The vault changed since the first page: the list must be drawn again. */
  stale?: boolean;
  version: number;
  matched: ItemSummary[];
  favorites: ItemSummary[];
  results: ItemSummary[];
  total: number;
  groups: Record<string, number>;
  favCount: number;
}
/** About two screens of rows: drawn before anything else so the list is usable at once. */
const FIRST_PAGE = 24;
const NEXT_PAGE = 60;
const queryItems = (offset: number, limit: number, version?: number) =>
  sendBg<ItemPage>({
    type: "QUERY_ITEMS",
    url: currentTabUrl,
    query: $<HTMLInputElement>("input-search").value,
    filter: activeFilter,
    offset,
    limit,
    version,
  });

/** Draws the vault list from the first page; `first` lets init() start the query before STATUS returns. */
async function refreshItems(first?: Promise<ItemPage>) {
  const gen = ++renderGeneration;
  const query = $<HTMLInputElement>("input-search").value;
  let res = await (first ?? queryItems(0, FIRST_PAGE));
  if (!res.ok || gen !== renderGeneration) return; // a newer search is already on its way
  const requested = activeFilter;
  renderFilterRow(res.groups, res.favCount, Object.values(res.groups).reduce((a, b) => a + b, 0));
  if (activeFilter !== requested) {
    res = await queryItems(0, FIRST_PAGE); // the filter's group is gone; renderFilterRow fell back to All
    if (!res.ok || gen !== renderGeneration) return;
  }
  const matchedIds = new Set(res.matched.map((i) => i.id));
  const isAll = activeFilter === "all";
  const showMatched = res.matched.length > 0 && !query && isAll;
  $("section-matched").hidden = !showMatched;
  $("list-matched").replaceChildren(...(showMatched ? res.matched.map((i) => renderItemCard(i, "match")) : []));
  const fillModeFor = (i: ItemSummary): "match" | "force" | "none" =>
    !currentTabUrl ? "none" : matchedIds.has(i.id) || i.type === "card" || i.type === "identity" ? "match" : "force";
  $("section-favorites").hidden = res.favorites.length === 0;
  $("list-favorites").replaceChildren(...res.favorites.map((i) => renderItemCard(i, fillModeFor(i))));
  $("all-label").textContent = isAll ? "All" : activeFilter === "fav" ? "Favorites" : activeFilter;
  const list = $("list-all");
  if (!res.results.length) {
    list.replaceChildren(el("p", "empty-state", query ? "No matches" : "No logins yet"));
    return;
  }
  // Draw the first screens now; fetch more rows only as the user scrolls toward the end.
  list.replaceChildren(...res.results.map((i) => renderItemCard(i, fillModeFor(i))));
  let offset = res.results.length;
  if (offset >= res.total) return;
  const sentinel = el("div", "list-sentinel");
  list.append(sentinel);
  const more = new IntersectionObserver(async (entries) => {
    if (!entries.some((e) => e.isIntersecting)) return;
    more.disconnect();
    if (gen !== renderGeneration) return; // a newer search replaced this list
    const next = await queryItems(offset, NEXT_PAGE, res.version);
    if (next.stale && gen === renderGeneration) return void refreshItems();
    if (!next.ok || gen !== renderGeneration) return;
    sentinel.before(...next.results.map((i) => renderItemCard(i, fillModeFor(i))));
    offset += next.results.length;
    if (offset < res.total && next.results.length) more.observe(sentinel);
    else sentinel.remove();
  }, { rootMargin: "300px" });
  more.observe(sentinel);
}

function renderGenHistory(history: GeneratorHistoryEntry[]) {
  $("gen-history").replaceChildren(
    ...history.slice(0, 10).map((e) => makeCard("", e.value, [iconChip("copy", "Copy", async (b) => { await copyBg(e.value); flashCheck(b, 900); })])),
  );
}

async function runGenerate() {
  const options = genMode === "password"
    ? {
        length: Number($<HTMLInputElement>("gen-len").value),
        uppercase: $<HTMLInputElement>("gen-upper").checked, lowercase: $<HTMLInputElement>("gen-lower").checked,
        digits: $<HTMLInputElement>("gen-digits").checked, symbols: $<HTMLInputElement>("gen-symbols").checked,
        excludeAmbiguous: $<HTMLInputElement>("gen-unambig").checked,
      }
    : {
        wordCount: Number($<HTMLInputElement>("gen-words").value), separator: $<HTMLInputElement>("gen-sep").value,
        capitalize: $<HTMLInputElement>("gen-cap").checked, includeNumber: $<HTMLInputElement>("gen-num").checked,
      };
  const res = await sendBg<{ ok: boolean; value: string; entropyBits: number; history: GeneratorHistoryEntry[]; error?: string }>({ type: "GENERATE_SECRET", mode: genMode, options });
  if (!res.ok) {
    // Don't leave a password on screen that the current settings didn't make.
    lastGenerated = "";
    $("gen-output").textContent = "";
    $("gen-entropy").textContent = res.error || "Couldn't generate";
    return;
  }
  lastGenerated = res.value;
  $("gen-output").textContent = res.value;
  $("gen-entropy").textContent = `${res.entropyBits} bits`;
  renderGenHistory(res.history);
}

/** Zero reads muted; a problem count takes the warn or bad color. */
function setStat(id: string, n: number, tone: "warn" | "bad") {
  const box = $(id).parentElement!;
  $(id).textContent = String(n);
  box.classList.toggle("zero", n === 0);
  box.classList.toggle(tone, n > 0);
}

async function refreshHealth() {
  const r = await sendBg<{ ok: boolean; weakIds: string[]; reusedGroups: string[][]; no2faIds: string[] }>({ type: "GET_HEALTH" });
  if (!r.ok) return;
  setStat("stat-weak", r.weakIds.length, "warn");
  setStat("stat-reused", r.reusedGroups.flat().length, "warn");
  setStat("stat-no2fa", r.no2faIds.length, "warn");
}

async function refreshTrash() {
  const res = await sendBg<{ ok: boolean; results: ItemSummary[] }>({ type: "QUERY_ITEMS", trashed: true });
  const list = $("list-trash");
  const empty = !res.ok || !res.results.length;
  $<HTMLButtonElement>("btn-empty-trash").disabled = empty;
  if (empty) return list.replaceChildren(el("p", "empty-state", "Trash is empty"));
  list.replaceChildren(
    ...res.results.map((i) => makeCard(i.title, i.username || i.domains[0] || "Trashed", [
      iconChip("restore", "Restore", async () => { await sendBg({ type: "RESTORE_ITEM", id: i.id }); await refreshTrash(); }, "icon-chip primary"),
      iconChip("trash", "Delete forever", async () => { await sendBg({ type: "DELETE_ITEM", id: i.id }); await refreshTrash(); }, "icon-chip danger"),
    ])),
  );
}

const SELECT_BINDS: Array<[string, keyof ExtensionSettings]> = [
  ["select-lock-timeout", "auto_lock_minutes"], ["select-clip-clear", "clipboard_clear_seconds"], ["select-totp-rollover", "totp_rollover_seconds"],
];
const CHECK_BINDS: Array<[string, keyof ExtensionSettings]> = [
  ["chk-auto-totp", "auto_copy_totp_on_fill"], ["chk-inline-overlay", "inline_overlay_enabled"],
  ["chk-save-prompt", "save_prompt_enabled"], ["chk-pin-restart", "pin_require_master_on_restart"],
];

function hydrateSettingsForm(s: ExtensionSettings) {
  currentSettings = s;
  for (const [id, k] of SELECT_BINDS) $<HTMLSelectElement>(id).value = String(s[k]);
  for (const [id, k] of CHECK_BINDS) $<HTMLInputElement>(id).checked = Boolean(s[k]);
  $<HTMLInputElement>("chk-bio-unlock").checked = s.biometric_unlock_enabled;
  $("list-never").replaceChildren(
    ...s.never_fill_domains.map((d) =>
      makeCard("", d, [iconChip("x", "Remove", () => void updateSetting({ never_fill_domains: (currentSettings?.never_fill_domains ?? []).filter((x) => x !== d) }))]),
    ),
  );
}

async function updateSetting(patch: Partial<ExtensionSettings>) {
  const r = await sendBg<{ ok: boolean; settings: ExtensionSettings }>({ type: "UPDATE_SETTINGS", patch });
  if (r.ok) hydrateSettingsForm(r.settings);
}

async function refreshSessions() {
  const r = await sendBg<{ ok: boolean; sessions?: Array<{ id: string; device_label: string; created_at: number; is_current: boolean }>; error?: string }>({ type: "LIST_SESSIONS" });
  if (!r.ok || !r.sessions) { $("list-sessions").replaceChildren(); return; }
  r.sessions.sort((a, b) => Number(b.is_current) - Number(a.is_current));
  $("btn-revoke-others").hidden = r.sessions.length <= 1;
  $("list-sessions").replaceChildren(
    ...r.sessions.map((s) =>
      makeCard(
        s.is_current ? `${s.device_label || "This browser"} · this device` : s.device_label || "Unnamed device",
        new Date(s.created_at * 1000).toLocaleDateString(),
        s.is_current ? [] : [chip("Sign out", async () => {
          await sendBg({ type: "REVOKE_SESSION", id: s.id });
          await refreshSessions();
        })],
      ),
    ),
  );
}

async function init() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  currentTabUrl = tab?.url ?? "";
  currentTabId = tab?.id ?? null;
  // Ask for the list together with STATUS: when the vault is unlocked the rows are already on their way.
  const firstPage = queryItems(0, FIRST_PAGE);
  const status = await sendBg<{ ok: boolean; unlocked: boolean; serverUrl: string; hasPin: boolean; pendingCount?: number; settings: ExtensionSettings }>({ type: "STATUS" });
  if (status.serverUrl) {
    $<HTMLInputElement>("input-server").value = status.serverUrl;
    setAuthMode("unlock");
    // Refresh whether this vault needs a 2FA code; stay on unlock if the server is unreachable.
    if (!status.unlocked) void probeServer().catch(() => {});
  }
  if (status.settings) hydrateSettingsForm(status.settings);
  $("btn-sync").dataset.count = status.pendingCount ? String(status.pendingCount) : "";
  if (status.unlocked) { showTab("vault"); await refreshItems(firstPage); $<HTMLInputElement>("input-search").focus(); }
  else {
    showTab("unlock");
    const bio = Boolean(status.settings?.biometric_unlock_enabled), pin = Boolean(status.hasPin);
    $("quick-unlock-box").hidden = !bio && !pin;
    $("btn-bio-unlock").hidden = !bio;
    $("pin-unlock-row").hidden = !pin;
  }
}

// Navigation tabs
tabbar.querySelectorAll<HTMLButtonElement>(".tab-btn").forEach((b) => {
  b.onclick = async () => {
    const tab = b.dataset.tab as keyof typeof views;
    showTab(tab);
    if (tab === "vault") await refreshItems();
    else if (tab === "generate") {
      if (!lastGenerated) await runGenerate();
      else {
        const h = await sendBg<{ ok: boolean; history: GeneratorHistoryEntry[] }>({ type: "GET_GENERATOR_HISTORY" });
        if (h.ok) renderGenHistory(h.history);
      }
    } else if (tab === "health") await refreshHealth();
    else if (tab === "trash") await refreshTrash();
    else if (tab === "settings") await refreshSessions();
  };
});

// Unlock handlers
async function attemptUnlock(msg: Record<string, unknown>, fallbackErr: string, onOk?: () => void) {
  unlockError.hidden = true;
  try {
    const res = await sendBg<{ ok: boolean; error?: string }>(msg);
    if (!res.ok) throw new Error(res.error || fallbackErr);
    onOk?.();
    showTab("vault");
    await refreshItems();
  } catch (err) {
    unlockError.textContent = err instanceof Error ? err.message : String(err);
    unlockError.hidden = false;
  }
}

// Connect flow: enter the server, then Flarepass asks it whether to create or unlock a vault.
type AuthMode = "connect" | "unlock" | "init";
let authMode: AuthMode = "connect";
let totpRequired = false;
const serverInput = $<HTMLInputElement>("input-server");
const pwInput = $<HTMLInputElement>("input-password");
const confirmInput = $<HTMLInputElement>("input-password-confirm");
const tokenInput = $<HTMLInputElement>("input-setup-token");
const totpInput = $<HTMLInputElement>("input-totp");
const authBtn = $<HTMLButtonElement>("btn-unlock");
const AUTH_LABEL: Record<AuthMode, string> = { connect: "Continue", unlock: "Unlock", init: "Create Vault" };

function showAuthError(message: string) {
  unlockError.textContent = message;
  unlockError.hidden = false;
}

function setAuthMode(mode: AuthMode, opts: { setupToken?: boolean } = {}) {
  authMode = mode;
  $("field-password").hidden = mode === "connect";
  pwInput.required = mode !== "connect";
  $("label-password").textContent = mode === "init" ? "New Master Password" : "Master Password";
  pwInput.autocomplete = mode === "init" ? "new-password" : "current-password";
  $("field-confirm-password").hidden = mode !== "init";
  $("field-setup-token").hidden = !(mode === "init" && opts.setupToken);
  $("field-totp").hidden = !(mode === "unlock" && totpRequired);
  authBtn.textContent = AUTH_LABEL[mode];
  unlockError.hidden = true;
  if (mode !== "connect") pwInput.focus();
}

// Editing the server address goes back to the connect step.
serverInput.oninput = () => { if (authMode !== "connect") setAuthMode("connect"); };

async function probeServer(): Promise<void> {
  const res = await sendBg<{ ok: boolean; error?: string; origin?: string; initialized?: boolean; totpRequired?: boolean; setupTokenRequired?: boolean }>({
    type: "PROBE_SERVER", serverUrl: serverInput.value,
  });
  if (!res.ok) throw new Error(res.error || "Couldn't reach that server");
  serverInput.value = res.origin ?? serverInput.value;
  totpRequired = Boolean(res.totpRequired);
  setAuthMode(res.initialized ? "unlock" : "init", { setupToken: res.setupTokenRequired });
}

$<HTMLFormElement>("unlock-form").onsubmit = async (e) => {
  e.preventDefault();
  unlockError.hidden = true;
  authBtn.disabled = true;
  try {
    if (authMode === "connect") {
      authBtn.textContent = "Connecting…";
      await probeServer();
    } else if (authMode === "init") {
      if (pwInput.value.length < 12) return showAuthError("Use at least 12 characters.");
      if (pwInput.value !== confirmInput.value) return showAuthError("Passwords don't match.");
      authBtn.textContent = "Creating…";
      await attemptUnlock({
        type: "INIT_VAULT", serverUrl: serverInput.value,
        setupToken: tokenInput.value.trim(), masterPassword: pwInput.value,
      }, "Couldn't create the vault", () => { pwInput.value = ""; confirmInput.value = ""; tokenInput.value = ""; });
    } else {
      authBtn.textContent = "Unlocking…";
      await attemptUnlock({
        type: "UNLOCK", serverUrl: serverInput.value,
        masterPassword: pwInput.value, totpCode: totpInput.value.trim() || undefined,
      }, "Unlock failed", () => { pwInput.value = ""; totpInput.value = ""; });
    }
  } catch (err) {
    showAuthError(err instanceof Error ? err.message : String(err));
  } finally {
    authBtn.disabled = false;
    if (authBtn.textContent?.endsWith("…")) authBtn.textContent = AUTH_LABEL[authMode];
  }
};
$("btn-bio-unlock").onclick = () => void attemptUnlock({ type: "UNLOCK_WITH_BIOMETRICS" }, "Biometric unlock failed");
$("btn-pin-unlock").onclick = () => {
  const inp = $<HTMLInputElement>("input-pin-unlock"), pin = inp.value;
  inp.value = "";
  void attemptUnlock({ type: "UNLOCK_WITH_PIN", pin }, "PIN unlock failed");
};

// Topbar, Vault & Lazy QR scan
$<HTMLInputElement>("input-search").oninput = () => void refreshItems();
$("btn-sync").onclick = async () => {
  const b = $("btn-sync"); b.classList.add("spinning");
  let r: { ok: boolean; error?: string };
  try { r = await sendBg({ type: "SYNC" }); } catch (err) { r = { ok: false, error: String(err) }; } finally { b.classList.remove("spinning"); }
  if (!r.ok) return showVaultToast(r.error?.startsWith("Can't reach") ? r.error : `Couldn't sync: ${r.error || "server unreachable"}`);
  const status = await sendBg<{ pendingCount?: number }>({ type: "STATUS" });
  b.dataset.count = status.pendingCount ? String(status.pendingCount) : "";
  showVaultToast("Synced");
  await refreshItems();
};
$("btn-lock").onclick = async () => { await sendBg({ type: "LOCK" }); await init(); };

$("btn-scan-qr").onclick = async () => {
  try {
    const cap = await sendBg<{ ok: boolean; dataUrl?: string; error?: string }>({ type: "CAPTURE_TAB_QR" });
    if (!cap.ok || !cap.dataUrl) throw new Error(cap.error || "Tab capture failed");
    const { decodeQrTextFromDataUrl } = await import("../lib/qr.js");
    const uri = await decodeQrTextFromDataUrl(cap.dataUrl);
    const saved = await sendBg<{ ok: boolean; label?: string; error?: string }>({ type: "SAVE_SCANNED_TOTP", uri, url: currentTabUrl });
    if (!saved.ok) throw new Error(saved.error || "Couldn't save the 2FA code");
    showVaultToast(`Saved 2FA for ${saved.label}`);
    await refreshItems();
  } catch (err) { showVaultToast(err instanceof Error ? err.message : String(err)); }
};

// Generator handlers
const setGenMode = (m: "password" | "passphrase") => {
  genMode = m;
  $("gen-mode-pw").classList.toggle("active", m === "password");
  $("gen-mode-phrase").classList.toggle("active", m === "passphrase");
  $("gen-pw-opts").hidden = m !== "password";
  $("gen-phrase-opts").hidden = m !== "passphrase";
  void runGenerate();
};
$("gen-mode-pw").onclick = () => setGenMode("password");
$("gen-mode-phrase").onclick = () => setGenMode("passphrase");
for (const [id, outId] of [["gen-len", "gen-len-val"], ["gen-words", "gen-words-val"]] as const) {
  $<HTMLInputElement>(id).oninput = () => { $(outId).textContent = $<HTMLInputElement>(id).value; void runGenerate(); };
}
for (const id of ["gen-upper", "gen-lower", "gen-digits", "gen-symbols", "gen-unambig", "gen-sep", "gen-cap", "gen-num"]) {
  $(id).onchange = () => void runGenerate();
}
$("btn-gen-refresh").onclick = () => void runGenerate();
$("btn-gen-copy").onclick = async () => { if (lastGenerated) { await copyBg(lastGenerated); flash($<HTMLButtonElement>("btn-gen-copy"), "Copied"); } };
$("btn-gen-clear-hist").onclick = async () => { await sendBg({ type: "CLEAR_GENERATOR_HISTORY" }); renderGenHistory([]); };

// Health & Trash
$("btn-hibp").onclick = async () => {
  healthStatus.textContent = "Checking SHA-1 prefixes (k-anonymity)…"; healthStatus.hidden = false;
  const r = await sendBg<{ ok: boolean; breached?: Record<string, number>; error?: string }>({ type: "RUN_HIBP_CHECK" });
  if (!r.ok) { healthStatus.textContent = r.error || "HIBP check failed"; return; }
  const n = Object.keys(r.breached ?? {}).length;
  setStat("stat-breached", n, "bad");
  healthStatus.textContent = n === 0 ? "0 breached passwords found." : `${n} password(s) appeared in known breaches.`;
};
$("btn-empty-trash").onclick = async () => { await sendBg({ type: "EMPTY_TRASH" }); await refreshTrash(); };

// Settings bindings
for (const [id, k] of SELECT_BINDS) $<HTMLSelectElement>(id).onchange = () => void updateSetting({ [k]: Number($<HTMLSelectElement>(id).value) });
for (const [id, k] of CHECK_BINDS) $<HTMLInputElement>(id).onchange = () => void updateSetting({ [k]: $<HTMLInputElement>(id).checked });

const setStatus = (msg: string) => { settingsStatus.textContent = msg; settingsStatus.hidden = false; };
$<HTMLInputElement>("chk-bio-unlock").onchange = async () => {
  const checked = $<HTMLInputElement>("chk-bio-unlock").checked;
  if (checked && chrome.permissions?.request && !(await chrome.permissions.request({ permissions: ["nativeMessaging"] }).catch(() => false))) {
    $<HTMLInputElement>("chk-bio-unlock").checked = false;
    return;
  }
  if (checked && !(await sendBg<{ ok: boolean }>({ type: "NATIVE_PING" })).ok) {
    $<HTMLInputElement>("chk-bio-unlock").checked = false;
    return setStatus("Couldn't reach the Flarepass app on this computer. Run `flarepass install-native-host` once, then try again.");
  }
  await updateSetting({ biometric_unlock_enabled: checked });
};
$("btn-save-pin").onclick = async () => {
  const inp = $<HTMLInputElement>("input-new-pin"), res = await sendBg<{ ok: boolean; error?: string }>({ type: "SETUP_PIN", pin: inp.value });
  inp.value = "";
  setStatus(res.ok ? "Quick-Unlock PIN enabled." : res.error || "Failed");
};
$("btn-clear-pin").onclick = async () => { await sendBg({ type: "CLEAR_PIN" }); setStatus("Quick-Unlock PIN disabled."); };
$("btn-add-never").onclick = async () => {
  const inp = $<HTMLInputElement>("input-never-domain"), val = inp.value.trim();
  if (!val) return;
  inp.value = "";
  const cur = currentSettings?.never_fill_domains ?? [];
  if (!cur.includes(val)) await updateSetting({ never_fill_domains: [...cur, val] });
};

function bindImport(id: string, type: string, field: string, label: string, fmt: (r: Record<string, unknown>) => string) {
  $<HTMLInputElement>(id).onchange = async (e) => {
    const file = (e.target as HTMLInputElement).files?.[0];
    if (!file) return;
    setStatus(`Importing ${label}…`);
    const r = await sendBg<Record<string, unknown>>({ type, [field]: await file.text() });
    setStatus(r.ok ? fmt(r) : String(r.error || "Failed"));
  };
}
const importedText = (r: Record<string, unknown>) =>
  Number(r.skipped) > 0 ? `Imported ${r.imported} items; ${r.skipped} were already in the vault.` : `Imported ${r.imported} items.`;
bindImport("file-bitwarden", "IMPORT_BITWARDEN", "json", "Bitwarden", importedText);
bindImport("file-1pux", "IMPORT_ONEPASSWORD", "json", "1Password", importedText);
bindImport("file-csv", "IMPORT_CSV", "text", "CSV", importedText);
bindImport("file-ente", "IMPORT_ENTE", "text", "Ente Auth", (r) => `Merged ${r.merged}, created ${r.created}.`);

$("btn-refresh-sessions").onclick = () => void refreshSessions();
$("btn-revoke-others").onclick = async () => {
  const r = await sendBg<{ ok: boolean; revoked?: number; error?: string }>({ type: "REVOKE_OTHER_SESSIONS" });
  setStatus(r.ok ? `Revoked ${r.revoked ?? 0} other session(s).` : r.error || "Failed");
  await refreshSessions();
};
$("btn-export-backup").onclick = async () => {
  const r = await sendBg<{ ok: boolean; backup?: Record<string, unknown>; error?: string }>({ type: "EXPORT_BACKUP" });
  if (!r.ok || !r.backup) return setStatus(r.error || "Backup export failed");
  const blob = new Blob([JSON.stringify(r.backup, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url; a.download = `flarepass-backup-${new Date().toISOString().slice(0, 10)}.json`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  setStatus("Encrypted backup downloaded.");
};
$("btn-rotate-master").onclick = async () => {
  const cur = $<HTMLInputElement>("input-cur-master"), nw = $<HTMLInputElement>("input-new-master"), totp = $<HTMLInputElement>("input-acct-totp");
  const r = await sendBg<{ ok: boolean; error?: string }>({
    type: "ROTATE_MASTER", currentPassword: cur.value, newPassword: nw.value, totpCode: totp.value.trim() || undefined,
  });
  cur.value = ""; nw.value = "";
  setStatus(r.ok ? "Master password rotated (other sessions revoked)." : r.error || "Rotation failed");
};
$("btn-gen-2fa").onclick = () => {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bytes = crypto.getRandomValues(new Uint8Array(20));
  let b32 = "", bits = 0, val = 0;
  for (const b of bytes) { val = (val << 8) | b; bits += 8; while (bits >= 5) { b32 += alphabet[(val >>> (bits - 5)) & 31]; bits -= 5; } }
  if (bits > 0) b32 += alphabet[(val << (5 - bits)) & 31];
  $<HTMLInputElement>("input-2fa-secret").value = b32;
  setStatus(`Add secret to authenticator, enter 6-digit code above, then click Enable.`);
};
$("btn-enable-2fa").onclick = async () => {
  const cur = $<HTMLInputElement>("input-cur-master"), sec = $<HTMLInputElement>("input-2fa-secret"), totp = $<HTMLInputElement>("input-acct-totp");
  const r = await sendBg<{ ok: boolean; error?: string }>({
    type: "UPDATE_VAULT_TOTP", currentPassword: cur.value, totpSecretB32: sec.value.trim(), totpCode: totp.value.trim(),
  });
  cur.value = "";
  setStatus(r.ok ? "Vault login 2FA enabled." : r.error || "Failed");
};
$("btn-disable-2fa").onclick = async () => {
  const cur = $<HTMLInputElement>("input-cur-master"), totp = $<HTMLInputElement>("input-acct-totp");
  const r = await sendBg<{ ok: boolean; error?: string }>({
    type: "UPDATE_VAULT_TOTP", currentPassword: cur.value, totpSecretB32: null, totpCode: totp.value.trim() || undefined,
  });
  cur.value = "";
  setStatus(r.ok ? "Vault login 2FA disabled." : r.error || "Failed");
};

// Keyboard: arrows move between vault rows, Enter fills (or copies the password).
function vaultRows(): HTMLElement[] {
  return Array.from(document.querySelectorAll<HTMLElement>("#view-vault .vault-row")).filter((r) => r.offsetParent !== null);
}
function activateRow(row: HTMLElement) {
  const primary = row.querySelector<HTMLButtonElement>(".icon-chip.primary") ?? row.querySelector<HTMLButtonElement>('.icon-chip[aria-label="Copy password"]');
  primary?.click();
}
$("view-vault").addEventListener("keydown", (e) => {
  const rows = vaultRows();
  if (!rows.length) return;
  const target = e.target as HTMLElement;
  const idx = rows.indexOf(target);
  if (e.key === "ArrowDown" || e.key === "ArrowUp") {
    e.preventDefault();
    if (idx === -1) { if (e.key === "ArrowDown") rows[0]?.focus(); return; }
    const next = idx + (e.key === "ArrowDown" ? 1 : -1);
    if (next < 0) $("input-search").focus();
    else rows[Math.min(next, rows.length - 1)]?.focus();
  } else if (e.key === "Enter" && (idx !== -1 || target.id === "input-search")) {
    e.preventDefault();
    activateRow(idx !== -1 ? rows[idx]! : rows[0]!);
  }
});

setIcon($("btn-sync"), "sync", "Sync");
setIcon($("btn-item-back"), "back", "Back");
setIcon($("btn-lock"), "lock", "Lock");
setIcon($("btn-scan-qr"), "qr", "Scan a 2FA QR code on this page");
setIcon($("btn-gen-refresh"), "sync", "New password");
void init();
