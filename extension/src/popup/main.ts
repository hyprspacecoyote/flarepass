import { flashCheck, setIcon, type IconName } from "./icons.js";
import type { ExtensionSettings, GeneratorHistoryEntry } from "../lib/types.js";

interface ItemSummary {
  id: string; type: string; title: string; domains: string[]; username?: string;
  has_password: boolean; has_totp: boolean; passkey_count: number;
  favorite: boolean; preferred_for_domain: boolean; trashed_at?: string | null;
}

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const el = <K extends keyof HTMLElementTagNameMap>(tag: K, cls?: string, text?: string) => {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined) n.textContent = text;
  return n;
};
const chip = (text: string, onclick: (b: HTMLButtonElement) => void, cls = "chip-btn", title = "") => {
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
  tabbar.querySelectorAll<HTMLButtonElement>(".tab-btn").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
}

function showVaultToast(msg: string) {
  vaultStatus.textContent = msg;
  vaultStatus.hidden = false;
  setTimeout(() => { vaultStatus.hidden = true; }, 2600);
}

function makeCard(titleText: string, subText: string, actions: Node[], preferred = false) {
  const card = el("div", `item-card${preferred ? " preferred" : ""}`);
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
      if (r.ok && r.effective_code) { await copyBg(r.effective_code); flashCheck(b, 1200); }
    }));
  }
  if (item.has_password) {
    actions.push(iconChip("key", "Copy password", async (b) => {
      const r = await sendBg<{ ok: boolean; password?: string }>({ type: "GET_ITEM_SECRET", id: item.id });
      if (r.ok && r.password) { await copyBg(r.password); flashCheck(b); }
    }));
  }
  actions.push(iconChip("trash", "Move to trash", async () => { await sendBg({ type: "TRASH_ITEM", id: item.id }); await refreshItems(); }, "icon-chip quiet danger"));
  return makeCard(item.title + (item.passkey_count > 0 ? " · PK" : ""), item.username || item.domains[0] || item.type, actions, item.preferred_for_domain);
}

async function refreshItems() {
  const query = $<HTMLInputElement>("input-search").value;
  const res = await sendBg<{ ok: boolean; matched: ItemSummary[]; results: ItemSummary[] }>({ type: "QUERY_ITEMS", url: currentTabUrl, query });
  if (!res.ok) return;
  const matchedIds = new Set(res.matched.map((i) => i.id));
  const showMatched = res.matched.length > 0 && !query;
  $("section-matched").hidden = !showMatched;
  $("list-matched").replaceChildren(...(showMatched ? res.matched.map((i) => renderItemCard(i, "match")) : []));
  const shown = res.results.slice(0, 40);
  $("list-all").replaceChildren(
    ...(shown.length
      ? shown.map((i) =>
          renderItemCard(
            i,
            !currentTabUrl
              ? "none"
              : matchedIds.has(i.id) || i.type === "card" || i.type === "identity"
                ? "match"
                : "force",
          ),
        )
      : [el("p", "item-sub", "No matching items.")]),
  );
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
  const res = await sendBg<{ ok: boolean; value: string; entropyBits: number; history: GeneratorHistoryEntry[] }>({ type: "GENERATE_SECRET", mode: genMode, options });
  if (!res.ok) return;
  lastGenerated = res.value;
  $("gen-output").textContent = res.value;
  $("gen-entropy").textContent = `${res.entropyBits} bits`;
  renderGenHistory(res.history);
}

async function refreshHealth() {
  const r = await sendBg<{ ok: boolean; weakIds: string[]; reusedGroups: string[][]; no2faIds: string[] }>({ type: "GET_HEALTH" });
  if (!r.ok) return;
  $("stat-weak").textContent = String(r.weakIds.length);
  $("stat-reused").textContent = String(r.reusedGroups.flat().length);
  $("stat-no2fa").textContent = String(r.no2faIds.length);
}

async function refreshTrash() {
  const res = await sendBg<{ ok: boolean; results: ItemSummary[] }>({ type: "QUERY_ITEMS", trashed: true });
  const list = $("list-trash");
  if (!res.ok || !res.results.length) return list.replaceChildren(el("p", "item-sub", "Trash is empty."));
  list.replaceChildren(
    ...res.results.map((i) => makeCard(i.title, i.username || i.domains[0] || "Trashed", [
      iconChip("restore", "Restore", async () => { await sendBg({ type: "RESTORE_ITEM", id: i.id }); await refreshTrash(); }, "icon-chip primary"),
      iconChip("trash", "Delete forever", async () => { await sendBg({ type: "DELETE_ITEM", id: i.id }); await refreshTrash(); }, "icon-chip quiet danger"),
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
  $("list-sessions").replaceChildren(
    ...r.sessions.map((s) =>
      makeCard(
        s.is_current ? `${s.device_label} (This device)` : s.device_label,
        new Date(s.created_at * 1000).toLocaleDateString(),
        s.is_current ? [] : [chip("Revoke", async () => {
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
  const status = await sendBg<{ ok: boolean; unlocked: boolean; serverUrl: string; hasPin: boolean; pendingCount?: number; settings: ExtensionSettings }>({ type: "STATUS" });
  if (status.serverUrl) {
    $<HTMLInputElement>("input-server").value = status.serverUrl;
    setAuthMode("unlock");
    // Refresh whether this vault needs a 2FA code; stay on unlock if the server is unreachable.
    if (!status.unlocked) void probeServer().catch(() => {});
  }
  if (status.settings) hydrateSettingsForm(status.settings);
  $("btn-sync").dataset.count = status.pendingCount ? String(status.pendingCount) : "";
  if (status.unlocked) { showTab("vault"); await refreshItems(); }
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
  try { await sendBg({ type: "SYNC" }); } finally { b.classList.remove("spinning"); }
  b.dataset.count = ""; await refreshItems();
};
$("btn-lock").onclick = async () => { await sendBg({ type: "LOCK" }); await init(); };

$("btn-scan-qr").onclick = async () => {
  try {
    const cap = await sendBg<{ ok: boolean; dataUrl?: string; error?: string }>({ type: "CAPTURE_TAB_QR" });
    if (!cap.ok || !cap.dataUrl) throw new Error(cap.error || "Tab capture failed");
    const { decodeOtpauthQrFromDataUrl } = await import("../lib/qr.js");
    const totpCfg = await decodeOtpauthQrFromDataUrl(cap.dataUrl);
    const now = new Date().toISOString();
    const host = currentTabUrl ? new URL(currentTabUrl).hostname.replace(/^www\./, "") : "";
    await sendBg({
      type: "SAVE_ITEM",
      item: {
        id: crypto.randomUUID(), type: "login", title: totpCfg.issuer || host || "Scanned 2FA",
        domains: host ? [host] : [], username: totpCfg.account, totp: totpCfg,
        favorite: false, preferred_for_domain: false, agent_policy: "prompt", created_at: now, updated_at: now,
      },
    });
    showVaultToast(`Saved 2FA for ${totpCfg.issuer || totpCfg.account || host}`);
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
  $("stat-breached").textContent = String(n);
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
    return setStatus("Native Messaging permission denied.");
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
bindImport("file-bitwarden", "IMPORT_BITWARDEN", "json", "Bitwarden", (r) => `Imported ${r.imported} items.`);
bindImport("file-1pux", "IMPORT_ONEPASSWORD", "json", "1Password", (r) => `Imported ${r.imported} items.`);
bindImport("file-csv", "IMPORT_CSV", "text", "CSV", (r) => `Imported ${r.imported} items.`);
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

setIcon($("btn-sync"), "sync", "Sync");
setIcon($("btn-lock"), "lock", "Lock");
setIcon($("btn-scan-qr"), "qr", "Scan a 2FA QR code on this page");
setIcon($("btn-gen-refresh"), "sync", "New password");
void init();
