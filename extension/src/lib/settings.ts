import type { ExtensionSettings, GeneratorHistoryEntry } from "./types.js";

const SETTINGS_KEY = "vw_settings_v1";

export const DEFAULT_SETTINGS: ExtensionSettings = {
  auto_lock_minutes: 30,
  lock_on_browser_restart: true,
  biometric_unlock_enabled: false,
  pin_unlock_enabled: false,
  pin_require_master_on_restart: true,
  clipboard_clear_seconds: 30,
  auto_copy_totp_on_fill: true,
  totp_rollover_seconds: 5,
  inline_overlay_enabled: true,
  save_prompt_enabled: true,
  never_fill_domains: [],
  trash_retention_days: 30,
};

const clamp = (v: unknown, max: number) => Math.max(0, Math.min(max, Number(v) || 0));

let cached: Promise<ExtensionSettings> | null = null;
// Settings are read on nearly every message; keep them in memory and drop the copy when the stored
// value changes (from this context or any other).
globalThis.chrome?.storage?.onChanged?.addListener((changes, area) => {
  if (area === "local" && SETTINGS_KEY in changes) cached = null;
});

export function loadSettings(): Promise<ExtensionSettings> {
  cached ??= readSettings().catch((err) => {
    cached = null;
    throw err;
  });
  return cached.then((s) => ({ ...s, never_fill_domains: [...s.never_fill_domains] }));
}

async function readSettings(): Promise<ExtensionSettings> {
  const raw = (await chrome.storage.local.get(SETTINGS_KEY))[SETTINGS_KEY] as Partial<ExtensionSettings> | undefined;
  return {
    ...DEFAULT_SETTINGS,
    ...raw,
    never_fill_domains: Array.isArray(raw?.never_fill_domains)
      ? raw.never_fill_domains.filter((d): d is string => typeof d === "string" && d.trim().length > 0)
      : [],
  };
}

export async function saveSettings(patch: Partial<ExtensionSettings>): Promise<ExtensionSettings> {
  const cur = await loadSettings();
  const next: ExtensionSettings = {
    ...cur,
    ...patch,
    // -1 = never lock (kept across browser restarts), 0 = when the browser closes.
    auto_lock_minutes:
      (patch.auto_lock_minutes ?? cur.auto_lock_minutes) === -1 ? -1 : clamp(patch.auto_lock_minutes ?? cur.auto_lock_minutes, 1440),
    clipboard_clear_seconds: clamp(patch.clipboard_clear_seconds ?? cur.clipboard_clear_seconds, 300),
    totp_rollover_seconds: clamp(patch.totp_rollover_seconds ?? cur.totp_rollover_seconds, 15),
    trash_retention_days: clamp(patch.trash_retention_days ?? cur.trash_retention_days, 365),
  };
  await chrome.storage.local.set({ [SETTINGS_KEY]: next });
  cached = Promise.resolve(next);
  return next;
}

const HISTORY_KEY = "vw_gen_history_v1";

/** Recently generated secrets, kept in session storage only (gone when the browser closes). */
export async function loadGeneratorHistory(): Promise<GeneratorHistoryEntry[]> {
  const list = (await chrome.storage.session.get(HISTORY_KEY))[HISTORY_KEY];
  return Array.isArray(list) ? (list as GeneratorHistoryEntry[]) : [];
}

export async function recordGeneratorHistory(value: string, mode: "password" | "passphrase"): Promise<GeneratorHistoryEntry[]> {
  const next: GeneratorHistoryEntry[] = [
    { value, mode, created_at: new Date().toISOString() },
    ...(await loadGeneratorHistory()).filter((e) => e.value !== value),
  ].slice(0, 25);
  await chrome.storage.session.set({ [HISTORY_KEY]: next });
  return next;
}

export const clearGeneratorHistory = () => chrome.storage.session.remove(HISTORY_KEY);
