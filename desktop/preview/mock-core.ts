// Browser-only stand-in for the Tauri backend, used by `npm run preview` and the UI screenshot tool.
// It never ships in the app: the real build imports @tauri-apps/api.
type Item = Record<string, any>;
const now = new Date().toISOString();
const mk = (title: string, domain: string, username: string, extra: Item = {}): Item => ({
  id: crypto.randomUUID(), type: "login", title, domains: [domain], uris: [], username, password: `pw-${title}`,
  favorite: false, preferred_for_domain: false, agent_policy: "prompt", tags: [], created_at: now, updated_at: now, ...extra,
});
const items: Item[] = [
  mk("Cloudflare", "dash.cloudflare.com", "nick@example.com", { totp: { secret: "JBSWY3DPEHPK3PXP", digits: 6, period: 30, algorithm: "SHA1" } }),
  mk("Fidelity", "fidelity.com", "nickg", { favorite: true }),
  mk("GitHub", "github.com", "hyprspacecoyote", { totp: { secret: "JBSWY3DPEHPK3PXP", digits: 6, period: 30, algorithm: "SHA1" }, passkeys: [{}] }),
  mk("Jellyfin", "192.168.8.10", "nick", { uris: [{ uri: "http://192.168.8.10:8096/web", match_mode: "host" }] }),
  mk("Kagi", "kagi.com", "nick@example.com", { favorite: true }),
  mk("Amazon", "amazon.com", "nick@example.com"),
  mk("Electric Co", "austinenergy.com", "nickg", { tags: ["Bills"] }),
  mk("X", "x.com", "@coyote"),
];
const summary = (i: Item) => ({ id: i.id, type: i.type, title: i.title, domains: i.domains, uris: (i.uris ?? []).map((u: Item) => u.uri), icon: i.icon ?? null, username: i.username, favorite: i.favorite, preferred_for_domain: i.preferred_for_domain, tags: i.tags, has_totp: Boolean(i.totp), passkey_count: i.passkeys?.length ?? 0, trashed_at: null });
const settings = { auto_lock_minutes: 30, biometric_unlock_enabled: true, pin_unlock_enabled: false, pin_require_master_on_restart: true, lock_on_sleep: true, lock_on_screen_lock: true, clipboard_clear_seconds: 30, concealed_clipboard_enabled: true, totp_rollover_seconds: 5, quick_access_enabled: true, trash_retention_days: 30 };
const state = { unlocked: new URLSearchParams(location.search).get("locked") === null };

export async function invoke<T>(cmd: string, args: Record<string, any> = {}): Promise<T> {
  const r = ((): unknown => {
    switch (cmd) {
      case "vault_status": return { unlocked: state.unlocked, server_url: "https://flarepass.example.workers.dev", has_pin: false, settings };
      case "probe_server": return { origin: "https://flarepass.example.workers.dev", initialized: true, totp_required: false, setup_token_required: false };
      case "unlock": case "init_vault": state.unlocked = true; return items.length;
      case "lock_vault": state.unlocked = false; return null;
      case "list_items": {
        const q = String(args.query ?? "").toLowerCase();
        let out = items.filter((i) => !q || `${i.title} ${i.username} ${i.domains.join(" ")}`.toLowerCase().includes(q));
        if (args.view === "favorites") out = out.filter((i) => i.favorite);
        if (args.tag) out = out.filter((i) => i.tags?.[0] === args.tag);
        return out.map(summary);
      }
      case "list_tags": {
        const m = new Map<string, number>();
        for (const i of items) for (const t of i.tags ?? []) m.set(t, (m.get(t) ?? 0) + 1);
        return [...m].map(([tag, count]) => ({ tag, count }));
      }
      case "get_item": return structuredClone(items.find((i) => i.id === args.id));
      case "save_item": { const i = items.findIndex((x) => x.id === args.item.id); if (i >= 0) items[i] = args.item; else items.push(args.item); return null; }
      case "get_totp": return { code: "492 039", next_code: "118 274", effective_code: "492039", rolled_over: false, remaining_seconds: 17, period: 30 };
      case "get_settings": case "update_settings": return settings;
      case "get_health": return { weak_password_ids: [items[7]!.id], reused_password_groups: [], no_2fa_ids: items.slice(1, 5).map((i) => i.id) };
      case "generate_secret": return { value: "K00y,^4:Qv#{-U5CdnG<", entropy_bits: 129.2, score: 4 };
      case "get_generator_history": return [{ value: "K00y,^4:Qv#{-U5CdnG<" }];
      case "list_sessions": return [{ id: "1", device_label: "MacBook Air", created_at: Date.now() / 1000, is_current: true }];
      case "sync_vault": return 0;
      case "copy_secret": return null;
      case "empty_trash": return 0;
      default: return null;
    }
  })();
  return r as T;
}
