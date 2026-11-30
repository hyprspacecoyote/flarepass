import { normalizeHost, siteGroupKey } from "./domain.js";
import { decodeBase32Lenient, parseOtpauthUri } from "./totp.js";
import type { ItemType, TotpConfig, VaultItem } from "./types.js";
import { bytesToBase64Url } from "./webauthn.js";

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const BW_TYPES: Record<number, ItemType> = { 1: "login", 2: "note", 3: "card", 4: "identity", 5: "ssh_key" };

function normalizeBwCredId(raw: string): string {
  const s = (raw ?? "").trim();
  if (s.startsWith("b64.")) return s.slice(4);
  if (!UUID_RE.test(s)) return s;
  const hex = s.replace(/-/g, "");
  return bytesToBase64Url(Uint8Array.from({ length: 16 }, (_, i) => Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16)));
}

export function importBitwardenJson(jsonStr: string, nowIso = new Date().toISOString()): { items: VaultItem[]; warnings: string[] } {
  const data = JSON.parse(jsonStr);
  if (data.encrypted) throw new Error("Encrypted Bitwarden exports are not supported; export unencrypted JSON locally.");
  const folders = new Map<string, string>();
  for (const f of data.folders ?? []) if (f?.id && f?.name) folders.set(f.id, f.name);

  const items: VaultItem[] = [];
  const warnings: string[] = [];
  for (const raw of data.items ?? []) {
    const domains: string[] = [];
    const appIds: string[] = [];
    let totp: TotpConfig | undefined;

    if (raw.login) {
      for (const u of raw.login.uris ?? []) {
        const uri = typeof u?.uri === "string" ? u.uri.trim() : "";
        if (!uri) continue;
        if (uri.startsWith("androidapp://") || uri.startsWith("iosapp://")) {
          if (!appIds.includes(uri)) appIds.push(uri);
        } else {
          const host = normalizeHost(uri);
          if (host && !domains.includes(host)) domains.push(host);
        }
      }
      const rawTotp = typeof raw.login.totp === "string" ? raw.login.totp.trim() : "";
      if (rawTotp) {
        try {
          if (rawTotp.startsWith("otpauth://")) totp = parseOtpauthUri(rawTotp);
          else {
            decodeBase32Lenient(rawTotp);
            totp = { secret: rawTotp.replace(/[\s=-]/g, "").toUpperCase(), digits: 6, period: 30, algorithm: "SHA1" };
          }
        } catch (err) { warnings.push(`Item '${raw.name}': skipped TOTP (${String(err)})`); }
      }
    }

    const folderTag = raw.folderId ? folders.get(raw.folderId) : undefined;
    items.push({
      id: crypto.randomUUID(),
      type: BW_TYPES[raw.type] ?? "note",
      title: raw.name ?? "Untitled",
      domains,
      app_ids: appIds.length ? appIds : undefined,
      username: raw.login?.username || undefined,
      password: raw.login?.password || undefined,
      totp,
      passkeys: (raw.login?.fido2Credentials ?? []).map((pk: Record<string, string>) => ({
        credential_id: normalizeBwCredId(pk.credentialId ?? ""),
        rp_id: pk.rpId, rp_name: pk.rpName, user_handle: pk.userHandle ?? "",
        user_name: pk.userName ?? "", user_display_name: pk.userDisplayName,
        private_key: { format: "pkcs8_b64" as const, value: pk.keyValue ?? "" },
        sign_count: Number.parseInt(pk.counter ?? "0", 10) || 0,
        created_at: pk.creationDate ?? nowIso,
      })),
      favorite: Boolean(raw.favorite),
      preferred_for_domain: false,
      tags: folderTag ? [folderTag] : undefined,
      agent_policy: "prompt",
      notes: raw.notes || undefined,
      created_at: raw.creationDate ?? nowIso,
      updated_at: raw.revisionDate ?? nowIso,
    });
  }
  return { items, warnings };
}

export function mergeEnteExport(items: VaultItem[], enteText: string, nowIso = new Date().toISOString()) {
  let merged = 0, created = 0;
  const warnings: string[] = [];
  for (const rawLine of enteText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#") || !line.startsWith("otpauth://")) continue;
    let cfg: TotpConfig;
    try { cfg = parseOtpauthUri(line); } catch (err) { warnings.push(`Skipped line: ${String(err)}`); continue; }

    const issuerLc = cfg.issuer?.trim().toLowerCase();
    const accountLc = cfg.account?.trim().toLowerCase();
    const candidates = issuerLc ? items.filter((it) => {
      if (it.totp) return false;
      const siteOk = it.title.trim().toLowerCase() === issuerLc ||
        it.domains.some((d) => { const g = siteGroupKey(d); return g === issuerLc || g?.split(".")[0] === issuerLc; });
      return siteOk && (accountLc ? it.username?.trim().toLowerCase() === accountLc : !it.username);
    }) : [];

    if (candidates.length === 1) {
      candidates[0]!.totp = cfg;
      candidates[0]!.updated_at = nowIso;
      merged++;
    } else {
      if (candidates.length > 1) warnings.push(`Ambiguous match for '${cfg.issuer}'; created standalone 2FA item.`);
      items.push({
        id: crypto.randomUUID(), type: "login", title: cfg.issuer ?? cfg.account ?? "Imported 2FA",
        domains: [], username: cfg.account, totp: cfg, favorite: false, preferred_for_domain: false,
        tags: ["ente-import"], agent_policy: "prompt", created_at: nowIso, updated_at: nowIso,
      });
      created++;
    }
  }
  return { merged, created, warnings };
}

/** Parses RFC 4180 CSV (handles quoted fields, escaped quotes, embedded newlines). */
function parseCsvRows(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let inQuotes = false;
  const src = text.replace(/^\uFEFF/, "");
  for (let i = 0; i < src.length; i++) {
    const ch = src[i]!;
    if (inQuotes) {
      if (ch === '"') {
        if (src[i + 1] === '"') { field += '"'; i++; }
        else inQuotes = false;
      } else field += ch;
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ",") {
      row.push(field); field = "";
    } else if (ch === "\r" || ch === "\n") {
      if (ch === "\r" && src[i + 1] === "\n") i++;
      row.push(field); field = "";
      if (row.some((c) => c.trim().length > 0)) rows.push(row);
      row = [];
    } else {
      field += ch;
    }
  }
  if (field.length > 0 || row.length > 0) {
    row.push(field);
    if (row.some((c) => c.trim().length > 0)) rows.push(row);
  }
  return rows;
}

/** Imports generic password CSV exports (Chrome, 1Password, LastPass, Bitwarden CSV). */
export function importGenericCsv(csvText: string, nowIso = new Date().toISOString()): { items: VaultItem[]; warnings: string[] } {
  const rows = parseCsvRows(csvText);
  if (rows.length < 2) throw new Error("CSV must contain a header row and at least one entry.");
  const header = rows[0]!.map((h) => h.trim().toLowerCase().replace(/[^a-z0-9_]/g, ""));
  const col = (...names: string[]) => header.findIndex((h) => names.includes(h));
  const iTitle = col("name", "title", "login_name");
  const iUrl = col("url", "website", "login_uri", "origin", "hostname");
  const iUser = col("username", "login_username", "email", "user");
  const iPass = col("password", "login_password", "pass");
  const iNotes = col("note", "notes", "extra", "comment");
  const iTotp = col("totp", "login_totp", "otp", "otpauth");
  const iFolder = col("grouping", "folder", "vault", "tags");

  const items: VaultItem[] = [];
  const warnings: string[] = [];
  for (let r = 1; r < rows.length; r++) {
    const cells = rows[r]!;
    const get = (idx: number) => (idx >= 0 ? (cells[idx] ?? "").trim() : "");
    const rawUrl = get(iUrl);
    const username = get(iUser) || undefined;
    const password = get(iPass) || undefined;
    const notes = get(iNotes) || undefined;
    const host = rawUrl ? normalizeHost(rawUrl) : null;
    const title = get(iTitle) || host || username || `Imported Row ${r}`;
    let totp: TotpConfig | undefined;
    const rawTotp = get(iTotp);
    if (rawTotp) {
      try {
        if (rawTotp.startsWith("otpauth://")) totp = parseOtpauthUri(rawTotp);
        else {
          decodeBase32Lenient(rawTotp);
          totp = { secret: rawTotp.replace(/[\s=-]/g, "").toUpperCase(), digits: 6, period: 30, algorithm: "SHA1" };
        }
      } catch (err) { warnings.push(`Row ${r} '${title}': skipped TOTP (${String(err)})`); }
    }
    const folder = get(iFolder);
    items.push({
      id: crypto.randomUUID(),
      type: "login",
      title,
      domains: host ? [host] : [],
      username,
      password,
      totp,
      notes,
      favorite: false,
      preferred_for_domain: false,
      tags: folder ? [folder] : undefined,
      agent_policy: "prompt",
      created_at: nowIso,
      updated_at: nowIso,
    });
  }
  return { items, warnings };
}

/** Imports 1Password `.1pux` `export.data` JSON format. */
export function importOnePasswordJson(jsonStr: string, nowIso = new Date().toISOString()): { items: VaultItem[]; warnings: string[] } {
  const data = JSON.parse(jsonStr) as {
    accounts?: Array<{
      vaults?: Array<{
        attrs?: { name?: string };
        items?: Array<{
          uuid?: string;
          favIndex?: number;
          categoryUuid?: string;
          overview?: { title?: string; url?: string; urls?: Array<{ url?: string }>; tags?: string[] };
          details?: {
            notesPlain?: string;
            loginFields?: Array<{ designation?: string; name?: string; value?: string }>;
            sections?: Array<{ fields?: Array<{ title?: string; value?: { totp?: string; string?: string; concealed?: string } }> }>;
          };
        }>;
      }>;
    }>;
  };
  if (!Array.isArray(data.accounts)) throw new Error("Not a valid 1Password 1PUX export.data JSON file.");

  const items: VaultItem[] = [];
  const warnings: string[] = [];
  for (const acc of data.accounts) {
    for (const vault of acc.vaults ?? []) {
      const vaultTag = vault.attrs?.name?.trim();
      for (const raw of vault.items ?? []) {
        const ov = raw.overview ?? {};
        const det = raw.details ?? {};
        const domains: string[] = [];
        const rawUrls = [ov.url, ...(ov.urls ?? []).map((u) => u.url)].filter((u): u is string => Boolean(u));
        for (const u of rawUrls) {
          const host = normalizeHost(u);
          if (host && !domains.includes(host)) domains.push(host);
        }
        let username: string | undefined;
        let password: string | undefined;
        for (const f of det.loginFields ?? []) {
          if (f.designation === "username" && f.value) username = f.value;
          else if (f.designation === "password" && f.value) password = f.value;
        }
        let totp: TotpConfig | undefined;
        for (const sec of det.sections ?? []) {
          for (const f of sec.fields ?? []) {
            const t = f.value?.totp;
            if (t && !totp) {
              try { totp = parseOtpauthUri(t); } catch (err) { warnings.push(`'${ov.title}': skipped TOTP (${String(err)})`); }
            }
          }
        }
        const tags = [...(ov.tags ?? []), ...(vaultTag ? [vaultTag] : [])].filter(Boolean);
        items.push({
          id: crypto.randomUUID(),
          type: raw.categoryUuid === "003" ? "note" : "login",
          title: ov.title || domains[0] || "Untitled",
          domains,
          username,
          password,
          totp,
          notes: det.notesPlain || undefined,
          favorite: Boolean(raw.favIndex && raw.favIndex > 0),
          preferred_for_domain: false,
          tags: tags.length ? Array.from(new Set(tags)) : undefined,
          agent_policy: "prompt",
          created_at: nowIso,
          updated_at: nowIso,
        });
      }
    }
  }
  return { items, warnings };
}
