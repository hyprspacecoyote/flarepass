import { parse } from "tldts";
import type { UriRule, VaultItem } from "./types.js";

function parseWebUrl(input: string): URL | null {
  const trimmed = input.trim();
  if (!trimmed) return null;

  try {
    if (trimmed.includes("://")) {
      const scheme = trimmed.slice(0, trimmed.indexOf("://")).toLowerCase();
      if (scheme !== "http" && scheme !== "https") return null;
      return new URL(trimmed);
    }
    if (trimmed.includes("@")) {
      return null;
    }
    if (trimmed.includes(":") && !trimmed.startsWith("[")) {
      const portPart = trimmed.slice(trimmed.indexOf(":") + 1).split("/")[0] ?? "";
      if (!/^\d+$/.test(portPart)) return null;
      const portNum = Number(portPart);
      if (!Number.isInteger(portNum) || portNum < 0 || portNum > 65535) return null;
      return new URL(`https://${trimmed}`);
    }
    return new URL(`https://${trimmed}`);
  } catch {
    return null;
  }
}

/** Strips a single leading `www.` ONLY when the remainder still contains a dot. */
function stripLeadingWww(host: string): string {
  if (host.startsWith("www.")) {
    const rest = host.slice(4);
    if (rest.includes(".")) return rest;
  }
  return host;
}

function hasExplicitPort(normalizedHostWithPort: string): boolean {
  if (normalizedHostWithPort.startsWith("[")) {
    return normalizedHostWithPort.includes("]:");
  }
  return normalizedHostWithPort.includes(":");
}

function compareStringsLex(a: string, b: string): number {
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

/** Normalizes http/https URLs or bare hostnames. Rejects non-web schemes (androidapp://, etc.). */
export function normalizeHost(input: string): string | null {
  const url = parseWebUrl(input);
  if (!url) return null;
  const host = url.hostname.toLowerCase().replace(/\.+$/, "");
  if (!host) return null;
  return stripLeadingWww(host);
}

/** Normalizes host while preserving explicit non-default port (e.g. `192.168.1.50:8096`). */
export function normalizeHostWithPort(input: string): string | null {
  const url = parseWebUrl(input);
  if (!url) return null;
  const host = url.hostname.toLowerCase().replace(/\.+$/, "");
  if (!host) return null;
  const norm = stripLeadingWww(host);
  return url.port ? `${norm}:${url.port}` : norm;
}

export function siteGroupKey(input: string): string | null {
  const host = normalizeHost(input);
  if (!host) return null;
  if (host === "localhost") return host;
  const info = parse(host, { allowPrivateDomains: true });
  return info.domain ?? host;
}

function isLocalOrLanHost(host: string): boolean {
  if (
    host === "localhost" ||
    host === "127.0.0.1" ||
    host === "[::1]" ||
    host.endsWith(".local") ||
    host.endsWith(".lan") ||
    host.endsWith(".home.arpa")
  ) {
    return true;
  }
  const m = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return false;
  const oct = m.slice(1).map(Number);
  if (oct.some((n) => n > 255)) return false;
  const [a, b] = oct as [number, number, number, number];
  return (
    a === 10 ||
    a === 127 ||
    (a === 192 && b === 168) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 100 && b >= 64 && b <= 127)
  );
}

function isSchemeCompatible(storedRaw: string, targetRaw: string, targetHost: string): boolean {
  if (targetRaw.trim().toLowerCase().startsWith("http://")) {
    return storedRaw.trim().toLowerCase().startsWith("http://") || isLocalOrLanHost(targetHost);
  }
  return true;
}

export function matchUriRule(rule: UriRule, targetUrl: string): number {
  const raw = rule.uri.trim();
  if (!raw) return 0;
  switch (rule.match_mode) {
    case "never":
      return 0;
    case "exact":
      return targetUrl.trim().replace(/\/+$/, "") === raw.replace(/\/+$/, "") ? 5 : 0;
    case "starts_with":
      try {
        const ruleUrl = new URL(raw);
        if (ruleUrl.protocol !== "http:" && ruleUrl.protocol !== "https:") return 0;
        const targetParsed = new URL(targetUrl.trim());
        if (targetParsed.protocol !== "http:" && targetParsed.protocol !== "https:") return 0;
        if (ruleUrl.origin !== targetParsed.origin) return 0;
        return targetParsed.href.startsWith(ruleUrl.href.replace(/\/+$/, "")) ? 4 : 0;
      } catch {
        return 0;
      }
    case "regex":
      // Reject long patterns, backreferences, or nested quantifiers to prevent ReDoS.
      if (raw.length > 160 || /\\[1-9]|\([^)]*[+*][^)]*\)[+*?{]/.test(raw)) return 0;
      try {
        return new RegExp(raw).test(targetUrl.slice(0, 512)) ? 4 : 0;
      } catch {
        return 0;
      }
    case "host": {
      const th = normalizeHost(targetUrl);
      if (!th || !isSchemeCompatible(raw, targetUrl, th)) return 0;
      const rhp = normalizeHostWithPort(raw);
      const thp = normalizeHostWithPort(targetUrl);
      return rhp && thp && rhp === thp ? 3 : 0;
    }
    case "base_domain":
    default: {
      const rh = normalizeHost(raw);
      const th = normalizeHost(targetUrl);
      if (!rh || !th || !isSchemeCompatible(raw, targetUrl, th)) return 0;
      if (rh === th) return 2;
      const rg = siteGroupKey(rh);
      const tg = siteGroupKey(th);
      return rg && tg && rg === tg ? 1 : 0;
    }
  }
}

export function isNeverFillUrl(targetUrl: string, neverFillDomains: string[]): boolean {
  const targetHost = normalizeHost(targetUrl);
  if (!targetHost) return false;
  const targetHp = normalizeHostWithPort(targetUrl);
  return neverFillDomains.some((entry) => {
    const trimmed = entry.trim();
    if (!trimmed) return false;
    const hp = normalizeHostWithPort(trimmed);
    if (hp && hasExplicitPort(hp)) {
      return targetHp === hp;
    }
    const h = normalizeHost(trimmed);
    return Boolean(h && (h === targetHost || targetHost.endsWith(`.${h}`)));
  });
}

export function matchItemsForUrl(
  items: VaultItem[],
  targetUrl: string,
  neverFillDomains: string[] = [],
): VaultItem[] {
  if (isNeverFillUrl(targetUrl, neverFillDomains)) return [];
  const targetHost = normalizeHost(targetUrl);
  if (!targetHost) return [];
  const targetGroup = siteGroupKey(targetHost);

  const scored: Array<{ tier: number; item: VaultItem }> = [];
  for (const item of items) {
    if (item.trashed_at) continue;
    let bestTier = 0;
    if (item.uris && item.uris.length > 0) {
      for (const rule of item.uris) {
        bestTier = Math.max(bestTier, matchUriRule(rule, targetUrl));
      }
    } else {
      for (const raw of item.domains) {
        if (!isSchemeCompatible(raw, targetUrl, targetHost)) continue;
        const h = normalizeHost(raw);
        if (!h) continue;
        if (h === targetHost) {
          bestTier = Math.max(bestTier, 2);
        } else if (targetGroup && siteGroupKey(h) === targetGroup) {
          bestTier = Math.max(bestTier, 1);
        }
      }
    }
    if (bestTier > 0) scored.push({ tier: bestTier, item });
  }

  scored.sort((a, b) => {
    if (b.tier !== a.tier) return b.tier - a.tier;
    if (b.item.preferred_for_domain !== a.item.preferred_for_domain) {
      return Number(b.item.preferred_for_domain) - Number(a.item.preferred_for_domain);
    }
    if (b.item.favorite !== a.item.favorite) return Number(b.item.favorite) - Number(a.item.favorite);
    const luCmp = compareStringsLex(b.item.last_used_at ?? "", a.item.last_used_at ?? "");
    if (luCmp !== 0) return luCmp;
    const upCmp = compareStringsLex(b.item.updated_at, a.item.updated_at);
    if (upCmp !== 0) return upCmp;
    return compareStringsLex(a.item.id, b.item.id);
  });

  return scored.map((s) => s.item);
}

export function searchItems(items: VaultItem[], query: string, includeTrashed = false): VaultItem[] {
  const pool = includeTrashed ? items : items.filter((i) => !i.trashed_at);
  const q = query.trim().toLowerCase();
  if (!q) {
    return [...pool].sort((a, b) => {
      if (b.favorite !== a.favorite) return Number(b.favorite) - Number(a.favorite);
      return a.title.toLowerCase().localeCompare(b.title.toLowerCase());
    });
  }

  const scored: Array<{ score: number; item: VaultItem }> = [];
  for (const item of pool) {
    const titleLc = item.title.toLowerCase();
    let score = 0;
    if (titleLc === q) score = 4;
    else if (titleLc.startsWith(q)) score = 3;
    else if (
      titleLc.includes(q) ||
      item.domains.some((d) => d.toLowerCase().includes(q)) ||
      item.uris?.some((u) => u.uri.toLowerCase().includes(q))
    ) {
      score = 2;
    } else if (
      item.username?.toLowerCase().includes(q) ||
      item.tags?.some((t) => t.toLowerCase().includes(q))
    ) {
      score = 1;
    }
    if (score > 0) scored.push({ score, item });
  }

  scored.sort((a, b) => {
    if (b.score !== a.score) return b.score - a.score;
    if (b.item.preferred_for_domain !== a.item.preferred_for_domain) {
      return Number(b.item.preferred_for_domain) - Number(a.item.preferred_for_domain);
    }
    if (b.item.favorite !== a.item.favorite) return Number(b.item.favorite) - Number(a.item.favorite);
    return a.item.title.toLowerCase().localeCompare(b.item.title.toLowerCase());
  });

  return scored.map((s) => s.item);
}
