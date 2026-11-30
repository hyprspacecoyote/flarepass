// Folder, category and port-scope helpers shared by the background worker and tests.
import { detectCategory, type Category } from "../../../ui/categories.js";
import { normalizeHostWithPort } from "./domain.js";
import type { UriRule, VaultItem } from "./types.js";

/** An item's folder is its first tag; Bitwarden and CSV imports store the folder name there. */
export function folderOf(item: Pick<VaultItem, "tags">): string | null {
  const f = item.tags?.[0]?.trim();
  return f ? f : null;
}

/** The folder if the item has one, otherwise the detected category. */
export function groupOf(item: VaultItem): string {
  return folderOf(item) ?? (detectCategory(item) satisfies Category);
}

/** Replaces the folder (first tag) and keeps any other tags; null removes it. */
export function withFolder(item: VaultItem, folder: string | null): VaultItem {
  const rest = (item.tags ?? []).slice(folderOf(item) ? 1 : 0).filter((t) => t !== folder);
  const name = folder?.trim().slice(0, 40) || null;
  return { ...item, tags: name ? [name, ...rest] : rest };
}

function portOf(raw: string): string | null {
  const hp = normalizeHostWithPort(raw);
  if (!hp) return null;
  const m = hp.match(/:(\d+)$/);
  return m ? m[1]! : null;
}

/** Ports that appear in the item's saved addresses (e.g. ["8096"] for a Jellyfin login). */
export function portsOf(item: VaultItem): string[] {
  const raws = [...(item.uris ?? []).map((u) => u.uri), ...item.domains];
  return [...new Set(raws.map(portOf).filter((p): p is string => Boolean(p)))];
}

/** True when every saved address that has a port only matches that exact host and port. */
export function isPortScoped(item: VaultItem): boolean {
  const withPort = (item.uris ?? []).filter((u) => portOf(u.uri));
  return withPort.length > 0 && withPort.every((u) => u.match_mode === "host");
}

/**
 * Turns "only on this port" on or off. On: addresses with a port match only that host:port
 * (other ports on the same IP no longer offer this login). Off: they match the whole host again.
 */
export function withPortScope(item: VaultItem, on: boolean): VaultItem {
  let uris: UriRule[] = item.uris && item.uris.length > 0
    ? item.uris.map((u) => ({ ...u }))
    : item.domains.map((d) => ({ uri: d.includes("://") ? d : `http://${d}`, match_mode: "base_domain" as const }));
  uris = uris.map((u) =>
    portOf(u.uri) && (u.match_mode === "base_domain" || u.match_mode === "host")
      ? { ...u, match_mode: on ? ("host" as const) : ("base_domain" as const) }
      : u,
  );
  return { ...item, uris };
}
