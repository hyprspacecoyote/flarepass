// Shared UI pieces for the extension popup and the desktop app: icons and letter badges.
// Inline 24x24 stroke icons (Lucide-style geometry), drawn with currentColor.
const PATHS = {
  key: '<circle cx="7.5" cy="15.5" r="4.5"/><path d="m10.7 12.3 9.8-9.8M17 6l3 3M14.5 8.5l2 2"/>',
  code: '<circle cx="12" cy="13" r="8"/><path d="M12 9v4l2.5 2M9.5 2h5"/>',
  fill: '<path d="M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4M10 17l5-5-5-5M15 12H3"/>',
  trash: '<path d="M3 6h18M8 6V4a1 1 0 0 1 1-1h6a1 1 0 0 1 1 1v2M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/>',
  sync: '<path d="M21 12a9 9 0 0 1-15.5 6.2L3 16M3 12a9 9 0 0 1 15.5-6.2L21 8M21 3v5h-5M3 21v-5h5"/>',
  lock: '<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
  qr: '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><path d="M14 14h3v3M21 14v.01M14 21h7v-4M17 21v.01"/>',
  check: '<path d="M20 6 9 17l-5-5"/>',
  copy: '<rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1"/>',
  restore: '<path d="M3 12a9 9 0 1 0 3-6.7L3 8M3 3v5h5"/>',
  x: '<path d="M18 6 6 18M6 6l12 12"/>',
  star: '<path d="M12 2.8l2.8 5.7 6.3.9-4.55 4.45 1.07 6.25L12 17.15l-5.62 2.95 1.07-6.25L2.9 9.4l6.3-.9z"/>',
  back: '<path d="m15 18-6-6 6-6"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  bank: '<path d="M3 21h18M5 21V10M19 21V10M9.5 21V10M14.5 21V10M2 10l10-6 10 6z"/>',
  cart: '<circle cx="9" cy="20" r="1.5"/><circle cx="18" cy="20" r="1.5"/><path d="M2 3h3l2.6 12.4a2 2 0 0 0 2 1.6h8.8a2 2 0 0 0 2-1.6L22 7H6"/>',
  mail: '<rect x="2" y="4" width="20" height="16" rx="2"/><path d="m22 7-10 6L2 7"/>',
  brackets: '<path d="m16 18 6-6-6-6M8 6l-6 6 6 6"/>',
  home: '<path d="M3 10.5 12 3l9 7.5V20a1 1 0 0 1-1 1h-5v-6h-6v6H4a1 1 0 0 1-1-1z"/>',
  film: '<rect x="2" y="3" width="20" height="18" rx="2"/><path d="M7 3v18M17 3v18M2 8h5M2 16h5M17 8h5M17 16h5"/>',
  game: '<path d="M6 11h4M8 9v4M15 12h.01M18 10h.01"/><rect x="2" y="6" width="20" height="12" rx="6"/>',
  globe: '<circle cx="12" cy="12" r="10"/><path d="M2 12h20M12 2a15 15 0 0 1 0 20M12 2a15 15 0 0 0 0 20"/>',
  gear: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06A1.65 1.65 0 0 0 4.68 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06A1.65 1.65 0 0 0 9 4.68a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06A1.65 1.65 0 0 0 19.4 9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>',
  wand: '<path d="m15 4 5 5M3 21l12-12M14 3l1 2 2 1-2 1-1 2-1-2-2-1 2-1zM19 13l.7 1.3L21 15l-1.3.7L19 17l-.7-1.3L17 15l1.3-.7z"/>',
  heart: '<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>',
  eye: '<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>',
} as const;

export type IconName = keyof typeof PATHS;

export function iconSvg(name: IconName): string {
  return `<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${PATHS[name]}</svg>`;
}

/** Puts an icon into a button and gives it an accessible name and tooltip. */
export function setIcon(b: HTMLElement, name: IconName, label: string): void {
  b.innerHTML = iconSvg(name);
  b.setAttribute("aria-label", label);
  b.title = label;
}

/** Briefly swaps a button's icon for a check mark. */
export function flashCheck(b: HTMLElement, ms = 1000): void {
  const prev = b.innerHTML;
  b.innerHTML = iconSvg("check");
  b.classList.add("ok");
  setTimeout(() => {
    b.innerHTML = prev;
    b.classList.remove("ok");
  }, ms);
}

/** Symbols a login can use instead of its monogram. */
export const ITEM_SYMBOLS = ["key", "bank", "cart", "mail", "brackets", "home", "film", "game"] as const satisfies readonly IconName[];

/**
 * Two-letter monogram: first letters of the first two words ("Mono Repo", "Mono-repo",
 * "MonoRepo" → MR), otherwise the first two letters ("Monorepo" → MO).
 */
export function monogram(title: string): string {
  const words = title
    .replace(/([a-z])([A-Z])/g, "$1 $2")
    .split(/[^\p{L}\p{N}]+/u)
    .filter(Boolean);
  if (words.length >= 2) return (words[0]![0]! + words[1]![0]!).toUpperCase();
  const w = words[0] ?? "";
  return (w.slice(0, 2) || "•").toUpperCase();
}

function hueOf(label: string): number {
  let h = 0;
  for (const ch of label.trim().toLowerCase()) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
  return h % 360;
}

/** Rounded monogram badge with a stable color taken from the title. */
export function avatar(name: string, size: "" | "lg" = ""): HTMLElement {
  const a = document.createElement("span");
  a.className = size ? `avatar ${size}` : "avatar";
  a.textContent = monogram(name);
  a.style.setProperty("--hue", String(hueOf(name)));
  a.setAttribute("aria-hidden", "true");
  return a;
}

/** The site's own favicon URL (fetched from that site only, never a third-party icon service). */
export function siteIconUrl(item: { domains: string[]; uris?: Array<{ uri: string }> }): string | null {
  const raw = item.uris?.[0]?.uri || item.domains[0];
  if (!raw) return null;
  try {
    const u = new URL(raw.includes("://") ? raw : `https://${raw}`);
    if (u.protocol !== "https:" && u.protocol !== "http:") return null;
    return `${u.origin}/favicon.ico`;
  } catch {
    return null;
  }
}

/** A login's badge: its chosen symbol, its site icon, or (default) its monogram. */
export function itemBadge(
  item: { title: string; icon?: string | null; domains: string[]; uris?: Array<{ uri: string }> },
  size: "" | "lg" = "",
): HTMLElement {
  const base = avatar(item.title || item.domains[0] || "", size);
  if (item.icon && (ITEM_SYMBOLS as readonly string[]).includes(item.icon)) {
    base.classList.add("symbol");
    base.innerHTML = iconSvg(item.icon as IconName);
    return base;
  }
  if (item.icon === "site") {
    const url = siteIconUrl(item);
    if (url) {
      const img = document.createElement("img");
      img.alt = "";
      img.referrerPolicy = "no-referrer";
      img.src = url;
      // Fall back to the monogram if the site has no usable icon.
      img.onerror = () => { base.classList.remove("site"); base.textContent = monogram(item.title); };
      base.classList.add("site");
      base.replaceChildren(img);
    }
  }
  return base;
}
