/**
 * Pure frame-trust and anti-clickjacking visibility helpers for `content/autofill.ts`.
 * Kept in a dedicated module imported only by `content/autofill.ts` and unit tests so
 * the production `content-autofill.js` IIFE bundle has zero exports and zero shared chunks.
 */

/** Never operate inside a frame with an opaque "null" origin or any cross-origin ancestor. */
export function frameIsTrusted(): boolean {
  // Check opaque "null" origin FIRST (catches top-level CSP sandboxed documents too).
  const own = window.origin;
  if (!own || own === "null") return false;
  if (window.top === window) return true;
  const anc = (window.location as Location & { ancestorOrigins?: DOMStringList }).ancestorOrigins;
  if (anc) {
    for (let i = 0; i < anc.length; i++) if (anc[i] !== own) return false;
    return true;
  }
  try {
    let w: Window = window;
    while (w !== w.top) {
      w = w.parent;
      if (w.origin !== own) return false;
    }
    return true;
  } catch {
    return false;
  }
}

function hasZeroClip(style: CSSStyleDeclaration): boolean {
  const clipPath = (style.clipPath ?? "").replace(/\s+/g, "").toLowerCase();
  if (
    clipPath &&
    clipPath !== "none" &&
    /^(inset|circle|ellipse|polygon)\(/.test(clipPath)
  ) {
    return true;
  }
  const clip = (style.clip ?? "").replace(/\s+/g, "").toLowerCase();
  if (clip === "rect(0px,0px,0px,0px)" || clip === "rect(0,0,0,0)") {
    return true;
  }
  const filter = (style.filter ?? "").toLowerCase();
  if (filter && filter !== "none" && /(opacity|brightness\(0|blur\()/.test(filter)) {
    return true;
  }
  const mask = (style.maskImage ?? (style as CSSStyleDeclaration & { webkitMaskImage?: string }).webkitMaskImage ?? "").toLowerCase();
  if (mask && mask !== "none") {
    return true;
  }
  return false;
}

/** Returns true iff `el`'s center point is unoccluded by sibling/overlay elements (blocks hidden structured-field harvesting). */
export function isUnoccludedField(el: HTMLInputElement): boolean {
  if (!isInViewport(el)) return false;
  const rect = el.getBoundingClientRect();
  const cx = rect.left + rect.width / 2;
  const cy = rect.top + rect.height / 2;
  const root = typeof el.getRootNode === "function" ? el.getRootNode() : document;
  const queryRoot =
    root instanceof ShadowRoot && typeof root.elementsFromPoint === "function" ? root : document;
  if (typeof queryRoot.elementsFromPoint !== "function") return true;
  const stack = queryRoot.elementsFromPoint(cx, cy);
  if (stack.length === 0) return false;
  const top = stack[0]!;
  if (top === el || el.contains(top)) return true;
  if (top instanceof HTMLLabelElement && top.control === el) return true;
  return false;
}

/**
 * Filters candidate structured-fill fields (card, identity, custom fields) against `pointer-events:none`
 * occlusion covers:
 * - On Chromium (IntersectionObserver v2): runs a one-shot `trackVisibility: true` probe (120ms cap)
 *   and keeps IOv2-visible fields (plus the focused field). If `confirmedFullForm` is true (toolbar
 *   popup or confirmation dialog) and IOv2 returns 0 due to a modal CSS `transform`/`backdrop-filter`,
 *   falls back to all unoccluded viewport fields in the group.
 * - On Firefox (no IOv2): fills all unoccluded viewport fields when `confirmedFullForm` is true
 *   (toolbar popup or confirmation dialog), otherwise restricts strictly to the focused field.
 */
export async function filterVisibleStructuredFields(
  fields: HTMLInputElement[],
  focused: HTMLInputElement | null,
  confirmedFullForm = false,
): Promise<HTMLInputElement[]> {
  const base = fields.filter(isUnoccludedField);
  if (base.length === 0) return [];
  if (!HAS_IO_V2) {
    if (confirmedFullForm) return base;
    return focused && base.includes(focused) ? [focused] : [];
  }
  return new Promise((resolve) => {
    const visible = new Set<HTMLInputElement>();
    const seen = new Set<Element>();
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      obs?.disconnect();
      if (focused && base.includes(focused)) visible.add(focused);
      const out = base.filter((f) => visible.has(f));
      resolve(out.length > 0 ? out : confirmedFullForm ? base : []);
    };
    const timer = setTimeout(finish, 120);
    let obs: IntersectionObserver | null = null;
    try {
      obs = new IntersectionObserver(
        (entries) => {
          for (const raw of entries) {
            const entry = raw as IntersectionObserverEntry & { isVisible?: boolean };
            seen.add(entry.target);
            if (entry.isIntersecting && entry.isVisible === true) {
              visible.add(entry.target as HTMLInputElement);
            }
          }
          if (seen.size >= base.length) finish();
        },
        { threshold: 0.9, trackVisibility: true, delay: 100 } as IntersectionObserverInit,
      );
      for (const el of base) obs.observe(el);
    } catch {
      finish();
    }
  });
}

/** Returns true iff `el`'s bounding rect intersects the visible viewport (blocks `left:200vw` / `top:99999px` decoys). */
export function isInViewport(el: Element): boolean {
  const rect = el.getBoundingClientRect();
  const vw = window.innerWidth || 0;
  const vh = window.innerHeight || 0;
  if (vw <= 0 || vh <= 0) return false;
  return rect.right > 0 && rect.bottom > 0 && rect.left < vw && rect.top < vh;
}

/**
 * Returns true iff `el` is genuinely visible and interactive (not a hidden/off-screen/
 * low-opacity/tiny/clipped clickjacking or honeypot input). Uses document-space off-canvas
 * checks so scrolled below-the-fold forms still work.
 */
export function isTrulyVisible(el: HTMLInputElement): boolean {
  if (el.disabled || el.readOnly || el.type === "hidden") return false;
  const check = (el as HTMLInputElement & { checkVisibility?: (o: object) => boolean }).checkVisibility;
  if (typeof check === "function" && !check.call(el, { opacityProperty: true, visibilityProperty: true })) {
    return false;
  }
  const style = window.getComputedStyle(el);
  if (
    style.display === "none" ||
    style.visibility === "hidden" ||
    style.visibility === "collapse" ||
    style.pointerEvents === "none" ||
    hasZeroClip(style)
  ) {
    return false;
  }
  const opacity = Number.parseFloat(style.opacity);
  if (!Number.isNaN(opacity) && opacity < 0.05) return false;

  const rect = el.getBoundingClientRect();
  if (rect.width < 8 || rect.height < 8) return false;
  // Off-canvas honeypots (left:-9999px / top:-9999px) can never be reached by the user.
  const scrollX = window.scrollX ?? 0;
  const scrollY = window.scrollY ?? 0;
  if (rect.right + scrollX <= 0 || rect.bottom + scrollY <= 0) return false;

  // Walk ancestors (crossing shadow boundaries) to catch non-inherited opacity:0 or overflow:hidden + 0-size clipping.
  let cur: Element | null = el.parentElement;
  if (!cur) {
    const root = typeof el.getRootNode === "function" ? el.getRootNode() : null;
    if (root && typeof (root as ShadowRoot).host !== "undefined") {
      cur = (root as ShadowRoot).host;
    }
  }
  let depth = 0;
  while (cur && depth < 64) {
    const cs = window.getComputedStyle(cur);
    if (cs.display === "none" || cs.visibility === "hidden" || cs.visibility === "collapse" || hasZeroClip(cs)) {
      return false;
    }
    const op = Number.parseFloat(cs.opacity);
    if (!Number.isNaN(op) && op < 0.05) return false;
    const overflowClips =
      cs.overflow === "hidden" ||
      cs.overflow === "clip" ||
      cs.overflowX === "hidden" ||
      cs.overflowX === "clip" ||
      cs.overflowY === "hidden" ||
      cs.overflowY === "clip";
    if (overflowClips) {
      const ar = cur.getBoundingClientRect();
      if (ar.width < 8 || ar.height < 8) return false;
    }
    let next: Element | null = cur.parentElement;
    if (!next) {
      const root = typeof cur.getRootNode === "function" ? cur.getRootNode() : null;
      if (root && typeof (root as ShadowRoot).host !== "undefined") {
        next = (root as ShadowRoot).host;
      }
    }
    cur = next;
    depth++;
  }
  return true;
}

export const HAS_IO_V2 =
  typeof IntersectionObserverEntry !== "undefined" &&
  "isVisible" in IntersectionObserverEntry.prototype;

const MIN_DISPLAY_MS = 160;

function hasBlockingTopLayer(host: HTMLElement): boolean {
  for (const sel of [":popover-open", "dialog:modal", ":fullscreen"]) {
    try {
      for (const el of document.querySelectorAll(sel)) {
        if (!el.contains(host)) return true;
      }
    } catch {}
  }
  return false;
}

/**
 * Hardened fixed-position closed-Shadow-DOM host with fail-closed IntersectionObserver v2
 * visibility gating, top-layer occlusion refusal, and minimum-display-time clickjacking protection.
 */
export class GuardedShadowHost {
  host: HTMLDivElement | null = null;
  private observer: IntersectionObserver | null = null;
  private shownAt = 0;
  private ioVisible = false;

  mount(container: Element, coords: Record<string, string>): ShadowRoot {
    this.unmount();
    const host = document.createElement("div");
    const base: Record<string, string> = {
      all: "initial",
      position: "fixed",
      display: "block",
      opacity: "1",
      filter: "none",
      transform: "none",
      "clip-path": "none",
      clip: "auto",
      visibility: "visible",
      "pointer-events": "auto",
      "z-index": "2147483647",
      ...coords,
    };
    for (const [k, v] of Object.entries(base)) {
      host.style.setProperty(k, v, "important");
    }
    const shadow = host.attachShadow({ mode: "closed" });
    container.appendChild(host);
    this.host = host;
    this.shownAt = Date.now();
    this.ioVisible = false;
    try {
      const obs = new IntersectionObserver(
        (entries) => {
          const entry = entries[entries.length - 1] as (IntersectionObserverEntry & { isVisible?: boolean }) | undefined;
          if (!entry) return;
          this.ioVisible = HAS_IO_V2
            ? Boolean(entry.isIntersecting && entry.isVisible === true)
            : Boolean(entry.isIntersecting);
        },
        { threshold: 0.9, trackVisibility: true, delay: 100 } as IntersectionObserverInit,
      );
      obs.observe(host);
      this.observer = obs;
    } catch {
      this.observer = null;
    }
    return shadow;
  }

  unmount(): void {
    this.observer?.disconnect();
    this.observer = null;
    this.host?.remove();
    this.host = null;
    this.shownAt = 0;
    this.ioVisible = false;
  }

  isClickAllowed(e: MouseEvent): boolean {
    if (!e.isTrusted || Date.now() - this.shownAt < MIN_DISPLAY_MS || !this.ioVisible) return false;
    const host = this.host;
    if (!host || !host.isConnected || hasBlockingTopLayer(host)) return false;
    const cs = window.getComputedStyle(host);
    if (
      cs.display === "none" ||
      cs.visibility !== "visible" ||
      cs.pointerEvents === "none" ||
      Number.parseFloat(cs.opacity) < 0.95
    ) {
      return false;
    }
    const top = document.elementsFromPoint(e.clientX, e.clientY)[0];
    return top === host || (top != null && host.contains(top));
  }
}
