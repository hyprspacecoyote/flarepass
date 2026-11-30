/**
 * Flarepass Form Autofill, Inline Overlay & Save-on-Submit Content Script
 * - Verifies `expectedOrigin` on every fill and refuses to run in frames with a cross-origin ancestor
 * - Classifies fields per form group (login / signup / password-change / TOTP) with context, so
 *   search bars, newsletters, checkout, coupons, comments and settings never get an overlay or fill
 * - Sees open AND closed shadow roots (chrome.dom.openOrClosedShadowRoot / openOrClosedShadowRoot)
 * - Fills with user-agent generated `insertText` edits (trusted input events) and falls back to the
 *   native value setter, so React/Vue/Svelte/Angular/Lit state and isTrusted-gated handlers update
 * - Renders an isolated closed-Shadow-DOM inline dropdown (logins, TOTP, passkeys, generator)
 * - Detects credential submissions (submit, button click, Enter) and shows a Save/Update banner
 */

import {
  GuardedShadowHost,
  HAS_IO_V2,
  filterVisibleStructuredFields,
  frameIsTrusted,
  isInViewport,
  isTrulyVisible,
} from "../lib/autofill-security.js";

interface InlineCandidate {
  id: string;
  title: string;
  username?: string;
  has_totp?: boolean;
}

interface FillPayload {
  expectedOrigin: string;
  username?: string;
  password?: string;
  totp?: string;
  card?: {
    cardholder_name?: string;
    number?: string;
    exp_month?: string;
    exp_year?: string;
    code?: string;
  };
  identity?: {
    full_name?: string;
    email?: string;
    phone?: string;
    company?: string;
    address1?: string;
    address2?: string;
    city?: string;
    state?: string;
    postal_code?: string;
    country?: string;
  };
  custom_fields?: Array<{ label: string; value: string }>;
  confirmedFullForm?: boolean;
}

/** Shared (isolated-world only) handle published by passkey-bridge.ts for conditional mediation. */
interface ConditionalPasskeys {
  candidates: Array<{ credentialId: string; title: string; userName: string }>;
  choose(credentialId: string, ioV2Verified?: boolean): void;
}
const conditionalPasskeys = (): ConditionalPasskeys | null =>
  ((globalThis as Record<string, unknown>).__flarepassConditional as ConditionalPasskeys | null) ?? null;

// Frame trust: never operate inside a frame that has any cross-origin ancestor.
const FRAME_TRUSTED = frameIsTrusted();

// ---------------------------------------------------------------------------
// DOM traversal (open + closed shadow roots)
// ---------------------------------------------------------------------------
function shadowRootOf(el: Element): ShadowRoot | null {
  if (el.shadowRoot) return el.shadowRoot;
  try {
    const dom = (globalThis as unknown as { chrome?: { dom?: { openOrClosedShadowRoot?: (e: Element) => ShadowRoot | null } } })
      .chrome?.dom;
    if (el instanceof HTMLElement && typeof dom?.openOrClosedShadowRoot === "function") {
      return dom.openOrClosedShadowRoot(el) ?? null;
    }
  } catch {
    // not a host
  }
  const ff = (el as Element & { openOrClosedShadowRoot?: ShadowRoot | null }).openOrClosedShadowRoot;
  return ff ?? null;
}

function collectInputs(root: Document | ShadowRoot, out: HTMLInputElement[] = []): HTMLInputElement[] {
  for (const el of root.querySelectorAll("*")) {
    if (el instanceof HTMLInputElement) out.push(el);
    const sr = shadowRootOf(el);
    if (sr) collectInputs(sr, out);
  }
  return out;
}

function collectVisibleInputs(): HTMLInputElement[] {
  return collectInputs(document).filter(isTrulyVisible);
}

/** Logical form group: the owning <form> (crossing shadow boundaries outward), else the document. */
function groupRoot(el: Element): Node {
  let node: Element = el;
  for (;;) {
    if (node instanceof HTMLInputElement && node.form) return node.form;
    const f = node.closest("form");
    if (f) return f;
    const root = node.getRootNode();
    if (root instanceof ShadowRoot) {
      node = root.host;
      continue;
    }
    return root;
  }
}

function groupOf(el: HTMLInputElement, all: HTMLInputElement[]): HTMLInputElement[] {
  const g = groupRoot(el);
  return all.filter((x) => groupRoot(x) === g);
}

// ---------------------------------------------------------------------------
// Field classification
// ---------------------------------------------------------------------------
function acTokens(el: HTMLInputElement): string[] {
  return (el.getAttribute("autocomplete") || "").toLowerCase().split(/\s+/).filter(Boolean);
}

function textById(el: Element, ids: string): string {
  const root = el.getRootNode() as Document | ShadowRoot;
  return ids
    .split(/\s+/)
    .map((id) => (root.getElementById?.(id) ?? document.getElementById(id))?.textContent ?? "")
    .join(" ");
}

function fieldHint(el: HTMLInputElement): string {
  const parts = [
    el.getAttribute("autocomplete"),
    el.name,
    el.id,
    el.placeholder,
    el.getAttribute("aria-label"),
    el.title,
  ];
  const labelled = el.getAttribute("aria-labelledby");
  if (labelled) parts.push(textById(el, labelled));
  try {
    for (const l of el.labels ?? []) parts.push(l.textContent);
  } catch {
    // labels unsupported for this type
  }
  // Example addresses in placeholders ("you@company.com") are not semantics.
  return parts.filter(Boolean).join(" ").replace(/\S+@\S+/g, " ").replace(/\s+/g, " ").toLowerCase();
}

const CARD_RE = /(cc-|card|cvv|cvc|\bcsc\b|security.?code|expir|gift)/;
const SECRET_RE = /(api.?key|token|secret|webhook|licen[cs]e|signing|private.?key)/;
const NEG_USER_RE =
  /(search|query|coupon|promo|discount|voucher|reduction|gift|newsletter|subscri|comment|message|subject|zip|postal|city|street|address.?line|address[12]|billing|shipping|company|order|track|recipient|routing|amount|display.?name|first.?name|last.?name|given|family|nick|bio\b|website|url|captcha|vat\b|new.?e-?mail|confirm.?e-?mail|follow.?up)/;
const USER_RE = /(user|e-?mail|login|account|identifier|phone|mobile|\btel\b|member|customer|loginfmt|\blog\b|uid)/;
const STRONG_USER_RE = /(user.?name|username|login|identifier|loginfmt|userid|user.?id|\blog\b|j_username|e-?mail|phone)/;
const NEW_PW_RE = /(new|confirm|repeat|retype|re-?enter|again|verify|password2|passwd2|_confirmation)/;
const OTP_RE =
  /(one.?time|totp|otp|2fa|mfa|two.?factor|verification.?code|auth\w*.?code|passcode|\botc\b|authenticator|security.?code|token.?code)/;
const OTP_CTX_RE = /(two.?factor|2.?step|2fa|mfa|verif|authenticat|one.?time|security.?code)/;
const OTP_NEG_RE = /(promo|coupon|discount|voucher|gift|zip|postal|referral|invite|card|cvv|cvc)/;
const LOGIN_CTX_RE = /\b(sign[\s-]?in|log[\s-]?in|login|signin|logon|log[\s-]?on|authenticat\w*|identifier|sso)\b/;
const SUBMIT_TEXT_RE =
  /\b(sign[\s-]?(in|up)|log[\s-]?in|login|continue|next|submit|verify|save|create|register|join|confirm|change|update|done|go)\b/;
const SIGNUP_CTX_RE = /\b(sign[\s-]?up|register|registration|create\s+(an\s+|your\s+)?account|join\b)/;

function typeOf(el: HTMLInputElement): string {
  return (el.type || "text").toLowerCase();
}

function isTextLike(el: HTMLInputElement): boolean {
  return ["text", "email", "tel", "number"].includes(typeOf(el));
}

function isPasswordLike(el: HTMLInputElement): boolean {
  const t = typeOf(el);
  const ac = acTokens(el);
  if (ac.includes("one-time-code")) return false;
  const pw = t === "password" || (t === "text" && (ac.includes("current-password") || ac.includes("new-password")));
  if (!pw) return false;
  const h = fieldHint(el);
  if (ac.some((a) => a.startsWith("cc-")) || CARD_RE.test(h) || SECRET_RE.test(h)) return false;
  return true;
}

/** Context text around a group: form attributes, headings, buttons, document title. */
function groupContext(el: HTMLInputElement): string {
  const g = groupRoot(el);
  const container: ParentNode = g instanceof HTMLFormElement ? g : (el.getRootNode() as Document | ShadowRoot);
  const bits: string[] = [document.title];
  if (g instanceof HTMLFormElement) {
    bits.push(g.id, g.name, g.getAttribute("action") ?? "", g.getAttribute("aria-label") ?? "");
  }
  const scan = (root: ParentNode) => {
    for (const n of root.querySelectorAll(
      "h1,h2,h3,legend,button,[role=button],input[type=submit],input[type=button]",
    )) {
      bits.push(n instanceof HTMLInputElement ? n.value : (n.textContent ?? ""));
    }
  };
  scan(container);
  // Headings often sit just outside the form (card title, dialog header).
  const parent = g instanceof HTMLFormElement ? g.parentElement : null;
  if (parent) for (const h of parent.querySelectorAll(":scope > h1, :scope > h2, :scope > h3")) bits.push(h.textContent ?? "");
  return bits.join(" ").replace(/\s+/g, " ").toLowerCase().slice(0, 2000);
}

type PwRole = "current" | "new";
function passwordRoles(group: HTMLInputElement[]): Map<HTMLInputElement, PwRole> {
  const pws = group.filter(isPasswordLike);
  const roles = new Map<HTMLInputElement, PwRole>();
  const unknown: HTMLInputElement[] = [];
  for (const p of pws) {
    const ac = acTokens(p);
    if (ac.includes("current-password")) roles.set(p, "current");
    else if (ac.includes("new-password")) roles.set(p, "new");
    else if (NEW_PW_RE.test(fieldHint(p))) roles.set(p, "new");
    else unknown.push(p);
  }
  for (const p of unknown) {
    if (pws.length >= 3) roles.set(p, p === pws[0] ? "current" : "new");
    else if (pws.length === 2) roles.set(p, [...roles.values()].includes("new") ? "current" : "new");
    else roles.set(p, SIGNUP_CTX_RE.test(groupContext(p)) ? "new" : "current");
  }
  return roles;
}

function isOtpInput(el: HTMLInputElement, group?: HTMLInputElement[]): boolean {
  const t = typeOf(el);
  if (!["text", "tel", "number", "password"].includes(t)) return false;
  const ac = acTokens(el);
  const h = fieldHint(el);
  if (OTP_NEG_RE.test(h) || ac.some((a) => a.startsWith("cc-"))) return false;
  if (ac.includes("one-time-code")) return true;
  if (t === "password") return false;
  if (OTP_RE.test(h)) return true;
  if (/(\bcode\b|\bpin\b|digit)/.test(h)) {
    const g = group ?? groupOf(el, collectVisibleInputs());
    if (g.some(isPasswordLike)) return false;
    return OTP_CTX_RE.test(groupContext(el));
  }
  return false;
}

/** 4–8 adjacent single-character boxes (split OTP entry), in DOM order. */
function otpBoxes(el: HTMLInputElement, group: HTMLInputElement[]): HTMLInputElement[] | null {
  if (el.maxLength !== 1 || !el.parentElement) return null;
  const parent = el.parentElement;
  const boxes = group.filter((x) => x.parentElement === parent && x.maxLength === 1 && isTextLike(x));
  if (boxes.length < 4 || boxes.length > 8) return null;
  const ctx = groupContext(el);
  if (!boxes.some((b) => acTokens(b).includes("one-time-code")) && !OTP_CTX_RE.test(ctx) && !/\bcode\b/.test(ctx)) {
    return null;
  }
  if (boxes.some((b) => OTP_NEG_RE.test(fieldHint(b)))) return null;
  return boxes;
}

function pickUsername(group: HTMLInputElement[], pw?: HTMLInputElement): HTMLInputElement | undefined {
  const pwIdx = pw ? group.indexOf(pw) : group.length;
  const cands = group.filter(
    (el, i) =>
      i < pwIdx &&
      isTextLike(el) &&
      typeOf(el) !== "number" &&
      !isOtpInput(el, group) &&
      (acTokens(el).includes("username") || !NEG_USER_RE.test(fieldHint(el))),
  );
  return (
    cands.find((el) => acTokens(el).includes("username")) ??
    cands.find((el) => /\b(email|tel)\b/.test(acTokens(el).join(" ")) && STRONG_USER_RE.test(fieldHint(el))) ??
    [...cands].reverse().find((el) => USER_RE.test(fieldHint(el))) ??
    (pw ? cands[cands.length - 1] : undefined)
  );
}

type FieldKind = "username" | "password" | "new-password" | "otp";

/** Classifies a focused field for the inline overlay. Null = not a credential field (no UI). */
function classifyField(el: HTMLInputElement): FieldKind | null {
  const all = collectVisibleInputs();
  if (!all.includes(el)) return null;
  const group = groupOf(el, all);
  if (isPasswordLike(el)) return passwordRoles(group).get(el) === "new" ? "new-password" : "password";
  if (isOtpInput(el, group) || otpBoxes(el, group)) return "otp";
  if (!isTextLike(el) || typeOf(el) === "number") return null;
  if (!acTokens(el).includes("username") && NEG_USER_RE.test(fieldHint(el))) return null;
  const pws = group.filter(isPasswordLike);
  if (pws.length > 0) {
    const roles = passwordRoles(group);
    const anchor = pws.find((p) => roles.get(p) === "current") ?? pws[0];
    return pickUsername(group, anchor) === el ? "username" : null;
  }
  // No password in this group: identifier-first step (Google/Okta/Microsoft/Amazon) needs evidence.
  const ac = acTokens(el);
  if (ac.includes("username") || ac.includes("webauthn")) return "username";
  const textish = group.filter((x) => isTextLike(x) && x !== el && !NEG_USER_RE.test(fieldHint(x)));
  if (textish.length > 1) return null;
  if (STRONG_USER_RE.test(fieldHint(el)) && LOGIN_CTX_RE.test(groupContext(el))) return "username";
  return null;
}

// ---------------------------------------------------------------------------
// Value setting
// ---------------------------------------------------------------------------
let filling = false;

function dispatchKey(el: HTMLInputElement, type: "keydown" | "keyup"): void {
  el.dispatchEvent(new KeyboardEvent(type, { bubbles: true, composed: true, cancelable: true, key: "Unidentified" }));
}

function setNativeInputValue(input: HTMLInputElement, value: string): void {
  filling = true;
  try {
    try {
      input.focus({ preventScroll: true });
    } catch {
      // not focusable
    }
    dispatchKey(input, "keydown");
    let ok = false;
    // A user-agent generated edit fires *trusted* beforeinput/input events, which frameworks and
    // anti-bot handlers that ignore synthetic events (e.isTrusted === false) both accept.
    try {
      input.select();
      ok = document.execCommand("insertText", false, value) && input.value === value;
    } catch {
      ok = false;
    }
    if (!ok) {
      const proto = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value");
      if (proto?.set) proto.set.call(input, value);
      else input.value = value;
      input.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
    }
    dispatchKey(input, "keyup");
    input.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
  } finally {
    filling = false;
  }
}

function fillOtp(target: HTMLInputElement, group: HTMLInputElement[], code: string): boolean {
  const boxes = otpBoxes(target, group);
  if (boxes && boxes.length === code.length) {
    boxes.forEach((b, i) => setNativeInputValue(b, code[i]!));
    return true;
  }
  setNativeInputValue(target, code);
  return true;
}

// ---------------------------------------------------------------------------
// Fill
// ---------------------------------------------------------------------------
let lastFocused: HTMLInputElement | null = null;

function scoreGroup(group: HTMLInputElement[]): number {
  const roles = passwordRoles(group);
  if ([...roles.values()].includes("current")) return 3;
  if (group.some((el) => classifyField(el) === "username")) return 2;
  if (group.some((el) => isOtpInput(el, group) || otpBoxes(el, group))) return 1;
  return 0;
}

async function applyFill(msg: FillPayload): Promise<boolean> {
  const all = collectVisibleInputs();
  let filled = false;

  let group: HTMLInputElement[] = [];
  if (lastFocused && all.includes(lastFocused)) {
    group = groupOf(lastFocused, all);
  } else {
    const seen = new Set<Node>();
    let best = 0;
    for (const el of all) {
      const r = groupRoot(el);
      if (seen.has(r)) continue;
      seen.add(r);
      const g = groupOf(el, all);
      const s = scoreGroup(g);
      if (s > best) {
        best = s;
        group = g;
      }
    }
  }

  if (group.length > 0) {
    const roles = passwordRoles(group);
    const pws = group.filter(isPasswordLike);
    const current = pws.filter((p) => roles.get(p) === "current");
    // Exactly one password with misleading autocomplete=new-password on a login: still fill it.
    const pwTarget = current[0] ?? (pws.length === 1 && !SIGNUP_CTX_RE.test(groupContext(pws[0]!)) ? pws[0] : undefined);
    const anchorFocus = lastFocused && group.includes(lastFocused) ? lastFocused : null;

    let userEl: HTMLInputElement | undefined;
    if (pws.length > 0) userEl = pickUsername(group, pwTarget ?? pws[0]);
    else userEl = group.find((el) => classifyField(el) === "username");

    if (typeof msg.username === "string" && msg.username && userEl && (pwTarget || pws.length === 0)) {
      setNativeInputValue(userEl, msg.username);
      filled = true;
    }
    if (typeof msg.password === "string" && msg.password && pwTarget) {
      setNativeInputValue(pwTarget, msg.password);
      filled = true;
    }
    if (typeof msg.totp === "string" && msg.totp) {
      const otpEl =
        (anchorFocus && (isOtpInput(anchorFocus, group) || otpBoxes(anchorFocus, group)) ? anchorFocus : null) ??
        group.find((el) => isOtpInput(el, group) || otpBoxes(el, group));
      if (otpEl) filled = fillOtp(otpEl, group, msg.totp) || filled;
    }
  }

  // Scope Card / Identity / Custom-Field fills strictly to the focused form group + IOv2-verified visible inputs.
  const hasStructured = Boolean(msg.card || msg.identity || msg.custom_fields?.length);
  const structuredScope = hasStructured
    ? await filterVisibleStructuredFields(
        group.length > 0 ? group : all,
        lastFocused,
        Boolean(msg.confirmedFullForm),
      )
    : [];

  // Card autofill
  if (msg.card) {
    const c = msg.card;
    for (const el of structuredScope) {
      const hint = fieldHint(el);
      if (c.number && /(cc-number|card.?num|cardnumber)/.test(hint)) {
        setNativeInputValue(el, c.number);
        filled = true;
      } else if (c.cardholder_name && /(cc-name|card.?holder|name.?on.?card)/.test(hint)) {
        setNativeInputValue(el, c.cardholder_name);
        filled = true;
      } else if (c.code && /(cc-csc|cvv|cvc|security.?code)/.test(hint)) {
        setNativeInputValue(el, c.code);
        filled = true;
      } else if (c.exp_month && /(cc-exp-month|exp.?month)/.test(hint)) {
        setNativeInputValue(el, c.exp_month);
        filled = true;
      } else if (c.exp_year && /(cc-exp-year|exp.?year)/.test(hint)) {
        setNativeInputValue(el, c.exp_year);
        filled = true;
      } else if (c.exp_month && c.exp_year && /(cc-exp|expir)/.test(hint)) {
        const yy = c.exp_year.length === 4 ? c.exp_year.slice(2) : c.exp_year;
        setNativeInputValue(el, `${c.exp_month.padStart(2, "0")}/${yy}`);
        filled = true;
      }
    }
  }

  // Identity autofill
  if (msg.identity) {
    const idn = msg.identity;
    const rules: Array<[string | undefined, RegExp]> = [
      [idn.full_name, /(^|\s)(name|full.?name)(\s|$)/],
      [idn.email, /(email)/],
      [idn.phone, /(tel|phone|mobile)/],
      [idn.company, /(organization|company)/],
      [idn.address1, /(street-address|address-line1|address1)/],
      [idn.address2, /(address-line2|address2|apt|suite)/],
      [idn.city, /(address-level2|city)/],
      [idn.state, /(address-level1|state|province)/],
      [idn.postal_code, /(postal-code|zip|postal)/],
      [idn.country, /(country)/],
    ];
    for (const el of structuredScope) {
      if (typeOf(el) === "password") continue;
      const hint = fieldHint(el);
      for (const [val, re] of rules) {
        if (val && re.test(hint)) {
          setNativeInputValue(el, val);
          filled = true;
          break;
        }
      }
    }
  }

  // Named custom-field autofill
  if (Array.isArray(msg.custom_fields) && msg.custom_fields.length > 0) {
    for (const field of msg.custom_fields) {
      const target = field.label.trim().toLowerCase();
      if (!target || !field.value) continue;
      const el = structuredScope.find((inp) => {
        const n = (inp.name || "").toLowerCase();
        const i = (inp.id || "").toLowerCase();
        const p = (inp.placeholder || "").toLowerCase();
        const a = (inp.getAttribute("aria-label") || "").toLowerCase();
        return n === target || i === target || p === target || a === target;
      });
      if (el) {
        setNativeInputValue(el, field.value);
        filled = true;
      }
    }
  }

  return filled;
}

// ---------------------------------------------------------------------------
// Closed Shadow DOM Inline Overlay Menu
// ---------------------------------------------------------------------------
const overlayGuard = new GuardedShadowHost();
let activeInput: HTMLInputElement | null = null;

// Anti-clickjacking & anti-oracle: only open inline overlay after a real trusted user gesture.
let lastTrustedTarget: EventTarget | null = null;
let lastTrustedKind: "pointer" | "key" | null = null;
let lastTrustedAt = 0;
let lastTrustedX = -1;
let lastTrustedY = -1;

function removeInlineOverlay(): void {
  overlayGuard.unmount();
}

function menuButton(title: string, sub: string | null, extraClass = ""): HTMLButtonElement {
  const btn = document.createElement("button");
  btn.className = `vw-item ${extraClass}`.trim();
  btn.type = "button";
  const t = document.createElement("span");
  t.className = "vw-title";
  t.textContent = title;
  btn.appendChild(t);
  if (sub !== null) {
    const s = document.createElement("span");
    s.className = "vw-sub";
    s.textContent = sub;
    btn.appendChild(s);
  }
  return btn;
}

function onTrustedPress(btn: HTMLButtonElement, fn: () => void): void {
  btn.addEventListener("mousedown", (e) => {
    if (!overlayGuard.isClickAllowed(e)) return;
    e.preventDefault();
    removeInlineOverlay();
    fn();
  });
}

type OverlayKind = FieldKind | "card" | "identity";

function isCardField(el: HTMLInputElement): boolean {
  const ac = (el.getAttribute("autocomplete") ?? "").toLowerCase();
  if (/\bcc-(number|name|exp|exp-month|exp-year|csc)\b/.test(ac)) return true;
  const hay = `${el.name} ${el.id} ${el.placeholder} ${el.getAttribute("aria-label") ?? ""}`.toLowerCase();
  return /\b(card[_ -]?number|cardnumber|cc[_ -]?num|cvv|cvc|card[_ -]?name|cc[_ -]?exp|expir)\b/.test(hay);
}

function isAddressField(el: HTMLInputElement): boolean {
  const ac = (el.getAttribute("autocomplete") ?? "").toLowerCase();
  if (/\b(street-address|address-line1|address-line2|address-level1|address-level2|postal-code|country-name)\b/.test(ac)) {
    return true;
  }
  const hay = `${el.name} ${el.id} ${el.placeholder} ${el.getAttribute("aria-label") ?? ""}`.toLowerCase();
  return /\b(address[_ -]?1|street[_ -]?address|postal[_ -]?code|zip[_ -]?code|shipping[_ -]?address|billing[_ -]?address)\b/.test(hay);
}

function classifyStructuredField(input: HTMLInputElement): "card" | "identity" | null {
  if (!isTrulyVisible(input)) return null;
  const all = collectVisibleInputs();
  const group = all.includes(input) ? groupOf(input, all) : [input];
  if (isCardField(input) && group.filter(isCardField).length >= 2) return "card";
  if (isAddressField(input) && group.filter(isAddressField).length >= 2) return "identity";
  return null;
}

function showInlineOverlay(
  input: HTMLInputElement,
  kind: OverlayKind,
  candidates: InlineCandidate[],
  allowGenerate: boolean,
): void {
  removeInlineOverlay();
  const passkeys = kind === "username" || kind === "password" ? (conditionalPasskeys()?.candidates ?? []) : [];
  const logins = kind === "otp" ? candidates.filter((c) => c.has_totp) : candidates;
  const generate = allowGenerate && kind === "new-password";
  if (logins.length === 0 && passkeys.length === 0 && !generate) return;

  if (!isInViewport(input)) return;
  const rect = input.getBoundingClientRect();
  if (rect.width < 8 || rect.height < 8) return;

  const shadow = overlayGuard.mount(overlayContainer(input), {
    left: `${Math.max(8, Math.min(rect.left, window.innerWidth - 260))}px`,
    top: `${Math.max(8, Math.min(rect.bottom + 4, window.innerHeight - 160))}px`,
  });

  const style = document.createElement("style");
  style.textContent = `
    .vw-menu {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
      width: 248px;
      background: #141210;
      color: #F4EFEA;
      border: 1px solid #26221E;
      border-radius: 8px;
      box-shadow: 0 8px 24px rgba(0,0,0,0.45);
      overflow: hidden;
      font-size: 12px;
    }
    .vw-head {
      padding: 6px 10px;
      font-size: 10px;
      font-weight: 600;
      letter-spacing: 0.04em;
      text-transform: uppercase;
      color: #A8A097;
      border-bottom: 1px solid #26221E;
      display: flex;
      justify-content: space-between;
      align-items: center;
    }
    .vw-dot { width: 6px; height: 6px; border-radius: 99px; background: #F6821F; display: inline-block; margin-right: 6px; }
    .vw-item {
      width: 100%;
      border: 0;
      background: transparent;
      color: inherit;
      text-align: left;
      padding: 7px 10px;
      cursor: pointer;
      display: flex;
      flex-direction: column;
      gap: 2px;
    }
    .vw-item:hover { background: #26221E; }
    .vw-title { font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .vw-sub { font-size: 11px; color: #A8A097; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .vw-gen { border-top: 1px solid #26221E; color: #F6821F; font-weight: 600; }
  `;
  shadow.appendChild(style);

  const menu = document.createElement("div");
  menu.className = "vw-menu";

  const head = document.createElement("div");
  head.className = "vw-head";
  const label = document.createElement("span");
  const dot = document.createElement("span");
  dot.className = "vw-dot";
  label.appendChild(dot);
  label.appendChild(document.createTextNode("Flarepass"));
  head.appendChild(label);
  menu.appendChild(head);

  for (const pk of passkeys.slice(0, 3)) {
    const btn = menuButton(`Passkey · ${pk.title}`, pk.userName || null, "vw-pk");
    onTrustedPress(btn, () => conditionalPasskeys()?.choose(pk.credentialId, HAS_IO_V2));
    menu.appendChild(btn);
  }

  for (const c of logins.slice(0, 5)) {
    const sub =
      kind === "card" || kind === "identity"
        ? (c.username || null)
        : kind === "otp"
          ? `${c.username || "No username"} · TOTP code`
          : (c.username || "No username") + (c.has_totp ? " · TOTP" : "");
    const btn = menuButton(c.title, sub);
    onTrustedPress(btn, () => {
      lastFocused = input;
      chrome.runtime.sendMessage(
        { type: "INLINE_FILL", itemId: c.id, ioV2Verified: HAS_IO_V2 },
        () => void chrome.runtime.lastError,
      );
    });
    menu.appendChild(btn);
  }

  if (generate) {
    const genBtn = menuButton("Generate strong password", null, "vw-gen");
    onTrustedPress(genBtn, () => {
      chrome.runtime.sendMessage({ type: "INLINE_GENERATE_PASSWORD" }, (res) => {
        if (chrome.runtime.lastError || !res?.ok || typeof res.password !== "string") return;
        // Mirror into the confirm field(s) of the same signup / change form.
        const all = collectVisibleInputs();
        const group = all.includes(input) ? groupOf(input, all) : [input];
        const roles = passwordRoles(group);
        const targets = group.filter((p) => roles.get(p) === "new");
        for (const t of targets.length ? targets : [input]) setNativeInputValue(t, res.password);
      });
    });
    menu.appendChild(genBtn);
  }

  shadow.appendChild(menu);
}

/** A modal <dialog> makes the rest of the page inert and sits in the top layer: render inside it. */
function overlayContainer(input: HTMLInputElement): Element {
  let node: Element = input;
  for (;;) {
    const d = node.closest("dialog");
    if (d?.open && d.matches(":modal")) return d;
    const root = node.getRootNode();
    if (root instanceof ShadowRoot) {
      node = root.host;
      continue;
    }
    return document.documentElement;
  }
}

/** The real focused input, even when it lives inside (closed) shadow roots. */
function deepFocusedInput(ev: Event): HTMLInputElement | null {
  const first = ev.composedPath()[0];
  if (first instanceof HTMLInputElement) return first;
  let a: Element | null = document.activeElement;
  for (let i = 0; a && i < 32; i++) {
    if (a instanceof HTMLInputElement) return a;
    const sr = shadowRootOf(a);
    if (!sr?.activeElement) break;
    a = sr.activeElement;
  }
  return a instanceof HTMLInputElement ? a : null;
}

function requestOverlay(target: HTMLInputElement): void {
  if (!isInViewport(target)) {
    removeInlineOverlay();
    return;
  }
  const loginKind = classifyField(target);
  const structuredKind = loginKind ? null : classifyStructuredField(target);
  const kind: OverlayKind | null = loginKind ?? structuredKind;
  if (!kind) {
    removeInlineOverlay();
    return;
  }
  activeInput = target;
  lastFocused = target;
  chrome.runtime.sendMessage(
    { type: "GET_INLINE_MATCHES", kind: structuredKind ?? "login" },
    (res) => {
      if (chrome.runtime.lastError || !res?.ok || !res.enabled) return;
      if (activeInput !== target) return;
      showInlineOverlay(target, kind, res.candidates ?? [], Boolean(res.unlocked));
    },
  );
}

function isSmallLabelFor(label: HTMLLabelElement, input: HTMLInputElement): boolean {
  if (label.control !== input) return false;
  const lr = label.getBoundingClientRect();
  const ir = input.getBoundingClientRect();
  return lr.height <= Math.max(ir.height * 3, 120) && lr.width <= Math.max(ir.width * 2.5, 500);
}

function pointerHitsInputRect(input: HTMLInputElement, x: number, y: number): boolean {
  if (x < 0 || y < 0) return false;
  const r = input.getBoundingClientRect();
  return x >= r.left - 4 && x <= r.right + 4 && y >= r.top - 4 && y <= r.bottom + 4;
}

function gestureMatchesTarget(gestureTarget: EventTarget | null, input: HTMLInputElement): boolean {
  if (!gestureTarget) return false;
  if (gestureTarget === input) return true;
  if (gestureTarget instanceof Node) {
    const label = gestureTarget instanceof Element ? gestureTarget.closest("label") : gestureTarget.parentElement?.closest("label");
    if (label && isSmallLabelFor(label, input)) return true;
  }
  let root: Node = input.getRootNode();
  while (root instanceof ShadowRoot) {
    if (root.host === gestureTarget) {
      // Closed shadow root retargeted pointerdown to its host: verify pointer landed on the input (or its small label).
      if (pointerHitsInputRect(input, lastTrustedX, lastTrustedY)) return true;
      const hit = typeof root.elementFromPoint === "function" ? root.elementFromPoint(lastTrustedX, lastTrustedY) : null;
      if (hit === input) return true;
      const lbl = hit?.closest("label");
      if (lbl && isSmallLabelFor(lbl, input)) return true;
      return false;
    }
    root = root.host.getRootNode();
  }
  return false;
}

if (FRAME_TRUSTED) {
  document.addEventListener(
    "pointerdown",
    (ev) => {
      if (!ev.isTrusted) return;
      lastTrustedTarget = ev.composedPath()[0] ?? ev.target;
      lastTrustedKind = "pointer";
      lastTrustedAt = Date.now();
      lastTrustedX = ev.clientX;
      lastTrustedY = ev.clientY;
      // If the user clicks an already-focused input (e.g. autofocused by <dialog>.showModal()),
      // `focusin` won't re-fire — open the overlay on this trusted click.
      if (!filling && !overlayGuard.host) {
        const focused = deepFocusedInput(ev);
        if (focused && gestureMatchesTarget(lastTrustedTarget, focused)) {
          requestOverlay(focused);
        }
      }
    },
    true,
  );
  document.addEventListener(
    "keydown",
    (ev) => {
      if (!ev.isTrusted) return;
      if (ev.key === "Tab") {
        lastTrustedTarget = ev.composedPath()[0] ?? ev.target;
        lastTrustedKind = "key";
        lastTrustedAt = Date.now();
      }
    },
    true,
  );
  document.addEventListener(
    "focusin",
    (ev) => {
      if (filling) return;
      const target = deepFocusedInput(ev);
      if (!target) {
        removeInlineOverlay();
        return;
      }
      // Block programmatic `el.focus()` clickjacking & zero-click presence probing.
      const elapsed = Date.now() - lastTrustedAt;
      const related = (ev as FocusEvent).relatedTarget;
      let tabSourceMatches =
        related === null || related === document.body || related === lastTrustedTarget;
      if (!tabSourceMatches && related instanceof Element && lastTrustedTarget instanceof Node) {
        let root: Node = lastTrustedTarget.getRootNode();
        while (root instanceof ShadowRoot) {
          if (root.host === related) {
            tabSourceMatches = true;
            break;
          }
          root = root.host.getRootNode();
        }
      }
      const matchesGesture =
        (lastTrustedKind === "key" && elapsed <= 50 && tabSourceMatches) ||
        (lastTrustedKind === "pointer" && elapsed <= 500 && gestureMatchesTarget(lastTrustedTarget, target));
      if (!matchesGesture) {
        lastFocused = target;
        return;
      }
      requestOverlay(target);
    },
    true,
  );

  // Re-offer passkeys when a conditional request arms while the field already has focus from a trusted gesture.
  (globalThis as Record<string, unknown>).__flarepassConditionalChanged = () => {
    if (
      activeInput &&
      activeInput.isConnected &&
      deepFocusedInput(new Event("x")) === activeInput &&
      Date.now() - lastTrustedAt <= 10_000
    ) {
      requestOverlay(activeInput);
    } else if (overlayGuard.host && !conditionalPasskeys()) {
      removeInlineOverlay();
    }
  };

  document.addEventListener(
    "mousedown",
    (ev) => {
      if (overlayGuard.host && ev.composedPath()[0] !== activeInput && ev.target !== overlayGuard.host) {
        removeInlineOverlay();
      }
    },
    true,
  );

  // Typing means manual entry: get out of the way.
  document.addEventListener(
    "keydown",
    (ev) => {
      if (!overlayGuard.host || filling) return;
      if (ev.key === "Escape" || ev.key.length === 1 || ev.key === "Backspace") removeInlineOverlay();
    },
    true,
  );

  window.addEventListener("scroll", removeInlineOverlay, true);
}

// ---------------------------------------------------------------------------
// Save-on-Submit & Password-Update Shadow DOM Banner
// ---------------------------------------------------------------------------
const bannerGuard = new GuardedShadowHost();

function removeSaveBanner(): void {
  bannerGuard.unmount();
}

function showSavePromptBanner(info: {
  mode: "save" | "update";
  existingId?: string;
  title: string;
  username: string;
  password: string;
  url: string;
}): void {
  const shadow = bannerGuard.mount(document.documentElement, { top: "14px", right: "14px" });

  const style = document.createElement("style");
  style.textContent = `
    .vw-banner {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
      width: 280px;
      background: #141210;
      color: #F4EFEA;
      border: 1px solid #26221E;
      border-radius: 10px;
      box-shadow: 0 12px 32px rgba(0,0,0,0.5);
      padding: 12px;
      font-size: 12px;
    }
    .vw-b-title { font-weight: 600; margin-bottom: 4px; display: flex; align-items: center; gap: 6px; }
    .vw-dot { width: 7px; height: 7px; border-radius: 99px; background: #F6821F; }
    .vw-b-sub { color: #A8A097; font-size: 11px; margin-bottom: 10px; word-break: break-all; }
    .vw-b-actions { display: flex; gap: 6px; }
    button {
      border-radius: 6px; padding: 6px 10px; font-size: 11px; font-weight: 600; cursor: pointer;
      border: 1px solid #26221E; background: #1D1A17; color: #F4EFEA;
    }
    button.primary { background: #F6821F; border-color: #F6821F; color: #0B0A09; flex: 1; }
    button:hover { filter: brightness(1.08); }
  `;
  shadow.appendChild(style);

  const box = document.createElement("div");
  box.className = "vw-banner";

  const title = document.createElement("div");
  title.className = "vw-b-title";
  const dot = document.createElement("span");
  dot.className = "vw-dot";
  title.appendChild(dot);
  title.appendChild(
    document.createTextNode(
      info.mode === "update" ? "Update password in Flarepass?" : "Save login to Flarepass?",
    ),
  );

  const sub = document.createElement("div");
  sub.className = "vw-b-sub";
  sub.textContent = `${info.title} (${info.username || "no username"})`;

  const actions = document.createElement("div");
  actions.className = "vw-b-actions";

  const saveBtn = document.createElement("button");
  saveBtn.className = "primary";
  saveBtn.textContent = info.mode === "update" ? "Update" : "Save";
  saveBtn.onclick = (e) => {
    if (!bannerGuard.isClickAllowed(e)) return;
    chrome.runtime.sendMessage({
      type: "CONFIRM_SAVE_CREDENTIAL",
      mode: info.mode,
      existingId: info.existingId,
      title: info.title,
      username: info.username,
      password: info.password,
      url: info.url,
    });
    removeSaveBanner();
  };

  const neverBtn = document.createElement("button");
  neverBtn.textContent = "Never";
  neverBtn.onclick = (e) => {
    if (!bannerGuard.isClickAllowed(e)) return;
    chrome.runtime.sendMessage({ type: "ADD_NEVER_FILL_DOMAIN", url: info.url });
    removeSaveBanner();
  };

  const closeBtn = document.createElement("button");
  closeBtn.textContent = "×";
  closeBtn.onclick = (e) => {
    if (!e.isTrusted) return;
    removeSaveBanner();
  };

  actions.append(saveBtn, neverBtn, closeBtn);
  box.append(title, sub, actions);
  shadow.appendChild(box);
}

/** Username typed on an earlier identifier-first step of the same SPA flow. */
let rememberedUsername: { value: string; at: number } | null = null;
let lastSubmitKey = "";
let lastSubmitAt = 0;

function hiddenUsername(group: HTMLInputElement[]): string {
  const form = group[0] ? groupRoot(group[0]) : null;
  if (!(form instanceof HTMLFormElement)) return "";
  for (const el of form.querySelectorAll("input")) {
    if (isTrulyVisible(el)) continue;
    if (acTokens(el).includes("username") || (el.type === "hidden" && /^(user(name)?|email|login)$/i.test(el.name))) {
      if (el.value.trim()) return el.value.trim();
    }
  }
  return "";
}

function captureGroup(group: HTMLInputElement[]): void {
  const roles = passwordRoles(group);
  const pws = group.filter((p) => isPasswordLike(p) && p.value.length > 0);
  const userEl = pickUsername(group, group.find(isPasswordLike));
  const typedUser = userEl?.value.trim() ?? "";

  if (pws.length === 0) {
    // Identifier-first step: remember the username for the password step.
    const idEl = group.find((el) => el.value.trim() && classifyField(el) === "username");
    if (idEl) rememberedUsername = { value: idEl.value.trim(), at: Date.now() };
    return;
  }

  const news = pws.filter((p) => roles.get(p) === "new");
  const cur = pws.find((p) => roles.get(p) === "current");
  let password: string;
  let currentPassword = "";
  if (news.length > 0) {
    password = news[0]!.value;
    if (news.some((n) => n.value !== password)) return; // confirm mismatch: page will reject it
    currentPassword = cur?.value ?? "";
  } else {
    password = (cur ?? pws[0]!).value;
  }

  const remembered =
    rememberedUsername && Date.now() - rememberedUsername.at < 10 * 60_000 ? rememberedUsername.value : "";
  const username = typedUser || hiddenUsername(group) || remembered;

  const key = `${username}\u0000${password}`;
  if (key === lastSubmitKey && Date.now() - lastSubmitAt < 4000) return;
  lastSubmitKey = key;
  lastSubmitAt = Date.now();

  chrome.runtime.sendMessage(
    {
      type: "CREDENTIAL_SUBMITTED",
      username,
      password,
      currentPassword,
      title: document.title || window.location.hostname,
    },
    (res) => {
      if (chrome.runtime.lastError || !res?.ok || !res.prompt) return;
      showSavePromptBanner(res.prompt);
    },
  );
}

function groupForElement(el: Element): HTMLInputElement[] {
  const all = collectVisibleInputs();
  const root = groupRoot(el);
  return all.filter((x) => groupRoot(x) === root);
}

if (FRAME_TRUSTED) {
  document.addEventListener(
    "submit",
    (ev) => {
      if (!ev.isTrusted) return;
      const form = ev.composedPath()[0];
      if (!(form instanceof HTMLFormElement)) return;
      const all = collectVisibleInputs();
      captureGroup(all.filter((x) => groupRoot(x) === form));
    },
    true,
  );

  // SPA logins often never fire `submit` (button click → fetch).
  document.addEventListener(
    "click",
    (ev) => {
      if (!ev.isTrusted) return;
      const path = ev.composedPath();
      const btn = path.find(
        (n): n is HTMLElement =>
          n instanceof HTMLElement &&
          (n instanceof HTMLButtonElement ||
            (n instanceof HTMLInputElement && (n.type === "submit" || n.type === "button")) ||
            n.getAttribute("role") === "button"),
      );
      if (!btn) return;
      const isSubmit =
        (btn instanceof HTMLButtonElement && btn.type === "submit") ||
        (btn instanceof HTMLInputElement && btn.type === "submit");
      const label = (btn instanceof HTMLInputElement ? btn.value : btn.textContent ?? "").trim().toLowerCase();
      if (/(show|hide|reveal|toggle|forgot|cancel|back)/.test(label)) return;
      if (!isSubmit && !SUBMIT_TEXT_RE.test(label)) return;
      captureGroup(groupForElement(btn));
    },
    true,
  );

  document.addEventListener(
    "keydown",
    (ev) => {
      if (!ev.isTrusted || ev.key !== "Enter") return;
      const el = deepFocusedInput(ev);
      if (el && (isPasswordLike(el) || classifyField(el) === "username")) captureGroup(groupForElement(el));
    },
    true,
  );
}

// ---------------------------------------------------------------------------
// Background -> Content Fill Listener
// ---------------------------------------------------------------------------
chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg?.type !== "FILL_CREDENTIALS") return;

  if (
    !FRAME_TRUSTED ||
    typeof msg.expectedOrigin !== "string" ||
    window.origin !== msg.expectedOrigin
  ) {
    sendResponse({ ok: false, filled: false, error: "Origin mismatch" });
    return;
  }

  void applyFill(msg as FillPayload).then(
    (filled) => sendResponse({ ok: true, filled }),
    () => sendResponse({ ok: false, filled: false }),
  );
  return true;
});
