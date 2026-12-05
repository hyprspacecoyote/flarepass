/**
 * Flarepass autofill/passkey gauntlet harness.
 *
 * - Launches headless Chromium (new headless, `channel: "chromium"`) with the REAL built MV3
 *   extension from dist/chrome.
 * - Runs a tiny mock Flarepass API (sync + item PUT) on 127.0.0.1 so the real background store
 *   hydrates, matches, saves and encrypts exactly as in production.
 * - Serves every fixture origin (https://accounts.acme-bank.com, https://evil.github.io, …) via
 *   Playwright request interception, so real origins / PSL rules apply with zero network.
 * - Drives the extension's closed-shadow-DOM UI through CDP `DOM.getDocument({pierce:true})` and
 *   real (trusted) mouse clicks. Nothing in the extension is test-aware.
 */
import http from "node:http";
import { resolve } from "node:path";
import { webcrypto } from "node:crypto";
import { build } from "esbuild";
import { compile } from "svelte/compiler";
import { readFileSync } from "node:fs";
import { chromium, type BrowserContext, type CDPSession, type Frame, type Page, type Worker } from "playwright";
import { bytesToBase64, decryptEntry, encryptItem, totpNow } from "./core-node.js";
import type { EncryptedItem, VaultItem } from "../src/lib/types.js";

const EXT_DIR = resolve(import.meta.dirname, "../dist/chrome");
const APPS_DIR = resolve(import.meta.dirname, "apps");

export const TOTP_SECRET = "JBSWY3DPEHPK3PXP";

export interface Cred {
  site: string;
  username: string;
  password: string;
}

export function credFor(site: string): Cred {
  return { site, username: `alice@${site}`, password: `Pw-${site}-S3cret!9` };
}

// ---------------------------------------------------------------------------
// Framework bundles
// ---------------------------------------------------------------------------
async function bundleApps(): Promise<Record<string, string>> {
  const sveltePlugin = {
    name: "svelte",
    setup(b: import("esbuild").PluginBuild) {
      b.onLoad({ filter: /\.svelte$/ }, (args) => {
        const out = compile(readFileSync(args.path, "utf8"), { generate: "client", filename: args.path });
        return { contents: out.js.code, loader: "js" as const, resolveDir: APPS_DIR };
      });
    },
  };
  const out: Record<string, string> = {};
  for (const name of ["react", "vue", "svelte", "angular", "lit"]) {
    const res = await build({
      entryPoints: [resolve(APPS_DIR, `${name}.js`)],
      bundle: true,
      write: false,
      format: "iife",
      platform: "browser",
      conditions: ["browser", "production"],
      define: { "process.env.NODE_ENV": '"production"', __VUE_OPTIONS_API__: "true", __VUE_PROD_DEVTOOLS__: "false", __VUE_PROD_HYDRATION_MISMATCH_DETAILS__: "false", ngDevMode: "false" },
      minify: true,
      plugins: [sveltePlugin],
      logLevel: "silent",
    });
    out[`/__fx/${name}.js`] = res.outputFiles[0]!.text;
  }
  return out;
}

// ---------------------------------------------------------------------------
// Mock Flarepass API
// ---------------------------------------------------------------------------
export interface PutRecord {
  id: string;
  body: { item_revision: number; nonce_b64: string; ciphertext_b64: string; version: string; updated_at: string };
}

function startMockApi(): Promise<{ origin: string; puts: PutRecord[]; close: () => void }> {
  const puts: PutRecord[] = [];
  let seq = 100;
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const send = (code: number, body: unknown) => {
        res.writeHead(code, {
          "content-type": "application/json",
          "access-control-allow-origin": "*",
          "access-control-allow-headers": "*",
          "access-control-allow-methods": "*",
        });
        res.end(JSON.stringify(body));
      };
      if (req.method === "OPTIONS") return send(204, {});
      const url = new URL(req.url ?? "/", "http://x");
      if (url.pathname === "/api/sync") return send(200, { latest_sync_seq: 0, items: [] });
      const m = url.pathname.match(/^\/api\/items\/(.+)$/);
      if (m && req.method === "PUT") {
        const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        puts.push({ id: decodeURIComponent(m[1]!), body });
        return send(200, { id: m[1], item_revision: body.item_revision, sync_seq: ++seq });
      }
      if (url.pathname === "/api/logout") return send(200, { ok: true });
      return send(404, { error: "not found" });
    });
  });
  return new Promise((ok) =>
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address() as { port: number };
      ok({ origin: `http://127.0.0.1:${addr.port}`, puts, close: () => server.close() });
    }),
  );
}

// ---------------------------------------------------------------------------
// Gauntlet session
// ---------------------------------------------------------------------------
export interface SitePages {
  [url: string]: string;
}

export class Gauntlet {
  context!: BrowserContext;
  sw!: Worker;
  vaultKey = webcrypto.getRandomValues(new Uint8Array(32));
  api!: Awaited<ReturnType<typeof startMockApi>>;
  pages: SitePages = {};
  libs: Record<string, string> = {};
  items: VaultItem[] = [];
  /** An extension page used to talk to the background the way the toolbar popup does. */
  popup?: Page;

  async start(items: VaultItem[]): Promise<void> {
    this.items = items;
    this.libs = await bundleApps();
    this.api = await startMockApi();
    this.context = await chromium.launchPersistentContext("", {
      channel: "chromium",
      headless: true,
      viewport: { width: 1100, height: 800 },
      args: [`--disable-extensions-except=${EXT_DIR}`, `--load-extension=${EXT_DIR}`],
    });
    const isOurs = (w: Worker) => w.url().startsWith("chrome-extension://") && w.url().endsWith("/background.js");
    this.sw =
      this.context.serviceWorkers().find(isOurs) ??
      (await this.context.waitForEvent("serviceworker", { predicate: isOurs }));
    for (let i = 0; i < 50; i++) {
      if (await this.sw.evaluate(() => Boolean(globalThis.chrome?.storage?.local)).catch(() => false)) break;
      await new Promise((r) => setTimeout(r, 100));
    }

    await this.context.route(/^https?:\/\/(?!127\.0\.0\.1)/, async (route) => {
      const url = new URL(route.request().url());
      const lib = this.libs[url.pathname];
      if (lib) return route.fulfill({ status: 200, contentType: "text/javascript", body: lib });
      const key = `${url.origin}${url.pathname}`;
      const body = this.pages[key];
      if (body === undefined) return route.fulfill({ status: 404, contentType: "text/plain", body: "not found" });
      return route.fulfill({ status: 200, contentType: "text/html; charset=utf-8", body });
    });

    const encrypted: EncryptedItem[] = [];
    for (const it of items) {
      encrypted.push(encryptItem(this.vaultKey, it, 1, it.updated_at));
    }
    await this.sw.evaluate(
      async ({ meta, encrypted, session, settings }) => {
        const batch: Record<string, unknown> = { vw_meta_v2: meta, vw_settings_v1: settings };
        for (const e of encrypted) batch[`vw_item:${e.id}`] = e;
        await chrome.storage.local.set(batch);
        await chrome.storage.session.set({ vw_session_keys_v1: session });
      },
      {
        meta: { serverOrigin: this.api.origin, pinnedKdf: null, metadata: null, lastSyncSeq: 0, lockTimeoutMinutes: 0 },
        encrypted,
        session: { vaultKeyB64: bytesToBase64(this.vaultKey), token: "gauntlet-token", unlockedAt: Date.now() },
        settings: {
          auto_lock_minutes: 0,
          lock_on_browser_restart: false,
          biometric_unlock_enabled: false,
          pin_unlock_enabled: false,
          pin_require_master_on_restart: false,
          clipboard_clear_seconds: 0,
          auto_copy_totp_on_fill: false,
          totp_rollover_seconds: 5,
          inline_overlay_enabled: true,
          save_prompt_enabled: true,
          never_fill_domains: [],
          trash_retention_days: 30,
        },
      },
    );
  }

  async stop(): Promise<void> {
    await this.context?.close();
    this.api?.close();
  }

  /** Decrypts the most recent item PUT the extension sent to the API. */
  async lastPut(sinceCount: number): Promise<VaultItem | null> {
    const p = this.api.puts[this.api.puts.length - 1];
    if (!p || this.api.puts.length <= sinceCount) return null;
    const entry = decryptEntry(this.vaultKey, {
      id: p.id,
      revision: p.body.item_revision,
      version: p.body.version,
      nonce_b64: p.body.nonce_b64,
      ciphertext_b64: p.body.ciphertext_b64,
      deleted: false,
      updated_at: p.body.updated_at,
    });
    if (entry.kind !== "item") throw new Error("unexpected tombstone PUT");
    return entry.item;
  }

  async newTest(): Promise<T> {
    const page = await this.context.newPage();
    if (process.env.GAUNTLET_DEBUG) {
      page.on("console", (m) => console.log(`  [console] ${m.text()}`));
      page.on("pageerror", (e) => console.log(`  [pageerror] ${e.message}`));
    }
    const cdp = await this.context.newCDPSession(page);
    return new T(this, page, cdp);
  }
}

// ---------------------------------------------------------------------------
// CDP-pierced DOM helpers (sees closed shadow roots + same-process iframes)
// ---------------------------------------------------------------------------
interface CdpNode {
  nodeId: number;
  backendNodeId: number;
  nodeName: string;
  nodeType: number;
  nodeValue?: string;
  attributes?: string[];
  children?: CdpNode[];
  shadowRoots?: CdpNode[];
  contentDocument?: CdpNode;
  templateContent?: CdpNode;
}

export interface UiNode {
  node: CdpNode;
  attrs: Record<string, string>;
  text: string;
  /** Class list of the nearest Flarepass container (vw-menu / vw-banner) if inside one. */
  inVw: string | null;
}

function attrMap(n: CdpNode): Record<string, string> {
  const out: Record<string, string> = {};
  const a = n.attributes ?? [];
  for (let i = 0; i < a.length; i += 2) out[a[i]!] = a[i + 1]!;
  return out;
}

function textOf(n: CdpNode): string {
  if (n.nodeType === 3) return n.nodeValue ?? "";
  if (n.nodeName === "STYLE" || n.nodeName === "SCRIPT") return "";
  return (n.children ?? []).map(textOf).join("");
}

export type Match = Partial<Record<string, string | RegExp>> & { tag?: string; text?: string | RegExp };

function matches(u: UiNode, m: Match): boolean {
  if (m.tag && u.node.nodeName !== m.tag.toUpperCase()) return false;
  for (const [k, v] of Object.entries(m)) {
    if (k === "tag" || v === undefined) continue;
    const actual = k === "text" ? u.text.trim() : u.attrs[k];
    if (actual === undefined) return false;
    if (v instanceof RegExp ? !v.test(actual) : actual !== v) return false;
  }
  return true;
}

export class T {
  log: string[] = [];
  constructor(
    public g: Gauntlet,
    public page: Page,
    public cdp: CDPSession,
  ) {}

  async goto(url: string): Promise<void> {
    await this.page.goto(url, { waitUntil: "load" });
    await this.page.waitForTimeout(150);
  }

  async tree(): Promise<UiNode[]> {
    const { root } = (await this.cdp.send("DOM.getDocument", { depth: -1, pierce: true })) as { root: CdpNode };
    const out: UiNode[] = [];
    const walk = (n: CdpNode, vw: string | null) => {
      const attrs = attrMap(n);
      let inVw = vw;
      if (n.nodeType === 1) {
        const cls = attrs.class ?? "";
        if (/\bvw-(menu|banner)\b/.test(cls)) inVw = cls;
        out.push({ node: n, attrs, text: textOf(n), inVw });
      }
      for (const c of n.children ?? []) walk(c, inVw);
      for (const s of n.shadowRoots ?? []) walk(s, inVw);
      if (n.contentDocument) walk(n.contentDocument, inVw);
      if (n.templateContent) walk(n.templateContent, inVw);
    };
    walk(root, null);
    return out;
  }

  async find(m: Match): Promise<UiNode[]> {
    return (await this.tree()).filter((u) => matches(u, m));
  }

  async box(u: UiNode): Promise<{ x: number; y: number; w: number; h: number } | null> {
    try {
      const { model } = (await this.cdp.send("DOM.getBoxModel", { backendNodeId: u.node.backendNodeId })) as {
        model: { border: number[]; width: number; height: number };
      };
      const b = model.border;
      return { x: b[0]!, y: b[1]!, w: model.width, h: model.height };
    } catch {
      return null;
    }
  }

  async clickNode(u: UiNode): Promise<void> {
    await this.cdp.send("DOM.scrollIntoViewIfNeeded", { backendNodeId: u.node.backendNodeId }).catch(() => {});
    const b = await this.box(u);
    if (!b) throw new Error(`no box for ${u.node.nodeName} ${JSON.stringify(u.attrs)}`);
    await this.page.mouse.click(b.x + Math.min(b.w / 2, 30), b.y + b.h / 2);
  }

  /** Real trusted click on the first element matching `m` (pierces shadow roots + iframes). */
  async click(m: Match, nth = 0): Promise<void> {
    const deadline = Date.now() + 4000;
    for (;;) {
      const found = (await this.find(m)).filter((u) => !u.inVw);
      const u = found[nth];
      if (u && (await this.box(u))) {
        await this.clickNode(u);
        await this.page.waitForTimeout(60);
        return;
      }
      if (Date.now() > deadline) throw new Error(`element not found: ${JSON.stringify(m, (_k, v) => (v instanceof RegExp ? String(v) : v))}`);
      await this.page.waitForTimeout(100);
    }
  }

  async type(m: Match, text: string): Promise<void> {
    await this.click(m);
    await this.page.keyboard.press("ControlOrMeta+A");
    await this.page.keyboard.type(text, { delay: 2 });
  }

  /** Live `.value` of the first matching input. */
  async value(m: Match, nth = 0): Promise<string> {
    const u = (await this.find({ tag: "input", ...m }))[nth];
    if (!u) throw new Error(`input not found: ${JSON.stringify(m)}`);
    const { object } = (await this.cdp.send("DOM.resolveNode", { backendNodeId: u.node.backendNodeId })) as {
      object: { objectId: string };
    };
    const r = (await this.cdp.send("Runtime.callFunctionOn", {
      objectId: object.objectId,
      functionDeclaration: "function(){return this.value}",
      returnByValue: true,
    })) as { result: { value: string } };
    return r.result.value;
  }

  /** Snapshot of every input/textarea value on the page (all frames, all shadow roots). */
  async allValues(): Promise<string[]> {
    const nodes = (await this.tree()).filter((u) => !u.inVw && (u.node.nodeName === "INPUT" || u.node.nodeName === "TEXTAREA"));
    const out: string[] = [];
    for (const u of nodes) {
      try {
        const { object } = (await this.cdp.send("DOM.resolveNode", { backendNodeId: u.node.backendNodeId })) as {
          object: { objectId: string };
        };
        const r = (await this.cdp.send("Runtime.callFunctionOn", {
          objectId: object.objectId,
          functionDeclaration: "function(){return this.type==='checkbox'||this.type==='radio'?String(this.checked):this.value}",
          returnByValue: true,
        })) as { result: { value: string } };
        out.push(`${u.attrs.name ?? u.attrs.id ?? u.node.nodeName}=${r.result.value}`);
      } catch {
        // detached
      }
    }
    return out;
  }

  // ----- Flarepass UI --------------------------------------------------
  async overlayItems(): Promise<UiNode[]> {
    return (await this.tree()).filter((u) => u.inVw?.includes("vw-menu") && u.node.nodeName === "BUTTON");
  }

  async overlayVisible(): Promise<boolean> {
    return (await this.tree()).some((u) => /\bvw-menu\b/.test(u.attrs.class ?? ""));
  }

  async waitOverlay(timeout = 2500): Promise<UiNode[]> {
    const deadline = Date.now() + timeout;
    for (;;) {
      const items = await this.overlayItems();
      if (items.length > 0) return items;
      if (Date.now() > deadline) throw new Error("inline overlay did not appear");
      await this.page.waitForTimeout(80);
    }
  }

  /** Overlay hosts in EVERY frame, including out-of-process (cross-site) iframes CDP-pierce can't see. */
  async overlayInAnyFrame(): Promise<boolean> {
    for (const fr of this.page.frames()) {
      const hit = await fr
        .evaluate(() =>
          [...document.querySelectorAll("html > div, dialog > div")].some(
            (d) => (d as HTMLElement).style.zIndex === "2147483647" && (d as HTMLElement).style.right !== "14px",
          ),
        )
        .catch(() => false);
      if (hit) return true;
    }
    return false;
  }

  async expectNoOverlay(ms = 450): Promise<void> {
    const deadline = Date.now() + ms;
    while (Date.now() < deadline) {
      if ((await this.overlayVisible()) || (await this.overlayInAnyFrame())) throw new Error("FALSE POSITIVE: inline overlay appeared");
      await this.page.waitForTimeout(90);
    }
  }

  /** Clicks the overlay entry whose text matches. */
  async pick(text: string | RegExp): Promise<void> {
    const items = await this.waitOverlay();
    const it = items.find((u) => (typeof text === "string" ? u.text.includes(text) : text.test(u.text)));
    if (!it) throw new Error(`overlay entry ${String(text)} not found in [${items.map((i) => i.text).join(" | ")}]`);
    // Respect anti-clickjacking minimum display duration (250ms).
    await this.page.waitForTimeout(270);
    await this.clickNode(it);
    await this.page.waitForTimeout(250);
  }

  async bannerVisible(): Promise<boolean> {
    return (await this.tree()).some((u) => /\bvw-banner\b/.test(u.attrs.class ?? ""));
  }

  async waitBanner(timeout = 2500): Promise<UiNode[]> {
    const deadline = Date.now() + timeout;
    for (;;) {
      const nodes = (await this.tree()).filter((u) => u.inVw?.includes("vw-banner"));
      if (nodes.length) return nodes;
      if (Date.now() > deadline) throw new Error("save banner did not appear");
      await this.page.waitForTimeout(80);
    }
  }

  async expectNoBanner(ms = 700): Promise<void> {
    const deadline = Date.now() + ms;
    while (Date.now() < deadline) {
      if (await this.bannerVisible()) throw new Error("FALSE POSITIVE: save banner appeared");
      await this.page.waitForTimeout(100);
    }
  }

  /** Clicks the banner's primary (Save / Update) button and returns the decrypted PUT. */
  async acceptBanner(expectMode: "Save" | "Update"): Promise<VaultItem> {
    const nodes = await this.waitBanner();
    const btn = nodes.find((u) => u.node.nodeName === "BUTTON" && /primary/.test(u.attrs.class ?? ""));
    if (!btn) throw new Error("banner primary button missing");
    if (btn.text.trim() !== expectMode) throw new Error(`banner mode ${btn.text.trim()} != ${expectMode}`);
    // Respect anti-clickjacking minimum display duration (250ms).
    await this.page.waitForTimeout(270);
    const before = this.g.api.puts.length;
    await this.clickNode(btn);
    const deadline = Date.now() + 3000;
    for (;;) {
      const item = await this.g.lastPut(before);
      if (item) return item;
      if (Date.now() > deadline) throw new Error("banner accept did not save to API");
      await this.page.waitForTimeout(80);
    }
  }

  // ----- Fixture state --------------------------------------------------
  frameFor(urlPart?: string): Frame {
    if (!urlPart) return this.page.mainFrame();
    // "#n" = n-th frame (opaque-origin sandboxed frames report an empty URL to Playwright).
    if (urlPart.startsWith("#")) {
      const fr = this.page.frames()[Number(urlPart.slice(1))];
      if (!fr) throw new Error(`frame ${urlPart} not found`);
      return fr;
    }
    const f = this.page.frames().find((fr) => fr.url().includes(urlPart));
    if (!f) throw new Error(`frame ${urlPart} not found in [${this.page.frames().map((fr) => fr.url()).join(", ")}]`);
    return f;
  }

  async submitted(frameUrlPart?: string, timeout = 2500): Promise<Record<string, string>> {
    const fr = this.frameFor(frameUrlPart);
    const deadline = Date.now() + timeout;
    for (;;) {
      const v = await fr.evaluate(() => (window as unknown as { __submitted?: Record<string, string> }).__submitted ?? null);
      if (v) return v;
      if (Date.now() > deadline) throw new Error("app did not record a submission");
      await this.page.waitForTimeout(80);
    }
  }

  /**
   * Sends a runtime message as the toolbar popup does (from a trusted extension page), with
   * `tabId` filled in for the tab showing `url` (default: this fixture's page).
   */
  async asPopup<R = Record<string, unknown>>(msg: Record<string, unknown>, url = this.page.url()): Promise<R> {
    if (!this.g.popup || this.g.popup.isClosed()) {
      this.g.popup = await this.g.context.newPage();
      await this.g.popup.goto(`chrome-extension://${new URL(this.g.sw.url()).host}/src/popup/index.html`);
    }
    return this.g.popup.evaluate(
      async ({ msg, url }) => {
        const tab = (await chrome.tabs.query({})).find((t) => t.url === url);
        if (!tab?.id) throw new Error(`tab not found for ${url}`);
        return chrome.runtime.sendMessage({ ...msg, tabId: tab.id, tabUrl: url });
      },
      { msg, url },
    ) as Promise<R>;
  }

  /** Sends FILL_CREDENTIALS straight to the tab's top frame from the service worker (popup/shortcut path). */
  async forceFill(payload: Record<string, unknown>, expectedOrigin?: string): Promise<{ ok?: boolean; filled?: boolean } | undefined> {
    const url = this.page.url();
    return this.g.sw.evaluate(
      async ({ url, payload, expectedOrigin }) => {
        const tabs = await chrome.tabs.query({});
        const tab = tabs.find((t) => t.url === url);
        if (!tab?.id) throw new Error(`tab not found for ${url}`);
        return chrome.tabs.sendMessage(
          tab.id,
          { type: "FILL_CREDENTIALS", expectedOrigin: expectedOrigin ?? new URL(url).origin, ...payload },
          { frameId: 0 },
        );
      },
      { url, payload, expectedOrigin },
    );
  }

  async close(): Promise<void> {
    await this.page.close().catch(() => {});
  }
}

export async function currentTotp(): Promise<string[]> {
  const now = Math.floor(Date.now() / 1000);
  const cfg = { secret: TOTP_SECRET, digits: 6, period: 30, algorithm: "SHA1" as const };
  const a = totpNow(cfg, 0, now);
  const b = totpNow(cfg, 0, now + 30);
  const c = totpNow(cfg, 0, now - 30);
  return [a.code, b.code, c.code];
}

export function assert(cond: unknown, msg: string): asserts cond {
  if (!cond) throw new Error(msg);
}

export function eq(actual: unknown, expected: unknown, what: string): void {
  if (JSON.stringify(actual) !== JSON.stringify(expected)) {
    throw new Error(`${what}: expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
  }
}
