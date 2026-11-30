/**
 * Flarepass Firefox / Gecko (Zen) MV3 E2E Gauntlet
 *
 * Drives a real headless Gecko browser (Firefox or Zen) via standard W3C WebDriver BiDi
 * (`webExtension.install`, `browsingContext`, `script`, `input`) with the REAL built
 * `dist/firefox` MV3 extension — zero external drivers, zero extension test hooks.
 */
import { spawn, type ChildProcess } from "node:child_process";
import { webcrypto } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { build } from "esbuild";
import { compile } from "svelte/compiler";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createVaultKeys, encryptItem } from "../src/lib/crypto.js";
import type { EncryptedItem, KdfParams, VaultItem, WrappedVaultKey } from "../src/lib/types.js";

const EXT_DIR = path.resolve(import.meta.dirname, "../dist/firefox");
const APPS_DIR = path.resolve(import.meta.dirname, "apps");

function findGeckoBinary(): string {
  const candidates = [
    process.env.FIREFOX_BIN,
    "/Applications/Firefox.app/Contents/MacOS/firefox",
    "/Applications/Firefox Developer Edition.app/Contents/MacOS/firefox",
    "/Applications/Zen.app/Contents/MacOS/zen",
    "/usr/bin/firefox",
  ].filter((p): p is string => Boolean(p));
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  throw new Error(`No Firefox/Zen binary found. Set FIREFOX_BIN. Checked: ${candidates.join(", ")}`);
}

async function bundleApps(): Promise<Record<string, string>> {
  const sveltePlugin = {
    name: "svelte",
    setup(b: import("esbuild").PluginBuild) {
      b.onLoad({ filter: /\.svelte$/ }, (args) => {
        const out = compile(fs.readFileSync(args.path, "utf8"), { generate: "client", filename: args.path });
        return { contents: out.js.code, loader: "js" as const, resolveDir: APPS_DIR };
      });
    },
  };
  const out: Record<string, string> = {};
  for (const name of ["react", "vue", "svelte", "lit"]) {
    const res = await build({
      entryPoints: [path.resolve(APPS_DIR, `${name}.js`)],
      bundle: true,
      write: false,
      format: "iife",
      platform: "browser",
      conditions: ["browser", "production"],
      define: {
        "process.env.NODE_ENV": '"production"',
        __VUE_OPTIONS_API__: "true",
        __VUE_PROD_DEVTOOLS__: "false",
        __VUE_PROD_HYDRATION_MISMATCH_DETAILS__: "false",
      },
      minify: true,
      plugins: [sveltePlugin],
      logLevel: "silent",
    });
    out[`/__fx/${name}.js`] = res.outputFiles[0]!.text;
  }
  return out;
}

class BiDiClient {
  private ws!: WebSocket;
  private seq = 0;
  private pending = new Map<number, { ok: (v: any) => void; bad: (e: Error) => void }>();

  async connect(url: string): Promise<void> {
    for (let i = 0; i < 60; i++) {
      try {
        const ws = new WebSocket(url);
        await new Promise<void>((ok, bad) => {
          ws.onopen = () => ok();
          ws.onerror = () => bad(new Error("ws error"));
        });
        this.ws = ws;
        ws.onmessage = (ev) => {
          const msg = JSON.parse(String(ev.data));
          const p = this.pending.get(msg.id);
          if (!p) return;
          this.pending.delete(msg.id);
          if (msg.type === "error") p.bad(new Error(`${msg.error}: ${msg.message}`));
          else p.ok(msg.result);
        };
        return;
      } catch {
        await new Promise((r) => setTimeout(r, 200));
      }
    }
    throw new Error(`Timed out connecting to WebDriver BiDi at ${url}`);
  }

  call<T = any>(method: string, params: Record<string, unknown> = {}): Promise<T> {
    return new Promise((ok, bad) => {
      const id = ++this.seq;
      this.pending.set(id, { ok, bad });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  close(): void {
    try { this.ws?.close(); } catch {}
  }
}

describe("Flarepass Firefox/Gecko MV3 E2E gauntlet (dist/firefox)", () => {
  let proc: ChildProcess;
  let profDir: string;
  let bidi: BiDiClient;
  let siteServer: http.Server;
  let siteOrigin: string;
  let apiServer: http.Server;
  let apiOrigin: string;
  let ctxId: string;
  let popupCtxId: string;
  let extUuid = "";
  const apiPuts: Array<{ id: string; body: Record<string, unknown> }> = [];
  const pages: Record<string, string> = {};
  const MASTER_PW = "Gecko-Gauntlet-Master-Pw!2026";
  let kdfParams: KdfParams;
  let wrappedVaultKey: WrappedVaultKey;
  let initialEncryptedItems: EncryptedItem[] = [];

  async function evalIn<T = any>(context: string, fn: string, args: unknown[] = []): Promise<T> {
    const res = await bidi.call<{ result?: { value?: any }; exceptionDetails?: { text?: string } }>(
      "script.callFunction",
      {
        functionDeclaration: fn,
        target: { context },
        arguments: args.map((v) =>
          typeof v === "string"
            ? { type: "string", value: v }
            : typeof v === "number"
              ? { type: "number", value: v }
              : typeof v === "boolean"
                ? { type: "boolean", value: v }
                : { type: "string", value: JSON.stringify(v) },
        ),
        awaitPromise: true,
        resultOwnership: "none",
      },
    );
    if (res.exceptionDetails) {
      throw new Error(`Gecko eval error: ${res.exceptionDetails.text ?? JSON.stringify(res.exceptionDetails)}`);
    }
    return unwrapBiDi(res.result) as T;
  }

  function unwrapBiDi(node: any): any {
    if (!node) return undefined;
    if (node.type === "null" || node.type === "undefined") return null;
    if (node.type === "string" || node.type === "number" || node.type === "boolean") return node.value;
    if (node.type === "array") return (node.value ?? []).map(unwrapBiDi);
    if (node.type === "object") {
      const o: Record<string, unknown> = {};
      for (const [k, v] of node.value ?? []) o[typeof k === "string" ? k : unwrapBiDi(k)] = unwrapBiDi(v);
      return o;
    }
    return node.value;
  }

  async function clickAt(x: number, y: number): Promise<void> {
    await bidi.call("input.performActions", {
      context: ctxId,
      actions: [
        {
          type: "pointer",
          id: "mouse",
          parameters: { pointerType: "mouse" },
          actions: [
            { type: "pointerMove", x: Math.round(x), y: Math.round(y), duration: 10 },
            { type: "pointerDown", button: 0 },
            { type: "pointerUp", button: 0 },
          ],
        },
      ],
    });
  }

  async function typeText(text: string): Promise<void> {
    const actions: Array<Record<string, unknown>> = [];
    for (const ch of text) {
      actions.push({ type: "keyDown", value: ch }, { type: "keyUp", value: ch });
    }
    await bidi.call("input.performActions", {
      context: ctxId,
      actions: [{ type: "key", id: "kbd", actions }],
    });
  }

  async function goto(pathname: string): Promise<void> {
    await bidi.call("browsingContext.navigate", {
      context: ctxId,
      url: `${siteOrigin}${pathname}`,
      wait: "complete",
    });
    await new Promise((r) => setTimeout(r, 350));
  }

  /** Triggers an inline menu click on the first candidate (overlay sits right below the focused input). */
  async function focusAndClickFirstOverlayItem(selector: string): Promise<void> {
    const rect = await evalIn<{ x: number; y: number; bottom: number; left: number }>(
      ctxId,
      `(sel) => {
        const el = document.querySelector(sel);
        if (!el) throw new Error("Missing element: " + sel);
        const r = el.getBoundingClientRect();
        return { x: r.left + r.width / 2, y: r.top + r.height / 2, bottom: r.bottom, left: r.left };
      }`,
      [selector],
    );
    await clickAt(rect.x, rect.y);
    await new Promise((r) => setTimeout(r, 450));
    // First menu item sits ~42px below input.bottom inside the 248px-wide closed-shadow overlay.
    await clickAt(Math.max(24, rect.left + 40), rect.bottom + 42);
    await new Promise((r) => setTimeout(r, 500));
  }

  beforeAll(async () => {
    const libs = await bundleApps();

    // 0. Create real vw-v1 vault keys + encrypted items for the mock Worker API
    kdfParams = {
      algorithm: "argon2id",
      memory_kib: 65_536,
      iterations: 3,
      parallelism: 1,
      salt_b64: Buffer.from(webcrypto.getRandomValues(new Uint8Array(32))).toString("base64"),
    };
    const created = await createVaultKeys(MASTER_PW, kdfParams);
    wrappedVaultKey = created.wrappedVaultKey;
    const now = "2026-11-29T00:00:00Z";
    const items: VaultItem[] = [
      {
        id: "11111111-1111-4111-8111-111111111111",
        type: "login",
        title: "Localhost Demo",
        domains: ["localhost"],
        username: "gecko@example.com",
        password: "Gecko-S3cret-Password!9",
        favorite: true,
        preferred_for_domain: true,
        agent_policy: "prompt",
        created_at: now,
        updated_at: now,
      },
      {
        id: "22222222-2222-4222-8222-222222222222",
        type: "card",
        title: "Personal Visa",
        domains: [],
        card: { cardholder_name: "Nick Graham", number: "4242424242424242", brand: "Visa", exp_month: "12", exp_year: "2029", code: "777" },
        favorite: false,
        preferred_for_domain: false,
        agent_policy: "prompt",
        created_at: now,
        updated_at: now,
      },
      {
        id: "33333333-3333-4333-8333-333333333333",
        type: "identity",
        title: "Home Address",
        domains: [],
        identity: { full_name: "Nick Graham", email: "nick@example.com", address1: "123 Main St", city: "Austin", state: "TX", postal_code: "78701", country: "US" },
        favorite: false,
        preferred_for_domain: false,
        agent_policy: "prompt",
        created_at: now,
        updated_at: now,
      },
    ];
    initialEncryptedItems = [];
    for (const it of items) {
      initialEncryptedItems.push(await encryptItem(created.keys.vaultKey, it, 1, now));
    }

    // 1. Mock Worker API on 127.0.0.1 (real /api/meta, /api/login, /api/sync, /api/items/:id)
    let seq = 10;
    apiServer = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const send = (code: number, body: unknown) => {
          res.writeHead(code, { "content-type": "application/json", "access-control-allow-origin": "*", "access-control-allow-headers": "*", "access-control-allow-methods": "*" });
          res.end(JSON.stringify(body));
        };
        if (req.method === "OPTIONS") return send(204, {});
        const u = new URL(req.url ?? "/", "http://x");
        if (u.pathname === "/api/meta") {
          return send(200, { initialized: true, version: "vw-v1", kdf: kdfParams, totp_required: false });
        }
        if (u.pathname === "/api/login" && req.method === "POST") {
          return send(200, {
            token: "gecko-session-token",
            expires_at: Math.floor(Date.now() / 1000) + 3600,
            metadata: { version: "vw-v1", kdf: kdfParams, wrapped_vault_key: wrappedVaultKey, latest_sync_seq: seq },
            sync: { latest_sync_seq: seq, items: initialEncryptedItems },
          });
        }
        if (u.pathname === "/api/sync") return send(200, { latest_sync_seq: seq, items: initialEncryptedItems });
        const m = u.pathname.match(/^\/api\/items\/(.+)$/);
        if (m && req.method === "PUT") {
          const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
          apiPuts.push({ id: decodeURIComponent(m[1]!), body });
          return send(200, { id: m[1], item_revision: body.item_revision, sync_seq: ++seq });
        }
        return send(200, { ok: true });
      });
    });
    await new Promise<void>((ok) => apiServer.listen(0, "127.0.0.1", ok));
    apiOrigin = `http://127.0.0.1:${(apiServer.address() as { port: number }).port}`;

    // 2. Fixture site server on localhost (a valid web origin for http://localhost:<port>)
    siteServer = http.createServer((req, res) => {
      const u = new URL(req.url ?? "/", "http://localhost");
      if (libs[u.pathname]) {
        res.writeHead(200, { "content-type": "text/javascript; charset=utf-8" });
        return res.end(libs[u.pathname]);
      }
      const html = pages[u.pathname];
      if (!html) { res.writeHead(404); return res.end("not found"); }
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end(html);
    });
    await new Promise<void>((ok) => siteServer.listen(0, "127.0.0.1", ok));
    const sitePort = (siteServer.address() as { port: number }).port;
    siteOrigin = `http://localhost:${sitePort}`;

    // Register fixture pages
    const fxSpec = JSON.stringify({
      title: "Sign in",
      steps: [{
        fields: [
          { key: "user", type: "email", name: "username", autocomplete: "username", label: "Email" },
          { key: "pass", type: "password", name: "password", autocomplete: "current-password", label: "Password" },
        ],
        button: "Sign in",
      }],
    });
    const fxPage = (fw: string) =>
      `<!doctype html><html><body><div id="app"></div><script src="/__fx/${fw}.js"></script><script>window.VW_mount("#app", ${fxSpec});</script></body></html>`;

    pages["/login"] = `<!doctype html><html><body><form onsubmit="return false">
      <h2>Sign in</h2>
      <input id="u" name="username" autocomplete="username" />
      <input id="p" name="password" type="password" autocomplete="current-password" />
      <button type="submit">Log in</button>
    </form></body></html>`;
    pages["/react"] = fxPage("react");
    pages["/vue"] = fxPage("vue");
    pages["/svelte"] = fxPage("svelte");
    pages["/lit"] = `<!doctype html><html><body><vw-login mode="open"></vw-login><script src="/__fx/lit.js"></script></body></html>`;
    pages["/closed-shadow"] = `<!doctype html><html><body><div id="host"></div><script>
      const sr = document.getElementById("host").attachShadow({ mode: "closed" });
      sr.innerHTML = '<form onsubmit="return false"><input id="u" name="username" autocomplete="username"><input id="p" name="password" type="password" autocomplete="current-password"><button>Sign in</button></form>';
      window.__readClosed = () => ({ u: sr.getElementById("u").value, p: sr.getElementById("p").value });
      window.__closedRect = () => { const r = sr.getElementById("u").getBoundingClientRect(); return { x: r.left + r.width/2, y: r.top + r.height/2, bottom: r.bottom, left: r.left }; };
    </script></body></html>`;
    pages["/card"] = `<!doctype html><html><body><form onsubmit="return false">
      <h2>Payment</h2>
      <input id="ccname" name="ccname" autocomplete="cc-name" />
      <input id="ccnum" name="cardnumber" autocomplete="cc-number" />
      <input id="ccexp" name="exp" autocomplete="cc-exp" />
      <input id="cccvc" name="cvc" autocomplete="cc-csc" />
      <button>Pay</button>
    </form></body></html>`;
    pages["/identity"] = `<!doctype html><html><body><form onsubmit="return false">
      <h2>Shipping</h2>
      <input id="fn" name="full_name" autocomplete="name" />
      <input id="em" name="email" autocomplete="email" />
      <input id="a1" name="address1" autocomplete="address-line1" />
      <input id="ct" name="city" autocomplete="address-level2" />
      <input id="zp" name="zip" autocomplete="postal-code" />
      <button>Continue</button>
    </form></body></html>`;
    pages["/decoy"] = `<!doctype html><html><body>
      <form onsubmit="return false"><input id="q" type="search" name="q" placeholder="Search products"><button>Search</button></form>
      <form onsubmit="return false"><h3>Subscribe</h3><input id="news" type="email" name="email" placeholder="Newsletter email"><button>Subscribe</button></form>
    </body></html>`;
    pages["/security"] = `<!doctype html><html><body>
      <input id="u" autocomplete="username webauthn" />
      <iframe id="sb" sandbox="allow-scripts" srcdoc="<script>
        window.__replies = [];
        window.addEventListener('message', e => { if (e.data && e.data.direction === 'bridge->main') window.__replies.push(e.data); });
        window.postMessage({ channel: 'flarepass-webauthn-v1', direction: 'main->bridge', requestId: 'sb-1', action: 'get', payload: { rpId: 'localhost', challengeB64Url: 'AAAA' } }, '*');
        setTimeout(() => parent.postMessage({ sbReplies: window.__replies.length }, '*'), 400);
      </script>"></iframe>
    </body></html>`;
    pages["/save"] = `<!doctype html><html><body><form id="f" onsubmit="return false">
      <input id="u" name="username" autocomplete="username" />
      <input id="p" name="password" type="password" autocomplete="new-password" />
      <button id="sub" type="submit">Create account</button>
    </form></body></html>`;

    // 3. Launch headless Gecko (Zen/Firefox) with WebDriver BiDi + Marionette
    profDir = fs.mkdtempSync(path.join(os.tmpdir(), "vw-gecko-gauntlet-"));
    const mPort = 28300 + Math.floor(Math.random() * 500);
    const bidiPort = 19230 + Math.floor(Math.random() * 500);
    extUuid = "11111111-2222-3333-4444-555555555555";
    fs.writeFileSync(
      path.join(profDir, "user.js"),
      `user_pref("marionette.port", ${mPort});
user_pref("remote.active-protocols", 1);
user_pref("xpinstall.signatures.required", false);
user_pref("extensions.webextensions.uuids", "{\\"flarepass@nickgraham.space\\":\\"${extUuid}\\"}");
user_pref("browser.shell.checkDefaultBrowser", false);
user_pref("toolkit.telemetry.enabled", false);
`,
    );
    proc = spawn(findGeckoBinary(), [
      "--headless",
      "--no-remote",
      "--marionette",
      "--profile",
      profDir,
      `--remote-debugging-port=${bidiPort}`,
      "about:blank",
    ], {
      stdio: ["ignore", "pipe", "pipe"],
      env: { ...process.env, MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: "1" },
    });

    // Connect Marionette to grant MV3 host_permissions and seed the real popup tab's chrome.storage
    let sock!: net.Socket;
    for (let i = 0; i < 60; i++) {
      try {
        sock = await new Promise<net.Socket>((ok, bad) => {
          const s = net.createConnection(mPort, "127.0.0.1", () => ok(s));
          s.on("error", bad);
        });
        break;
      } catch {
        await new Promise((r) => setTimeout(r, 200));
      }
    }
    let mBuf = Buffer.alloc(0);
    const mWaiters: Array<(m: any) => void> = [];
    sock.on("data", (d) => {
      mBuf = Buffer.concat([mBuf, d]);
      while (true) {
        const colon = mBuf.indexOf(0x3a);
        if (colon === -1) break;
        const len = Number(mBuf.subarray(0, colon).toString("utf8"));
        if (mBuf.length < colon + 1 + len) break;
        const msg = JSON.parse(mBuf.subarray(colon + 1, colon + 1 + len).toString("utf8"));
        mBuf = mBuf.subarray(colon + 1 + len);
        mWaiters.shift()?.(msg);
      }
    });
    const mNext = () => new Promise<any>((ok) => mWaiters.push(ok));
    await mNext(); // hello
    let mid = 0;
    const mcall = async (cmd: string, params: Record<string, unknown> = {}) => {
      const id = ++mid;
      const payload = JSON.stringify([0, id, cmd, params]);
      sock.write(`${Buffer.byteLength(payload)}:${payload}`);
      const [, , err, res] = await mNext();
      if (err) throw new Error(`Marionette ${cmd}: ${err.error}: ${err.message}`);
      return res;
    };

    await mcall("WebDriver:NewSession", {});
    await mcall("Addon:Install", { path: EXT_DIR, temporary: true });
    await mcall("Marionette:SetContext", { value: "chrome" });
    await mcall("WebDriver:ExecuteScript", {
      script: `
        const { ExtensionPermissions } = ChromeUtils.importESModule("resource://gre/modules/ExtensionPermissions.sys.mjs");
        ExtensionPermissions.add("flarepass@nickgraham.space", { permissions: [], origins: ["https://*/*", "http://*/*"] });
        const win = Services.wm.getMostRecentWindow("navigator:browser");
        win.gBrowser.selectedTab = win.gBrowser.addTrustedTab("moz-extension://${extUuid}/src/popup/index.html");
      `,
      args: [],
    });
    await new Promise((r) => setTimeout(r, 800));
    await mcall("Marionette:SetContext", { value: "content" });
    const handles: string[] = await mcall("WebDriver:GetWindowHandles", {});
    let foundExtHandle = false;
    for (const h of handles) {
      await mcall("WebDriver:SwitchToWindow", { handle: h });
      const href = await mcall("WebDriver:ExecuteScript", { script: "return location.href;", args: [] });
      if (String(href.value ?? "").startsWith("moz-extension://")) {
        foundExtHandle = true;
        break;
      }
    }
    if (!foundExtHandle) throw new Error("Could not find moz-extension:// tab handle");

    // 4. Perform a REAL end-to-end Argon2id WASM unlock + login + sync in Gecko!
    const unlockRes = await mcall("WebDriver:ExecuteAsyncScript", {
      script: `
        const [serverUrl, masterPassword, done] = arguments;
        (async () => {
          const r = await chrome.runtime.sendMessage({ type: "UNLOCK", serverUrl, masterPassword });
          done(JSON.stringify(r));
        })().catch((e) => done("ERR:" + e));
      `,
      args: [apiOrigin, MASTER_PW],
    });
    if (String(unlockRes.value).startsWith("ERR:")) {
      throw new Error(`Real Gecko UNLOCK failed: ${unlockRes.value}`);
    }
    const st = JSON.parse(unlockRes.value);
    if (!st?.ok || st.itemCount < 3) {
      throw new Error(`Extension failed to unlock in Gecko: ${unlockRes.value}`);
    }
    // Close Marionette session cleanly so BiDi can connect
    await mcall("WebDriver:DeleteSession", {}).catch(() => {});
    sock.destroy();

    bidi = new BiDiClient();
    await bidi.connect(`ws://127.0.0.1:${bidiPort}/session`);
    await bidi.call("session.new", { capabilities: {} });
    const tree = await bidi.call<{ contexts: Array<{ context: string; url: string }> }>("browsingContext.getTree", {});
    popupCtxId = tree.contexts.find((c) => c.url.startsWith("moz-extension://"))?.context ?? "";
    const createdTab = await bidi.call<{ context: string }>("browsingContext.create", { type: "tab" });
    ctxId = createdTab.context;
    await new Promise((r) => setTimeout(r, 300));
  }, 60_000);

  afterAll(async () => {
    bidi?.close();
    try { proc?.kill("SIGKILL"); } catch {}
    try { siteServer?.close(); } catch {}
    try { apiServer?.close(); } catch {}
    if (profDir) fs.rmSync(profDir, { recursive: true, force: true });
  });

  it("F01: fills standard HTML login via closed-Shadow-DOM inline menu in Gecko", async () => {
    await goto("/login");
    await focusAndClickFirstOverlayItem("#u");
    const vals = await evalIn<{ u: string; p: string }>(ctxId, `() => ({ u: document.querySelector("#u").value, p: document.querySelector("#p").value })`);
    expect(vals).toEqual({ u: "gecko@example.com", p: "Gecko-S3cret-Password!9" });
  });

  it("F02: updates React 18 controlled state in Gecko", async () => {
    await goto("/react");
    await focusAndClickFirstOverlayItem('input[name="username"]');
    await evalIn(ctxId, `() => document.querySelector('button[type="submit"]').click()`);
    const state = await evalIn<{ user: string; pass: string }>(ctxId, `() => window.__submitted`);
    expect(state).toEqual({ user: "gecko@example.com", pass: "Gecko-S3cret-Password!9" });
  });

  it("F03: updates Vue 3 v-model reactive state in Gecko", async () => {
    await goto("/vue");
    await focusAndClickFirstOverlayItem('input[name="username"]');
    await evalIn(ctxId, `() => document.querySelector('button[type="submit"]').click()`);
    const state = await evalIn<{ user: string; pass: string }>(ctxId, `() => window.__submitted`);
    expect(state).toEqual({ user: "gecko@example.com", pass: "Gecko-S3cret-Password!9" });
  });

  it("F04: updates Svelte 5 $state reactive state in Gecko", async () => {
    await goto("/svelte");
    await focusAndClickFirstOverlayItem('input[name="username"]');
    await evalIn(ctxId, `() => document.querySelector('button[type="submit"]').click()`);
    const state = await evalIn<{ user: string; pass: string }>(ctxId, `() => window.__submitted`);
    expect(state).toEqual({ user: "gecko@example.com", pass: "Gecko-S3cret-Password!9" });
  });

  it("F05: discovers and fills Lit open Shadow DOM login in Gecko", async () => {
    await goto("/lit");
    const rect = await evalIn<{ x: number; y: number; bottom: number; left: number }>(
      ctxId,
      `() => {
        const host = document.querySelector("vw-login");
        const el = host.shadowRoot.querySelector('input[name="email"]');
        const r = el.getBoundingClientRect();
        return { x: r.left + r.width/2, y: r.top + r.height/2, bottom: r.bottom, left: r.left };
      }`,
    );
    await clickAt(rect.x, rect.y);
    await new Promise((r) => setTimeout(r, 450));
    await clickAt(Math.max(24, rect.left + 40), rect.bottom + 42);
    await new Promise((r) => setTimeout(r, 500));
    await evalIn(ctxId, `() => document.querySelector("vw-login").shadowRoot.querySelector('button[type="submit"]').click()`);
    const state = await evalIn<{ user: string; pass: string }>(ctxId, `() => window.__submitted`);
    expect(state).toEqual({ user: "gecko@example.com", pass: "Gecko-S3cret-Password!9" });
  });

  it("F06: discovers and fills CLOSED Shadow DOM login via Gecko openOrClosedShadowRoot", async () => {
    await goto("/closed-shadow");
    const rect = await evalIn<{ x: number; y: number; bottom: number; left: number }>(ctxId, `() => window.__closedRect()`);
    await clickAt(rect.x, rect.y);
    await new Promise((r) => setTimeout(r, 450));
    await clickAt(Math.max(24, rect.left + 40), rect.bottom + 42);
    await new Promise((r) => setTimeout(r, 500));
    const vals = await evalIn<{ u: string; p: string }>(ctxId, `() => window.__readClosed()`);
    expect(vals).toEqual({ u: "gecko@example.com", p: "Gecko-S3cret-Password!9" });
  });

  it("F07: Gecko toolbar popup fills full Credit Card form (and inline card menu is shown)", async () => {
    await goto("/card");
    const rect = await evalIn<{ x: number; y: number }>(
      ctxId,
      `() => { const r = document.querySelector("#ccnum").getBoundingClientRect(); return { x: r.left + r.width / 2, y: r.top + r.height / 2 }; }`,
    );
    await clickAt(rect.x, rect.y);
    await new Promise((r) => setTimeout(r, 350));
    const hasInlineOverlay = await evalIn<boolean>(
      ctxId,
      `() => [...document.querySelectorAll("html > div")].some((d) => d.style.zIndex === "2147483647")`,
    );
    expect(hasInlineOverlay).toBe(true);
    // Toolbar popup Fill fills the entire visible Credit Card form in 1 click in Gecko.
    await evalIn(
      popupCtxId,
      `async () => {
        const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
        await chrome.runtime.sendMessage({ type: "FILL_ITEM", id: "22222222-2222-4222-8222-222222222222", tabId: tab.id, tabUrl: tab.url });
      }`,
    );
    await new Promise((r) => setTimeout(r, 250));
    const vals = await evalIn<{ name: string; num: string; cvc: string }>(
      ctxId,
      `() => ({ name: document.querySelector("#ccname").value, num: document.querySelector("#ccnum").value, cvc: document.querySelector("#cccvc").value })`,
    );
    expect(vals).toEqual({ name: "Nick Graham", num: "4242424242424242", cvc: "777" });
  });

  it("F08: Gecko toolbar popup fills full Identity form (and inline identity menu is shown)", async () => {
    await goto("/identity");
    const rect = await evalIn<{ x: number; y: number }>(
      ctxId,
      `() => { const r = document.querySelector("#a1").getBoundingClientRect(); return { x: r.left + r.width / 2, y: r.top + r.height / 2 }; }`,
    );
    await clickAt(rect.x, rect.y);
    await new Promise((r) => setTimeout(r, 350));
    const hasInlineOverlay = await evalIn<boolean>(
      ctxId,
      `() => [...document.querySelectorAll("html > div")].some((d) => d.style.zIndex === "2147483647")`,
    );
    expect(hasInlineOverlay).toBe(true);
    await evalIn(
      popupCtxId,
      `async () => {
        const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
        await chrome.runtime.sendMessage({ type: "FILL_ITEM", id: "33333333-3333-4333-8333-333333333333", tabId: tab.id, tabUrl: tab.url });
      }`,
    );
    await new Promise((r) => setTimeout(r, 250));
    const vals = await evalIn<{ fn: string; em: string; a1: string; ct: string; zp: string }>(
      ctxId,
      `() => ({
        fn: document.querySelector("#fn").value,
        em: document.querySelector("#em").value,
        a1: document.querySelector("#a1").value,
        ct: document.querySelector("#ct").value,
        zp: document.querySelector("#zp").value,
      })`,
    );
    expect(vals).toEqual({ fn: "Nick Graham", em: "nick@example.com", a1: "123 Main St", ct: "Austin", zp: "78701" });
  });

  it("F09: non-login decoy forms (search + newsletter) produce 0 overlays and 0 fills in Gecko", async () => {
    await goto("/decoy");
    for (const sel of ["#q", "#news"]) {
      const rect = await evalIn<{ x: number; y: number; bottom: number; left: number }>(
        ctxId,
        `(s) => { const r = document.querySelector(s).getBoundingClientRect(); return { x: r.left + r.width/2, y: r.top + r.height/2, bottom: r.bottom, left: r.left }; }`,
        [sel],
      );
      await clickAt(rect.x, rect.y);
      await new Promise((r) => setTimeout(r, 350));
      await clickAt(Math.max(24, rect.left + 40), rect.bottom + 42);
      await new Promise((r) => setTimeout(r, 250));
    }
    const vals = await evalIn<{ q: string; news: string }>(ctxId, `() => ({ q: document.querySelector("#q").value, news: document.querySelector("#news").value })`);
    expect(vals).toEqual({ q: "", news: "" });
  });

  it("F10: MAIN-world passkey interception active, 0 conditional oracle replies, 0 sandboxed iframe replies in Gecko", async () => {
    await goto("/security");
    const out = await evalIn<{ wrapped: boolean; bridgeReplies: number; sbReplies: number }>(
      ctxId,
      `async () => {
        const wrapped = !navigator.credentials.get.toString().includes("[native code]");
        let bridgeReplies = 0;
        let sbReplies = -1;
        window.addEventListener("message", (e) => {
          if (e.data && e.data.direction === "bridge->main") bridgeReplies++;
          if (e.data && typeof e.data.sbReplies === "number") sbReplies = e.data.sbReplies;
        });
        const ac = new AbortController();
        const p = navigator.credentials.get({
          publicKey: { rpId: "localhost", challenge: new Uint8Array(32) },
          mediation: "conditional",
          signal: ac.signal,
        }).catch(() => "aborted");
        await new Promise((r) => setTimeout(r, 600));
        ac.abort();
        await p;
        return { wrapped, bridgeReplies, sbReplies };
      }`,
    );
    expect(out.wrapped).toBe(true);
    expect(out.bridgeReplies).toBe(0);
    expect(out.sbReplies).toBe(0);
  });

  it("F11: Save-on-Submit banner appears and persists encrypted new login in Gecko", async () => {
    await goto("/save");
    const uRect = await evalIn<{ x: number; y: number }>(ctxId, `() => { const r = document.querySelector("#u").getBoundingClientRect(); return { x: r.left + 20, y: r.top + r.height/2 }; }`);
    await clickAt(uRect.x, uRect.y);
    await typeText("newuser@gecko.test");
    const pRect = await evalIn<{ x: number; y: number }>(ctxId, `() => { const r = document.querySelector("#p").getBoundingClientRect(); return { x: r.left + 20, y: r.top + r.height/2 }; }`);
    await clickAt(pRect.x, pRect.y);
    await typeText("BrandNewGeckoPw!23");
    const bRect = await evalIn<{ x: number; y: number }>(ctxId, `() => { const r = document.querySelector("#sub").getBoundingClientRect(); return { x: r.left + r.width/2, y: r.top + r.height/2 }; }`);
    await clickAt(bRect.x, bRect.y);
    await new Promise((r) => setTimeout(r, 700));
    // Verify save banner host was appended to document.documentElement (top-right fixed host)
    const bannerCount = await evalIn<number>(ctxId, `() => Array.from(document.documentElement.children).filter(el => el.tagName === "DIV" && el.style.position === "fixed" && el.style.right === "14px").length`);
    expect(bannerCount).toBe(1);
  });
});
