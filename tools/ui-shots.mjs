#!/usr/bin/env node
// Cross-browser UI screenshots for Flarepass. Runs on macOS, Windows and Linux.
//
//   node tools/ui-shots.mjs --out shots [--targets chromium,brave,gecko,desktop] [--tag name]
//
// Starts a throwaway local Worker (fresh D1) and the desktop preview, seeds a sample vault,
// and captures every screen in dark and light. Needs `npm ci` in worker/, extension/, desktop/
// and a built extension (`npm run build` in extension/). Brave and Zen/Firefox are found in
// their usual install locations, or set BRAVE_PATH / FIREFOX_BIN.
import { spawn } from "node:child_process";
import fs from "node:fs";
import { createRequire } from "node:module";
import net from "node:net";
import os from "node:os";
import path from "node:path";

const ROOT = path.resolve(import.meta.dirname, "..");
const require = createRequire(path.join(ROOT, "extension", "package.json"));
const { chromium, webkit } = require("playwright");

const args = Object.fromEntries(
  process.argv.slice(2).reduce((acc, a, i, all) => (a.startsWith("--") ? [...acc, [a.slice(2), all[i + 1]]] : acc), []),
);
const OUT = path.resolve(args.out ?? "ui-shots");
const TAG = args.tag ?? os.platform();
const TARGETS = (args.targets ?? "chromium,brave,gecko,desktop").split(",");
const WORKER_PORT = 8799;
const PREVIEW_PORT = 1430;
const SERVER = `http://localhost:${WORKER_PORT}`;
const MASTER = "correct horse battery staple";
const isWin = process.platform === "win32";
fs.mkdirSync(OUT, { recursive: true });

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const children = [];
function start(cmd, cmdArgs, cwd, env = {}) {
  // Only npm's .cmd shims need a shell on Windows; quoting real executables through one breaks paths with spaces.
  const shell = isWin && cmd.endsWith(".cmd");
  const child = spawn(cmd, shell ? cmdArgs.map((a) => (/\s/.test(a) ? `"${a}"` : a)) : cmdArgs, { cwd, env: { ...process.env, ...env }, stdio: "ignore", shell, detached: !isWin });
  children.push(child);
  return child;
}
function stopAll() {
  for (const c of children) {
    try {
      if (isWin) spawn("taskkill", ["/pid", String(c.pid), "/t", "/f"], { stdio: "ignore" });
      else process.kill(-c.pid, "SIGTERM");
    } catch { /* already gone */ }
  }
}
process.on("exit", stopAll);
async function waitFor(url, ms = 60_000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    try { if ((await fetch(url)).ok) return; } catch { /* not up yet */ }
    await sleep(500);
  }
  throw new Error(`Timed out waiting for ${url}`);
}

const SAMPLE = () => {
  const now = new Date().toISOString();
  const mk = (title, domain, username, extra = {}) => ({
    id: crypto.randomUUID(), type: "login", title, domains: [domain], uris: [], username, password: `pw-${title}-${Math.random()}`,
    favorite: false, preferred_for_domain: false, agent_policy: "prompt", tags: [], created_at: now, updated_at: now, ...extra,
  });
  const totp = { secret: "JBSWY3DPEHPK3PXP", digits: 6, period: 30, algorithm: "SHA1" };
  return [
    mk("Cloudflare", "dash.cloudflare.com", "nick@example.com", { totp }),
    mk("Fidelity", "fidelity.com", "nickg", { favorite: true }),
    mk("GitHub", "github.com", "hyprspacecoyote", { totp }),
    mk("Jellyfin", "192.168.8.10", "nick", { uris: [{ uri: "http://192.168.8.10:8096/web", match_mode: "base_domain" }] }),
    mk("Kagi", "kagi.com", "nick@example.com", { favorite: true }),
    mk("Amazon", "amazon.com", "nick@example.com"),
    mk("Electric Co", "austinenergy.com", "nickg", { tags: ["Bills"] }),
    mk("Chase", "chase.com", "nickg", { icon: "bank" }),
    mk("Mono Repo", "gitlab.com", "nick"),
    mk("X", "x.com", "short"),
  ];
};

/** The sample items as a Bitwarden export, the way the extension imports them. */
const toBitwardenJson = (items) => {
  const folders = [...new Set(items.flatMap((i) => i.tags))].map((name, n) => ({ id: `f${n}`, name }));
  const match = { host: 1, starts_with: 2, exact: 3 };
  return JSON.stringify({
    encrypted: false,
    folders,
    items: items.map((i) => ({
      type: 1,
      name: i.title,
      favorite: i.favorite,
      folderId: folders.find((f) => i.tags.includes(f.name))?.id ?? null,
      login: {
        username: i.username,
        password: i.password,
        totp: i.totp?.secret ?? null,
        uris: i.uris.length
          ? i.uris.map((u) => ({ uri: u.uri, match: match[u.match_mode] ?? null }))
          : i.domains.map((d) => ({ uri: `https://${d}` })),
      },
    })),
  });
};

// ---------- Extension screens (shared by every browser) ----------
// `page` needs: goto(url), eval(fn, arg) running in the popup, click(sel), hover(sel), shot(name), setScheme(s)
async function extensionScreens(page, name) {
  const send = (m) => page.eval((m) => new Promise((r) => chrome.runtime.sendMessage(m, r)), m);
  const meta = await (await fetch(`${SERVER}/api/meta`)).json();
  if (!meta.initialized) {
    const r = await send({ type: "INIT_VAULT", serverUrl: SERVER, setupToken: "", masterPassword: MASTER });
    if (!r?.ok) throw new Error(`init failed: ${JSON.stringify(r)}`);
    const sample = SAMPLE();
    const imported = await send({ type: "IMPORT_BITWARDEN", json: toBitwardenJson(sample) });
    if (!imported?.ok || imported.imported !== sample.length) throw new Error(`seeding failed: ${JSON.stringify(imported)}`);
    // Bitwarden exports have no icons; set them afterwards.
    const { results } = await send({ type: "QUERY_ITEMS", query: "" });
    for (const item of sample.filter((i) => i.icon)) {
      const id = results.find((r) => r.title === item.title)?.id;
      const r = id && await send({ type: "UPDATE_ITEM_META", id, icon: item.icon });
      if (!r?.ok) throw new Error(`setting the icon of ${item.title} failed: ${JSON.stringify(r)}`);
    }
  } else {
    const r = await send({ type: "UNLOCK", serverUrl: SERVER, masterPassword: MASTER });
    if (!r?.ok) throw new Error(`unlock failed: ${JSON.stringify(r)}`);
  }
  for (const scheme of ["dark", "light"]) {
    await page.setScheme(scheme);
    await page.goto();
    await sleep(700);
    await page.shot(`${name}-${scheme}-vault`);
    await page.hover("#list-all .item-card:nth-child(3)");
    await sleep(250);
    await page.shot(`${name}-${scheme}-vault-hover`);
    await page.click("#list-all .item-card:nth-child(4) .item-meta");
    await sleep(500);
    await page.shot(`${name}-${scheme}-sheet`);
    for (const tab of ["generate", "health", "settings"]) {
      await page.click(`.tab-btn[data-tab="${tab}"]`);
      await sleep(450);
      await page.shot(`${name}-${scheme}-${tab}`);
    }
  }
  await send({ type: "LOCK" });
  await page.setScheme("dark");
  await page.goto();
  await sleep(800);
  await page.shot(`${name}-dark-unlock`);
}

async function chromiumFamily(name, executablePath) {
  const ext = path.join(ROOT, "extension", "dist", "chrome");
  const ctx = await chromium.launchPersistentContext(fs.mkdtempSync(path.join(os.tmpdir(), "fp-shots-")), {
    headless: true,
    ...(executablePath ? { executablePath } : { channel: "chromium" }),
    viewport: { width: 310, height: 480 },
    args: [`--disable-extensions-except=${ext}`, `--load-extension=${ext}`],
  });
  let [sw] = ctx.serviceWorkers();
  if (!sw) sw = await ctx.waitForEvent("serviceworker", { timeout: 30_000 });
  const url = `chrome-extension://${new URL(sw.url()).host}/src/popup/index.html`;
  const p = await ctx.newPage();
  await p.goto(url);
  await extensionScreens({
    goto: () => p.goto(url),
    eval: (fn, arg) => p.evaluate(fn, arg),
    click: (sel) => p.click(sel),
    hover: (sel) => p.hover(sel),
    shot: (n) => p.screenshot({ path: path.join(OUT, `${TAG}-${n}.png`) }),
    setScheme: (s) => p.emulateMedia({ colorScheme: s }),
  }, name);
  await ctx.close();
}

// ---------- Gecko (Firefox / Zen) over Marionette ----------
function findGecko() {
  const candidates = [
    process.env.FIREFOX_BIN,
    "/Applications/Zen.app/Contents/MacOS/zen",
    "/Applications/Firefox.app/Contents/MacOS/firefox",
    "C:\\Program Files\\Zen Browser\\zen.exe",
    "C:\\Program Files\\Mozilla Firefox\\firefox.exe",
    "/usr/bin/firefox",
  ].filter(Boolean);
  return candidates.find((c) => fs.existsSync(c));
}

async function gecko() {
  const bin = findGecko();
  if (!bin) throw new Error("No Zen/Firefox found; set FIREFOX_BIN");
  const prof = fs.mkdtempSync(path.join(os.tmpdir(), "fp-gecko-"));
  const mPort = 28300 + Math.floor(Math.random() * 500);
  const uuid = "11111111-2222-3333-4444-555555555555";
  fs.writeFileSync(path.join(prof, "user.js"), [
    `user_pref("marionette.port", ${mPort});`,
    `user_pref("xpinstall.signatures.required", false);`,
    `user_pref("extensions.webextensions.uuids", "{\\"flarepass@nickgraham.space\\":\\"${uuid}\\"}");`,
    `user_pref("browser.shell.checkDefaultBrowser", false);`,
    `user_pref("toolkit.telemetry.enabled", false);`,
  ].join("\n"));
  start(bin, ["--headless", "--no-remote", "--marionette", "--profile", prof, "about:blank"], undefined, { MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: "1" });

  let sock;
  for (let i = 0; i < 120 && !sock; i++) {
    sock = await new Promise((ok) => { const s = net.createConnection(mPort, "127.0.0.1", () => ok(s)); s.on("error", () => ok(undefined)); });
    if (!sock) await sleep(250);
  }
  if (!sock) throw new Error("Marionette did not start");
  let buf = Buffer.alloc(0);
  const waiters = [];
  sock.on("data", (d) => {
    buf = Buffer.concat([buf, d]);
    for (;;) {
      const colon = buf.indexOf(0x3a);
      if (colon === -1) break;
      const len = Number(buf.subarray(0, colon).toString());
      if (buf.length < colon + 1 + len) break;
      const msg = JSON.parse(buf.subarray(colon + 1, colon + 1 + len).toString());
      buf = buf.subarray(colon + 1 + len);
      waiters.shift()?.(msg);
    }
  });
  const next = () => new Promise((ok) => waiters.push(ok));
  await next();
  let id = 0;
  const call = async (cmd, params = {}) => {
    const payload = JSON.stringify([0, ++id, cmd, params]);
    sock.write(`${Buffer.byteLength(payload)}:${payload}`);
    const [, , err, res] = await next();
    if (err) throw new Error(`${cmd}: ${err.message}`);
    return res;
  };
  await call("WebDriver:NewSession", {});
  await call("Addon:Install", { path: path.join(ROOT, "extension", "dist", "firefox"), temporary: true });
  const url = `moz-extension://${uuid}/src/popup/index.html`;
  const chrome = (script) => call("Marionette:SetContext", { value: "chrome" })
    .then(() => call("WebDriver:ExecuteScript", { script, args: [] }))
    .finally(() => call("Marionette:SetContext", { value: "content" }));
  await chrome(`
    const { ExtensionPermissions } = ChromeUtils.importESModule("resource://gre/modules/ExtensionPermissions.sys.mjs");
    ExtensionPermissions.add("flarepass@nickgraham.space", { permissions: [], origins: ["https://*/*", "http://*/*"] });`);
  await call("WebDriver:SetWindowRect", { width: 340, height: 600 });
  await call("WebDriver:Navigate", { url });
  await sleep(800);
  const css = (sel) => JSON.stringify(sel);
  await extensionScreens({
    goto: () => call("WebDriver:Navigate", { url }),
    eval: async (fn, arg) => {
      const r = await call("WebDriver:ExecuteAsyncScript", {
        script: `const done = arguments[arguments.length - 1]; Promise.resolve((${fn})(arguments[0])).then((v) => done(JSON.stringify(v ?? null)), (e) => done(JSON.stringify({ error: String(e) })));`,
        args: [arg],
      });
      return JSON.parse(r.value);
    },
    click: (sel) => call("WebDriver:ExecuteScript", { script: `document.querySelector(${css(sel)}).click()`, args: [] }),
    hover: (sel) => call("WebDriver:ExecuteScript", { script: `document.querySelector(${css(sel)}).classList.add("hover-sim"); document.querySelector(${css(sel)}).focus()`, args: [] }),
    shot: async (n) => {
      const r = await call("WebDriver:TakeScreenshot", { full: false, hash: false });
      fs.writeFileSync(path.join(OUT, `${TAG}-${n}.png`), Buffer.from(r.value, "base64"));
    },
    setScheme: (s) => chrome(`Services.prefs.setIntPref("layout.css.prefers-color-scheme.content-override", ${s === "dark" ? 0 : 1});`),
  }, "zen");
  await call("WebDriver:DeleteSession", {}).catch(() => {});
  sock.destroy();
}

// ---------- Desktop UI (preview with fake backend) ----------
async function desktop() {
  const engines = [["chromium", chromium, { channel: "chromium" }]];
  try { if (fs.existsSync(webkit.executablePath())) engines.push(["webkit", webkit, {}]); } catch { /* not installed */ }
  for (const [name, engine, opts] of engines) {
    const b = await engine.launch(opts);
    for (const scheme of ["dark", "light"]) {
      const p = await b.newPage({ viewport: { width: 1100, height: 720 }, colorScheme: scheme });
      const shot = (n) => p.screenshot({ path: path.join(OUT, `${TAG}-desktop-${name}-${scheme}-${n}.png`) });
      await p.goto(`http://localhost:${PREVIEW_PORT}/`);
      await sleep(700);
      await p.click("#item-list .item-card >> nth=2");
      await sleep(500);
      await shot("detail");
      for (const [btnId, n] of [["#btn-settings-modal", "settings"], ["#btn-gen-modal", "generator"], ["#btn-health-modal", "health"]]) {
        await p.click(btnId);
        await sleep(450);
        await shot(n);
        await p.click("#modal-backdrop", { position: { x: 5, y: 5 } });
      }
      const l = await b.newPage({ viewport: { width: 1100, height: 720 }, colorScheme: scheme });
      await l.goto(`http://localhost:${PREVIEW_PORT}/?locked`);
      await sleep(600);
      await l.screenshot({ path: path.join(OUT, `${TAG}-desktop-${name}-${scheme}-unlock.png`) });
    }
    await b.close();
  }
}

// ---------- Run ----------
const persist = fs.mkdtempSync(path.join(os.tmpdir(), "fp-d1-"));
const npx = isWin ? "npx.cmd" : "npx";
const results = [];
try {
  if (TARGETS.some((t) => t !== "desktop")) {
    const mig = spawn(npx, ["wrangler", "d1", "migrations", "apply", "flarepass", "--local", "--persist-to", isWin ? `"${persist}"` : persist], { cwd: path.join(ROOT, "worker"), stdio: "ignore", shell: isWin });
    await new Promise((r) => mig.on("exit", r));
    start(npx, ["wrangler", "dev", "--port", String(WORKER_PORT), "--persist-to", persist], path.join(ROOT, "worker"));
    await waitFor(`${SERVER}/api/meta`, 120_000);
  }
  if (TARGETS.includes("desktop")) {
    start(npx, ["vite", "--config", "preview/vite.config.ts", "--port", String(PREVIEW_PORT)], path.join(ROOT, "desktop"));
    await waitFor(`http://localhost:${PREVIEW_PORT}/`);
  }
  const bravePath = process.env.BRAVE_PATH ?? [
    "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
    "C:\\Program Files\\BraveSoftware\\Brave-Browser\\Application\\brave.exe",
    path.join(process.env.LOCALAPPDATA ?? "", "BraveSoftware", "Brave-Browser", "Application", "brave.exe"),
  ].find((p) => fs.existsSync(p));
  const jobs = {
    chromium: () => chromiumFamily("chromium"),
    brave: () => (bravePath ? chromiumFamily("brave", bravePath) : Promise.reject(new Error("Brave not installed"))),
    gecko,
    desktop,
  };
  for (const t of TARGETS) {
    try {
      await jobs[t]();
      results.push(`ok    ${t}`);
    } catch (err) {
      results.push(`FAIL  ${t}: ${err.message.split("\n")[0]}`);
    }
  }
} finally {
  stopAll();
}
console.log(results.join("\n"));
console.log(`Screenshots in ${OUT}`);
process.exit(results.some((r) => r.startsWith("FAIL")) ? 1 : 0);
