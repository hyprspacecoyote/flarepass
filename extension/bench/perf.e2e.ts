/**
 * Phase 3 speed benchmark on a 10,000-item vault, driving the real extension build in headless
 * Chromium (Playwright). Nothing in the extension is benchmark-aware, so the same script measures
 * any build: BENCH_EXT_DIR=<dist/chrome of another commit> npm run bench:run.
 *
 *   (a) toolbar popup opened -> first rows of the item list drawn (warm: service worker running, unlocked)
 *   (b) master password -> unlocked, without the Argon2id cost: from the moment the login request
 *       (sent right after the KDF) reaches the server, to the popup's UNLOCK reply
 *   (c) search keystroke -> the item list replaced with the results
 *
 * Results go to bench/last-run.json and the console.
 */
import http from "node:http";
import { writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { chromium, type BrowserContext, type Page } from "playwright";
import { afterAll, beforeAll, expect, test } from "vitest";
import { createVaultKeys, encryptItem } from "../gauntlet/core-node.js";
import type { EncryptedItem, KdfParams, VaultItem } from "../src/lib/types.js";

const EXT_DIR = process.env.BENCH_EXT_DIR ?? resolve(import.meta.dirname, "../dist/chrome");
const ITEMS = Number(process.env.BENCH_ITEMS ?? 10_000);
const RUNS = Number(process.env.BENCH_RUNS ?? 15);
const PASSWORD = "bench-master-password-123";
const SITES = ["github.com", "google.com", "money.x.com", "example.co.uk", "acme-bank.com", "netflix.com", "amazon.com"];

const median = (xs: number[]) => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)]!;
const p90 = (xs: number[]) => [...xs].sort((a, b) => a - b)[Math.floor(xs.length * 0.9)]!;

function vaultItems(n: number): VaultItem[] {
  return Array.from({ length: n }, (_, i) => {
    const site = `s${i % 2000}.${SITES[i % SITES.length]}`;
    return {
      id: `${i.toString(16).padStart(8, "0")}-0000-4000-8000-000000000000`,
      type: "login",
      title: `Login ${i} ${site}`,
      domains: [site],
      ...(i % 9 === 0 ? { uris: [{ uri: `http://192.168.1.${i % 250}:${8000 + (i % 100)}`, match_mode: "host" as const }] } : {}),
      username: `user${i}@example.com`,
      password: `pw-${i}-correct-horse-battery-staple`,
      ...(i % 10 === 0 ? { totp: { secret: "JBSWY3DPEHPK3PXP", digits: 6, period: 30, algorithm: "SHA1" as const } } : {}),
      ...(i % 4 === 0 ? { tags: [["Work", "Bills", "Home"][i % 3]!] } : {}),
      notes: i % 5 === 0 ? "n".repeat(300) : undefined,
      favorite: i % 50 === 0,
      preferred_for_domain: false,
      agent_policy: "prompt",
      created_at: "2026-01-01T00:00:00Z",
      updated_at: "2026-01-01T00:00:00Z",
    };
  });
}

let context: BrowserContext;
let server: http.Server;
let origin = "";
let loginArrivedAt = 0;
let extUrl = "";
const results: Record<string, unknown> = { items: ITEMS, runs: RUNS, ext: EXT_DIR };

beforeAll(async () => {
  const kdf: KdfParams = { algorithm: "argon2id", memory_kib: 65_536, iterations: 3, parallelism: 1, salt_b64: Buffer.alloc(32, 5).toString("base64") };
  const keys = createVaultKeys(PASSWORD, kdf);
  const encrypted: EncryptedItem[] = vaultItems(ITEMS).map((it) => encryptItem(keys.vaultKey, it, 1, it.updated_at));
  const metadata = { version: "vw-v1", kdf, wrapped_vault_key: keys.wrappedVaultKey, latest_sync_seq: ITEMS };
  const pull = (since: number) => ({ latest_sync_seq: ITEMS, items: since >= ITEMS ? [] : encrypted });
  server = http.createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://x");
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      const send = (o: unknown) => {
        res.writeHead(200, { "content-type": "application/json", "access-control-allow-origin": "*", "access-control-allow-headers": "*", "access-control-allow-methods": "*" });
        res.end(JSON.stringify(o));
      };
      if (req.method === "OPTIONS") return send({});
      if (url.pathname === "/api/meta") return send({ initialized: true, version: "vw-v1", kdf, totp_required: false });
      if (url.pathname === "/api/login") {
        loginArrivedAt = Date.now();
        const since = Number(JSON.parse(body || "{}").since ?? 0);
        return send({ token: "bench-token", expires_at: Date.now() + 3_600_000, metadata, sync: pull(since) });
      }
      if (url.pathname === "/api/sync") return send(pull(Number(url.searchParams.get("since") ?? 0)));
      return send({ ok: true, sessions: [], revoked: 0 });
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  origin = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  context = await chromium.launchPersistentContext("", {
    channel: "chromium",
    headless: true,
    args: [`--disable-extensions-except=${EXT_DIR}`, `--load-extension=${EXT_DIR}`],
  });
  const sw = context.serviceWorkers()[0] ?? (await context.waitForEvent("serviceworker"));
  extUrl = `chrome-extension://${new URL(sw.url()).host}/src/popup/index.html`;
  // Time the first rows of #list-all on every popup page load (nothing in the extension is changed).
  await context.addInitScript(() => {
    const w = window as unknown as { __vwListReady?: number };
    new MutationObserver((_, obs) => {
      if (document.querySelector("#list-all .item-card")) {
        w.__vwListReady = performance.now();
        obs.disconnect();
      }
    }).observe(document, { childList: true, subtree: true });
  });
}, 600_000);

afterAll(async () => {
  writeFileSync(resolve(import.meta.dirname, "last-run.json"), `${JSON.stringify(results, null, 2)}\n`);
  console.log(`[BENCH] ${JSON.stringify(results, null, 2)}`);
  await context?.close();
  server?.close();
});

async function bg<R>(page: Page, msg: Record<string, unknown>): Promise<R> {
  return page.evaluate((m) => chrome.runtime.sendMessage(m), msg) as Promise<R>;
}

test("10,000-item vault: unlock, popup open, search", async () => {
  const page = await context.newPage();
  await page.goto(extUrl);

  // First unlock fills the local cache (full sync of every envelope).
  let t = Date.now();
  const first = await bg<{ ok: boolean; itemCount?: number; error?: string }>(page, { type: "UNLOCK", serverUrl: origin, masterPassword: PASSWORD });
  expect(first, JSON.stringify(first)).toMatchObject({ ok: true, itemCount: ITEMS });
  results.first_unlock_total_ms = Date.now() - t;
  results.first_unlock_after_kdf_ms = Date.now() - loginArrivedAt;

  // (b) Warm unlocks: cached envelopes, nothing new on the server.
  const total: number[] = [];
  const afterKdf: number[] = [];
  const kdf: number[] = [];
  for (let i = 0; i < Math.min(RUNS, 8); i++) {
    await bg(page, { type: "LOCK" });
    t = Date.now();
    const r = await bg<{ ok: boolean; itemCount?: number }>(page, { type: "UNLOCK", serverUrl: origin, masterPassword: PASSWORD });
    const done = Date.now();
    expect(r).toMatchObject({ ok: true, itemCount: ITEMS });
    total.push(done - t);
    afterKdf.push(done - loginArrivedAt);
    kdf.push(loginArrivedAt - t);
  }
  results.unlock_total_ms = median(total);
  results.unlock_before_login_ms = median(kdf);
  results.b_unlock_excluding_kdf_ms = median(afterKdf);
  results.b_unlock_excluding_kdf_p90_ms = p90(afterKdf);

  // (a) Warm popup opens: a fresh popup document each time, as a toolbar click creates.
  await page.close();
  const opens: number[] = [];
  for (let i = 0; i < RUNS; i++) {
    const p = await context.newPage();
    await p.goto(extUrl);
    // (waitForFunction evaluates strings, which the extension's CSP forbids; poll instead.)
    let ready: number | undefined;
    for (const deadline = Date.now() + 30_000; ready === undefined && Date.now() < deadline; ) {
      ready = await p.evaluate(() => (window as unknown as { __vwListReady?: number }).__vwListReady);
      if (ready === undefined) await p.waitForTimeout(5);
    }
    expect(ready, "item list never appeared").toBeDefined();
    opens.push(ready!);
    if (i < RUNS - 1) await p.close();
    await new Promise((r) => setTimeout(r, 300)); // a person does not reopen the popup within the same frame
  }
  results.a_popup_open_to_list_ms = median(opens);
  results.a_popup_open_to_list_p90_ms = p90(opens);

  // (c) Search keystrokes in the open popup.
  const popup = context.pages().at(-1)!;
  const keystrokes: number[] = [];
  // Each query is typed once, as a person types (growing prefixes, then clearing), so no
  // keystroke is served from a previous identical query.
  const typed = ["l", "lo", "log", "logi", "login", "login ", "login 7", "login 77", "login 777", "", "g", "gi", "git", "gith", "githu", "github",
    "", "s", "s1", "s19", "s199", "", "u", "us", "use", "user", "user4", "user42", "", "z", "zz", "zzz", "", "n", "ne", "net", "netf", "netfl"];
  for (const q of typed) {
    keystrokes.push(
      await popup.evaluate(
        (query) =>
          new Promise<number>((done) => {
            const input = document.querySelector<HTMLInputElement>("#input-search")!;
            const list = document.querySelector("#list-all")!;
            const t0 = performance.now();
            new MutationObserver((_, obs) => {
              obs.disconnect();
              done(performance.now() - t0);
            }).observe(list, { childList: true });
            input.value = query;
            input.dispatchEvent(new Event("input"));
          }),
        q,
      ),
    );
  }
  results.c_search_keystroke_ms = median(keystrokes);

  // Where the time goes: the background's QUERY_ITEMS round trip alone (no rendering).
  const probes: Array<[string, Record<string, unknown>]> = [
    ["status", { type: "STATUS" }],
    ["query_open", { type: "QUERY_ITEMS", url: "https://s7.github.com/login", query: "", offset: 0, limit: 60 }],
    ["query_broad_fresh", { type: "QUERY_ITEMS", url: "https://s7.github.com/login", query: "e", offset: 0, limit: 24 }],
    ["query_broad_fresh2", { type: "QUERY_ITEMS", url: "https://s7.github.com/login", query: "o", offset: 0, limit: 24 }],
    ["query_narrow_fresh", { type: "QUERY_ITEMS", url: "https://s7.github.com/login", query: "login 9999", offset: 0, limit: 24 }],
  ];
  for (const [name, msg] of probes) {
    const rt: number[] = [];
    for (let i = 0; i < (name.includes("fresh") ? 1 : 7); i++) {
      rt.push(
        await popup.evaluate(async (m) => {
          const t0 = performance.now();
          await chrome.runtime.sendMessage(m);
          return performance.now() - t0;
        }, msg),
      );
    }
    results[`roundtrip_${name}_ms`] = median(rt);
  }
  results.c_search_keystroke_p90_ms = p90(keystrokes);
  results.c_search_keystroke_max_ms = Math.max(...keystrokes);
});
