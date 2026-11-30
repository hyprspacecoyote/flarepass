/**
 * Runs every gauntlet fixture against the real built extension and prints the pass/fail matrix.
 *   npm run gauntlet            (builds first)
 *   GAUNTLET_ONLY=P03,D05 npm run gauntlet:run
 */
import { writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterAll, beforeAll, expect, test } from "vitest";
import { FIXTURES, seedItems } from "./fixtures.js";
import { Gauntlet, TOTP_SECRET } from "./harness.js";
import type { VaultItem } from "../src/lib/types.js";

const g = new Gauntlet();
const only = (process.env.GAUNTLET_ONLY ?? "").split(",").map((s) => s.trim()).filter(Boolean);

beforeAll(async () => {
  const now = new Date().toISOString();
  const items: VaultItem[] = seedItems().map((c, i) => ({
    id: `00000000-0000-4000-8000-${String(i).padStart(12, "0")}`,
    type: "login",
    title: c.site,
    domains: [c.site],
    username: c.username,
    password: c.password,
    totp: { secret: TOTP_SECRET, digits: 6, period: 30, algorithm: "SHA1" },
    favorite: false,
    preferred_for_domain: false,
    agent_policy: "prompt",
    created_at: now,
    updated_at: now,
  }));
  await g.start(items);
  for (const f of FIXTURES) Object.assign(g.pages, Object.fromEntries(Object.entries(f.pages).map(([u, html]) => {
    const url = new URL(u);
    return [`${url.origin}${url.pathname}`, html];
  })));
});

afterAll(async () => {
  await g.stop();
});

test("Flarepass autofill + passkey gauntlet", async () => {
  const rows: Array<{ id: string; kind: string; category: string; title: string; pass: boolean; ms: number; error?: string }> = [];
  for (const f of FIXTURES) {
    if (only.length && !only.includes(f.id)) continue;
    const t = await g.newTest();
    const start = Date.now();
    let error: string | undefined;
    try {
      await f.run(t, f);
    } catch (e) {
      error = e instanceof Error ? e.message.split("\n")[0] : String(e);
      if (process.env.GAUNTLET_DEBUG) {
        const html = await t.page.evaluate(() => document.body?.innerHTML ?? "").catch(() => "");
        console.log(`  [dom] ${html.slice(0, 1500)}`);
        console.log(`  [state] ${JSON.stringify(await t.page.evaluate(() => (window as any).__steps ?? (window as any).__state ?? null).catch(() => null))}`);
      }
    } finally {
      await t.close();
    }
    rows.push({ id: f.id, kind: f.kind, category: f.category, title: f.title, pass: !error, ms: Date.now() - start, error });
    console.log(`${error ? "FAIL" : "PASS"} ${f.id} [${f.kind}/${f.category}] ${f.title}${error ? `\n      → ${error}` : ""}`);
  }

  const by = (k: string) => rows.filter((r) => r.kind === k);
  const summary = ["positive", "decoy", "security", "ceiling"].map((k) => {
    const rs = by(k);
    return `${k}: ${rs.filter((r) => r.pass).length}/${rs.length}`;
  });
  const md = [
    `# Flarepass gauntlet — ${new Date().toISOString()}`,
    "",
    summary.join(" · "),
    "",
    "| ID | Kind | Category | Fixture | Result |",
    "|---|---|---|---|---|",
    ...rows.map((r) => `| ${r.id} | ${r.kind} | ${r.category} | ${r.title.replace(/\|/g, "\\|")} | ${r.pass ? "PASS" : `FAIL: ${(r.error ?? "").replace(/\|/g, "\\|")}`} |`),
    "",
  ].join("\n");
  const out = process.env.GAUNTLET_REPORT ?? resolve(import.meta.dirname, "last-run.md");
  writeFileSync(out, md);
  console.log(`\n${summary.join(" · ")}\nreport: ${out}`);
  expect(rows.filter((r) => !r.pass).map((r) => `${r.id}: ${r.error}`)).toEqual([]);
});
