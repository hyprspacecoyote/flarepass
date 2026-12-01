import { spawn, spawnSync, type ChildProcessWithoutNullStreams } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { bytesToBase64, callCoreJson } from "./core.js";
import type { AgentPolicy, EncryptedItem, ItemType, TotpAlgorithm, UriMatchMode, VaultItem } from "./types.js";

/*
 * Three-runtime differential oracle. The same Rust core runs natively (core/examples/vw_oracle),
 * as WebAssembly in this process (the extension's build) and through UniFFI in Swift
 * (ios/Oracle, the iOS build). Every runtime must reproduce the frozen corpus
 * (test-vectors/corpus-v1.jsonl.gz, psl-v1.tsv: recorded from the pre-collapse Rust, TypeScript
 * and Swift implementations) and agree byte for byte on 12,000+ generated cases.
 */

// ---------------------------------------------------------------------------
// Deterministic Seeded PRNG (Mulberry32)
// ---------------------------------------------------------------------------
class Rng {
  private state: number;
  constructor(seed: number) {
    this.state = seed >>> 0;
  }
  nextU32(): number {
    this.state = (this.state + 0x6d2b79f5) >>> 0;
    let t = this.state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0);
  }
  nextFloat(): number {
    return this.nextU32() / 0x100000000;
  }
  int(minInclusive: number, maxInclusive: number): number {
    const span = maxInclusive - minInclusive + 1;
    return minInclusive + (this.nextU32() % span);
  }
  bool(p = 0.5): boolean {
    return this.nextFloat() < p;
  }
  pick<T>(arr: readonly T[]): T {
    return arr[this.nextU32() % arr.length]!;
  }
  bytes(len: number): Uint8Array {
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      out[i] = this.nextU32() & 0xff;
    }
    return out;
  }
  uuid(): string {
    const b = this.bytes(16);
    b[6] = (b[6]! & 0x0f) | 0x40;
    b[8] = (b[8]! & 0x3f) | 0x80;
    const hex = Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  }
}

// ---------------------------------------------------------------------------
// Persistent NDJSON Subprocess Oracle Client (Rust + Swift)
// ---------------------------------------------------------------------------
interface OracleResponse {
  ok: boolean;
  result?: unknown;
  error?: string;
}

class SubprocessOracle {
  private proc: ChildProcessWithoutNullStreams;
  private queue: Array<(resp: OracleResponse) => void> = [];
  private stdoutBuf: Buffer = Buffer.alloc(0);
  private stderrBuf = "";

  constructor(readonly name: string, binPath: string) {
    this.proc = spawn(binPath, [], { stdio: ["pipe", "pipe", "pipe"] });
    this.proc.stderr.on("data", (chunk: Buffer) => {
      this.stderrBuf += chunk.toString();
    });
    // Split strictly on 0x0a ('\n') bytes — never on U+2028/U+2029 line separators inside JSON strings!
    this.proc.stdout.on("data", (chunk: Buffer) => {
      this.stdoutBuf = this.stdoutBuf.length === 0 ? chunk : Buffer.concat([this.stdoutBuf, chunk]);
      let nl = this.stdoutBuf.indexOf(0x0a);
      while (nl !== -1) {
        const line = this.stdoutBuf.subarray(0, nl).toString("utf8");
        this.stdoutBuf = this.stdoutBuf.subarray(nl + 1);
        const resolve = this.queue.shift();
        if (resolve) {
          try {
            resolve(JSON.parse(line) as OracleResponse);
          } catch (err) {
            resolve({ ok: false, error: `Invalid JSON from ${this.name}: ${String(err)} (${line.slice(0, 200)})` });
          }
        }
        nl = this.stdoutBuf.indexOf(0x0a);
      }
    });
    this.proc.on("exit", (code: number | null) => {
      while (this.queue.length > 0) {
        const resolve = this.queue.shift()!;
        resolve({ ok: false, error: `${this.name} exited (${code}): ${this.stderrBuf}` });
      }
    });
  }

  call(payload: Record<string, unknown>): Promise<OracleResponse> {
    return new Promise((resolve) => {
      this.queue.push(resolve);
      // Escape U+2028/U+2029 on stdin too so Swift's readLine() never splits on Unicode line separators.
      const encoded = JSON.stringify(payload)
        .replace(/\u2028/g, "\\u2028")
        .replace(/\u2029/g, "\\u2029");
      this.proc.stdin.write(`${encoded}\n`);
    });
  }

  async close(): Promise<void> {
    this.proc.stdin.end();
    await new Promise<void>((resolve) => {
      this.proc.once("exit", () => resolve());
      setTimeout(() => {
        this.proc.kill("SIGKILL");
        resolve();
      }, 2000);
    });
  }
}

function stableStringify(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(stableStringify).join(",")}]`;
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableStringify(obj[k])}`).join(",")}}`;
}

// ---------------------------------------------------------------------------
// Edge-Case Generators
// ---------------------------------------------------------------------------
const UNICODE_SAMPLES = [
  "",
  " ",
  "ASCII simple",
  "café", // NFC
  "cafe\u0301", // NFD
  "e\u0301\u0327", // multi-combining NFD
  "Ångström", // NFC
  "A\u030Angstro\u0308m", // NFD
  "👨‍👩‍👧‍👦🔐🚀🏳️‍🌈🇺🇸",
  "日本語パスワード🔑",
  "مرحبا بالعالم",
  "שלום עולם",
  "𝄞 𝕳𝖊𝖑𝖑𝖔 𠀋",
  "quotes \" ' \\ / \n \r \t </script> {{x}}",
  "ctrl:\u0000\u0001\u001f\u007f",
  "sep:\u2028\u2029\ufeff",
  "null",
  "true",
  "0",
] as const;

const BOUNDARY_TIMESTAMPS = [
  "1970-01-01T00:00:00Z",
  "1999-12-31T23:59:59Z",
  "2000-02-29T12:00:00Z",
  "2024-02-29T23:59:59.999Z",
  "2026-11-29T00:00:00Z",
  "2038-01-19T03:14:07Z",
  "2038-01-19T03:14:08Z",
  "2100-01-01T00:00:00Z",
  "9999-12-31T23:59:59Z",
] as const;

const BOUNDARY_UNIX_SECS = [
  0,
  1,
  29,
  30,
  31,
  59,
  60,
  61,
  86400,
  946684799,
  946684800, // 2000-01-01
  951782400, // 2000-02-29 leap day
  951868799,
  1111111109, // RFC 6238 vector
  1111111111, // RFC 6238 vector
  1234567890, // RFC 6238 vector
  1709164800, // 2024-02-29 leap day
  1709251199,
  1709251200,
  2000000000, // RFC 6238 vector
  2147483647, // Y2038 signed 32-bit max
  2147483648, // Y2038 + 1
  4102444800, // 2100-01-01
  4294967295, // u32 max
  4294967296, // u32 max + 1
  20000000000, // RFC 6238 vector (year 2603)
  253402300799, // 9999-12-31T23:59:59Z
] as const;

const ITEM_TYPES: readonly ItemType[] = ["login", "note", "card", "api_key", "identity", "ssh_key"];
const POLICIES: readonly AgentPolicy[] = ["prompt", "allow", "deny"];
const ALGS: readonly TotpAlgorithm[] = ["SHA1", "SHA256", "SHA512"];
const URI_MODES: readonly UriMatchMode[] = ["base_domain", "host", "starts_with", "exact", "regex", "never"];
const B32_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function randomString(rng: Rng, allowHuge = false): string {
  const mode = rng.int(0, 11);
  if (mode <= 6) return rng.pick(UNICODE_SAMPLES);
  if (mode === 7 && allowHuge) {
    const chunk = rng.pick(["A", "é", "e\u0301", "🔐", "日", "0123456789abcdef"]);
    const repeats = rng.int(500, 4096);
    return chunk.repeat(repeats);
  }
  const len = rng.int(1, 32);
  let s = "";
  for (let i = 0; i < len; i++) {
    s += Array.from(rng.pick(UNICODE_SAMPLES)).slice(0, 4).join("") || "x";
  }
  return s;
}

function randomBase32Secret(rng: Rng, formatted = true): string {
  const len = rng.int(2, 64);
  let raw = "";
  for (let i = 0; i < len; i++) {
    let ch = B32_CHARS[rng.int(0, 31)]!;
    if (formatted && rng.bool(0.3)) ch = ch.toLowerCase();
    raw += ch;
    if (formatted && rng.bool(0.15)) {
      raw += rng.pick([" ", "-", "\t", "\n", "\r\n", "\u00A0"]);
    }
  }
  if (formatted && rng.bool(0.35)) {
    raw += "=".repeat(rng.int(1, 6));
  }
  return raw;
}

function randomVaultItem(rng: Rng, allowHuge = false): VaultItem {
  const createdAt = rng.pick(BOUNDARY_TIMESTAMPS);
  const updatedAt = rng.pick(BOUNDARY_TIMESTAMPS);
  const item: VaultItem = {
    id: rng.uuid(),
    type: rng.pick(ITEM_TYPES),
    title: randomString(rng, allowHuge && rng.bool(0.15)),
    domains: rng.bool(0.8) ? [rng.pick(["github.com", "money.x.com", "example.co.uk", "xn--mnchen-3ya.de", "192.168.1.50"])] : [],
    favorite: rng.bool(),
    preferred_for_domain: rng.bool(),
    agent_policy: rng.pick(POLICIES),
    created_at: createdAt,
    updated_at: updatedAt,
  };
  if (rng.bool(0.75)) item.username = randomString(rng);
  if (rng.bool(0.75)) item.password = randomString(rng, allowHuge && rng.bool(0.1));
  if (rng.bool(0.5)) item.notes = randomString(rng, allowHuge && rng.bool(0.25));
  if (rng.bool(0.4)) {
    item.tags = Array.from({ length: rng.int(1, 4) }, () => randomString(rng));
  }
  if (rng.bool(0.4)) {
    item.uris = Array.from({ length: rng.int(1, 3) }, () => ({
      uri: rng.pick([
        "https://github.com/login",
        "http://192.168.1.50:8096/web",
        "https://money.x.com/pay",
        "^https://.*\\.example\\.co\\.uk/admin",
      ]),
      match_mode: rng.pick(URI_MODES),
    }));
  }
  if (rng.bool(0.35)) {
    item.totp = {
      secret: randomBase32Secret(rng, false),
      issuer: rng.bool() ? randomString(rng) : undefined,
      account: rng.bool() ? randomString(rng) : undefined,
      digits: rng.pick([6, 7, 8]),
      period: rng.pick([15, 30, 60]),
      algorithm: rng.pick(ALGS),
    };
  }
  if (rng.bool(0.25)) {
    item.custom_fields = Array.from({ length: rng.int(1, 3) }, () => ({
      label: randomString(rng),
      value: randomString(rng),
      hidden: rng.bool(),
    }));
  }
  if (rng.bool(0.25)) {
    item.attachments = [
      {
        id: rng.uuid(),
        filename: `${Array.from(randomString(rng)).slice(0, 20).join("")}.bin`,
        mime_type: "application/octet-stream",
        size_bytes: rng.int(0, 1_048_576),
        created_at: createdAt,
      },
    ];
  }
  if (rng.bool(0.25)) {
    item.password_history = [
      { password: randomString(rng), changed_at: createdAt },
    ];
  }
  if (rng.bool(0.2)) {
    item.passkeys = [
      {
        credential_id: "dGVzdC1jcmVkLWlk",
        rp_id: "x.com",
        rp_name: "X",
        user_handle: "dXNlci0x",
        user_name: "nick@example.com",
        user_display_name: rng.bool() ? randomString(rng) : undefined,
        private_key: { format: "jwk", value: '{"kty":"EC"}' },
        sign_count: rng.int(0, 1000),
        created_at: createdAt,
      },
    ];
  }
  if (rng.bool(0.2)) {
    item.card = {
      cardholder_name: randomString(rng),
      number: "4111111111111111",
      brand: "Visa",
      exp_month: "12",
      exp_year: "2030",
      code: "123",
    };
  }
  if (rng.bool(0.2)) {
    item.identity = {
      full_name: randomString(rng),
      email: "nick@example.com",
      city: randomString(rng),
    };
  }
  if (rng.bool(0.2)) {
    item.ssh_key = {
      public_key: "ssh-ed25519 AAAA...",
      private_key: "-----BEGIN OPENSSH PRIVATE KEY-----\n...",
      fingerprint: "SHA256:abc",
    };
  }
  if (rng.bool(0.2)) item.trashed_at = rng.pick(BOUNDARY_TIMESTAMPS);
  if (rng.bool(0.4)) item.last_used_at = rng.pick(BOUNDARY_TIMESTAMPS);
  return item;
}

const DOMAIN_POOL = [
  "github.com",
  "www.github.com",
  "WWW.Money.X.com",
  "www.www.example.com",
  "www.com",
  "www.co.uk",
  "www.localhost",
  "example.com.",
  "example.com...",
  "app.example.co.uk",
  "deep.sub.example.com.au",
  "portal.example.co.jp",
  "service.gov.uk",
  "shop.com.br",
  "api.example.co.nz",
  "portal.example.com.sg",
  "uni.example.ac.uk",
  "news.example.ne.jp",
  "corp.example.co.za",
  "site.example.com.tw",
  "a.b.github.io",
  "my-worker.nick.workers.dev",
  "app.site.pages.dev",
  "bucket.s3.amazonaws.com",
  "myblog.blogspot.com",
  "demo.vercel.app",
  "site.netlify.app",
  "app.fly.dev",
  "web.firebaseapp.com",
  "svc.azurewebsites.net",
  "www.ck",
  "foo.ck",
  "city.kawasaki.jp",
  "sub.kawasaki.jp",
  "sub.nas.local",
  "proxmox.homelab.internal",
  "router.lan",
  "co.uk",
  "github.io",
  "com",
  "localhost",
  "127.0.0.1",
  "192.168.1.50",
  "10.0.0.1",
  "127.1",
  "0x7f000001",
  "2130706433",
  "[::1]",
  "[2001:db8::1]",
  "[2001:0db8:0000:0000::1]",
  "[::ffff:192.168.1.1]",
  "münchen.de",
  "sub.münchen.de",
  "xn--mnchen-3ya.de",
  "例え.jp",
  "bücher.example.co.uk",
] as const;

const NON_WEB_INPUTS = [
  "",
  "   ",
  "androidapp://com.github.android",
  "iosapp://com.apple.mobilemail",
  "chrome-extension://abcdefghijklmnopabcdefghijklmnop/popup.html",
  "moz-extension://1234/popup.html",
  "file:///etc/passwd",
  "javascript:alert(1)",
  "mailto:nick@example.com",
  "ftp://files.example.com/pub",
  "data:text/html,<h1>hi</h1>",
  "nick@example.com",
  "user:pass@example.com",
  "example.com:notaport",
  "example.com:65536",
  "example.com:",
  "http://",
  "https://",
  "://broken",
] as const;

function randomDomainInput(rng: Rng): string {
  if (rng.bool(0.18)) return rng.pick(NON_WEB_INPUTS);
  const host = rng.pick(DOMAIN_POOL);
  const scheme = rng.pick(["", "http://", "https://", "HTTPS://", "HTTP://"]);
  const port = rng.pick(["", ":80", ":443", ":8080", ":8443", ":8096", ":9000", ":65535"]);
  const tail = rng.pick(["", "/", "/login", "/web/index.html?a=1#top", "/a/b/c/"]);
  const pad = rng.bool(0.1) ? "  " : "";
  return `${pad}${scheme}${host}${port}${tail}${pad}`;
}

// ---------------------------------------------------------------------------
// Test Harness Setup & Execution
// ---------------------------------------------------------------------------
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const VW_ROOT = path.resolve(__dirname, "../../..");

function ensureOracleBinaries(): { rustBin: string; swiftBin: string } {
  const rustBin = path.join(VW_ROOT, "target/debug/examples/vw_oracle");
  const buildRust = spawnSync("cargo", ["build", "-p", "flarepass-core", "--example", "vw_oracle"], {
    cwd: VW_ROOT,
    encoding: "utf8",
  });
  if (buildRust.status !== 0) {
    throw new Error(`Failed to build Rust vw_oracle:\n${buildRust.stderr}`);
  }
  if (!fs.existsSync(rustBin)) {
    throw new Error(`Rust oracle binary missing at ${rustBin}`);
  }

  const iosDir = path.join(VW_ROOT, "ios");
  // Always rebuild (incremental): a stale xcframework would test yesterday's core in Swift.
  const ffi = spawnSync(path.join(iosDir, "build-core.sh"), [], { cwd: iosDir, encoding: "utf8" });
  if (ffi.status !== 0) throw new Error(`Failed to build the Swift core (ios/build-core.sh):\n${ffi.stderr}`);
  const buildSwift = spawnSync("swift", ["build", "--product", "FlarepassOracle"], {
    cwd: iosDir,
    encoding: "utf8",
  });
  if (buildSwift.status !== 0) {
    throw new Error(`Failed to build Swift FlarepassOracle:\n${buildSwift.stderr}`);
  }
  const binPathRes = spawnSync("swift", ["build", "--show-bin-path"], {
    cwd: iosDir,
    encoding: "utf8",
  });
  if (binPathRes.status !== 0) {
    throw new Error(`Failed to locate Swift bin path:\n${binPathRes.stderr}`);
  }
  const swiftBin = path.join(binPathRes.stdout.trim(), "FlarepassOracle");
  if (!fs.existsSync(swiftBin)) {
    throw new Error(`Swift oracle binary missing at ${swiftBin}`);
  }
  return { rustBin, swiftBin };
}

function canon(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(canon);
  if (v === null || typeof v !== "object") return v;
  const out: Record<string, unknown> = {};
  for (const k of Object.keys(v as object).sort()) {
    const x = (v as Record<string, unknown>)[k];
    if (x === undefined || x === null || (Array.isArray(x) && x.length === 0)) continue;
    out[k] = canon(x);
  }
  return out;
}

function stripIds(items: unknown): unknown {
  return (items as Array<Record<string, unknown>>).map(({ id: _id, ...rest }) => rest);
}

// ---------------------------------------------------------------------------
// Corpus projections (what each recorded category pins down; see test-vectors/CORPUS.md)
// ---------------------------------------------------------------------------
type Runtime = "rust" | "wasm" | "swift";
type Exec = (req: Record<string, unknown>) => Promise<OracleResponse>;

function project(cat: string, req: Record<string, unknown>, result: unknown): unknown {
  const r = result as Record<string, unknown>;
  switch (cat) {
    case "generator_password":
      return { entropy_bits: r.entropy_bits, length: [...(r.value as string)].length };
    case "generator_passphrase": {
      const sep = (req.opts as { separator: string }).separator;
      return sep
        ? { entropy_bits: r.entropy_bits, words: (r.value as string).split(sep).length }
        : { entropy_bits: r.entropy_bits };
    }
    case "import_bitwarden":
    case "import_onepassword":
    case "import_csv":
      return { items: stripIds(r.items), warnings: (r.warnings as unknown[]).length };
    case "import_ente":
      return { items: stripIds(r.items), merged: r.merged, created: r.created, warnings: (r.warnings as unknown[]).length };
    default:
      return r;
  }
}

/** corpus-v1 with the documented supersessions (test-vectors/corpus-v1.superseded.json) applied. */
function corpusLines(): Array<{ cat: string; req: Record<string, unknown>; expect: { ok: boolean; result?: unknown } }> {
  const gz = fs.readFileSync(path.join(VW_ROOT, "test-vectors/corpus-v1.jsonl.gz"));
  const lines = zlib
    .gunzipSync(gz)
    .toString("utf8")
    .split("\n")
    .filter(Boolean)
    .map((l) => JSON.parse(l));
  const superseded = JSON.parse(fs.readFileSync(path.join(VW_ROOT, "test-vectors/corpus-v1.superseded.json"), "utf8")) as Array<{
    line: number;
    cat: string;
    expect: { ok: boolean; result?: unknown };
  }>;
  for (const s of superseded) {
    if (lines[s.line]?.cat !== s.cat) throw new Error(`supersession for line ${s.line} names the wrong case`);
    lines[s.line].expect = s.expect;
  }
  return lines;
}

describe("3-runtime differential oracle (native Rust vs WebAssembly vs Swift/UniFFI)", () => {
  let rust: SubprocessOracle;
  let swift: SubprocessOracle;
  const runtimes: Record<Runtime, Exec> = {
    rust: (req) => rust.call(req),
    wasm: async (req) => JSON.parse(callCoreJson(JSON.stringify(req))) as OracleResponse,
    swift: (req) => swift.call(req),
  };
  const names = Object.keys(runtimes) as Runtime[];
  const seed = Number(process.env.VW_DIFF_SEED ?? 0x5657_3031);

  beforeAll(() => {
    const { rustBin, swiftBin } = ensureOracleBinaries();
    rust = new SubprocessOracle("rust", rustBin);
    swift = new SubprocessOracle("swift", swiftBin);
  }, 1_800_000);

  afterAll(async () => {
    await Promise.all([rust?.close(), swift?.close()]);
  });

  /** Runs `req` everywhere and returns the raw responses keyed by runtime. */
  const all = async (req: Record<string, unknown>) =>
    Object.fromEntries(await Promise.all(names.map(async (n) => [n, await runtimes[n](req)] as const))) as Record<
      Runtime,
      OracleResponse
    >;

  it("every runtime reproduces all 6,010 corpus-v1 cases recorded from the pre-collapse implementations", async () => {
    const lines = corpusLines();
    const failures: string[] = [];
    for (const [i, { cat, req, expect: want }] of lines.entries()) {
      const got = await all(req);
      for (const n of names) {
        const o = got[n];
        const ok = want.ok
          ? o.ok && stableStringify(canon(project(cat, req, o.result))) === stableStringify(want.result)
          : !o.ok;
        if (!ok && failures.length < 20) {
          failures.push(`#${i} ${cat} on ${n}: got ${JSON.stringify(o).slice(0, 300)} want ${JSON.stringify(want).slice(0, 300)}`);
        }
      }
    }
    expect(failures, failures.join("\n")).toEqual([]);
    expect(lines.length).toBe(6010);
    console.log(`[DIFF ORACLE] corpus-v1: ${lines.length} cases x 3 runtimes, 0 divergences`);
  }, 1_800_000);

  it("every runtime passes the autofill regression vectors (test-vectors/autofill-regressions.jsonl)", async () => {
    const rows = fs
      .readFileSync(path.join(VW_ROOT, "test-vectors/autofill-regressions.jsonl"), "utf8")
      .split("\n")
      .filter(Boolean)
      .map((l) => JSON.parse(l) as { desc: string; req: Record<string, unknown>; expect_ids: string[] });
    const failures: string[] = [];
    for (const r of rows) {
      const got = await all(r.req);
      for (const n of names) {
        const ids = (got[n].result as { ids?: string[] } | undefined)?.ids;
        if (JSON.stringify(ids) !== JSON.stringify(r.expect_ids)) failures.push(`${r.desc} on ${n}: ${JSON.stringify(got[n])}`);
      }
    }
    expect(failures, failures.join("\n")).toEqual([]);
    expect(rows.length).toBeGreaterThanOrEqual(27);
  });

  it("every runtime reproduces all 31,528 psl-v1 site groupings (Public Suffix List 2026-11-29)", async () => {
    const rows = fs
      .readFileSync(path.join(VW_ROOT, "test-vectors/psl-v1.tsv"), "utf8")
      .split("\n")
      .filter((l) => l && !l.startsWith("#"))
      .map((l) => l.split("\t") as [string, string]);
    const failures: string[] = [];
    for (const [input, want] of rows) {
      const got = await all({ op: "domain_normalize", input });
      for (const n of names) {
        const key = (got[n].result as { site_group_key?: string } | undefined)?.site_group_key;
        if (key !== want && failures.length < 20) failures.push(`${input} on ${n}: ${key} != ${want}`);
      }
    }
    expect(failures, failures.join("\n")).toEqual([]);
    expect(rows.length).toBe(31_528);
    console.log(`[DIFF ORACLE] psl-v1: ${rows.length} hosts x 3 runtimes, 0 divergences`);
  }, 1_800_000);

  it("agrees byte for byte on 12,000+ generated cases; envelopes made by any runtime open in every other", async () => {
    const rng = new Rng(seed);
    const b64 = bytesToBase64;
    const divergences: string[] = [];
    let cases = 0;
    const same = async (req: Record<string, unknown>) => {
      cases++;
      const got = await all(req);
      const ref = stableStringify(got.rust);
      for (const n of names) {
        if (stableStringify(got[n]) !== ref && divergences.length < 20) {
          divergences.push(`${String(req.op)} ${JSON.stringify(req).slice(0, 200)}: ${n}=${stableStringify(got[n]).slice(0, 200)} rust=${ref.slice(0, 200)}`);
        }
      }
      return got.rust;
    };
    /** Encrypt on `maker`, then the decrypt request must give `want` on every runtime. */
    const crossOpen = async (maker: Runtime, make: Record<string, unknown>, open: (made: Record<string, unknown>) => Record<string, unknown>, want: unknown) => {
      const made = await runtimes[maker](make);
      if (!made.ok) {
        divergences.push(`${maker} failed ${String(make.op)}: ${made.error}`);
        return;
      }
      const got = await same(open(made.result as Record<string, unknown>));
      if (stableStringify(canon(got.result)) !== stableStringify(canon(want)) && divergences.length < 20) {
        divergences.push(`${String(make.op)} by ${maker} opened to ${stableStringify(got).slice(0, 300)}`);
      }
    };

    for (let i = 0; i < 1500; i++) {
      const maker = names[i % 3]!;
      const vk = b64(rng.bytes(32));
      if (i % 5 === 4) {
        const id = rng.uuid();
        const at = rng.pick(BOUNDARY_TIMESTAMPS);
        await crossOpen(
          maker,
          { op: "encrypt_tombstone", vault_key_b64: vk, item_id: id, revision: rng.int(1, 9999), deleted_at: at },
          (m) => ({ op: "decrypt_entry", vault_key_b64: vk, encrypted: m.encrypted }),
          { kind: "tombstone", tombstone: { id, deleted_at: at } },
        );
      } else {
        const item = randomVaultItem(rng, rng.bool(0.1));
        await crossOpen(
          maker,
          { op: "encrypt_item", vault_key_b64: vk, item, revision: rng.int(1, 2 ** 31), updated_at: item.updated_at },
          (m) => ({ op: "decrypt_entry", vault_key_b64: vk, encrypted: m.encrypted }),
          { kind: "item", item },
        );
      }
    }
    for (let i = 0; i < 300; i++) {
      const vk = b64(rng.bytes(32));
      const [att, item] = [rng.uuid(), rng.uuid()];
      const pt = b64(rng.bytes(rng.pick([0, 1, 64, 4096])));
      await crossOpen(
        names[i % 3]!,
        { op: "encrypt_attachment", vault_key_b64: vk, att_id: att, item_id: item, plaintext_b64: pt },
        (m) => ({ op: "decrypt_attachment", vault_key_b64: vk, att_id: att, item_id: item, ...m }),
        { plaintext_b64: pt },
      );
      const wrap = b64(rng.bytes(32));
      await crossOpen(
        names[(i + 1) % 3]!,
        { op: "wrap_vault_key", wrap_key_b64: wrap, vault_key_b64: vk },
        (m) => ({ op: "unwrap_vault_key", wrap_key_b64: wrap, wrapped: m.wrapped }),
        { vault_key_b64: vk },
      );
    }
    for (let i = 0; i < 300; i++) await same({ op: "split_master_key", master_key_b64: b64(rng.bytes(32)) });
    for (let i = 0; i < 3000; i++) {
      await same({
        op: "totp_generate",
        config: { secret: randomBase32Secret(rng, rng.bool(0.3)), digits: rng.pick([6, 7, 8, 9]), period: rng.pick([0, 1, 15, 30, 60]), algorithm: rng.pick(ALGS) },
        unix_seconds: rng.bool(0.5) ? rng.pick(BOUNDARY_UNIX_SECS) : rng.int(0, 2 ** 32),
        rollover_threshold: rng.pick([0, 5, 30]),
      });
    }
    for (let i = 0; i < 1000; i++) {
      const label = `${rng.pick(["GitHub", "Money%20X", "a%3Ab", "", "日本", "%ZZ"])}:${rng.pick(["nick", "nick%40example.com", ""])}`;
      const q = [`secret=${randomBase32Secret(rng, false)}`, rng.bool() ? `digits=${rng.pick(["6", "8", "x"])}` : "", rng.bool() ? `algorithm=${rng.pick(["SHA1", "SHA-256", "md5"])}` : ""];
      await same({ op: "totp_parse_uri", uri: `${rng.pick(["otpauth://totp/", "otpauth://hotp/", "OTPAUTH://TOTP/"])}${label}?${q.filter(Boolean).join("&")}` });
    }
    for (let i = 0; i < 2500; i++) await same({ op: "domain_normalize", input: randomDomainInput(rng) });
    for (let i = 0; i < 1500; i++) {
      await same({ op: "domain_match_rule", rule: { uri: randomDomainInput(rng), match_mode: rng.pick(URI_MODES) }, target_url: randomDomainInput(rng) });
    }
    for (let i = 0; i < 600; i++) {
      await same({ op: "domain_never_fill", target_url: randomDomainInput(rng), never_fill_domains: Array.from({ length: rng.int(0, 3) }, () => randomDomainInput(rng)) });
    }
    for (let i = 0; i < 800; i++) {
      const items = Array.from({ length: rng.int(1, 8) }, () => {
        const it = randomVaultItem(rng);
        it.domains = [rng.pick(DOMAIN_POOL), rng.pick(DOMAIN_POOL)];
        return it;
      });
      await same({ op: "domain_match_items", items, target_url: randomDomainInput(rng), never_fill_domains: [] });
      await same({ op: "search_items", items, query: rng.pick(["", rng.pick(items).title.slice(0, 4), "github", "CAFÉ"]) });
    }
    for (let i = 0; i < 600; i++) await same({ op: "rp_id_valid", rp_id: rng.pick(DOMAIN_POOL), origin_host: rng.pick(DOMAIN_POOL) });

    // Sessions: the same sequence of operations gives the same answers on every runtime.
    for (let i = 0; i < 100; i++) {
      cases++;
      const vk = b64(rng.bytes(32));
      const items = Array.from({ length: rng.int(1, 12) }, () => randomVaultItem(rng));
      const enc: EncryptedItem[] = [];
      for (const it of items) {
        enc.push(((await runtimes.rust({ op: "encrypt_item", vault_key_b64: vk, item: it, revision: 1, updated_at: it.updated_at })).result as { encrypted: EncryptedItem }).encrypted);
      }
      const url = `https://${rng.pick(DOMAIN_POOL)}/login`;
      const answers = await Promise.all(
        names.map(async (n) => {
          const run = runtimes[n];
          const { handle } = (await run({ op: "session_open", vault_key_b64: vk })).result as { handle: number };
          const out = [
            await run({ op: "session_apply_pull", handle, pull: { latest_sync_seq: 5, items: enc } }),
            await run({ op: "session_match", handle, url }),
            await run({ op: "session_search", handle, query: items[0]!.title.slice(0, 3) }),
            await run({ op: "session_apply_pull", handle, pull: { latest_sync_seq: 4, items: [] } }),
          ];
          await run({ op: "session_close", handle });
          return stableStringify(out);
        }),
      );
      if (new Set(answers).size !== 1) divergences.push(`session sequence ${i}: ${answers.map((a) => a.slice(0, 200)).join(" | ")}`);
    }

    expect(divergences, divergences.join("\n")).toEqual([]);
    expect(cases).toBeGreaterThanOrEqual(12_000);
    console.log(`[DIFF ORACLE] cross-matrix: ${cases} cases x 3 runtimes (seed=${seed}), 0 divergences`);
  }, 1_800_000);
});
