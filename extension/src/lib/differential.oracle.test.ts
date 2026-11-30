import { spawn, spawnSync, type ChildProcessWithoutNullStreams } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  base64ToBytes,
  bytesToBase64,
  decryptAesGcm,
  decryptAttachment,
  decryptEntry,
  encryptAesGcm,
  encryptAttachment,
  encryptItem,
  encryptTombstone,
  ENVELOPE_VERSION,
  splitMasterKey,
} from "./crypto.js";
import {
  isNeverFillUrl,
  matchItemsForUrl,
  matchUriRule,
  normalizeHost,
  normalizeHostWithPort,
  siteGroupKey,
} from "./domain.js";
import { effectiveTotpCode, generateTotpAt, parseOtpauthUri } from "./totp.js";
import type {
  AgentPolicy,
  EncryptedItem,
  ItemType,
  TotpAlgorithm,
  TotpConfig,
  UriMatchMode,
  UriRule,
  VaultItem,
  WrappedVaultKey,
} from "./types.js";

const VAULT_KEY_AAD = new TextEncoder().encode("vw-v1:vault-key");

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

// ---------------------------------------------------------------------------
// In-Process TypeScript Oracle (directly exercises Flarepass/extension)
// ---------------------------------------------------------------------------
function utf8B64(s: string | undefined): string | null {
  if (s === undefined) return null;
  return bytesToBase64(new TextEncoder().encode(s));
}

async function callTsOracle(payload: Record<string, unknown>): Promise<OracleResponse> {
  try {
    switch (payload.op) {
      case "split_master_key": {
        const mk = base64ToBytes(payload.master_key_b64 as string);
        if (mk.length !== 32) throw new Error("master key must be 32 bytes");
        const { authKey, wrapKey } = await splitMasterKey(mk);
        return {
          ok: true,
          result: {
            auth_key_b64: bytesToBase64(authKey),
            wrap_key_b64: bytesToBase64(wrapKey),
          },
        };
      }
      case "wrap_vault_key": {
        const wrap = base64ToBytes(payload.wrap_key_b64 as string);
        const vk = base64ToBytes(payload.vault_key_b64 as string);
        if (wrap.length !== 32 || vk.length !== 32) throw new Error("keys must be 32 bytes");
        const { nonce_b64, ciphertext_b64 } = await encryptAesGcm(wrap, vk, VAULT_KEY_AAD);
        return {
          ok: true,
          result: { wrapped: { version: ENVELOPE_VERSION, nonce_b64, ciphertext_b64 } },
        };
      }
      case "unwrap_vault_key": {
        const wrap = base64ToBytes(payload.wrap_key_b64 as string);
        const wrapped = payload.wrapped as WrappedVaultKey;
        if (wrapped.version !== ENVELOPE_VERSION) throw new Error("unsupported version");
        const vk = await decryptAesGcm(wrap, wrapped.nonce_b64, wrapped.ciphertext_b64, VAULT_KEY_AAD);
        if (vk.length !== 32) throw new Error("invalid unwrapped key length");
        return { ok: true, result: { vault_key_b64: bytesToBase64(vk) } };
      }
      case "encrypt_item": {
        const vk = base64ToBytes(payload.vault_key_b64 as string);
        const enc = await encryptItem(
          vk,
          payload.item as VaultItem,
          payload.revision as number,
          payload.updated_at as string,
        );
        return { ok: true, result: { encrypted: enc } };
      }
      case "encrypt_tombstone": {
        const vk = base64ToBytes(payload.vault_key_b64 as string);
        const enc = await encryptTombstone(
          vk,
          payload.item_id as string,
          payload.revision as number,
          payload.deleted_at as string,
        );
        return { ok: true, result: { encrypted: enc } };
      }
      case "decrypt_entry": {
        const vk = base64ToBytes(payload.vault_key_b64 as string);
        const dec = await decryptEntry(vk, payload.encrypted as EncryptedItem);
        if (dec.kind === "item") {
          return {
            ok: true,
            result: {
              kind: "item",
              item: dec.item,
              utf8_b64: {
                title: utf8B64(dec.item.title),
                username: utf8B64(dec.item.username),
                password: utf8B64(dec.item.password),
                notes: utf8B64(dec.item.notes),
              },
            },
          };
        }
        return { ok: true, result: { kind: "tombstone", tombstone: dec.tombstone } };
      }
      case "encrypt_attachment": {
        const vk = base64ToBytes(payload.vault_key_b64 as string);
        const pt = base64ToBytes(payload.plaintext_b64 as string);
        const res = await encryptAttachment(vk, payload.att_id as string, payload.item_id as string, pt);
        return { ok: true, result: res };
      }
      case "decrypt_attachment": {
        const vk = base64ToBytes(payload.vault_key_b64 as string);
        const pt = await decryptAttachment(
          vk,
          payload.att_id as string,
          payload.item_id as string,
          payload.nonce_b64 as string,
          payload.ciphertext_b64 as string,
        );
        return { ok: true, result: { plaintext_b64: bytesToBase64(pt) } };
      }
      case "totp_generate": {
        const res = await generateTotpAt(payload.config as TotpConfig, payload.unix_seconds as number);
        const eff = effectiveTotpCode(res, payload.rollover_threshold as number);
        return {
          ok: true,
          result: {
            code: res.code,
            next_code: res.next_code,
            remaining_seconds: res.remaining_seconds,
            period: res.period,
            effective_code: eff.code,
            rolled_over: eff.rolledOver,
          },
        };
      }
      case "totp_parse_uri": {
        const config = parseOtpauthUri(payload.uri as string);
        return { ok: true, result: { config } };
      }
      case "domain_normalize": {
        const input = payload.input as string;
        return {
          ok: true,
          result: {
            host: normalizeHost(input),
            host_with_port: normalizeHostWithPort(input),
            site_group_key: siteGroupKey(input),
          },
        };
      }
      case "domain_match_rule": {
        return {
          ok: true,
          result: {
            tier: matchUriRule(payload.rule as UriRule, payload.target_url as string),
          },
        };
      }
      case "domain_never_fill": {
        return {
          ok: true,
          result: {
            blocked: isNeverFillUrl(
              payload.target_url as string,
              payload.never_fill_domains as string[],
            ),
          },
        };
      }
      case "domain_match_items": {
        const matched = matchItemsForUrl(
          payload.items as VaultItem[],
          payload.target_url as string,
          payload.never_fill_domains as string[],
        );
        return { ok: true, result: { ids: matched.map((i) => i.id) } };
      }
      default:
        return { ok: false, error: `Unknown op: ${String(payload.op)}` };
    }
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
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
// Canonical Item Projection (normalizes optional empty arrays vs undefined)
// ---------------------------------------------------------------------------
function canonicalizeItem(item: VaultItem): Record<string, unknown> {
  return {
    id: item.id,
    type: item.type,
    title: item.title,
    domains: item.domains ?? [],
    uris: item.uris ?? [],
    app_ids: item.app_ids ?? [],
    username: item.username ?? null,
    password: item.password ?? null,
    password_history: item.password_history ?? [],
    totp: item.totp
      ? {
          secret: item.totp.secret,
          issuer: item.totp.issuer ?? null,
          account: item.totp.account ?? null,
          digits: item.totp.digits,
          period: item.totp.period,
          algorithm: item.totp.algorithm,
        }
      : null,
    passkeys: item.passkeys ?? [],
    card: item.card ?? null,
    identity: item.identity ?? null,
    ssh_key: item.ssh_key ?? null,
    attachments: item.attachments ?? [],
    favorite: Boolean(item.favorite),
    preferred_for_domain: Boolean(item.preferred_for_domain),
    tags: item.tags ?? [],
    agent_policy: item.agent_policy,
    notes: item.notes ?? null,
    custom_fields: item.custom_fields ?? [],
    trashed_at: item.trashed_at ?? null,
    last_used_at: item.last_used_at ?? null,
    created_at: item.created_at,
    updated_at: item.updated_at,
  };
}

function canonicalizeTotpConfig(cfg: TotpConfig): Record<string, unknown> {
  return {
    secret: cfg.secret,
    issuer: cfg.issuer ?? null,
    account: cfg.account ?? null,
    digits: cfg.digits,
    period: cfg.period,
    algorithm: cfg.algorithm,
  };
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

describe("cross-runtime differential oracle (Rust core vs TypeScript extension vs Swift ios)", () => {
  let rust: SubprocessOracle;
  let swift: SubprocessOracle;
  const seed = Number(process.env.VW_DIFF_SEED ?? 0x5657_3031);

  beforeAll(() => {
    const { rustBin, swiftBin } = ensureOracleBinaries();
    rust = new SubprocessOracle("rust", rustBin);
    swift = new SubprocessOracle("swift", swiftBin);
  }, 120_000);

  afterAll(async () => {
    await Promise.all([rust?.close(), swift?.close()]);
  });

  async function runAllThree(req: Record<string, unknown>) {
    const [r, t, s] = await Promise.all([rust.call(req), callTsOracle(req), swift.call(req)]);
    return { rust: r, ts: t, swift: s };
  }

  it("proves bit-exact 3-way vw-v1 crypto cross-matrix across 3,600+ cases", async () => {
    const rng = new Rng(seed ^ 0x1111_1111);
    const divergences: string[] = [];
    let cases = 0;

    // 1. HKDF splitMasterKey (200 cases)
    for (let i = 0; i < 200; i++) {
      cases++;
      let mk: Uint8Array;
      if (i === 0) mk = new Uint8Array(32).fill(0);
      else if (i === 1) mk = new Uint8Array(32).fill(0xff);
      else if (i === 2) mk = Uint8Array.from({ length: 32 }, (_, idx) => idx);
      else mk = rng.bytes(32);

      const res = await runAllThree({ op: "split_master_key", master_key_b64: bytesToBase64(mk) });
      if (
        !res.rust.ok ||
        !res.ts.ok ||
        !res.swift.ok ||
        stableStringify(res.rust.result) !== stableStringify(res.ts.result) ||
        stableStringify(res.rust.result) !== stableStringify(res.swift.result)
      ) {
        divergences.push(`split_master_key[${i}]: ${JSON.stringify(res)}`);
        if (divergences.length >= 20) break;
      }
    }

    // 2. wrapVaultKey / unwrapVaultKey cross-matrix (300 cases: 100 per encrypting runtime)
    const runtimes = ["rust", "ts", "swift"] as const;
    for (let i = 0; i < 300 && divergences.length < 20; i++) {
      cases++;
      const encRt = runtimes[i % 3]!;
      const wrapKeyB64 = bytesToBase64(rng.bytes(32));
      const vaultKeyB64 = bytesToBase64(rng.bytes(32));
      const wrapReq = { op: "wrap_vault_key", wrap_key_b64: wrapKeyB64, vault_key_b64: vaultKeyB64 };
      const wrappedResp =
        encRt === "rust"
          ? await rust.call(wrapReq)
          : encRt === "ts"
            ? await callTsOracle(wrapReq)
            : await swift.call(wrapReq);
      if (!wrappedResp.ok) {
        divergences.push(`wrap_vault_key[${i}][${encRt}] failed: ${wrappedResp.error}`);
        continue;
      }
      const wrapped = (wrappedResp.result as { wrapped: WrappedVaultKey }).wrapped;
      const unwrapRes = await runAllThree({ op: "unwrap_vault_key", wrap_key_b64: wrapKeyB64, wrapped });
      for (const rt of runtimes) {
        const out = unwrapRes[rt];
        if (!out.ok || (out.result as { vault_key_b64: string }).vault_key_b64 !== vaultKeyB64) {
          divergences.push(`unwrap_vault_key[${i}] enc=${encRt} dec=${rt}: ${JSON.stringify(out)}`);
        }
      }
    }

    // 3. VaultItem encrypt/decrypt 3x3 cross-matrix (1,500 cases: 500 per encrypting runtime)
    for (let i = 0; i < 1500 && divergences.length < 20; i++) {
      cases++;
      const encRt = runtimes[i % 3]!;
      const vkB64 = bytesToBase64(rng.bytes(32));
      const item = randomVaultItem(rng, i < 60);
      const rev = i < 10 ? [0, 1, 2, 4294967295, 4294967296, 9007199254740990][i % 6]! : rng.int(1, 100_000);
      const updatedAt = rng.pick(BOUNDARY_TIMESTAMPS);
      const encReq = { op: "encrypt_item", vault_key_b64: vkB64, item, revision: rev, updated_at: updatedAt };
      const encResp =
        encRt === "rust"
          ? await rust.call(encReq)
          : encRt === "ts"
            ? await callTsOracle(encReq)
            : await swift.call(encReq);
      if (!encResp.ok) {
        divergences.push(`encrypt_item[${i}][${encRt}] failed: ${encResp.error}`);
        continue;
      }
      const encrypted = (encResp.result as { encrypted: EncryptedItem }).encrypted;
      const decRes = await runAllThree({ op: "decrypt_entry", vault_key_b64: vkB64, encrypted });

      const expectedCanon = stableStringify(canonicalizeItem(item));
      const expectedUtf8 = stableStringify({
        title: utf8B64(item.title),
        username: utf8B64(item.username),
        password: utf8B64(item.password),
        notes: utf8B64(item.notes),
      });

      for (const rt of runtimes) {
        const out = decRes[rt];
        if (!out.ok) {
          divergences.push(`decrypt_item[${i}] enc=${encRt} dec=${rt} failed: ${out.error}`);
          continue;
        }
        const body = out.result as { kind: string; item: VaultItem; utf8_b64: Record<string, string | null> };
        const gotCanon = stableStringify(canonicalizeItem(body.item));
        const gotUtf8 = stableStringify(body.utf8_b64);
        if (body.kind !== "item" || gotCanon !== expectedCanon || gotUtf8 !== expectedUtf8) {
          divergences.push(
            `decrypt_item[${i}] enc=${encRt} dec=${rt} mismatch:\n  expUtf8=${expectedUtf8}\n  gotUtf8=${gotUtf8}`,
          );
        }
      }

      // On 10% of items, verify tampered AAD (flipped deleted / bumped rev / swapped id) fails in all 3.
      if (i % 10 === 0) {
        const tampered =
          i % 30 === 0
            ? { ...encrypted, deleted: true }
            : i % 30 === 10
              ? { ...encrypted, revision: rev + 1 }
              : { ...encrypted, id: rng.uuid() };
        const badRes = await runAllThree({ op: "decrypt_entry", vault_key_b64: vkB64, encrypted: tampered });
        if (badRes.rust.ok || badRes.ts.ok || badRes.swift.ok) {
          divergences.push(`tampered_item[${i}] accepted: ${JSON.stringify(badRes)}`);
        }
      }
    }

    // 4. Tombstone encrypt/decrypt 3x3 cross-matrix (600 cases)
    for (let i = 0; i < 600 && divergences.length < 20; i++) {
      cases++;
      const encRt = runtimes[i % 3]!;
      const vkB64 = bytesToBase64(rng.bytes(32));
      const itemId = rng.uuid();
      const rev = rng.int(1, 50_000);
      const deletedAt = rng.pick(BOUNDARY_TIMESTAMPS);
      const encReq = {
        op: "encrypt_tombstone",
        vault_key_b64: vkB64,
        item_id: itemId,
        revision: rev,
        deleted_at: deletedAt,
      };
      const encResp =
        encRt === "rust"
          ? await rust.call(encReq)
          : encRt === "ts"
            ? await callTsOracle(encReq)
            : await swift.call(encReq);
      if (!encResp.ok) {
        divergences.push(`encrypt_tombstone[${i}][${encRt}] failed: ${encResp.error}`);
        continue;
      }
      const encrypted = (encResp.result as { encrypted: EncryptedItem }).encrypted;
      const decRes = await runAllThree({ op: "decrypt_entry", vault_key_b64: vkB64, encrypted });
      for (const rt of runtimes) {
        const out = decRes[rt];
        if (!out.ok) {
          divergences.push(`decrypt_tombstone[${i}] enc=${encRt} dec=${rt} failed: ${out.error}`);
          continue;
        }
        const body = out.result as { kind: string; tombstone: { id: string; deleted_at: string } };
        if (body.kind !== "tombstone" || body.tombstone.id !== itemId || body.tombstone.deleted_at !== deletedAt) {
          divergences.push(`decrypt_tombstone[${i}] enc=${encRt} dec=${rt} mismatch: ${JSON.stringify(body)}`);
        }
      }
      if (i % 10 === 0) {
        const flipped = { ...encrypted, deleted: false };
        const badRes = await runAllThree({ op: "decrypt_entry", vault_key_b64: vkB64, encrypted: flipped });
        if (badRes.rust.ok || badRes.ts.ok || badRes.swift.ok) {
          divergences.push(`tampered_tombstone[${i}] accepted: ${JSON.stringify(badRes)}`);
        }
      }
    }

    // 5. Attachment encrypt/decrypt 3x3 cross-matrix (600 cases)
    for (let i = 0; i < 600 && divergences.length < 20; i++) {
      cases++;
      const encRt = runtimes[i % 3]!;
      const vkB64 = bytesToBase64(rng.bytes(32));
      const attId = rng.uuid();
      const itemId = rng.uuid();
      let pt: Uint8Array;
      if (i === 0) pt = new Uint8Array(0); // empty attachment
      else if (i === 1) pt = Uint8Array.from({ length: 256 }, (_, b) => b); // all byte values
      else if (i < 15) pt = rng.bytes(rng.int(32_768, 131_072)); // huge binary attachments up to 128 KiB
      else pt = rng.bytes(rng.int(0, 2048));

      const ptB64 = bytesToBase64(pt);
      const encReq = {
        op: "encrypt_attachment",
        vault_key_b64: vkB64,
        att_id: attId,
        item_id: itemId,
        plaintext_b64: ptB64,
      };
      const encResp =
        encRt === "rust"
          ? await rust.call(encReq)
          : encRt === "ts"
            ? await callTsOracle(encReq)
            : await swift.call(encReq);
      if (!encResp.ok) {
        divergences.push(`encrypt_attachment[${i}][${encRt}] failed: ${encResp.error}`);
        continue;
      }
      const { nonce_b64, ciphertext_b64 } = encResp.result as { nonce_b64: string; ciphertext_b64: string };
      const decRes = await runAllThree({
        op: "decrypt_attachment",
        vault_key_b64: vkB64,
        att_id: attId,
        item_id: itemId,
        nonce_b64,
        ciphertext_b64,
      });
      for (const rt of runtimes) {
        const out = decRes[rt];
        if (!out.ok || (out.result as { plaintext_b64: string }).plaintext_b64 !== ptB64) {
          divergences.push(`decrypt_attachment[${i}] enc=${encRt} dec=${rt} mismatch: ${out.error}`);
        }
      }
      if (i % 15 === 0) {
        const wrongItem = await runAllThree({
          op: "decrypt_attachment",
          vault_key_b64: vkB64,
          att_id: attId,
          item_id: rng.uuid(),
          nonce_b64,
          ciphertext_b64,
        });
        if (wrongItem.rust.ok || wrongItem.ts.ok || wrongItem.swift.ok) {
          divergences.push(`tampered_attachment[${i}] accepted: ${JSON.stringify(wrongItem)}`);
        }
      }
    }

    // 6. Negative / Invalid UUID / Nonce / Base64 / Version matrix (400 cases)
    const badUuids = [
      "",
      "not-a-uuid",
      "11111111111141118111111111111111", // hyphenless (32 chars)
      "{11111111-1111-4111-8111-111111111111}", // braced
      "urn:uuid:11111111-1111-4111-8111-111111111111",
      "11111111-1111-4111-8111-11111111111g", // non-hex
      "11111111-1111-4111-8111-11111111111", // short
    ];
    // Also test non-canonical base64 (embedded whitespace / missing padding) with valid ciphertext!
    {
      const vkB64 = bytesToBase64(rng.bytes(32));
      const itemId = rng.uuid();
      const encResp = await callTsOracle({
        op: "encrypt_tombstone",
        vault_key_b64: vkB64,
        item_id: itemId,
        revision: 1,
        deleted_at: "2026-11-29T00:00:00Z",
      });
      const validEnc = (encResp.result as { encrypted: EncryptedItem }).encrypted;
      const badB64Variants: EncryptedItem[] = [
        { ...validEnc, nonce_b64: ` ${validEnc.nonce_b64} ` },
        { ...validEnc, nonce_b64: `${validEnc.nonce_b64.slice(0, 6)}\n${validEnc.nonce_b64.slice(6)}` },
        { ...validEnc, ciphertext_b64: validEnc.ciphertext_b64.replace(/=+$/, "") },
      ];
      for (const variant of badB64Variants) {
        cases++;
        const res = await runAllThree({ op: "decrypt_entry", vault_key_b64: vkB64, encrypted: variant });
        if (res.rust.ok !== res.ts.ok || res.rust.ok !== res.swift.ok) {
          divergences.push(
            `bad_b64_variant: rust.ok=${res.rust.ok} ts.ok=${res.ts.ok} swift.ok=${res.swift.ok} nonce=${JSON.stringify(variant.nonce_b64)}`,
          );
        }
      }
    }
    for (let i = 0; i < 400 && divergences.length < 20; i++) {
      cases++;
      const vkB64 = bytesToBase64(rng.bytes(32));
      if (i < badUuids.length * 10) {
        const badId = badUuids[i % badUuids.length]!;
        const res = await runAllThree({
          op: "encrypt_tombstone",
          vault_key_b64: vkB64,
          item_id: badId,
          revision: 1,
          deleted_at: "2026-11-29T00:00:00Z",
        });
        if (res.rust.ok !== res.ts.ok || res.rust.ok !== res.swift.ok || res.rust.ok) {
          divergences.push(
            `bad_uuid[${badId}]: rust.ok=${res.rust.ok} ts.ok=${res.ts.ok} swift.ok=${res.swift.ok}`,
          );
        }
      } else {
        const badEnc: EncryptedItem = {
          id: rng.uuid(),
          revision: 1,
          version: rng.pick(["vw-v1", "vw-v2", ""]),
          nonce_b64: bytesToBase64(rng.bytes(rng.pick([0, 8, 11, 12, 13, 16]))),
          ciphertext_b64: bytesToBase64(rng.bytes(rng.pick([0, 8, 15, 16, 32]))),
          deleted: rng.bool(),
          updated_at: "2026-11-29T00:00:00Z",
        };
        const res = await runAllThree({ op: "decrypt_entry", vault_key_b64: vkB64, encrypted: badEnc });
        if (res.rust.ok || res.ts.ok || res.swift.ok) {
          divergences.push(`bad_enc[${i}] unexpectedly succeeded: ${JSON.stringify(res)}`);
        }
      }
    }

    expect(divergences, `Crypto divergences:\n${divergences.join("\n")}`).toEqual([]);
    expect(cases).toBeGreaterThanOrEqual(3600);
    console.log(`[DIFF ORACLE] vw-v1 crypto cross-matrix: ${cases} cases (seed=${seed}), 0 divergences`);
  }, 120_000);

  it("proves bit-exact 3-way TOTP code, rollover, and otpauth:// parsing across 4,000+ cases", async () => {
    const rng = new Rng(seed ^ 0x2222_2222);
    const divergences: string[] = [];
    let cases = 0;

    // 1. TOTP generation + rollover (3,000 cases)
    const trickSecrets = [
      "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
      "gezdgnbvgy3tqojq-gezdgnbvgy3tqojq===",
      "JBSW Y3DP\r\nEHPK 3PXP\u00A0====",
      "JBSWY3DP\tEHPK3PXP",
      "ßßßßßßßß", // Unicode sharp s uppercases to SS in naive JS/Swift!
      "ſbswy3dpehpk3pxp", // Latin long s uppercases to S in naive JS/Swift!
      "JBSWY3DP0189", // invalid base32 digits
      "",
      "   --- === ",
      "A", // 5 bits -> 0 bytes
    ];

    for (let i = 0; i < 3000 && divergences.length < 25; i++) {
      cases++;
      const secret =
        i < trickSecrets.length * 5
          ? trickSecrets[i % trickSecrets.length]!
          : randomBase32Secret(rng, true);
      const period =
        i % 50 === 0 ? 0 : rng.pick([1, 5, 15, 30, 60, 120, 300]);
      const digits =
        i % 60 === 0 ? rng.pick([0, 5, 9]) : rng.pick([6, 7, 8]);
      const algorithm = rng.pick(ALGS);
      const rolloverThreshold = rng.pick([0, 1, 5, 10, 30, 60]);

      let unixSeconds: number;
      if (i < BOUNDARY_UNIX_SECS.length * 4) {
        unixSeconds = BOUNDARY_UNIX_SECS[i % BOUNDARY_UNIX_SECS.length]!;
      } else if (period > 0 && rng.bool(0.35)) {
        const baseStep = rng.int(0, 100_000_000);
        const offset = rng.pick([0, 1, period - 1, Math.max(0, period - rolloverThreshold), Math.max(0, period - rolloverThreshold - 1)]);
        unixSeconds = baseStep * period + offset;
      } else {
        unixSeconds = rng.int(0, 2_000_000_000) + rng.int(0, 2_000_000_000);
      }

      const req = {
        op: "totp_generate",
        config: { secret, digits, period, algorithm },
        unix_seconds: unixSeconds,
        rollover_threshold: rolloverThreshold,
      };
      const res = await runAllThree(req);
      if (res.rust.ok !== res.ts.ok || res.rust.ok !== res.swift.ok) {
        divergences.push(
          `totp_gen[${i}] ok mismatch secret=${JSON.stringify(secret)} digits=${digits} period=${period} t=${unixSeconds}: rust=${JSON.stringify(res.rust)} ts=${JSON.stringify(res.ts)} swift=${JSON.stringify(res.swift)}`,
        );
        continue;
      }
      if (res.rust.ok) {
        const rStr = stableStringify(res.rust.result);
        const tStr = stableStringify(res.ts.result);
        const sStr = stableStringify(res.swift.result);
        if (rStr !== tStr || rStr !== sStr) {
          divergences.push(
            `totp_gen[${i}] val mismatch secret=${JSON.stringify(secret)} t=${unixSeconds}: rust=${rStr} ts=${tStr} swift=${sStr}`,
          );
        }
      }
    }

    // 2. otpauth:// URI parsing (1,000 cases)
    const trickUris = [
      "otpauth://totp/GitHub:nick%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub&digits=8&period=30&algorithm=SHA1",
      "otpauth://totp/ACME%20Co:john%40caf%C3%A9.fr?secret=jbsw-y3dp-ehpk-3pxp&algorithm=SHA-256&digits=6&period=60",
      "otpauth://totp/NoIssuerAccount?secret=JBSWY3DPEHPK3PXP&algorithm=sha-512&digits=7&period=15",
      "otpauth://totp/BadEsc%ZZ:user?secret=JBSWY3DPEHPK3PXP",
      "otpauth://hotp/Legacy:user?secret=JBSWY3DPEHPK3PXP&counter=1",
      "otpauth://totp/BadAlg:user?secret=JBSWY3DPEHPK3PXP&algorithm=MD5",
      "otpauth://totp/BadDigits:user?secret=JBSWY3DPEHPK3PXP&digits=5",
      "otpauth://totp/BadDigits9:user?secret=JBSWY3DPEHPK3PXP&digits=9",
      "otpauth://totp/BadPeriod0:user?secret=JBSWY3DPEHPK3PXP&period=0",
      "otpauth://totp/BadSecret:user?secret=ßßßßßßßß",
      "otpauth://totp/MissingSecret:user?issuer=Test",
      "https://example.com/not-otpauth",
    ];

    for (let i = 0; i < 1000 && divergences.length < 25; i++) {
      cases++;
      let uri: string;
      if (i < trickUris.length) {
        uri = trickUris[i]!;
      } else {
        const issuer = rng.pick(["GitHub", "Cloudflare", "My Bank", "Café", ""]);
        const account = rng.pick(["nick@example.com", "admin", "user+tag@test.co.uk", "日本語"]);
        const secret = randomBase32Secret(rng, false);
        const alg = rng.pick(["SHA1", "SHA256", "SHA512", "SHA-1", "SHA-256", "SHA-512", "sha256", "MD5"]);
        const digits = rng.pick(["6", "7", "8", "5", "9"]);
        const period = rng.pick(["15", "30", "60", "0"]);
        const label = issuer ? `${encodeURIComponent(issuer)}:${encodeURIComponent(account)}` : encodeURIComponent(account);
        const params = new URLSearchParams({ secret, digits, period, algorithm: alg });
        if (issuer && rng.bool()) params.set("issuer", issuer);
        uri = `otpauth://totp/${label}?${params.toString()}`;
      }

      const res = await runAllThree({ op: "totp_parse_uri", uri });
      if (res.rust.ok !== res.ts.ok || res.rust.ok !== res.swift.ok) {
        divergences.push(
          `totp_parse[${i}] ok mismatch uri=${JSON.stringify(uri)}: rust=${JSON.stringify(res.rust)} ts=${JSON.stringify(res.ts)} swift=${JSON.stringify(res.swift)}`,
        );
        continue;
      }
      if (res.rust.ok) {
        const rStr = JSON.stringify(canonicalizeTotpConfig((res.rust.result as { config: TotpConfig }).config));
        const tStr = JSON.stringify(canonicalizeTotpConfig((res.ts.result as { config: TotpConfig }).config));
        const sStr = JSON.stringify(canonicalizeTotpConfig((res.swift.result as { config: TotpConfig }).config));
        if (rStr !== tStr || rStr !== sStr) {
          divergences.push(`totp_parse[${i}] val mismatch uri=${uri}: rust=${rStr} ts=${tStr} swift=${sStr}`);
        }
      }
    }

    expect(divergences, `TOTP divergences:\n${divergences.join("\n")}`).toEqual([]);
    expect(cases).toBeGreaterThanOrEqual(4000);
    console.log(`[DIFF ORACLE] TOTP + rollover + otpauth: ${cases} cases (seed=${seed}), 0 divergences`);
  }, 120_000);

  it("proves bit-exact 3-way Domain/URI matching across 4,400+ cases", async () => {
    const rng = new Rng(seed ^ 0x3333_3333);
    const divergences: string[] = [];
    let cases = 0;

    // 1. normalizeHost + normalizeHostWithPort + siteGroupKey (2,000 cases)
    const explicitDomainEdgeCases = [
      ...DOMAIN_POOL,
      ...NON_WEB_INPUTS,
      "https://WWW.Money.X.com:443/pay",
      "http://www.example.com:80/index",
      "http://192.168.1.50:8096/web",
      "https://github.com:443/",
      "http://[::1]:8080/api",
      "https://[::1]:443/api",
      "https://münchen.de:8443/login",
      "https://www.com/",
      "https://www.co.uk/",
      "http://127.1:8080/admin",
    ];

    for (let i = 0; i < 2000 && divergences.length < 25; i++) {
      cases++;
      const input = i < explicitDomainEdgeCases.length ? explicitDomainEdgeCases[i]! : randomDomainInput(rng);
      const res = await runAllThree({ op: "domain_normalize", input });
      const rStr = stableStringify(res.rust.result);
      const tStr = stableStringify(res.ts.result);
      const sStr = stableStringify(res.swift.result);
      if (!res.rust.ok || !res.ts.ok || !res.swift.ok || rStr !== tStr || rStr !== sStr) {
        divergences.push(
          `domain_normalize[${i}] input=${JSON.stringify(input)}:\n  rust=${rStr}\n  ts  =${tStr}\n  swift=${sStr}`,
        );
      }
    }

    // 2. matchUriRule across all 6 modes (1,200 cases)
    const regexPatterns = [
      "^https://.*\\.github\\.com/login$",
      "192\\.168\\.1\\.50:(8096|9000)",
      "(a+)+$", // ReDoS nested quantifier
      "(foo)\\1", // backreference
      "a".repeat(161), // > 160 chars
      "[unclosed", // invalid regex
      "example\\.co\\.uk/admin",
      "^https://money\\.x\\.com/",
    ];

    for (let i = 0; i < 1200 && divergences.length < 25; i++) {
      cases++;
      const mode = URI_MODES[i % URI_MODES.length]!;
      let ruleUri: string;
      let targetUrl: string;
      if (mode === "regex") {
        ruleUri = rng.pick(regexPatterns);
        targetUrl = rng.bool(0.2)
          ? `https://example.com/${"x".repeat(550)}/login`
          : `https://${rng.pick(DOMAIN_POOL)}/login`;
      } else if (mode === "starts_with" || mode === "exact") {
        const host = rng.pick(DOMAIN_POOL);
        const scheme = rng.pick(["http://", "https://"]);
        const port = rng.pick(["", ":80", ":443", ":8080"]);
        const basePath = rng.pick(["", "/", "/app", "/app/", "/app/login"]);
        ruleUri = `${scheme}${host}${port}${basePath}`;
        targetUrl = rng.bool(0.5)
          ? `${scheme}${host}${port}${rng.pick(["", "/", "/app", "/app/", "/app/login", "/app/login?x=1", "/app-other"])}`
          : randomDomainInput(rng);
      } else {
        ruleUri = randomDomainInput(rng);
        targetUrl = rng.bool(0.5) ? ruleUri : randomDomainInput(rng);
      }

      const res = await runAllThree({
        op: "domain_match_rule",
        rule: { uri: ruleUri, match_mode: mode },
        target_url: targetUrl,
      });
      const rStr = JSON.stringify(res.rust.result);
      const tStr = JSON.stringify(res.ts.result);
      const sStr = JSON.stringify(res.swift.result);
      if (rStr !== tStr || rStr !== sStr) {
        divergences.push(
          `match_rule[${i}] mode=${mode} rule=${JSON.stringify(ruleUri)} target=${JSON.stringify(targetUrl)}:\n  rust=${rStr} ts=${tStr} swift=${sStr}`,
        );
      }
    }

    // 3. isNeverFillUrl (600 cases)
    for (let i = 0; i < 600 && divergences.length < 25; i++) {
      cases++;
      const blocklist =
        i === 0
          ? ["[::1]"]
          : i === 1
            ? ["[::1]:8080"]
            : i === 2
              ? ["www.com"]
              : Array.from({ length: rng.int(0, 4) }, () => randomDomainInput(rng));
      const targetUrl =
        i === 0
          ? "http://[::1]:8080/admin"
          : i === 1
            ? "http://[::1]:9000/admin"
            : i === 2
              ? "https://github.com/login"
              : randomDomainInput(rng);
      const res = await runAllThree({
        op: "domain_never_fill",
        target_url: targetUrl,
        never_fill_domains: blocklist,
      });
      const rStr = JSON.stringify(res.rust.result);
      const tStr = JSON.stringify(res.ts.result);
      const sStr = JSON.stringify(res.swift.result);
      if (rStr !== tStr || rStr !== sStr) {
        divergences.push(
          `never_fill[${i}] target=${JSON.stringify(targetUrl)} list=${JSON.stringify(blocklist)}:\n  rust=${rStr} ts=${tStr} swift=${sStr}`,
        );
      }
    }

    // 4. matchItemsForUrl ranking + filtering (600 cases)
    for (let i = 0; i < 600 && divergences.length < 25; i++) {
      cases++;
      const host = rng.pick(["github.com", "money.x.com", "app.example.co.uk", "192.168.1.50", "[::1]", "sub.münchen.de"]);
      const port = rng.pick(["", ":8096", ":9000"]);
      const targetUrl = `https://${host}${port}/login`;
      const itemCount = rng.int(1, 8);
      const items: VaultItem[] = [];
      for (let j = 0; j < itemCount; j++) {
        const it = randomVaultItem(rng, false);
        // Ensure a high rate of overlapping matches + tie-breakers!
        it.domains = [host, rng.pick(["x.com", "example.co.uk", "github.com", "münchen.de", "192.168.1.50"])];
        if (rng.bool(0.5)) {
          it.uris = [
            {
              uri: rng.pick([
                targetUrl,
                `https://${host}${port}`,
                `https://${host}:9999`,
                host,
                "x.com",
              ]),
              match_mode: rng.pick(URI_MODES),
            },
          ];
        } else {
          delete it.uris;
        }
        items.push(it);
      }
      const neverFill = rng.bool(0.1) ? [host] : [];
      const res = await runAllThree({
        op: "domain_match_items",
        items,
        target_url: targetUrl,
        never_fill_domains: neverFill,
      });
      const rStr = JSON.stringify(res.rust.result);
      const tStr = JSON.stringify(res.ts.result);
      const sStr = JSON.stringify(res.swift.result);
      if (rStr !== tStr || rStr !== sStr) {
        divergences.push(
          `match_items[${i}] target=${targetUrl}:\n  rust=${rStr}\n  ts  =${tStr}\n  swift=${sStr}`,
        );
      }
    }

    expect(divergences, `Domain divergences:\n${divergences.join("\n")}`).toEqual([]);
    expect(cases).toBeGreaterThanOrEqual(4400);
    console.log(`[DIFF ORACLE] Domain/URI matching: ${cases} cases (seed=${seed}), 0 divergences`);
  }, 120_000);
});
