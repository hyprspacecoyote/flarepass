import type { TotpAlgorithm, TotpConfig } from "./types.js";

const B32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export const DEFAULT_TOTP_ROLLOVER_SECS = 5;

export interface TotpCode {
  code: string;
  /** Next time-step code (Ente Auth-style rollover preview & smart copy). */
  next_code: string;
  remaining_seconds: number;
  period: number;
}

export function effectiveTotpCode(
  totp: TotpCode,
  rolloverThresholdSecs = DEFAULT_TOTP_ROLLOVER_SECS,
): { code: string; rolledOver: boolean } {
  if (rolloverThresholdSecs > 0 && totp.remaining_seconds <= rolloverThresholdSecs) {
    return { code: totp.next_code, rolledOver: true };
  }
  return { code: totp.code, rolledOver: false };
}

/** ASCII-only uppercasing (prevents Unicode case-folding like `ß` -> `SS` or `ſ` -> `S`). */
function toAsciiUpper(input: string): string {
  let out = "";
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    out += code >= 0x61 && code <= 0x7a ? String.fromCharCode(code - 32) : input[i]!;
  }
  return out;
}

export function decodeBase32Lenient(raw: string): Uint8Array {
  const clean = toAsciiUpper(raw.replace(/[\s=-]/g, ""));
  if (!clean) throw new Error("Empty TOTP secret");
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of clean) {
    const idx = B32_ALPHABET.indexOf(ch);
    if (idx === -1) throw new Error(`Invalid base32 character: ${ch}`);
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  if (out.length === 0) throw new Error("TOTP secret decoded to 0 bytes");
  return new Uint8Array(out);
}

async function computeTotpForStep(
  key: CryptoKey,
  step: number,
  digits: number,
): Promise<string> {
  const counter = new Uint8Array(8);
  const view = new DataView(counter.buffer);
  view.setUint32(0, Math.floor(step / 0x100000000), false);
  view.setUint32(4, step >>> 0, false);

  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, counter));
  const offset = sig[sig.length - 1]! & 0x0f;
  const binary =
    ((sig[offset]! & 0x7f) << 24) |
    ((sig[offset + 1]! & 0xff) << 16) |
    ((sig[offset + 2]! & 0xff) << 8) |
    (sig[offset + 3]! & 0xff);

  return String(binary % 10 ** digits).padStart(digits, "0");
}

export async function generateTotpAt(
  config: TotpConfig,
  unixSec = Math.floor(Date.now() / 1000),
): Promise<TotpCode> {
  const period = config.period;
  const digits = config.digits;
  if (!Number.isSafeInteger(period) || period <= 0) {
    throw new Error("period must be > 0");
  }
  if (!Number.isInteger(digits) || digits < 6 || digits > 8) {
    throw new Error("digits must be between 6 and 8");
  }
  if (!Number.isSafeInteger(unixSec) || unixSec < 0) {
    throw new Error("unixSec must be a non-negative safe integer");
  }
  const keyBytes = decodeBase32Lenient(config.secret);
  const step = Math.floor(unixSec / period);

  const hashName =
    config.algorithm === "SHA256"
      ? "SHA-256"
      : config.algorithm === "SHA512"
        ? "SHA-512"
        : "SHA-1";

  const key = await crypto.subtle.importKey(
    "raw",
    keyBytes as BufferSource,
    { name: "HMAC", hash: hashName },
    false,
    ["sign"],
  );

  const [code, next_code] = await Promise.all([
    computeTotpForStep(key, step, digits),
    computeTotpForStep(key, step + 1, digits),
  ]);
  return { code, next_code, remaining_seconds: period - (unixSec % period), period };
}

function percentDecodeLenient(input: string): string {
  const rawBytes = new TextEncoder().encode(input);
  const out: number[] = [];
  for (let i = 0; i < rawBytes.length; ) {
    if (rawBytes[i] === 0x25 && i + 2 < rawBytes.length) {
      const hex = String.fromCharCode(rawBytes[i + 1]!, rawBytes[i + 2]!);
      if (/^[0-9a-fA-F]{2}$/.test(hex)) {
        out.push(parseInt(hex, 16));
        i += 3;
        continue;
      }
    }
    out.push(rawBytes[i]!);
    i += 1;
  }
  return new TextDecoder("utf-8", { fatal: false }).decode(new Uint8Array(out));
}

export function parseOtpauthUri(uri: string): TotpConfig {
  const parsed = new URL(uri.trim());
  if (parsed.protocol !== "otpauth:" || parsed.hostname !== "totp") {
    throw new Error("Only otpauth://totp URIs are supported");
  }
  const rawLabel = percentDecodeLenient(parsed.pathname.replace(/^\/+/, ""));
  const colonIdx = rawLabel.indexOf(":");
  const labelIssuer = colonIdx >= 0 ? rawLabel.slice(0, colonIdx).trim() || undefined : undefined;
  const labelAccount = (colonIdx >= 0 ? rawLabel.slice(colonIdx + 1) : rawLabel).trim() || undefined;

  const rawSecret = parsed.searchParams.get("secret");
  if (!rawSecret) throw new Error("Missing secret parameter");
  decodeBase32Lenient(rawSecret);

  const digitsParam = parsed.searchParams.get("digits");
  let digits = 6;
  if (digitsParam !== null) {
    if (!/^\d+$/.test(digitsParam)) throw new Error(`Invalid digits: ${digitsParam}`);
    digits = Number(digitsParam);
  }

  const periodParam = parsed.searchParams.get("period");
  let period = 30;
  if (periodParam !== null) {
    if (!/^\d+$/.test(periodParam)) throw new Error(`Invalid period: ${periodParam}`);
    period = Number(periodParam);
  }

  const algParam = parsed.searchParams.get("algorithm");
  let algorithm: TotpAlgorithm = "SHA1";
  if (algParam !== null) {
    const algNorm = toAsciiUpper(algParam).replace(/-/g, "");
    if (algNorm === "SHA1" || algNorm === "SHA256" || algNorm === "SHA512") {
      algorithm = algNorm;
    } else {
      throw new Error(`Unsupported algorithm: ${algParam}`);
    }
  }

  if (digits < 6 || digits > 8 || !Number.isSafeInteger(period) || period <= 0) {
    throw new Error("Invalid digits or period");
  }

  return {
    secret: toAsciiUpper(rawSecret.replace(/[\s=-]/g, "")),
    issuer: parsed.searchParams.get("issuer")?.trim() || labelIssuer,
    account: labelAccount,
    digits,
    period,
    algorithm,
  };
}
