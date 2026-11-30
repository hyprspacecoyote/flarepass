import { parse as parseDomain } from "tldts";
import { base64ToBytes, bytesToBase64, randomBytes } from "./crypto.js";
import type { PasskeyRecord } from "./types.js";

/** Minimal CTAP2 canonical CBOR helpers (guaranteed tag-free, minimal integer/length encoding). */
function cborUint(major: number, n: number): Uint8Array {
  const m = major << 5;
  if (n < 24) return new Uint8Array([m | n]);
  if (n < 0x100) return new Uint8Array([m | 24, n]);
  if (n < 0x10000) return new Uint8Array([m | 25, (n >>> 8) & 0xff, n & 0xff]);
  return new Uint8Array([m | 26, (n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);
}

function cborNegInt(n: number): Uint8Array {
  return cborUint(1, -1 - n);
}

function cborBytes(b: Uint8Array): Uint8Array {
  const hdr = cborUint(2, b.length);
  const out = new Uint8Array(hdr.length + b.length);
  out.set(hdr, 0);
  out.set(b, hdr.length);
  return out;
}

function cborText(s: string): Uint8Array {
  const b = new TextEncoder().encode(s);
  const hdr = cborUint(3, b.length);
  const out = new Uint8Array(hdr.length + b.length);
  out.set(hdr, 0);
  out.set(b, hdr.length);
  return out;
}

function concatBytes(parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((acc, p) => acc + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

/** Encodes a COSE EC2 P-256 (ES256) public key in strict CTAP2 canonical CBOR key order: 1, 3, -1, -2, -3. */
function encodeCoseP256PublicKey(x: Uint8Array, y: Uint8Array): Uint8Array {
  return concatBytes([
    cborUint(5, 5), // 5-entry map (0xa5)
    cborUint(0, 1), cborUint(0, 2), // kty: EC2 (2)
    cborUint(0, 3), cborNegInt(-7), // alg: ES256 (-7)
    cborNegInt(-1), cborUint(0, 1), // crv: P-256 (1)
    cborNegInt(-2), cborBytes(x),
    cborNegInt(-3), cborBytes(y),
  ]);
}

/** Encodes a `fmt: "none"` WebAuthn attestationObject in strict CTAP2 canonical CBOR. */
function encodeNoneAttestationObject(authData: Uint8Array): Uint8Array {
  // CTAP2 canonical key order (by length then lexicographic): "fmt" (3), "attStmt" (7), "authData" (8).
  return concatBytes([
    cborUint(5, 3), // 3-entry map (0xa3)
    cborText("fmt"), cborText("none"),
    cborText("attStmt"), cborUint(5, 0),
    cborText("authData"), cborBytes(authData),
  ]);
}

// Flarepass AAGUID (16 bytes)
const FLAREPASS_AAGUID = new Uint8Array([
  0x76, 0x77, 0x01, 0x00, 0x4b, 0x39, 0x4e, 0x2a,
  0x91, 0x0c, 0xf6, 0x82, 0x1f, 0x20, 0x26, 0x01,
]);

export function bytesToBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlToBytes(b64url: string): Uint8Array {
  const padded = b64url.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (b64url.length % 4)) % 4);
  return base64ToBytes(padded);
}

/**
 * Validates that `rpId` is a valid registrable domain (or exact match for localhost/IP)
 * and a valid suffix of `originHostname` per WebAuthn §5.1.3.
 * Canonicalizes via URL to enforce punycode normalization and reject malformed/leading-dot hostnames.
 */
export function isValidRpIdForOrigin(rpId: string, originHostname: string): boolean {
  if (!rpId || !originHostname) return false;
  if (/[\s/?#@\\:\0-\x1f]/.test(rpId) || rpId.startsWith(".") || rpId.endsWith("..")) {
    return false;
  }
  let rp: string;
  let host: string;
  try {
    rp = new URL(`https://${rpId}`).hostname.toLowerCase().replace(/\.+$/, "");
    host = new URL(`https://${originHostname}`).hostname.toLowerCase().replace(/\.+$/, "");
  } catch {
    return false;
  }
  if (!rp || !host || rp.startsWith(".") || host.startsWith(".")) return false;

  const hostInfo = parseDomain(host, { allowPrivateDomains: true });
  if (host === "localhost" || hostInfo.isIp) {
    return rp === host;
  }

  const rpInfo = parseDomain(rp, { allowPrivateDomains: true });
  // Reject bare public suffixes (both ICANN like "co.uk" and private like "github.io").
  if (!rpInfo.domain || (rpInfo.isPrivate && rp === rpInfo.publicSuffix)) {
    return false;
  }

  if (rp === host) return true;
  return host.endsWith(`.${rp}`);
}

/** Converts WebCrypto IEEE P1363 raw (r || s) 64-byte ECDSA signature to ASN.1 DER for WebAuthn. */
export function p1363ToDer(sig: Uint8Array): Uint8Array {
  if (sig.length !== 64) {
    throw new Error(`Expected 64-byte P-256 signature, got ${sig.length}`);
  }
  const encodeInt = (bytes: Uint8Array): Uint8Array => {
    let i = 0;
    while (i < bytes.length - 1 && bytes[i] === 0) i++;
    const trimmed = bytes.slice(i);
    const needsPad = (trimmed[0]! & 0x80) !== 0;
    const out = new Uint8Array(2 + trimmed.length + (needsPad ? 1 : 0));
    out[0] = 0x02;
    out[1] = trimmed.length + (needsPad ? 1 : 0);
    if (needsPad) {
      out[2] = 0x00;
      out.set(trimmed, 3);
    } else {
      out.set(trimmed, 2);
    }
    return out;
  };

  const r = encodeInt(sig.slice(0, 32));
  const s = encodeInt(sig.slice(32, 64));
  const totalLen = r.length + s.length;
  const der = new Uint8Array(2 + totalLen);
  der[0] = 0x30;
  der[1] = totalLen;
  der.set(r, 2);
  der.set(s, 2 + r.length);
  return der;
}

async function sha256(data: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", data as BufferSource));
}

export interface CreatePasskeyParams {
  rpId: string;
  rpName?: string;
  origin: string;
  crossOrigin: boolean;
  challengeB64Url: string;
  userIdB64Url: string;
  userName: string;
  userDisplayName?: string;
  userVerified?: boolean;
}

export interface CreatedPasskeyResponse {
  record: PasskeyRecord;
  credentialIdB64Url: string;
  clientDataJsonB64Url: string;
  attestationObjectB64Url: string;
  publicKeySpkiB64Url: string;
  authenticatorDataB64Url: string;
}

/** Creates a new ECDSA P-256 (ES256) WebAuthn passkey with strict CTAP2 canonical CBOR. */
export async function createPasskey(params: CreatePasskeyParams): Promise<CreatedPasskeyResponse> {
  const keyPair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );

  const [privateJwk, publicJwk, publicSpki] = await Promise.all([
    crypto.subtle.exportKey("jwk", keyPair.privateKey),
    crypto.subtle.exportKey("jwk", keyPair.publicKey),
    crypto.subtle.exportKey("spki", keyPair.publicKey),
  ]);

  const credentialId = randomBytes(32);
  const credentialIdB64Url = bytesToBase64Url(credentialId);

  const coseKeyBytes = encodeCoseP256PublicKey(
    base64UrlToBytes(publicJwk.x!),
    base64UrlToBytes(publicJwk.y!),
  );

  const rpIdHash = await sha256(new TextEncoder().encode(params.rpId));
  // Flags: UP (0x01) | optional UV (0x04) | BE (0x08) | BS (0x10) | AT (0x40)
  const flags = 0x01 | (params.userVerified ? 0x04 : 0x00) | 0x08 | 0x10 | 0x40;
  const authData = new Uint8Array(32 + 1 + 4 + 16 + 2 + credentialId.length + coseKeyBytes.length);
  authData.set(rpIdHash, 0);
  authData[32] = flags;
  // signCount = 0 for synced passkeys (BS=1), matching Apple/Google behavior.
  authData.set(FLAREPASS_AAGUID, 37);
  authData[53] = (credentialId.length >>> 8) & 0xff;
  authData[54] = credentialId.length & 0xff;
  authData.set(credentialId, 55);
  authData.set(coseKeyBytes, 55 + credentialId.length);

  const attestationObject = encodeNoneAttestationObject(authData);

  const clientDataObj = {
    type: "webauthn.create",
    challenge: params.challengeB64Url,
    origin: params.origin,
    crossOrigin: params.crossOrigin,
  };
  const clientDataBytes = new TextEncoder().encode(JSON.stringify(clientDataObj));

  const record: PasskeyRecord = {
    credential_id: credentialIdB64Url,
    rp_id: params.rpId,
    rp_name: params.rpName,
    user_handle: params.userIdB64Url,
    user_name: params.userName,
    user_display_name: params.userDisplayName,
    private_key: { format: "jwk", value: JSON.stringify(privateJwk) },
    sign_count: 0,
    created_at: new Date().toISOString(),
  };

  return {
    record,
    credentialIdB64Url,
    clientDataJsonB64Url: bytesToBase64Url(clientDataBytes),
    attestationObjectB64Url: bytesToBase64Url(attestationObject),
    publicKeySpkiB64Url: bytesToBase64Url(new Uint8Array(publicSpki)),
    authenticatorDataB64Url: bytesToBase64Url(authData),
  };
}

export interface AssertPasskeyParams {
  record: PasskeyRecord;
  origin: string;
  crossOrigin: boolean;
  challengeB64Url: string;
  userVerified?: boolean;
}

export interface PasskeyAssertionResponse {
  credentialIdB64Url: string;
  clientDataJsonB64Url: string;
  authenticatorDataB64Url: string;
  signatureB64Url: string;
  userHandleB64Url: string;
}

/** Signs a WebAuthn `navigator.credentials.get` assertion using the stored P-256 passkey. */
export async function signPasskeyAssertion(
  params: AssertPasskeyParams,
): Promise<PasskeyAssertionResponse> {
  let privateKey: CryptoKey;
  if (params.record.private_key.format === "jwk") {
    privateKey = await crypto.subtle.importKey(
      "jwk",
      JSON.parse(params.record.private_key.value),
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["sign"],
    );
  } else {
    const pkcs8 = base64UrlToBytes(params.record.private_key.value);
    privateKey = await crypto.subtle.importKey(
      "pkcs8",
      pkcs8 as BufferSource,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["sign"],
    );
  }

  const rpIdHash = await sha256(new TextEncoder().encode(params.record.rp_id));
  // Flags: UP (0x01) | optional UV (0x04) | BE (0x08) | BS (0x10). signCount stays 0 for synced passkeys.
  const flags = 0x01 | (params.userVerified ? 0x04 : 0x00) | 0x08 | 0x10;
  const authData = new Uint8Array(37);
  authData.set(rpIdHash, 0);
  authData[32] = flags;

  const clientDataObj = {
    type: "webauthn.get",
    challenge: params.challengeB64Url,
    origin: params.origin,
    crossOrigin: params.crossOrigin,
  };
  const clientDataBytes = new TextEncoder().encode(JSON.stringify(clientDataObj));
  const clientDataHash = await sha256(clientDataBytes);

  const signedPayload = new Uint8Array(authData.length + clientDataHash.length);
  signedPayload.set(authData, 0);
  signedPayload.set(clientDataHash, authData.length);

  const rawSig = new Uint8Array(
    await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, signedPayload),
  );
  const derSig = p1363ToDer(rawSig);

  return {
    credentialIdB64Url: params.record.credential_id,
    clientDataJsonB64Url: bytesToBase64Url(clientDataBytes),
    authenticatorDataB64Url: bytesToBase64Url(authData),
    signatureB64Url: bytesToBase64Url(derSig),
    userHandleB64Url: params.record.user_handle,
  };
}
