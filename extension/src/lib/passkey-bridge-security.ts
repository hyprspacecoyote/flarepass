/**
 * Pure postMessage validation and frame-ancestor helpers for `content/passkey-bridge.ts`.
 * Kept in a dedicated module imported only by `content/passkey-bridge.ts` and unit tests so
 * the production `content-passkey-bridge.js` IIFE bundle has zero exports and zero shared chunks.
 */

export const CHANNEL = "flarepass-webauthn-v1";

export function asOptionalString(v: unknown, maxLen = 512): string | undefined {
  return typeof v === "string" && v.length <= maxLen ? v : undefined;
}

export function asOptionalStringArray(v: unknown, maxItems = 64): string[] | undefined {
  if (!Array.isArray(v)) return undefined;
  return v
    .slice(0, maxItems)
    .filter((item): item is string => typeof item === "string" && item.length <= 256);
}

/**
 * Returns true if this frame has ANY cross-origin ancestor (including A -> B -> A) or an opaque "null" origin.
 */
export function frameHasCrossOriginAncestor(): boolean {
  if (window.top === window) return false;
  const own = window.origin;
  if (!own || own === "null") return true;
  const anc = (window.location as Location & { ancestorOrigins?: DOMStringList }).ancestorOrigins;
  if (anc) {
    for (let i = 0; i < anc.length; i++) if (anc[i] !== own) return true;
    return false;
  }
  try {
    let w: Window = window;
    while (w !== w.top) {
      w = w.parent;
      if (w.origin !== own) return true;
    }
    return false;
  } catch {
    return true;
  }
}

export type AllowlistedPasskeyMsg =
  | {
      type: "PASSKEY_CREATE";
      rpId?: string;
      rpName?: string;
      challengeB64Url?: string;
      userIdB64Url?: string;
      userName?: string;
      userDisplayName?: string;
      userVerification?: string;
      excludeCredentialIds?: string[];
    }
  | {
      type: "PASSKEY_GET";
      rpId?: string;
      challengeB64Url?: string;
      allowCredentialIds?: string[];
      userVerification?: string;
    };

/**
 * Validates a MAIN-world `window.postMessage` event and constructs an explicitly allowlisted
 * background message (NEVER spreads untrusted page payload). Rejects opaque `"null"` origins,
 * mismatched `event.origin`, oversized/empty `requestId`, and array/non-object payloads.
 */
export function buildAllowlistedBackgroundMessage(
  event: Pick<MessageEvent, "source" | "origin" | "data">,
  expectedWindow: unknown,
  expectedOrigin: string,
): { requestId: string; action: "create" | "get"; msg: AllowlistedPasskeyMsg } | null {
  if (!expectedOrigin || expectedOrigin === "null") return null;
  if (event.source !== expectedWindow || event.origin !== expectedOrigin) return null;
  const data = event.data as Record<string, unknown> | null | undefined;
  if (!data || typeof data !== "object" || data.channel !== CHANNEL || data.direction !== "main->bridge") {
    return null;
  }
  const { requestId, action, payload } = data;
  if (typeof requestId !== "string" || requestId.length === 0 || requestId.length > 128) return null;
  if (action !== "create" && action !== "get") return null;
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) return null;

  const p = payload as Record<string, unknown>;
  const msg: AllowlistedPasskeyMsg =
    action === "create"
      ? {
          type: "PASSKEY_CREATE",
          rpId: asOptionalString(p.rpId, 255),
          rpName: asOptionalString(p.rpName, 255),
          challengeB64Url: asOptionalString(p.challengeB64Url, 512),
          userIdB64Url: asOptionalString(p.userIdB64Url, 256),
          userName: asOptionalString(p.userName, 255),
          userDisplayName: asOptionalString(p.userDisplayName, 255),
          userVerification: asOptionalString(p.userVerification, 32),
          excludeCredentialIds: asOptionalStringArray(p.excludeCredentialIds),
        }
      : {
          type: "PASSKEY_GET",
          rpId: asOptionalString(p.rpId, 255),
          challengeB64Url: asOptionalString(p.challengeB64Url, 512),
          allowCredentialIds: asOptionalStringArray(p.allowCredentialIds),
          userVerification: asOptionalString(p.userVerification, 32),
        };

  return { requestId, action, msg };
}
