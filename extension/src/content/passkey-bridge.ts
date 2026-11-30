/**
 * Flarepass Passkey Bridge (ISOLATED world)
 *
 * Strictly allowlists `create` and `get` WebAuthn fields (NEVER spreads untrusted page payload)
 * and lets the background derive `origin` and `crossOrigin` exclusively from `sender`.
 * Checks `document.permissionsPolicy` / `featurePolicy` live at request time (so dynamically
 * inserted iframes work) and fails closed to native in cross-origin iframes (including A -> B -> A
 * ancestors) or opaque `"null"` origins.
 */

import {
  asOptionalString,
  buildAllowlistedBackgroundMessage,
  CHANNEL,
  frameHasCrossOriginAncestor,
} from "../lib/passkey-bridge-security.js";

function trustedOrigin(): string | null {
  const origin = window.origin;
  return origin && origin !== "null" ? origin : null;
}

function isWebAuthnAllowedInFrame(kind: "get" | "create"): boolean {
  if (!frameHasCrossOriginAncestor()) return true;
  const feature =
    kind === "get" ? "publickey-credentials-get" : "publickey-credentials-create";
  const docAny = document as unknown as {
    permissionsPolicy?: { allowsFeature?: (f: string) => boolean };
    featurePolicy?: { allowsFeature?: (f: string) => boolean };
  };
  const policy = docAny.permissionsPolicy ?? docAny.featurePolicy;
  if (policy?.allowsFeature) {
    return policy.allowsFeature(feature);
  }
  // Fail closed to native authenticator when browser lacks Permissions Policy JS API in cross-origin iframe.
  return false;
}

function postToMain(requestId: string, result: Record<string, unknown>): void {
  const target = trustedOrigin();
  if (!target) return;
  window.postMessage({ channel: CHANNEL, direction: "bridge->main", requestId, result }, target);
}

function safeGetResponse(rawResult: Record<string, unknown> | undefined): Record<string, unknown> {
  const r = rawResult?.response && typeof rawResult.response === "object" ? (rawResult.response as Record<string, unknown>) : null;
  return {
    ok: Boolean(rawResult?.ok),
    fallback: Boolean(rawResult?.fallback),
    ...(r
      ? {
          response: {
            credentialIdB64Url: r.credentialIdB64Url,
            clientDataJsonB64Url: r.clientDataJsonB64Url,
            authenticatorDataB64Url: r.authenticatorDataB64Url,
            signatureB64Url: r.signatureB64Url,
            userHandleB64Url: r.userHandleB64Url,
          },
        }
      : {}),
  };
}

// ---------------------------------------------------------------------------
// Conditional mediation (passkey autofill). The pending request is held HERE, in the isolated
// world, and exposed only to Flarepass's own autofill content script via an isolated-world
// global. The page can arm/cancel a request but receives NO armed/unarmed reply (preventing
// silent zero-click passkey-presence probing) and can never choose a credential: selection only
// comes from a trusted click inside the closed-shadow inline menu.
// ---------------------------------------------------------------------------
interface PendingConditional {
  requestId: string;
  msg: { rpId?: string; challengeB64Url?: string; userVerification?: string };
  candidates: Array<{ credentialId: string; title: string; userName: string }>;
  conditionalToken?: string;
}
let pendingConditional: PendingConditional | null = null;
const g = globalThis as Record<string, unknown>;

function publishConditional(): void {
  const cur = pendingConditional;
  g.__flarepassConditional = cur
    ? {
        candidates: cur.candidates,
        choose: (credentialId: string, ioV2Verified = false) =>
          void chooseConditional(cur.requestId, credentialId, ioV2Verified),
      }
    : null;
  (g.__flarepassConditionalChanged as (() => void) | undefined)?.();
}

async function chooseConditional(
  requestId: string,
  credentialId: string,
  ioV2Verified: boolean,
): Promise<void> {
  const cur = pendingConditional;
  if (!cur || cur.requestId !== requestId) return;
  pendingConditional = null;
  publishConditional();
  try {
    const raw = (await chrome.runtime.sendMessage({
      type: "PASSKEY_GET" as const,
      ...cur.msg,
      conditionalCredentialId: credentialId,
      conditionalToken: cur.conditionalToken,
      ioV2Verified,
    })) as Record<string, unknown> | undefined;
    postToMain(requestId, { final: true, ...safeGetResponse(raw) });
  } catch {
    postToMain(requestId, { final: true, ok: true, fallback: true });
  }
}

window.addEventListener("message", async (event: MessageEvent) => {
  const origin = trustedOrigin();
  if (!origin) return;
  if (event.source !== window || event.origin !== origin) return;
  const data = event.data as Record<string, unknown> | null | undefined;
  if (!data || typeof data !== "object" || data.channel !== CHANNEL || data.direction !== "main->bridge") {
    return;
  }

  const { requestId, action, payload } = data;
  if (typeof requestId !== "string" || requestId.length === 0 || requestId.length > 128) return;

  if (action === "conditional-cancel") {
    if (pendingConditional?.requestId === requestId) {
      pendingConditional = null;
      publishConditional();
    }
    return;
  }

  if (action === "conditional") {
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) return;
    const p = payload as Record<string, unknown>;
    // WebAuthn §5.1.4: conditional mediation is discoverable-only (no allowCredentialIds).
    const msg = {
      rpId: asOptionalString(p.rpId, 255),
      challengeB64Url: asOptionalString(p.challengeB64Url, 512),
      userVerification: asOptionalString(p.userVerification, 32),
    };
    if (!isWebAuthnAllowedInFrame("get")) return;
    let candidates: PendingConditional["candidates"] = [];
    let conditionalToken: string | undefined;
    try {
      const res = (await chrome.runtime.sendMessage({ type: "PASSKEY_CONDITIONAL_LIST", ...msg })) as
        | { ok?: boolean; candidates?: PendingConditional["candidates"]; conditionalToken?: string }
        | undefined;
      if (res?.ok && Array.isArray(res.candidates)) {
        candidates = res.candidates
          .filter((c) => c && typeof c.credentialId === "string")
          .map((c) => ({ credentialId: c.credentialId, title: String(c.title ?? ""), userName: String(c.userName ?? "") }));
        if (typeof res.conditionalToken === "string") conditionalToken = res.conditionalToken;
      }
    } catch {
      candidates = [];
    }
    if (candidates.length > 0) {
      pendingConditional = { requestId, msg, candidates, conditionalToken };
      publishConditional();
    }
    // Intentionally do NOT post `{ armed: true/false }` to MAIN world (prevents zero-click presence oracle).
    return;
  }

  const parsed = buildAllowlistedBackgroundMessage(event, window, origin);
  if (!parsed) return;

  if (!isWebAuthnAllowedInFrame(parsed.action)) {
    postToMain(parsed.requestId, { ok: true, fallback: true });
    return;
  }

  try {
    const rawResult = (await chrome.runtime.sendMessage(parsed.msg)) as Record<string, unknown> | undefined;
    // Defense-in-depth: strictly allowlist fields posted back into the untrusted MAIN world.
    let safeResponse: Record<string, unknown> | undefined;
    if (rawResult?.response && typeof rawResult.response === "object") {
      const r = rawResult.response as Record<string, unknown>;
      safeResponse =
        parsed.action === "create"
          ? {
              credentialIdB64Url: r.credentialIdB64Url,
              clientDataJsonB64Url: r.clientDataJsonB64Url,
              attestationObjectB64Url: r.attestationObjectB64Url,
              publicKeySpkiB64Url: r.publicKeySpkiB64Url,
              authenticatorDataB64Url: r.authenticatorDataB64Url,
            }
          : {
              credentialIdB64Url: r.credentialIdB64Url,
              clientDataJsonB64Url: r.clientDataJsonB64Url,
              authenticatorDataB64Url: r.authenticatorDataB64Url,
              signatureB64Url: r.signatureB64Url,
              userHandleB64Url: r.userHandleB64Url,
            };
    }
    const result = {
      ok: Boolean(rawResult?.ok),
      fallback: Boolean(rawResult?.fallback),
      ...(rawResult?.error === "InvalidStateError" ? { error: "InvalidStateError" } : {}),
      ...(safeResponse ? { response: safeResponse } : {}),
    };
    postToMain(parsed.requestId, result);
  } catch {
    postToMain(parsed.requestId, { ok: true, fallback: true });
  }
});
