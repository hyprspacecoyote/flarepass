/**
 * Flarepass Passkey Interceptor (MAIN world)
 *
 * Intercepts `navigator.credentials.create` and `navigator.credentials.get` for ES256 platform
 * passkeys, delegating to Flarepass's background service worker (which requires explicit user
 * confirmation) and falling back cleanly to the native OS authenticator for cross-platform keys,
 * non-ES256 algorithms, userVerification=required, opaque `"null"` origins, or when locked/unmatched.
 *
 * Conditional mediation (`mediation: "conditional"`) is raced directly against the native
 * conditional UI without any MAIN-world armed/unarmed handshake (eliminating silent presence
 * probing), and resolves ONLY after a trusted user click inside the closed-shadow inline menu.
 * AbortSignal is honored throughout.
 */

import { CHANNEL, isValidBridgeReplyEvent } from "../lib/passkey-main-security.js";

function trustedOrigin(): string | null {
  const origin = window.origin;
  return origin && origin !== "null" ? origin : null;
}

function toUint8Array(buf: BufferSource): Uint8Array {
  if (ArrayBuffer.isView(buf)) {
    return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  }
  return new Uint8Array(buf);
}

function bytesToB64Url(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function b64UrlToArrayBuffer(b64url: string): ArrayBuffer {
  const padded =
    b64url.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (b64url.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}

function callBridge(action: "create" | "get", payload: Record<string, unknown>): Promise<Record<string, unknown>> {
  const origin = trustedOrigin();
  if (!origin) {
    return Promise.resolve({ ok: true, fallback: true });
  }
  return new Promise((resolve) => {
    const requestId = crypto.randomUUID();
    const timer = window.setTimeout(() => {
      window.removeEventListener("message", onMsg);
      resolve({ ok: true, fallback: true });
    }, 60_000); // 60s to allow user confirmation in popup window

    const onMsg = (event: MessageEvent) => {
      if (!isValidBridgeReplyEvent(event, window, origin, requestId)) return;
      window.clearTimeout(timer);
      window.removeEventListener("message", onMsg);
      resolve(event.data.result ?? { ok: true, fallback: true });
    };

    window.addEventListener("message", onMsg);
    window.postMessage(
      { channel: CHANNEL, direction: "main->bridge", requestId, action, payload },
      origin,
    );
  });
}

function abortReason(signal: AbortSignal): unknown {
  return signal.reason ?? new DOMException("The operation was aborted.", "AbortError");
}

/** Gives our plain objects the platform prototypes so `instanceof PublicKeyCredential` holds. */
function brand<T extends object>(obj: T, ctor: { prototype: object } | undefined): T {
  if (ctor?.prototype) {
    try {
      Object.setPrototypeOf(obj, ctor.prototype);
    } catch {
      // frozen / unavailable: keep plain object
    }
  }
  return obj;
}

interface GetResponse {
  credentialIdB64Url: string;
  clientDataJsonB64Url: string;
  authenticatorDataB64Url: string;
  signatureB64Url: string;
  userHandleB64Url: string;
}

function buildAssertion(r: GetResponse): Credential {
  const rawId = b64UrlToArrayBuffer(r.credentialIdB64Url);
  const clientDataJSON = b64UrlToArrayBuffer(r.clientDataJsonB64Url);
  const authenticatorData = b64UrlToArrayBuffer(r.authenticatorDataB64Url);
  const signature = b64UrlToArrayBuffer(r.signatureB64Url);
  const userHandle = r.userHandleB64Url ? b64UrlToArrayBuffer(r.userHandleB64Url) : null;
  const w = window as unknown as Record<string, { prototype: object } | undefined>;

  const cred = {
    id: r.credentialIdB64Url,
    rawId,
    type: "public-key",
    authenticatorAttachment: "platform",
    response: brand({ clientDataJSON, authenticatorData, signature, userHandle }, w.AuthenticatorAssertionResponse),
    getClientExtensionResults: () => ({}),
    toJSON: () => ({
      id: r.credentialIdB64Url,
      rawId: r.credentialIdB64Url,
      type: "public-key",
      authenticatorAttachment: "platform",
      response: {
        clientDataJSON: r.clientDataJsonB64Url,
        authenticatorData: r.authenticatorDataB64Url,
        signature: r.signatureB64Url,
        userHandle: r.userHandleB64Url || undefined,
      },
      clientExtensionResults: {},
    }),
  };
  return brand(cred, w.PublicKeyCredential) as unknown as Credential;
}

/**
 * Arms a conditional request in the isolated bridge. Never receives an armed/unarmed reply
 * (zero-click presence oracle prevention); only resolves `result` when the user clicks a passkey
 * inside Flarepass's closed-shadow inline menu.
 */
function armConditional(
  origin: string,
  payload: Record<string, unknown>,
): {
  result: Promise<Record<string, unknown>>;
  cancel: () => void;
} {
  const requestId = crypto.randomUUID();
  let resolveResult!: (v: Record<string, unknown>) => void;
  const result = new Promise<Record<string, unknown>>((r) => (resolveResult = r));
  const onMsg = (event: MessageEvent) => {
    if (!isValidBridgeReplyEvent(event, window, origin, requestId)) return;
    const res = (event.data.result ?? {}) as Record<string, unknown>;
    if (res.final) {
      window.removeEventListener("message", onMsg);
      resolveResult(res);
    }
  };
  window.addEventListener("message", onMsg);
  window.postMessage(
    { channel: CHANNEL, direction: "main->bridge", requestId, action: "conditional", payload },
    origin,
  );
  return {
    result,
    cancel: () => {
      window.removeEventListener("message", onMsg);
      window.postMessage(
        { channel: CHANNEL, direction: "main->bridge", requestId, action: "conditional-cancel", payload: {} },
        origin,
      );
    },
  };
}

if (typeof navigator !== "undefined" && navigator.credentials) {
  const nativeCreate = navigator.credentials.create.bind(navigator.credentials);
  const nativeGet = navigator.credentials.get.bind(navigator.credentials);

  navigator.credentials.create = async function (
    options?: CredentialCreationOptions,
  ): Promise<Credential | null> {
    const pk = options?.publicKey;
    if (!pk) return nativeCreate(options);
    if (options?.signal?.aborted) throw abortReason(options.signal);

    // Fall back to native if site requires cross-platform security key or doesn't allow ES256 (-7).
    if (pk.authenticatorSelection?.authenticatorAttachment === "cross-platform") {
      return nativeCreate(options);
    }
    if (pk.pubKeyCredParams?.length && !pk.pubKeyCredParams.some((p) => p.alg === -7)) {
      return nativeCreate(options);
    }

    const res = await callBridge("create", {
      rpId: pk.rp?.id ?? window.location.hostname,
      rpName: pk.rp?.name,
      challengeB64Url: bytesToB64Url(toUint8Array(pk.challenge)),
      userIdB64Url: bytesToB64Url(toUint8Array(pk.user.id)),
      userName: pk.user.name,
      userDisplayName: pk.user.displayName,
      userVerification: pk.authenticatorSelection?.userVerification,
      excludeCredentialIds: (pk.excludeCredentials ?? []).map((c) => bytesToB64Url(toUint8Array(c.id))),
    });

    if (options?.signal?.aborted) throw abortReason(options.signal);
    if (res.error === "InvalidStateError") {
      throw new DOMException("The authenticator already contains one of the excluded credentials.", "InvalidStateError");
    }
    if (!res.ok || res.fallback || !res.response) {
      return nativeCreate(options);
    }

    const r = res.response as {
      credentialIdB64Url: string;
      clientDataJsonB64Url: string;
      attestationObjectB64Url: string;
      publicKeySpkiB64Url: string;
      authenticatorDataB64Url: string;
    };

    const rawId = b64UrlToArrayBuffer(r.credentialIdB64Url);
    const clientDataJSON = b64UrlToArrayBuffer(r.clientDataJsonB64Url);
    const attestationObject = b64UrlToArrayBuffer(r.attestationObjectB64Url);
    const publicKey = b64UrlToArrayBuffer(r.publicKeySpkiB64Url);
    const authenticatorData = b64UrlToArrayBuffer(r.authenticatorDataB64Url);
    const w = window as unknown as Record<string, { prototype: object } | undefined>;

    const cred = {
      id: r.credentialIdB64Url,
      rawId,
      type: "public-key",
      authenticatorAttachment: "platform",
      response: brand(
        {
          clientDataJSON,
          attestationObject,
          getTransports: () => ["internal", "hybrid"],
          getAuthenticatorData: () => authenticatorData,
          getPublicKey: () => publicKey,
          getPublicKeyAlgorithm: () => -7,
        },
        w.AuthenticatorAttestationResponse,
      ),
      getClientExtensionResults: () => ({}),
      toJSON: () => ({
        id: r.credentialIdB64Url,
        rawId: r.credentialIdB64Url,
        type: "public-key",
        authenticatorAttachment: "platform",
        response: {
          clientDataJSON: r.clientDataJsonB64Url,
          attestationObject: r.attestationObjectB64Url,
          authenticatorData: r.authenticatorDataB64Url,
          publicKey: r.publicKeySpkiB64Url,
          publicKeyAlgorithm: -7,
          transports: ["internal", "hybrid"],
        },
        clientExtensionResults: {},
      }),
    };

    return brand(cred, w.PublicKeyCredential) as unknown as Credential;
  };

  navigator.credentials.get = async function (
    options?: CredentialRequestOptions,
  ): Promise<Credential | null> {
    const pk = options?.publicKey;
    if (!pk) return nativeGet(options);
    const signal = options?.signal;
    if (signal?.aborted) throw abortReason(signal);

    const allowCredentialIds = (pk.allowCredentials ?? []).map((c) =>
      bytesToB64Url(toUint8Array(c.id)),
    );
    const bridgePayload = {
      rpId: pk.rpId ?? window.location.hostname,
      challengeB64Url: bytesToB64Url(toUint8Array(pk.challenge)),
      allowCredentialIds,
      userVerification: pk.userVerification,
    };

    if (options?.mediation === "conditional") {
      const origin = trustedOrigin();
      // WebAuthn §5.1.4: conditional mediation must have empty allowCredentials and a real origin.
      if (!origin || allowCredentialIds.length > 0) return nativeGet(options);

      const cond = armConditional(origin, {
        rpId: bridgePayload.rpId,
        challengeB64Url: bridgePayload.challengeB64Url,
        userVerification: bridgePayload.userVerification,
      });
      // Race Flarepass's inline-menu pick against the browser's own conditional UI.
      const nativeAbort = new AbortController();
      const never = new Promise<never>(() => {});
      const nativeP = nativeGet({ ...options, signal: nativeAbort.signal }).catch((e: unknown) => {
        if (signal?.aborted) throw abortReason(signal);
        // Native conditional UI unavailable/dismissed: keep waiting for Flarepass or abort.
        void e;
        return never;
      });
      const vwP = cond.result.then((res) => {
        if (!res.ok || res.fallback || !res.response) return never;
        return buildAssertion(res.response as GetResponse);
      });
      let onAbort: (() => void) | undefined;
      const abortP = new Promise<never>((_, reject) => {
        if (!signal) return;
        onAbort = () => reject(abortReason(signal));
        signal.addEventListener("abort", onAbort, { once: true });
      });
      try {
        return await Promise.race([nativeP, vwP, abortP]);
      } finally {
        if (onAbort) signal?.removeEventListener("abort", onAbort);
        cond.cancel();
        nativeAbort.abort();
      }
    }

    const res = await callBridge("get", bridgePayload);
    if (signal?.aborted) throw abortReason(signal);

    if (!res.ok || res.fallback || !res.response) {
      return nativeGet(options);
    }
    return buildAssertion(res.response as GetResponse);
  };
}
