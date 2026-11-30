/**
 * Pure bridge-reply validation helper for `content/passkey-main.ts`.
 * Kept in a dedicated module imported only by `content/passkey-main.ts` and unit tests so
 * the production `content-passkey-main.js` IIFE bundle has zero exports and zero shared chunks.
 */

export const CHANNEL = "flarepass-webauthn-v1";

export function isValidBridgeReplyEvent(
  event: Pick<MessageEvent, "source" | "origin" | "data">,
  expectedWindow: unknown,
  expectedOrigin: string,
  expectedRequestId: string,
): boolean {
  if (!expectedOrigin || expectedOrigin === "null") return false;
  if (event.source !== expectedWindow || event.origin !== expectedOrigin) return false;
  const data = event.data as Record<string, unknown> | null | undefined;
  if (!data || typeof data !== "object" || data.channel !== CHANNEL) return false;
  return data.direction === "bridge->main" && data.requestId === expectedRequestId;
}
