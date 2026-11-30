import jsQR from "jsqr";
import { parseOtpauthUri } from "./totp.js";
import type { TotpConfig } from "./types.js";

/** Decodes an `otpauth://totp/...` QR code from a tab capture data URL using an offscreen canvas. */
export async function decodeOtpauthQrFromDataUrl(dataUrl: string): Promise<TotpConfig> {
  const img = await new Promise<HTMLImageElement>((resolve, reject) => {
    const el = new Image();
    el.onload = () => resolve(el);
    el.onerror = () => reject(new Error("Failed to load tab capture image"));
    el.src = dataUrl;
  });
  const canvas = Object.assign(document.createElement("canvas"), { width: img.naturalWidth, height: img.naturalHeight });
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  if (!ctx) throw new Error("Canvas 2D context unavailable");
  ctx.drawImage(img, 0, 0);
  const data = ctx.getImageData(0, 0, canvas.width, canvas.height);
  const decoded = jsQR(data.data, data.width, data.height, { inversionAttempts: "attemptBoth" });
  if (!decoded?.data) throw new Error("No QR code found in the visible tab");
  return parseOtpauthUri(decoded.data);
}
