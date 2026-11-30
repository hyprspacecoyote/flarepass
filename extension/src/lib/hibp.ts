/** Zero-knowledge Have I Been Pwned k-anonymity check (5-char SHA-1 prefix + Add-Padding). */

export async function sha1HexUpper(input: string): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-1", new TextEncoder().encode(input)));
  return Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("").toUpperCase();
}

export function parseHibpRangeBody(body: string, suffixUpper: string): number {
  for (const line of body.split(/\r?\n/)) {
    const idx = line.indexOf(":");
    if (idx !== -1 && line.slice(0, idx).trim().toUpperCase() === suffixUpper) {
      return Number.parseInt(line.slice(idx + 1).trim(), 10) || 0;
    }
  }
  return 0;
}

export async function checkPasswordsBreachedHibp(
  entries: Array<{ id: string; password: string }>,
): Promise<Record<string, number>> {
  const cache = new Map<string, string>();
  const breached: Record<string, number> = {};
  for (const { id, password } of entries) {
    if (!password) continue;
    const hash = await sha1HexUpper(password);
    const [prefix, suffix] = [hash.slice(0, 5), hash.slice(5)];
    let body = cache.get(prefix);
    if (body === undefined) {
      const resp = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, { headers: { "Add-Padding": "true" } });
      if (!resp.ok) throw new Error(`HIBP returned HTTP ${resp.status}`);
      cache.set(prefix, (body = await resp.text()));
    }
    const count = parseHibpRangeBody(body, suffix);
    if (count > 0) breached[id] = count;
  }
  return breached;
}
