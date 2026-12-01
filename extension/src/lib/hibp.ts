/** Zero-knowledge Have I Been Pwned k-anonymity check: only a 5-character SHA-1 prefix leaves the device. */
import { callCore } from "./core.js";

export async function checkPasswordsBreachedHibp(
  entries: Array<{ id: string; password: string }>,
): Promise<Record<string, number>> {
  const cache = new Map<string, string>();
  const breached: Record<string, number> = {};
  for (const { id, password } of entries) {
    if (!password) continue;
    const { prefix, suffix } = callCore<{ prefix: string; suffix: string }>({ op: "hibp_prefix", password });
    let body = cache.get(prefix);
    if (body === undefined) {
      const resp = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, { headers: { "Add-Padding": "true" } });
      if (!resp.ok) throw new Error(`HIBP returned HTTP ${resp.status}`);
      cache.set(prefix, (body = await resp.text()));
    }
    const { count } = callCore<{ count: number }>({ op: "hibp_count", body, suffix });
    if (count > 0) breached[id] = count;
  }
  return breached;
}
