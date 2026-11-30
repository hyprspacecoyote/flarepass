// Automatic categories for items without a folder, shared by the extension and the desktop app.
// Deliberately few, so the filter row and sidebar stay short.

/** Lowercase host without "www." or port, from a bare host or a URL; null if unparseable. */
function normalizeHost(raw: string): string | null {
  const s = raw.trim();
  if (!s) return null;
  try {
    const u = new URL(s.includes("://") ? s : `https://${s}`);
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    return u.hostname.toLowerCase().replace(/\.+$/, "").replace(/^www\.(?=.+\.)/, "") || null;
  } catch {
    return null;
  }
}

export const CATEGORIES = ["Finance", "Shopping", "Social", "Work", "Media", "Dev", "Home"] as const;
export type Category = (typeof CATEGORIES)[number] | "Other";

// Matched against the registrable name of each site (e.g. "chase" for chase.com) and the item title.
const KEYWORDS: Record<(typeof CATEGORIES)[number], string[]> = {
  Finance: [
    "bank", "credit", "capitalone", "chase", "wellsfargo", "citi", "amex", "americanexpress", "discover",
    "fidelity", "schwab", "vanguard", "robinhood", "etrade", "coinbase", "kraken", "binance", "paypal",
    "venmo", "cashapp", "zelle", "wise", "revolut", "monarch", "mint", "ynab", "creditkarma", "experian",
    "equifax", "transunion", "irs", "turbotax", "intuit", "insurance", "geico", "progressive", "allstate",
    "statefarm", "usaa", "navyfederal", "sofi", "ally", "marcus", "mortgage", "loan", "invest", "brokerage",
    "401k", "betterment", "wealthfront", "stripe", "plaid",
  ],
  Shopping: [
    "amazon", "ebay", "etsy", "walmart", "target", "bestbuy", "costco", "ikea", "homedepot", "lowes",
    "wayfair", "newegg", "aliexpress", "temu", "shein", "zappos", "nike", "adidas", "rei", "patagonia",
    "apple", "store", "shop", "mart", "instacart", "doordash", "ubereats", "grubhub", "chewy", "macys",
    "nordstrom", "kohls", "uniqlo", "microcenter", "bhphotovideo", "adorama", "shopify",
  ],
  Social: [
    "facebook", "instagram", "twitter", "x", "threads", "bsky", "mastodon", "reddit", "discord", "tiktok",
    "snapchat", "linkedin", "pinterest", "tumblr", "whatsapp", "telegram", "signal", "messenger", "meetup",
    "nextdoor", "quora", "strava", "goodreads", "letterboxd",
  ],
  Work: [
    "slack", "notion", "atlassian", "jira", "confluence", "asana", "trello", "monday", "linear", "zoom",
    "teams", "microsoft", "office", "outlook", "live", "dropbox", "box", "figma", "miro", "salesforce",
    "workday", "adp", "gusto", "rippling", "docusign", "calendly", "airtable", "clickup", "basecamp",
    "kagi", "proton", "fastmail", "gmail", "icloud", "1password", "lastpass", "bitwarden",
  ],
  Media: [
    "netflix", "hulu", "disneyplus", "disney", "hbomax", "max", "primevideo", "peacocktv", "paramountplus",
    "spotify", "applemusic", "tidal", "youtube", "twitch", "steampowered", "steam", "epicgames", "gog",
    "playstation", "xbox", "nintendo", "battle", "ea", "ubisoft", "crunchyroll", "audible", "plex",
    "jellyfin", "emby", "letterboxd", "imdb", "pocketcasts", "soundcloud", "bandcamp", "kindle",
  ],
  Dev: [
    "github", "gitlab", "bitbucket", "cloudflare", "aws", "amazonaws", "azure", "gcp", "vercel", "netlify",
    "digitalocean", "heroku", "render", "fly", "hetzner", "linode", "vultr", "npmjs", "docker", "pypi",
    "crates", "openai", "anthropic", "claude", "huggingface", "stackoverflow", "sentry", "datadog",
    "supabase", "firebase", "railway", "tailscale", "ngrok", "namecheap", "porkbun", "godaddy", "jetbrains",
    "expo", "apple-developer", "developer",
  ],
  Home: [
    "truenas", "unifi", "ui", "synology", "qnap", "homeassistant", "pihole", "adguard", "opnsense",
    "pfsense", "glinet", "router", "nas", "proxmox", "portainer", "sonarr", "radarr", "prowlarr", "qbittorrent",
    "immich", "nextcloud", "ring", "nest", "ecobee", "philips-hue", "hue", "smartthings", "jetkvm",
  ],
};

const KEYWORD_TO_CATEGORY = new Map<string, Category>();
for (const cat of CATEGORIES) for (const k of KEYWORDS[cat]) if (!KEYWORD_TO_CATEGORY.has(k)) KEYWORD_TO_CATEGORY.set(k, cat);

function isLanHost(host: string): boolean {
  if (host === "localhost" || /\.(local|lan|home\.arpa|internal)$/.test(host) || host.endsWith(".ts.net")) return true;
  const m = host.match(/^(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}$/);
  if (!m) return false;
  const a = Number(m[1]), b = Number(m[2]);
  return a === 10 || a === 127 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31) || (a === 100 && b >= 64 && b <= 127);
}

/** Words to look up for a host: each dot-separated label, plus the label pair ("disney"+"plus"). */
function hostWords(host: string): string[] {
  const labels = host.split(".").filter(Boolean);
  const core = labels.length > 1 ? labels.slice(0, -1) : labels; // drop the TLD
  return [...core, core.join("")];
}

/** Picks a category from the item's sites first, then its title. */
export function detectCategory(item: { title: string; domains: string[]; uris?: Array<{ uri: string }> }): Category {
  const raws = [...item.domains, ...(item.uris ?? []).map((u) => u.uri)];
  for (const raw of raws) {
    const host = normalizeHost(raw);
    if (!host) continue;
    if (isLanHost(host)) return "Home";
    for (const w of hostWords(host)) {
      const hit = KEYWORD_TO_CATEGORY.get(w);
      if (hit) return hit;
    }
  }
  const words = item.title.toLowerCase().split(/[^a-z0-9+-]+/).filter(Boolean);
  for (const w of [...words, words.join("")]) {
    const hit = KEYWORD_TO_CATEGORY.get(w);
    if (hit) return hit;
  }
  // Substring pass for compound names like "mybankportal" or "acme-store".
  const hay = `${raws.map((r) => normalizeHost(r) ?? "").join(" ")} ${item.title.toLowerCase()}`;
  for (const [k, cat] of [["bank", "Finance"], ["credit", "Finance"], ["shop", "Shopping"], ["store", "Shopping"]] as const) {
    if (hay.includes(k)) return cat;
  }
  return "Other";
}
