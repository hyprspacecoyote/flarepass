# Flarepass — Spec & Architecture

> Status: **Brainstorming / Pre-build.** Working name: `Flarepass`. Bespoke, single-user, zero-knowledge password & passkey manager backed by Cloudflare Workers + D1, with Chrome & Firefox/Zen extensions (Windows, Pop!_OS Linux, macOS), native apps for macOS, Windows, Pop!_OS Linux, and iOS, plus a local MCP server for AI agents.

---

## 1. Goals & Non-Goals

### Goals
- **Blazing fast (<5 ms search & autofill):** Cache the encrypted vault locally, decrypt into memory on unlock, and sync small deltas in the background. Never block UI on network round-trips.
- **Zero-knowledge on Cloudflare free tier:** Client-side key derivation and encryption; Cloudflare Workers + D1 only ever see authenticated ciphertext. Self-hostable on Caladan as an optional fallback/backup target, not required for daily use.
- **No paywalls, built for one user:** Built-in TOTP 2FA, passkeys (multiple passkeys per login), attachments/notes, and full backup import/export with zero SaaS scaffolding.
- **Smarter organization:** Automatic domain/eTLD+1 grouping, favorite & **preferred** login marking (so multi-account sites default to the right one), and clean tags.
- **Fix Bitwarden's real-world bugs:** Dynamically re-scan injected iframes (`MutationObserver`) so WebAuthn passkeys work inside post-load iframes (e.g., X Money's `money.x.com` iframe).
- **Agent-ready via MCP:** Local MCP server so coding/personal agents can search metadata and use credentials safely when the app/CLI is installed, with Touch ID / policy guardrails.

### Non-Goals
- Multi-user orgs, team sharing, billing, onboarding flows, or Bitwarden server wire-protocol compatibility (we'll support Bitwarden JSON import/export instead of inheriting Bitwarden's slow client architecture).
- Rolling custom cryptographic primitives.

---

## 2. Architecture Strategy: What to Pull In vs. Build Fresh

The highest-leverage architecture across **macOS, Windows, Pop!_OS Linux, iOS, and Chrome/Firefox extensions** is a **single shared Rust core (`vault-core`)** paired with thin platform shells.

### Pull In / Reference
- **Shared Core & Crypto (Rust `vault-core`):** `argon2`, `aes-gcm`, `hkdf`, `p256`, `rusqlite`, `keyring`, `totp-rs`, `psl` — compiles natively for Desktop + CLI/MCP (macOS, Windows, Pop!_OS), to **WASM** for the Chrome & Firefox/Zen extensions, and optionally via **UniFFI** for iOS (or matched with Swift `CryptoKit` + `swift-argon2`).
- **Desktop Shell:** **Tauri v2** wrapping `vault-core` directly with each OS's native webview (small binary, low RAM, native `.app` / `.msi` / Pop!_OS `.deb`), OS biometrics/keyring (Touch ID / Windows Hello / GNOME Keyring), and a **Native Messaging host** so biometric unlock on desktop unlocks the browser extensions too.
- **Worker + D1 Patterns:** Reference `qaz741wsd856/warden-worker` and `shuaiplus/nodewarden` for Cloudflare D1 migrations, Wrangler config, and rate-limiting patterns — without adopting Bitwarden's bloated wire protocol or client architecture.
- **Browser Extensions:** `WXT` (or Vite dual-manifest MV3) for a single codebase targeting **Chrome** and **Firefox/Zen** across Windows, Pop!_OS, and macOS, plus `cbor-x` for WebAuthn passkey CBOR encoding.
- **Importers & Agent MCP:** Bitwarden JSON + Ente Auth export importers, and **`rmcp`** (Rust) for the local stdio MCP server (`vw mcp`).

### Build Fresh
- **Encrypted envelope & delta sync (`vw-v1`):** Minimal single-user REST sync API on Cloudflare Workers + D1 with optimistic locking (`revision`).
- **Domain auto-grouping & ranking:** eTLD+1 grouping with `preferredForDomain` + `favorite` + MRU ranking.
- **Dynamic-iframe passkey interceptor:** MV3 `world: "MAIN"` WebAuthn interceptor with `MutationObserver` re-scanning of injected iframes (`allow="publickey-credentials-get"`) and multi-passkey selection.
- **MCP security layer:** Per-item `agentPolicy` (`deny` / `prompt` / `allow`), native OS biometric/approval gate, and local append-only audit log.

---

## 3. Infrastructure, Cloudflare D1 Limits & Expected Usage

- **Cloudflare Workers (Free):** 100,000 requests/day.
- **Cloudflare D1 (Free):**
  - **500 MB** max per database (**5 GB** total across up to 10 databases) — a personal vault of 2,000 items is ~1–2 MB, so 500 MB is >250× headroom.
  - **5 million rows read/day**, **100,000 rows written/day**, **7-day Time Travel** point-in-time recovery.
  - **Why D1 over KV:** KV is eventually consistent (up to ~60s propagation), which risks stale reads and lost-update overwrites across devices. D1 is strongly consistent SQLite with transactions and optimistic locking (`revision` column).
- **Expected Daily Usage (Heavy Day across 4 Devices):**
  - Because Flarepass is **local-first**, browsing pages, searching, autofilling passwords, generating TOTP codes, and signing passkeys make **0 Worker/D1 requests**.
  - Requests only happen on background delta syncs (`WHERE revision > ?`, indexed) and item writes.
  - Across 4 active devices polling every 5 minutes for 16 hours + 25 writes/day: **~780 Worker requests/day (<0.8%)**, **~3,500 D1 rows read/day (<0.07%)**, and **~25 D1 rows written/day (0.025%)**.
- **Off-Cloudflare Backup:** Scheduled encrypted snapshot export (manual button + optional cron pull to Caladan or Cloudflare R2) so you can never be locked out by a bad migration or Cloudflare outage.

---

## 4. Security & Zero-Knowledge Crypto Model

1. **Authentication (Zero-Knowledge):**
   - Master password **never** leaves the client.
   - Client derives a `MasterKey` via **Argon2id** (e.g., 64 MiB, 3 iterations, parallelism 1, per-vault random salt).
   - From `MasterKey`, derive via HKDF-SHA256:
     - `AuthKey` → sent (or used in challenge-response / HMAC) to authenticate with the Worker, paired with **TOTP 2FA** on login.
     - `VaultWrapKey` → unwraps the random 256-bit `VaultKey` stored encrypted on the server (so changing your master password only re-wraps `VaultKey`, not every item).
2. **Item Encryption:**
   - Each vault item is encrypted client-side with `AES-256-GCM` (random 96-bit nonce per write, AAD = `item_id || revision`).
   - Server stores only `{ id, revision, updated_at, deleted, ciphertext, nonce }`.
   - Item metadata (domain, title, username, tags, passkeys, TOTP seeds) lives **inside** the ciphertext — Cloudflare never sees which sites you have accounts on.
3. **Sync Protocol:**
   - `GET /sync?since=<revision>` returns only items changed since the client's local revision.
   - `PUT /items/:id` requires `expected_revision` (HTTP 409 on conflict, resolved cleanly on client without silent overwrites).
   - Local encrypted cache (IndexedDB in extension, App Group SQLite/file on iOS, Keychain-wrapped key on macOS) means instant cold unlock and offline reads.

---

## 5. Vault Data Model (Decrypted Client-Side)

```ts
interface VaultItem {
  id: string;
  type: "login" | "note" | "card" | "api_key";
  title: string;
  domains: string[];            // normalized hostnames; auto-grouped by eTLD+1
  username?: string;
  password?: string;
  totp?: {
    secret: string;             // base32
    issuer?: string;
    digits?: 6 | 8;
    period?: number;
    algorithm?: "SHA1" | "SHA256" | "SHA512";
  };
  passkeys?: PasskeyRecord[];   // multiple passkeys per login
  favorite: boolean;
  preferredForDomain: boolean;  // default pick when multiple logins match a site
  tags: string[];
  agentPolicy: "prompt" | "allow" | "deny"; // controls MCP access
  notes?: string;
  customFields?: { label: string; value: string; hidden: boolean }[];
  createdAt: string;
  updatedAt: string;
}

interface PasskeyRecord {
  credentialId: string;         // base64url
  rpId: string;
  rpName?: string;
  userHandle: string;           // base64url
  userName: string;
  userDisplayName?: string;
  privateKeyJwk: JsonWebKey;    // ECDSA P-256 (ES256)
  signCount: number;
  createdAt: string;
}
```

---

## 6. Clients & Features

### 6.1 Browser Extensions (Chrome + Firefox / Zen — Windows, Pop!_OS Linux, macOS)
- Single WebExtension codebase building both **Chrome (MV3)** and **Firefox / Zen (MV3)** packages; works identically on Windows, Pop!_OS, and macOS.
- **Instant popup & inline autofill:** Decrypted index kept in background/service-worker memory while unlocked (auto-locks on idle/sleep; optional unlock via Native Messaging to the local desktop app so biometrics unlock both desktop + browser).
- **Auto-grouping & preferred login:** Matches by eTLD+1, sorts `preferredForDomain` → `favorite` → most recently used.
- **Built-in 2FA / Ente support:**
  - Primary path: store TOTP seeds directly in items (with one-click import from Ente Auth export & Bitwarden JSON) for zero-latency 2FA autofill.
  - Optional future path: read-only Ente Auth API sync if strict 2FA separation is desired.
- **Passkeys (WebAuthn):**
  - `world: "MAIN"` script intercepts `navigator.credentials.create` / `.get`.
  - Supports **multiple passkeys per login** with a clean picker.
  - **Dynamic iframe fix:** Uses a `MutationObserver` on the document to re-scan newly added `<iframe>` elements and their `allow="publickey-credentials-get ..."` attributes, avoiding Bitwarden's load-time-only Permissions Policy bug (e.g., X Money's `money.x.com` iframe).
  - Clean fallback to OS/native passkey prompt when declined or no matching passkey exists.

### 6.2 Native Desktop App (macOS, Windows, Pop!_OS Linux)
- Built with **Tauri v2 + Rust `vault-core`** (no Electron bloat; native OS webview, instant launch, low RAM).
- **Platform packaging & OS integration:**
  - **macOS:** `.app` bundle, Touch ID (`LAContext`) + Keychain unlock, menu bar icon.
  - **Windows:** `.msi` / portable `.exe`, Windows Hello + Credential Manager unlock, system tray.
  - **Linux (Pop!_OS):** `.deb` (and optional AppImage), GNOME Keyring / `org.freedesktop.secrets` unlock, system tray / COSMIC & GNOME compatible.
- **Features:** Global quick-search hotkey, full vault editor/organizer (auto-grouped domains, preferred toggle, tags, passkey & TOTP management, Bitwarden/Ente import & encrypted backup export), and a local IPC socket that serves both browser extension biometric unlock (Native Messaging) and the local MCP server.

### 6.3 Native iOS App (iPhone & iPhone Duo)
- SwiftUI app with iPhone Duo adaptive layout, Face ID / Touch ID unlock, fast search, TOTP codes with countdown ring, and backup export.
- **iOS AutoFill Credential Provider Extension (`ASCredentialProviderViewController`):**
  - Registers both password and passkey identities (`ASPasswordCredentialIdentity`, `ASPasskeyCredentialIdentity`) via shared App Group container (`group.48bf5183109e5584.*`) and shared Keychain (`YW5M82G2AW.*`).
  - **Verified supported on Flare Store:** `com.apple.developer.authentication-services.autofill-credential-provider: true` and `com.apple.developer.associated-domains: "*"` are provisioned (see [../FLARE-STORE-ENTITLEMENTS.md](../FLARE-STORE-ENTITLEMENTS.md)).

### 6.4 Local Agent MCP Server (`flarepass-mcp`)
Designed so coding agents (T3 Code, Claude Code, Codex, etc.) can use credentials **only when Flarepass is installed locally** — across **macOS, Windows, and Pop!_OS Linux** (including headless/agent-node setups like the EliteDesk) — without ever exposing the master password or dumping the vault.

- **Architecture:** Local stdio MCP server (`vw mcp`, compiled from the same Rust `vault-core`) talking to the local Flarepass desktop app/daemon (or local encrypted cache unlocked via OS keyring / Touch ID / Windows Hello / Secret Service).
- **Per-Item Access Policy (`agentPolicy`):**
  - `deny` (default for banking, primary email, master/recovery keys): Invisible or blocked from secret reads.
  - `prompt` (default for normal logins/API keys): Triggers a native OS approval/biometric dialog (Touch ID on macOS, Windows Hello on Windows, desktop prompt/polkit on Pop!_OS) showing the requesting tool, item title, and domain before releasing the secret.
  - `allow` (opt-in tag, e.g., `agent-ok` for dev accounts, homelab tokens, API keys): Released automatically while the vault is unlocked (essential for headless Pop!_OS agent nodes).
- **MCP Tools:**
  - `vault_search({ query?, domain?, tag? })` → Returns **metadata only** (`id`, `title`, `domains`, `username`, `hasTotp`, `hasPasskey`, `agentPolicy`, `tags`). Never returns passwords or secrets.
  - `vault_get_secret({ id, fields: ["username" | "password" | "totp" | "api_key"], reason })` → Enforces `agentPolicy` (+ biometric/approval prompt if `prompt`), logs access, and returns only the requested fields.
  - `vault_get_totp({ id, reason })` → Returns current 6-digit code + seconds remaining.
  - `vault_save_item({ title, domains, username, password?, notes?, tags? })` → Lets an agent save a newly generated credential or API key (with user confirmation) directly into the vault.
- **Audit Log:** Local append-only log (`~/.config/flarepass/mcp-audit.jsonl`) recording timestamp, item ID, requested fields, decision (`allowed`/`denied`), and agent reason.
- **Built-in OpenSSH Agent (`vw ssh-agent`):**
  - Exposes a local `0o600` Unix socket (`~/.flarepass/agent.sock` by default, `--socket` override) restricted to same-UID peers (`getpeereid` / `SO_PEERCRED`).
  - Serves non-trashed `ssh_key` items (Ed25519, ECDSA P-256/P-384/P-521, RSA ≥ 2048-bit with SHA-256/SHA-512 only) directly from memory without ever writing private keys to `~/.ssh/`.
  - **Policy semantics:** `deny` hides the key and blocks signing (strictest policy wins across duplicates); `prompt` shows a serialized, 60s-timeout native OS approval dialog displaying the key fingerprint, target host-key fingerprint (`publickey-hostbound-v00@openssh.com`), and `[via forwarded agent]` warning when `session-bind@openssh.com` marks forwarding; `allow` signs silently while unlocked (note: any same-UID local process, including local coding agents, can sign with `allow`-policy keys).
  - **Locking & offline behavior:** Private keys are decrypted on demand only after approval and zeroized on drop; `vw lock` immediately revokes SSH access. Reads the local encrypted cache (protected by the Keychain-sealed revision floor) so LAN SSH works offline; pass `--sync` on startup (or run `vw sync`) to pull remote policy changes.

---

## 7. Visual Direction (Cloudflare-Inspired)

- **Aesthetic:** Clean, architectural Cloudflare-inspired UI across desktop (Tauri), browser extension popup, and iOS — crisp neutral surfaces (warm off-white in light mode, deep obsidian/slate in dark mode), sharp `1px` hairlines, generous breathing room, and zero AI-slop chrome.
- **Accent:** Restrained Cloudflare orange (`#F6821F`) reserved strictly for meaningful state (primary actions, active focus ring, preferred-login indicator, TOTP countdown ring, sync pulse) — never loud gradients or orange-washed panels.
- **Typography:** Clean geometric/system sans for UI labels paired with crisp monospace for domains, TOTP codes, key fingerprints, and sync revisions.

---

## 8. Planned Directory Layout

```text
Flarepass/
├── worker/          # Cloudflare Worker + D1 schema & Wrangler config
├── core/            # Shared Rust crate: crypto (vw-v1), vault schema, sync, TOTP, Bitwarden/Ente importers (native + WASM)
├── extension/       # WebExtension (Chrome + Firefox/Zen MV3 for Windows, Pop!_OS, macOS)
├── desktop/         # Tauri v2 native app (macOS .app, Windows .msi/.exe, Pop!_OS .deb) + Native Messaging host
├── mcp/             # Local CLI + stdio MCP server (`vw mcp`) built on `core/`
├── ios/             # Native SwiftUI iOS app + AutoFill Credential Provider extension
├── SPEC.md          # This document
└── README.md
```

---

## 9. Phased Build Plan

1. **Phase 0 — Shared Core (`core/`):**
   - Build Rust `core/` (Argon2id + AES-256-GCM envelope, delta sync, TOTP, Bitwarden JSON + Ente Auth importers, WASM build target, round-trip crypto & sync tests).
2. **Phase 1 — Worker + D1 Backend (`worker/`):**
   - Deploy `worker/` to Cloudflare (D1 schema, TOTP-gated auth, delta `/sync`, optimistic locking, encrypted backup export).
3. **Phase 2 — Browser Extensions (`extension/` — Passwords + TOTP):**
   - Chrome + Firefox/Zen MV3 builds (Windows, Pop!_OS, macOS): fast popup, auto-grouping, preferred login, instant TOTP autofill, reliable form filling.
4. **Phase 3 — Passkeys in Extensions:**
   - WebAuthn `create`/`get` interceptor, multi-passkey support, `MutationObserver` dynamic iframe `allow=` handling.
5. **Phase 4 — Native Desktop App + Agent MCP (`desktop/`, `mcp/`):**
   - Tauri v2 desktop app for macOS, Windows, and Pop!_OS (`.deb`), OS keyring/biometrics, Native Messaging unlock for extensions, plus `vw mcp` with `agentPolicy` and audit log.
6. **Phase 5 — Native iOS App (`ios/`):**
   - SwiftUI vault app (iPhone Duo-aware) + AutoFill Credential Provider extension (passwords + passkeys) packaged via Flare Store.

---

## 10. Open Decisions

- [x] **Flare Store entitlements:** Confirmed `com.apple.developer.authentication-services.autofill-credential-provider: true` (see [../FLARE-STORE-ENTITLEMENTS.md](../FLARE-STORE-ENTITLEMENTS.md)).
- [ ] **2FA source of truth:** Built-in TOTP with Ente import (recommended for speed), or live Ente Auth API sync?
- [ ] **Server URL:** Works out of the box on free `*.workers.dev` (no domain required; zero functional compromise), with optional custom domain (e.g., `vault.nickgraham.space`) as a 1-line Wrangler setting.
- [ ] **Desktop UI framework:** Tauri v2 (fastest path to macOS + Windows + Pop!_OS with Rust core) vs. pure Rust UI (e.g., GPUI/Slint)?
