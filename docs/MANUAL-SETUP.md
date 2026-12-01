# Manual Setup (from source)

For developers who want to deploy and run Flarepass from source with Node, Rust, and Wrangler instead of the 1-click deploy and prebuilt downloads in the [README](../README.md).

## Prerequisites

Before you start, make sure you have:
- A free [Cloudflare account](https://dash.cloudflare.com/sign-up)
- [Node.js](https://nodejs.org/) (v20+)
- [Rust](https://rustup.rs/) via rustup. All vault logic is one Rust core (`core/`): the browser extension runs it as WebAssembly and the iOS package through UniFFI, so building either needs:
  - the extension: `rustup target add wasm32-unknown-unknown` and `cargo install wasm-bindgen-cli --version 0.2.130` (`npm run build` in `extension/` then compiles the core first)
  - iOS: `rustup target add aarch64-apple-ios aarch64-apple-ios-sim`, then `ios/build-core.sh` before `swift test` or an Xcode build

---

## Step 1: Deploy Your Personal Vault Server

This deploys your private encrypted sync backend to Cloudflare in about two minutes.

```bash
cd Flarepass/worker
npm install

# 1. Sign in to Cloudflare (opens your browser)
npx wrangler login

# 2. Create your private D1 database
npx wrangler d1 create flarepass
```

Wrangler will print a `database_id` UUID. Open `Flarepass/worker/wrangler.toml` and replace the `database_id` value with yours.

Next, initialize the database tables and deploy:

```bash
# 3. Apply database migrations
npm run db:migrate:remote

# 4. Optional: require a setup token to create the vault
# npx wrangler secret put SETUP_TOKEN

# 5. Deploy your Worker
npm run deploy
```

Wrangler will print your live vault URL, such as:
`https://flarepass.<your-subdomain>.workers.dev`

*(Want to test locally first without Cloudflare? Run `npm run db:migrate:local` and `npm run dev`; your local URL is `http://localhost:8787`.)*

---

## Step 2: Initialize Your Vault

Build the `flarepass` CLI and initialize your vault with your master password (choose a strong passphrase of at least 12 characters — **it cannot be recovered if lost**):

```bash
cd Flarepass
cargo build --release --bin flarepass

./target/release/flarepass init \
  --server https://flarepass.<your-subdomain>.workers.dev
```

It prompts for your new master password (and the setup token, if you set one). The first vault created on a server owns it; later attempts are refused.

### Importing Existing Passwords & 2FA Codes

You can import directly from the CLI, the Browser Extension (**Settings → Import**), or the Desktop App (**Settings → Import**):

```bash
# From Bitwarden (Export Vault → unencrypted .json)
./target/release/flarepass import-bitwarden ~/Downloads/bitwarden-export.json

# From Ente Auth (Export → plain-text .txt)
./target/release/flarepass import-ente ~/Downloads/ente-auth.txt
```

*(Delete the unencrypted export file from `~/Downloads` once imported.)*

---

## Step 3: Install the Browser Extension

Build both the Chrome and Firefox/Zen extension bundles:

```bash
cd Flarepass/extension
npm install
npm run build
```

### Chrome / Brave / Arc / Edge
1. Open `chrome://extensions`
2. Turn on **Developer mode** (top right)
3. Click **Load unpacked** and select `Flarepass/extension/dist/chrome`

### Firefox / Zen
1. Open `about:debugging#/runtime/this-firefox`
2. Click **Load Temporary Add-on…** and select `Flarepass/extension/dist/firefox/manifest.json`
3. Open `about:addons` → **Flarepass** → **Permissions** and enable **"Access your data for all websites"** *(Firefox leaves host permissions off by default for temporary MV3 extensions)*.

### Signing In & Everyday Use
Click the Flarepass shield icon in your toolbar, enter your Worker URL and master password, and click **Unlock**.

- **Autofill logins:** Click any username/password box to open the inline dropdown, or press `Cmd+Shift+L` (`Ctrl+Shift+L` on Windows/Linux) to autofill and cycle through matching accounts.
- **2FA / TOTP codes:** When a login has a 2FA code, autofilling automatically copies the current 6-digit code to your clipboard (and automatically rolls over to the next code if less than 5 seconds remain).
- **Passkeys:** Works automatically on sites that support WebAuthn/passkeys — Flarepass prompts to save new passkeys and sign in with existing ones.
- **Cards & Identities:** Click into checkout or address fields to autofill from the inline menu or toolbar popup.
- **SSO & Homelab LAN sites:** Searching in the popup lets you click **Fill ↗** to fill a login onto an unassociated SSO domain. Local network addresses (`.local`, `.lan`, `192.168.x.x`, `10.x.x.x`, Tailscale `100.x`) work over plain `http://` automatically; public sites require `https://`.

---

## Step 4: Use the Desktop App (macOS, Windows, Linux)

```bash
cd Flarepass/desktop
npm install
npm run tauri:dev      # run directly
# or build an installable app (.app/.dmg, .msi, .deb/.AppImage):
npm run tauri:build
```

Sign in with your Worker URL and master password. Useful shortcuts:
- `⌘K` / `Ctrl+K` — Focus search
- `⌘N` / `Ctrl+N` — New item (Login, Card, Identity, SSH Key, API Key, Secure Note)
- `⌘⇧Space` — Global Spotlight Quick-Access window
- `⌘L` / `Ctrl+L` — Lock vault immediately

You can enable **Quick-Unlock PIN** or **Touch ID / Biometrics** (on signed macOS builds) in **Settings**.

---

## Step 5: Synced SSH Keys Across All Your Computers (`flarepass ssh-agent`)

Store your SSH key(s) once in Flarepass as an **SSH Key** item (in the Desktop app or imported from Bitwarden), put the public key in `~/.ssh/authorized_keys` on your servers, and authenticate from any computer where you're signed into Flarepass — **without ever writing private keys to `~/.ssh/`**.

1. Sign in on your computer:
   ```bash
   flarepass login --server https://flarepass.<your-subdomain>.workers.dev
   ```
2. Start the local SSH agent:
   ```bash
   flarepass ssh-agent --sync
   ```
3. Add two lines to `~/.ssh/config`:
   ```sshconfig
   Host *
       IdentityAgent ~/.flarepass/agent.sock
   ```
4. Verify with `ssh-add -L`, then `ssh <host>` or `git commit -S` as usual.

**Controlling per-key approval:**
- Set an SSH Key item's Agent Policy to **`allow`** for frictionless homelab SSH while unlocked. *(Note: any local process running as your user can sign with `allow`-policy keys.)*
- Set it to **`prompt`** to get a native OS confirmation dialog showing the key fingerprint, target server host-key fingerprint, and a `[via forwarded agent]` warning if forwarded via `ssh -A`.
- Set it to **`deny`** to keep a key stored in your vault without ever exposing it to SSH.
- Running `flarepass lock` immediately revokes SSH access.

---

## Step 6: Connect Local AI Coding Agents (Optional MCP)

Sign in once, then register Flarepass with every agent on this machine:

```bash
./target/release/flarepass login --server https://flarepass.<your-subdomain>.workers.dev
./target/release/flarepass mcp install   # Claude Code, Codex, Cursor, Claude Desktop (whichever are installed)
```

Use `--client codex` (repeatable) to pick specific agents, or `flarepass mcp config` to print the JSON for any other MCP client.

### API keys without pasting them into the chat

Save the key as an **API Key** item (for example titled `Cloudflare API`). An agent, or you, can then run a command with the key injected straight into its environment:

```bash
flarepass run --env CLOUDFLARE_API_TOKEN="Cloudflare API" -- wrangler deploy
flarepass run -e TUNNEL_TOKEN="Cloudflare Tunnel" -- cloudflared tunnel run
```

The key never appears in the agent's transcript or your shell history. `ITEM` is an item ID or exact title; add `#username`, `#notes`, or `#totp` to pick another field (default: password). Repeat `--env` for several variables. The MCP server tells agents to use `flarepass run`, and `vault_get_secret` is still there when an agent needs the value itself.

Every item has an Agent Policy: `deny` (invisible to agents), `prompt` (a native dialog asks you first, showing the command or reason), or `allow` (released while unlocked). Every access, through MCP or `flarepass run`, is logged to `~/.config/flarepass/mcp-audit.jsonl`.

---

## Backups & Account Security

- **Enable 2FA on your vault:** In the Extension or Desktop **Settings → Security**, enable TOTP 2FA so even someone with your master password cannot log in to your Worker without your 6-digit code.
- **Download encrypted backups:** Run `flarepass backup vault.fpbackup` or use **Settings → Export Encrypted Backup**. The `.fpbackup` file stays encrypted with your master password and is safe to store in iCloud Drive, NAS, or offline storage.
- **Active Sessions:** View and revoke other signed-in devices anytime in **Settings → Active Sessions**.

---

## Troubleshooting

- **Firefox/Zen inline menu isn't appearing:** Make sure **"Access your data for all websites"** is toggled on in `about:addons` → **Flarepass** → **Permissions**.
- **Working offline:** Both the Desktop app and `flarepass` CLI/SSH agent work offline using your local encrypted cache (including LAN SSH to local machines). Any offline edits sync automatically once you're back online.
- **Architecture & contributor docs:** See [SPEC.md](../SPEC.md) for the encryption format (`vw-v1`), sync conflict contract, and codebase layout.
