<p align="center">
  <img src="assets/icon.png" alt="Flarepass App Icon" width="128" height="128" />
</p>

<h1 align="center">Flarepass</h1>

<p align="center">
  A fast, self-hosted, zero-knowledge password, passkey, 2FA, and SSH key manager that runs on your own free Cloudflare account — no Node.js, Rust, or VPS required.
</p>

<p align="center">
  <a href="https://deploy.workers.cloudflare.com/?url=https://github.com/hyprspacecoyote/flarepass">
    <img src="https://deploy.workers.cloudflare.com/button" alt="Deploy to Cloudflare" />
  </a>
</p>

---

## Why Flarepass?

- **You own the server — for $0/month:** Runs on Cloudflare Workers + D1 free tier (`*.workers.dev`, no custom domain or server maintenance required).
- **Zero-knowledge encryption:** Everything is encrypted on your device with your master password (Argon2id + AES-256-GCM) before it ever leaves your computer or phone. Cloudflare only stores opaque ciphertext.
- **No dev tools required:** Deploy your backend in one click from your browser and download prebuilt installers for **Chrome / Brave / Arc**, **Firefox / Zen**, **macOS / Windows / Linux**, and the **SSH Agent / MCP CLI**.
- **Easy migration:** One-click import from **Bitwarden**, **1Password (`.1pux`)**, **Ente Auth (`.txt`)**, or **CSV**.

---

## Step 1: Deploy Your Personal Vault Server (1 Click)

1. Click the **Deploy to Cloudflare** button above and sign in to your free [Cloudflare account](https://dash.cloudflare.com/sign-up).
2. On the setup page, pick a project name (not `flarepass` if you already have a GitHub repo with that name), keep the proposed D1 database, and click **Deploy**. Cloudflare creates the database, applies the schema, and deploys your Worker.
3. When it finishes, open **Workers & Pages → your project → Settings → Variables and Secrets → Add**, choose type **Secret**, name it `SETUP_TOKEN`, and set it to a long random string you make up (for example from `openssl rand -base64 24`). You'll type it once in Step 3.
4. Don't use the **Variable name / value** box under *Advanced settings* on the setup page: those are build-time variables, not secrets your Worker can read.
5. Copy your Worker URL from the finished page, e.g. `https://flarepass.<your-subdomain>.workers.dev`. Opening `<url>/api/meta` should show `"initialized": false`.

---

## Step 2: Download & Install Flarepass

Grab the prebuilt files from the [**Latest Release**](https://github.com/hyprspacecoyote/flarepass/releases/latest) (no Node.js or Rust needed):

### Browser Extension
- **Chrome / Brave / Arc / Edge:**
  1. Download and unzip `flarepass-chrome.zip`
  2. Open `chrome://extensions`, toggle **Developer mode** on (top right)
  3. Click **Load unpacked** and select the unzipped folder
  4. Keep that folder where it is: Chrome loads the extension from it on every launch. To update, unzip the new release over the same folder and click ↻ on `chrome://extensions`. The extension ID is always `bcamdhniogeiamcgeedjehllgaooipeb`.
- **Firefox / Zen:**
  1. Open `flarepass-firefox.xpi` from Releases in Firefox or Zen and click **Add** (it's signed by Mozilla, so it stays installed)
  2. Open `about:addons` → **Flarepass** → **Permissions** → turn on **"Access your data for all websites"**

### Desktop App (Optional)
Download and open the installer for your OS from Releases:
- **macOS:** `Flarepass_*.dmg`
- **Windows:** `Flarepass_*.msi` or `.exe`
- **Linux (Pop!_OS / Ubuntu):** `Flarepass_*.deb` or `.AppImage`

---

## Step 3: Create Your Vault

You can initialize your vault right inside the Browser Extension or Desktop App — no terminal needed:

1. Click the **Flarepass** shield icon in your browser toolbar (or open the Desktop app).
2. Switch to the **New Vault** tab.
3. Enter your **Worker URL**, your temporary **`SETUP_TOKEN`**, and choose a strong **Master Password** (12+ characters — **it cannot be recovered if lost**).
4. Click **Initialize Vault**. You're now signed in!
5. Optional: in the Cloudflare Dashboard → **flarepass** → **Settings** → **Variables and Secrets**, delete `SETUP_TOKEN`. Once a vault exists the Worker refuses to initialize again either way.

### Importing Existing Passwords & 2FA Codes
Open **Settings → Import** in the Browser Extension or Desktop App to import:
- **Bitwarden** (Export Vault → unencrypted `.json`)
- **1Password** (`.1pux`)
- **Ente Auth** (Export → plain-text `.txt`)
- **CSV**

*(Delete any unencrypted export files from your Downloads folder once imported.)*

---

## Everyday Use

- **Autofill logins:** Click any username/password field for the inline menu, or press `Cmd+Shift+L` (`Ctrl+Shift+L` on Windows/Linux) to autofill and cycle through matching accounts.
- **2FA / TOTP codes:** Autofilling a login with 2FA automatically copies the current 6-digit code to your clipboard (rolling over to the next code if less than 5 seconds remain).
- **Passkeys:** Works automatically on WebAuthn/passkey sites — Flarepass prompts to save new passkeys and sign in with existing ones.
- **Cards & Identities:** Click into checkout or address forms to autofill from the inline menu or toolbar popup.
- **SSO & Homelab LAN sites:** Use **Fill ↗** in search results for unassociated SSO domains. Local network hosts (`.local`, `.lan`, `192.168.x.x`, `10.x.x.x`, Tailscale `100.x`) work over plain `http://` automatically; public websites require `https://`.
- **Desktop shortcuts:** `⌘K` search, `⌘N` new item, `⌘⇧Space` Spotlight Quick-Access, `⌘L` lock.

---

## Synced SSH Keys Across All Your Computers (`flarepass ssh-agent`)

Store your SSH keys once in Flarepass as **SSH Key** items, put the public key in `~/.ssh/authorized_keys` on your servers, and SSH from any computer where you're signed in — **without ever saving private keys to `~/.ssh/`**.

1. Download the prebuilt `flarepass` CLI binary from [**Releases**](https://github.com/hyprspacecoyote/flarepass/releases/latest) and put it on your `PATH` (e.g. `/usr/local/bin/flarepass`).
2. Sign in and start the agent:
   ```bash
   flarepass login --server https://flarepass.<your-subdomain>.workers.dev
   flarepass ssh-agent --sync
   ```
3. Add two lines to `~/.ssh/config`:
   ```sshconfig
   Host *
       IdentityAgent ~/.flarepass/agent.sock
   ```
4. Verify with `ssh-add -L`, then `ssh <host>` or `git commit -S` as usual.

**Per-key approval policies:**
- **`allow`** — signs silently while unlocked (great for homelab SSH; note any local process running as your user can sign with `allow`-policy keys).
- **`prompt`** — pops a native OS confirmation dialog showing the key fingerprint, target server host-key fingerprint, and a `[via forwarded agent]` warning when forwarded via `ssh -A`.
- **`deny`** — keeps the key encrypted in your vault without exposing it to SSH.
- Running `flarepass lock` immediately revokes SSH access.

---

## Local AI Coding Agents (Optional MCP)

Sign in once, then register Flarepass with every agent on this machine:

```bash
flarepass login --server https://flarepass.<your-subdomain>.workers.dev
flarepass mcp install        # Claude Code, Codex, Cursor, Claude Desktop (whichever are installed)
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

## Security & Backups

- **Enable 2FA on your vault:** Turn on TOTP 2FA in **Settings → Security** so your Worker requires both your master password and a 6-digit code to sign in on new devices.
- **Encrypted backups:** Export a `.fpbackup` snapshot anytime from **Settings → Export Encrypted Backup** (or `flarepass backup vault.fpbackup`). It stays encrypted with your master password and is safe to store anywhere.
- **Active Sessions:** View and revoke other signed-in devices anytime in **Settings → Active Sessions**.

---

## Troubleshooting

- **Firefox/Zen inline menu isn't appearing:** Enable **"Access your data for all websites"** in `about:addons` → **Flarepass** → **Permissions**.
- **Offline mode:** The Desktop app and `flarepass` CLI/SSH agent work offline using your local encrypted cache (including LAN SSH). Offline edits sync automatically when reconnected.

<details>
<summary><strong>Building from source (for developers)</strong></summary>

Requires Node.js 20+ and Rust.

```bash
# Run all 5 verification layers (Rust, Worker, Extension, Desktop, iOS Swift)
./check.sh

# Build all end-user release bundles locally into dist-release/
./package.sh
```

See [SPEC.md](SPEC.md) for the encryption format (`vw-v1`), sync conflict contract, and architecture.
</details>

Building from source instead? See [docs/MANUAL-SETUP.md](docs/MANUAL-SETUP.md).
