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

## Setup (about 5 minutes, no terminal)

### 1. Deploy your server
1. Click **Deploy to Cloudflare** above and sign in (or create a free [Cloudflare account](https://dash.cloudflare.com/sign-up)).
2. Give the project any name, leave every other setting as it is, and click **Deploy**.
3. When it finishes, copy the address it shows, like `flarepass.you.workers.dev`.

### 2. Install Flarepass
From the [latest release](https://github.com/hyprspacecoyote/flarepass/releases/latest):
- **Firefox / Zen:** open `flarepass-firefox.xpi` and click **Add**.
- **Chrome / Brave / Arc / Edge:** unzip `flarepass-chrome.zip` into a folder you'll keep (not Downloads). Open `chrome://extensions` (`brave://extensions` in Brave), turn on **Developer mode**, click **Load unpacked**, and choose that folder. Pin Flarepass from the puzzle-piece menu.
- **Desktop app (optional):** `Flarepass_*.dmg` (Mac), `.msi` (Windows), `.deb` / `.AppImage` (Linux).

### 3. Create your vault
1. Click the Flarepass icon, paste your server address, and click **Continue**.
2. Choose a master password (12+ characters) and click **Create Vault**. **Nobody can recover it if you forget it.**

Do this right after deploying: the first vault created on a server owns it.

<details>
<summary>Optional: lock vault creation with a setup token</summary>

In Cloudflare, open **Workers & Pages → your project → Settings → Variables and Secrets**, add a **Secret** named `SETUP_TOKEN`, and Flarepass will ask for it when creating the vault. Without it, someone who found your server address before you created your vault could claim it first. They'd get an empty server, never your data, and you'd redeploy.
</details>

<details>
<summary>Updating the Chrome extension, Firefox permissions</summary>

- **Chrome:** unzip the new release over the same folder and click ↻ on `chrome://extensions`. The extension ID is always `bcamdhniogeiamcgeedjehllgaooipeb`.
- **Firefox:** if autofill doesn't work, open `about:addons` → **Flarepass** → **Permissions** and turn on **Access your data for all websites**.
</details>

### Import your passwords and 2FA codes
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
