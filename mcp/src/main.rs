mod agent_setup;
mod approval;
mod client;
mod mcp_server;
mod native_host;
mod run_cmd;
mod ssh_agent;
mod storage;

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use anyhow::{Result, anyhow};
use chrono::Utc;
use clap::{Parser, Subcommand};
use flarepass_core::{
    ENVELOPE_VERSION, EncryptedItem, KdfParams, PassphraseGeneratorOptions,
    PasswordGeneratorOptions, VaultItem, VaultItemSummary, analyze_vault_health,
    compute_tag_counts, create_vault_keys,
    crypto::kdf::{derive_master_key, split_master_key},
    generate_passphrase, generate_password, hibp_sha1_prefix_and_suffix,
    import_export::{bitwarden::import_bitwarden_json, ente::merge_ente_export},
    normalize_server_origin, parse_hibp_range_response, search_items,
    sync::{InitVaultRequest, LoginRequest, SyncEngine},
    unlock_vault_keys_with_master,
};

use crate::client::WorkerClient;
use crate::storage::LocalStore;

#[derive(Parser)]
#[command(name = "flarepass", version, about = "Flarepass CLI & Agent MCP Server")]
struct Cli {
    #[arg(long, env = "FLAREPASS_CONFIG_DIR")]
    config_dir: Option<PathBuf>,

    /// Opt-in plaintext file keystore fallback for trusted headless Linux nodes without a keyring daemon
    #[arg(long, env = "FLAREPASS_INSECURE_FILE_KEYSTORE", value_parser = clap::builder::BoolishValueParser::new(), action = clap::ArgAction::SetTrue)]
    insecure_file_keystore: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize a new singleton vault on your Cloudflare Worker
    Init {
        #[arg(long)]
        server: String,
        #[arg(long, env = "FLAREPASS_SETUP_TOKEN")]
        setup_token: Option<String>,
        #[arg(long, env = "FLAREPASS_MASTER_PASSWORD")]
        password: Option<String>,
    },
    /// Authenticate with your Worker and cache unlocked keys in the OS keyring
    Login {
        #[arg(long)]
        server: String,
        #[arg(long, env = "FLAREPASS_MASTER_PASSWORD")]
        password: Option<String>,
        #[arg(long)]
        totp: Option<String>,
    },
    /// Lock the local vault (wipes OS keyring keys and revokes the Worker session)
    Lock,
    /// Pull encrypted delta updates from the Worker
    Sync,
    /// Search vault items (prints metadata only)
    Search {
        #[arg(default_value = "")]
        query: String,
    },
    /// Show local vault health report (weak/reused passwords, 2FA coverage, tag counts, optional HIBP k-anonymity)
    Health {
        /// Query HIBP k-anonymity API (5-char SHA-1 prefix only) for breached passwords
        #[arg(long)]
        check_breaches: bool,
    },
    /// Generate a strong random password or EFF Diceware passphrase
    Generate {
        /// Generate an EFF Diceware passphrase instead of random characters
        #[arg(long)]
        passphrase: bool,
        #[arg(long, default_value_t = 20)]
        length: usize,
        #[arg(long, default_value_t = 5)]
        words: usize,
        #[arg(long, default_value = "-")]
        separator: String,
        #[arg(long)]
        exclude_ambiguous: bool,
    },
    /// Import an unencrypted Bitwarden JSON export and sync to the Worker
    ImportBitwarden { path: PathBuf },
    /// Import Ente Auth plain-text export (.txt) and merge/sync 2FA codes
    ImportEnte { path: PathBuf },
    /// Download raw encrypted `.fpbackup` snapshot from the Worker
    Backup { output: PathBuf },
    /// Start the stdio MCP server for AI agents (`flarepass mcp install` registers it with your agents)
    Mcp {
        #[command(subcommand)]
        action: Option<McpAction>,
    },
    /// Run a command with vault secrets injected as environment variables (never printed)
    ///
    /// Example: flarepass run --env CLOUDFLARE_API_TOKEN="Cloudflare API" -- wrangler deploy
    Run {
        /// NAME=ITEM[#field]: ITEM is an item ID or exact title; field is
        /// password (default), username, notes, or totp. Repeatable.
        #[arg(long = "env", short = 'e', value_name = "NAME=ITEM[#field]", required = true)]
        env: Vec<String>,
        /// Command and arguments to run
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Run a local OpenSSH agent (SSH_AUTH_SOCK) backed by synced SSH Key items
    SshAgent {
        /// Custom Unix socket path (defaults to ~/.flarepass/agent.sock)
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Pull latest encrypted updates from the Worker before listening
        #[arg(long)]
        sync: bool,
    },
    /// Run as Chrome/Firefox Native Messaging host for browser biometric unlock
    NativeHost,
    /// Install Chrome/Firefox Native Messaging host manifests for browser biometric unlock
    InstallNativeHost {
        #[arg(long)]
        chrome_id: Option<String>,
        #[arg(long)]
        firefox_id: Option<String>,
    },
}

#[derive(Subcommand)]
enum McpAction {
    /// Register Flarepass with installed agents (Claude Code, Codex, Cursor, Claude Desktop)
    Install {
        /// Only these clients (claude-code, codex, cursor, claude-desktop); default: all detected
        #[arg(long = "client", value_parser = clap::builder::PossibleValuesParser::new(agent_setup::CLIENTS))]
        clients: Vec<String>,
    },
    /// Print the MCP config JSON for any other agent
    Config,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let explicit_config_dir = cli.config_dir.clone();
    let store = match cli.config_dir {
        Some(dir) => LocalStore::open_at(dir, cli.insecure_file_keystore)?,
        None => LocalStore::open_default(cli.insecure_file_keystore)?,
    };

    match cli.command {
        Commands::Init {
            server,
            setup_token,
            password,
        } => {
            let server_origin = normalize_server_origin(&server)?;
            let meta = WorkerClient::new(&server_origin, None).get_meta()?;
            if meta.initialized {
                return Err(anyhow!("{server_origin} already has a vault. Use `flarepass login --server {server_origin}`."));
            }
            let setup_token = match setup_token {
                Some(t) => Some(t),
                None if meta.setup_token_required => Some(ask("Setup token: ", "--setup-token or FLAREPASS_SETUP_TOKEN")?),
                None => None,
            };
            let password = match password {
                Some(p) => p,
                None => {
                    let p = ask("New master password: ", PW_HINT)?;
                    if ask("Confirm master password: ", PW_HINT)? != p {
                        return Err(anyhow!("Passwords don't match"));
                    }
                    p
                }
            };
            let kdf = KdfParams::default_secure()?;
            let (keys, wrapped_vault_key) = create_vault_keys(&password, &kdf)?;
            let client = WorkerClient::new(&server_origin, None);
            let res = client.init_vault(&InitVaultRequest {
                setup_token,
                version: ENVELOPE_VERSION.to_string(),
                kdf,
                wrapped_vault_key,
                auth_key_b64: (*keys.auth_key_b64()).clone(),
                totp_secret_b32: None,
                totp_code: None,
                device_label: Some(format!("flarepass CLI · {}", std::env::consts::OS)),
            })?;
            store.save_metadata(&server_origin, &res.metadata)?;
            store.save_session_secrets(&keys, &res.token)?;
            store.set_last_sync_seq(res.metadata.latest_sync_seq)?;
            println!("Initialized Flarepass at {server_origin}");
        }

        Commands::Login {
            server,
            password,
            totp,
        } => {
            let password = match password {
                Some(p) => p,
                None => ask("Master password: ", PW_HINT)?,
            };
            let server_origin = normalize_server_origin(&server)?;
            let client = WorkerClient::new(&server_origin, None);
            let meta_pub = client.get_meta()?;
            let kdf = meta_pub
                .kdf
                .ok_or_else(|| anyhow!("Vault is not initialized on {server_origin}"))?;
            let same_server = store.get_config("server_url")?.as_deref() == Some(server_origin.as_str());
            if same_server {
                if let Some(pinned) = store.pinned_kdf()? {
                    KdfParams::assert_no_downgrade(&pinned, &kdf)?;
                }
            }
            // Run Argon2id ONCE and reuse master_key to unwrap VaultKey.
            let master = derive_master_key(&password, &kdf)?;
            let (auth_key, _) = split_master_key(&master)?;
            use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
            let res = client.login(&LoginRequest {
                auth_key_b64: B64.encode(*auth_key),
                totp_code: totp,
                device_label: Some(format!("flarepass CLI · {}", std::env::consts::OS)),
                since: None,
            })?;
            if res.metadata.kdf != kdf {
                return Err(anyhow!("Server returned mismatched KDF parameters between /meta and /login"));
            }
            let keys = unlock_vault_keys_with_master(&master, &res.metadata.wrapped_vault_key)?;
            store.save_metadata(&server_origin, &res.metadata)?;
            store.save_session_secrets(&keys, &res.token)?;
            let pulled = sync_now(&store)?;
            println!("Logged in to {server_origin} (synced {pulled} items)");
        }

        Commands::Lock => {
            if let (Ok(server_url), Ok((_, token))) = (store.server_url(), store.load_session_secrets()) {
                let _ = WorkerClient::new(server_url, Some(token)).logout();
            }
            store.clear_session_secrets()?;
            println!("Flarepass locked and session revoked.");
        }

        Commands::Sync => {
            let pulled = sync_now(&store)?;
            println!("Synced {pulled} changed items (seq={})", store.last_sync_seq()?);
        }

        Commands::Search { query } => {
            let (keys, _) = store.load_session_secrets()?;
            let items = store.all_items(&keys)?;
            let summaries: Vec<VaultItemSummary> = search_items(&items, &query)
                .into_iter()
                .map(VaultItemSummary::from)
                .collect();
            println!("{}", serde_json::to_string_pretty(&summaries)?);
        }

        Commands::Health { check_breaches } => {
            let (keys, _) = store.load_session_secrets()?;
            let items = store.all_items(&keys)?;
            let health = analyze_vault_health(&items);
            let tags = compute_tag_counts(&items);
            let mut breached: HashMap<String, u64> = HashMap::new();
            if check_breaches {
                let http = reqwest::blocking::Client::builder()
                    .timeout(std::time::Duration::from_secs(10))
                    .user_agent("Flarepass/0.1")
                    .build()?;
                let mut prefix_cache: HashMap<String, String> = HashMap::new();
                for item in items.iter().filter(|i| !i.is_trashed()) {
                    if let Some(pw) = item.password.as_deref().filter(|p| !p.is_empty()) {
                        let (prefix, suffix) = hibp_sha1_prefix_and_suffix(pw);
                        let body = if let Some(cached) = prefix_cache.get(&prefix) {
                            cached.clone()
                        } else {
                            let url = format!("https://api.pwnedpasswords.com/range/{prefix}");
                            let resp = http.get(&url).header("Add-Padding", "true").send()?;
                            let text = resp.text()?;
                            prefix_cache.insert(prefix.clone(), text.clone());
                            text
                        };
                        let count = parse_hibp_range_response(&body, &suffix);
                        if count > 0 {
                            breached.insert(item.id.clone(), count);
                        }
                    }
                }
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "total_items": items.len(),
                    "health": health,
                    "breached_counts": breached,
                    "tags": tags
                }))?
            );
        }

        Commands::Generate {
            passphrase,
            length,
            words,
            separator,
            exclude_ambiguous,
        } => {
            let secret = if passphrase {
                generate_passphrase(&PassphraseGeneratorOptions {
                    word_count: words,
                    separator,
                    capitalize: true,
                    include_number: true,
                })?
            } else {
                generate_password(&PasswordGeneratorOptions {
                    length,
                    exclude_ambiguous,
                    ..Default::default()
                })?
            };
            println!("{}", secret.value);
        }

        Commands::ImportBitwarden { path } => {
            let (keys, token) = store.load_session_secrets()?;
            let json = fs::read_to_string(path)?;
            let now = Utc::now().to_rfc3339();
            let report = import_bitwarden_json(&json, &now)?;
            let client = WorkerClient::new(store.server_url()?, Some(token));
            let state = store.load_decrypted_state(&keys)?;
            // Importing an export again adds only what is not in the vault already.
            let (items, skipped) = flarepass_core::import_export::skip_items_already_in_vault(report.items, state.items.values());
            for item in &items {
                push_item(&store, &client, &keys, &state, item, &now)?;
            }
            println!(
                "Imported {} items, {} already in the vault ({} warnings)",
                items.len(),
                skipped,
                report.warnings.len()
            );
        }

        Commands::ImportEnte { path } => {
            let (keys, token) = store.load_session_secrets()?;
            let text = fs::read_to_string(path)?;
            let now = Utc::now().to_rfc3339();
            let state = store.load_decrypted_state(&keys)?;
            let mut items: Vec<VaultItem> = state.items.values().cloned().collect();
            let before_totp: std::collections::HashMap<String, bool> = items
                .iter()
                .map(|i| (i.id.clone(), i.totp.is_some()))
                .collect();
            let summary = merge_ente_export(&mut items, &text, &now);
            let client = WorkerClient::new(store.server_url()?, Some(token));
            for item in &items {
                let existed = before_totp.contains_key(&item.id);
                let gained_totp = item.totp.is_some() && !before_totp.get(&item.id).copied().unwrap_or(false);
                if !existed || gained_totp {
                    push_item(&store, &client, &keys, &state, item, &now)?;
                }
            }
            println!(
                "Ente import: {} merged, {} created, {} ambiguous, {} skipped",
                summary.merged_into_existing,
                summary.created_new,
                summary.ambiguous_created_new,
                summary.skipped_lines
            );
        }

        Commands::Backup { output } => {
            let (_, token) = store.load_session_secrets()?;
            let client = WorkerClient::new(store.server_url()?, Some(token));
            let raw = client.backup_raw()?;
            fs::write(&output, raw)?;
            println!("Saved encrypted backup to {}", output.display());
        }

        Commands::Mcp { action: None } => {
            mcp_server::run_stdio_mcp(&store)?;
        }
        Commands::Mcp { action: Some(McpAction::Install { clients }) } => {
            agent_setup::install(&clients)?;
            if store.load_session_secrets().is_err() {
                println!("\nVault is locked on this machine. Run `flarepass login --server <url>` so agents can use it.");
            }
        }
        Commands::Mcp { action: Some(McpAction::Config) } => {
            println!("{}", serde_json::to_string_pretty(&agent_setup::config_snippet()?)?);
        }

        Commands::Run { env, command } => {
            run_cmd::run_with_secrets(&store, &env, &command)?;
        }

        Commands::SshAgent { socket, sync } => {
            if sync
                && let Err(e) = sync_now(&store)
            {
                eprintln!("Warning: startup sync failed (continuing with local cache): {e}");
            }
            let socket_path = socket
                .unwrap_or_else(|| ssh_agent::default_socket_path(explicit_config_dir.as_deref()));
            ssh_agent::run_ssh_agent(&store, cli.insecure_file_keystore, &socket_path)?;
        }

        Commands::NativeHost => {
            native_host::run_native_host(&store)?;
        }

        Commands::InstallNativeHost {
            chrome_id,
            firefox_id,
        } => {
            let paths = native_host::install_native_host_manifests(
                chrome_id.as_deref(),
                firefox_id.as_deref(),
            )?;
            for p in paths {
                println!("Installed Native Messaging manifest: {}", p.display());
            }
        }
    }

    Ok(())
}

fn sync_now(store: &LocalStore) -> Result<usize> {
    let (keys, token) = store.load_session_secrets()?;
    let (_, count) = store.sync_pull_and_persist(&keys, &token)?;
    Ok(count)
}

fn push_item(
    store: &LocalStore,
    client: &WorkerClient,
    keys: &flarepass_core::UnlockedKeys,
    state: &flarepass_core::sync::LocalVaultState,
    item: &VaultItem,
    now_iso: &str,
) -> Result<()> {
    let expected = state.revisions.get(&item.id).copied().unwrap_or(0);
    let req = SyncEngine::prepare_put(keys, item, expected, now_iso)?;
    let enc = EncryptedItem {
        id: item.id.clone(),
        revision: req.item_revision,
        version: req.version.clone(),
        nonce_b64: req.nonce_b64.clone(),
        ciphertext_b64: req.ciphertext_b64.clone(),
        deleted: req.deleted,
        updated_at: req.updated_at.clone(),
    };
    let res = client.put_item(&item.id, &req)?;
    store.upsert_encrypted_item(&enc)?;
    store.maybe_advance_sync_seq_on_push(res.sync_seq)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::Cursor;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};
    use flarepass_core::{AgentPolicy, KdfParams, UnlockedKeys, WrappedVaultKey, sync::VaultMetadata};

    fn temp_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "vw-mcp-test-{name}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn temp_store_dir(tag: &str) -> PathBuf {
        temp_dir(&format!("redteam-{tag}"))
    }

    #[test]
    fn regression_mcp_local_store_sync_seq_gap_guard_tombstone_reload_and_server_switch() {
        let dir = temp_dir("store");
        let store = LocalStore::open_at(dir.clone(), true).unwrap();

        // d12fc2e7: maybe_advance_sync_seq_on_push only advances when new_seq == current + 1 (no skipping other devices)
        store.set_last_sync_seq(5).unwrap();
        store.maybe_advance_sync_seq_on_push(7).unwrap();
        assert_eq!(store.last_sync_seq().unwrap(), 5);
        store.maybe_advance_sync_seq_on_push(6).unwrap();
        assert_eq!(store.last_sync_seq().unwrap(), 6);

        // Tombstones persist across SQLite reload and populate `state.tombstoned`
        let keys = UnlockedKeys::from_parts([0x11u8; 32], [0x22u8; 32]);
        let item_id = "11111111-1111-4111-8111-111111111111".to_string();
        let tomb = keys.encrypt_tombstone(&item_id, 2, "2026-11-29T00:00:00Z").unwrap();
        store.upsert_encrypted_item(&tomb).unwrap();

        let state = store.load_decrypted_state(&keys).unwrap();
        assert!(state.tombstoned.contains(&item_id));
        assert!(state.items.is_empty());

        // Switching servers wipes cached encrypted items and resets sync_seq
        let meta = VaultMetadata {
            version: "vw-v1".into(),
            kdf: KdfParams::default_secure().unwrap(),
            wrapped_vault_key: WrappedVaultKey {
                version: "vw-v1".into(),
                nonce_b64: "AAAAAAAAAAAAAAAA".into(),
                ciphertext_b64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
            },
            latest_sync_seq: 6,
        };
        store.save_metadata("https://vault-a.example.com", &meta).unwrap();
        assert_eq!(store.load_encrypted_items().unwrap().len(), 1);
        store.save_metadata("https://vault-b.example.com", &meta).unwrap();
        assert!(store.load_encrypted_items().unwrap().is_empty());
        assert_eq!(store.last_sync_seq().unwrap(), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn regression_e0d5d8f8_native_host_rejects_invalid_chrome_extension_id() {
        let err = native_host::install_native_host_manifests(
            Some("not-valid-id; rm -rf /"),
            Some("flarepass@nickgraham.space"),
        );
        assert!(err.is_err());
    }

    #[test]
    fn redteam_native_host_framing_and_extension_id_validation() {
        // 1. Clean 0-byte EOF returns Ok(None)
        let mut empty = Cursor::new(Vec::<u8>::new());
        assert!(native_host::read_native_message(&mut empty).unwrap().is_none());

        // 2. Truncated 2-byte header returns Err(UnexpectedEof), never silently Ok(None)
        let mut trunc_hdr = Cursor::new(vec![0x05, 0x00]);
        assert!(native_host::read_native_message(&mut trunc_hdr).is_err());

        // 3. Zero-length frame rejected
        let mut zero_len = Cursor::new(0u32.to_le_bytes().to_vec());
        assert!(native_host::read_native_message(&mut zero_len).is_err());

        // 4. Oversized (> 1 MiB) frame rejected without allocating
        let mut huge = Cursor::new((2_000_000u32).to_le_bytes().to_vec());
        assert!(native_host::read_native_message(&mut huge).is_err());

        // 5. Truncated body rejected
        let mut trunc_body = Vec::new();
        trunc_body.extend_from_slice(&100u32.to_le_bytes());
        trunc_body.extend_from_slice(b"{\"action\":\"ping\"}");
        assert!(native_host::read_native_message(&mut Cursor::new(trunc_body)).is_err());

        // 6. Valid frame succeeds
        let payload = br#"{"action":"ping"}"#;
        let mut valid = Vec::new();
        valid.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        valid.extend_from_slice(payload);
        assert_eq!(
            native_host::read_native_message(&mut Cursor::new(valid)).unwrap().unwrap(),
            payload
        );

        // 7. Firefox extension ID validation blocks wildcards, traversal, control chars
        assert!(native_host::validate_firefox_extension_id("flarepass@local.dev").is_ok());
        assert!(
            native_host::validate_firefox_extension_id("{11111111-1111-4111-8111-111111111111}")
                .is_ok()
        );
        for bad in [
            "",
            "*",
            "*@*",
            "../evil@local.dev",
            "flarepass/evil@local.dev",
            "bad\nid@local.dev",
            "no-at-sign",
            "{not-a-uuid}",
        ] {
            assert!(
                native_host::validate_firefox_extension_id(bad).is_err(),
                "expected invalid Firefox ID rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn redteam_mcp_framing_policy_enforcement_oracle_and_sqlite_hygiene() {
        let dir = temp_store_dir("mcp");
        let store = LocalStore::open_at(dir.clone(), true).unwrap();
        let keys = UnlockedKeys::from_parts([0x11; 32], [0x22; 32]);
        store.save_session_secrets(&keys, "tok-secret").unwrap();

        let mut deny_item = VaultItem::new_login("SECRET_BANK_TITLE_99", "2026-11-29T00:00:00Z");
        deny_item.password = Some("CANARY_DENY_PW_111".into());
        deny_item.agent_policy = AgentPolicy::Deny;

        let mut prompt_item = VaultItem::new_login("Staging DB", "2026-11-29T00:00:00Z");
        prompt_item.password = Some("CANARY_PROMPT_PW_222".into());
        prompt_item.agent_policy = AgentPolicy::Prompt;

        let mut allow_item = VaultItem::new_login("Dev Token", "2026-11-29T00:00:00Z");
        allow_item.password = Some("CANARY_ALLOW_PW_333".into());
        allow_item.agent_policy = AgentPolicy::Allow;

        let mut trashed_item = VaultItem::new_login("Old Dev Token", "2026-11-29T00:00:00Z");
        trashed_item.password = Some("CANARY_TRASH_PW_444".into());
        trashed_item.agent_policy = AgentPolicy::Allow;
        trashed_item.trashed_at = Some("2026-11-28T00:00:00Z".into());

        for item in [&deny_item, &prompt_item, &allow_item, &trashed_item] {
            let enc = keys.encrypt_item(item, 1, "2026-11-29T00:00:00Z").unwrap();
            store.upsert_encrypted_item(&enc).unwrap();
        }

        // 1. Bounded line reader rejects > 1 MiB frames without OOM
        let huge_line = format!("{}\n", "a".repeat(mcp_server::MAX_MCP_LINE_BYTES + 10));
        let mut cursor = Cursor::new(huge_line.as_bytes());
        assert!(mcp_server::read_bounded_line(&mut cursor).is_err());

        // 2. Non-object / missing jsonrpc:"2.0" returns -32600 Invalid Request
        let bad_ver = mcp_server::process_jsonrpc_line_with_approver(
            &store,
            r#"{"id":1,"method":"ping"}"#,
            |_, _, _, _| false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(bad_ver["error"]["code"], -32600);

        // 3. vault_search hides Deny & trashed items AND returns 0 plaintext passwords
        let search_res = mcp_server::dispatch_tool_with_approver(
            &store,
            "vault_search",
            &json!({}),
            |_, _, _, _| false,
        )
        .unwrap();
        let search_str = search_res.to_string();
        assert!(!search_str.contains("SECRET_BANK_TITLE_99"));
        assert!(!search_str.contains("CANARY_"));
        assert!(!search_str.contains("Old Dev Token"));
        assert!(search_str.contains("Dev Token"));

        // 4. vault_get_secret on Deny item fails AND does NOT leak item title!
        let deny_err = mcp_server::dispatch_tool_with_approver(
            &store,
            "vault_get_secret",
            &json!({ "id": deny_item.id, "fields": ["password"], "reason": "audit test" }),
            |_, _, _, _| true, // even if approver were true, Deny must NEVER approve!
        )
        .unwrap_err()
        .to_string();
        assert!(!deny_err.contains("SECRET_BANK_TITLE_99"));
        assert!(!deny_err.contains("CANARY_DENY_PW_111"));

        // 5. vault_get_secret on Prompt item fails when approver denies
        let prompt_err = mcp_server::dispatch_tool_with_approver(
            &store,
            "vault_get_secret",
            &json!({ "id": prompt_item.id, "fields": ["password"], "reason": "need staging" }),
            |_, _, _, _| false,
        )
        .unwrap_err()
        .to_string();
        assert!(!prompt_err.contains("CANARY_PROMPT_PW_222"));

        // 6. vault_get_secret on trashed Allow item is rejected
        assert!(
            mcp_server::dispatch_tool_with_approver(
                &store,
                "vault_get_secret",
                &json!({ "id": trashed_item.id, "fields": ["password"], "reason": "read trashed" }),
                |_, _, _, _| true,
            )
            .is_err()
        );

        // 7. Malformed fields (non-string) or empty reason rejected
        assert!(
            mcp_server::dispatch_tool_with_approver(
                &store,
                "vault_get_secret",
                &json!({ "id": allow_item.id, "fields": ["password", 123], "reason": "test" }),
                |_, _, _, _| true,
            )
            .is_err()
        );
        assert!(
            mcp_server::dispatch_tool_with_approver(
                &store,
                "vault_get_secret",
                &json!({ "id": allow_item.id, "fields": ["password"], "reason": "   " }),
                |_, _, _, _| true,
            )
            .is_err()
        );

        // 8. Allow item succeeds and writes audit log
        let ok = mcp_server::dispatch_tool_with_approver(
            &store,
            "vault_get_secret",
            &json!({ "id": allow_item.id, "fields": ["password"], "reason": "deploy script" }),
            |_, _, _, _| false,
        )
        .unwrap();
        assert_eq!(ok["password"], "CANARY_ALLOW_PW_333");

        // 9. Raw SQLite cache.db contains ZERO plaintext passwords or titles
        let db_bytes = fs::read(dir.join("cache.db")).unwrap();
        let db_lossy = String::from_utf8_lossy(&db_bytes);
        for canary in [
            "CANARY_DENY_PW_111",
            "CANARY_PROMPT_PW_222",
            "CANARY_ALLOW_PW_333",
            "CANARY_TRASH_PW_444",
            "SECRET_BANK_TITLE_99",
        ] {
            assert!(!db_lossy.contains(canary), "SQLite cache.db leaked {canary}");
        }

        // 10. URL path traversal in WorkerClient::put_item rejected before HTTP
        let client = WorkerClient::new("https://vault.example.com", Some("tok".into()));
        let req = SyncEngine::prepare_put(&keys, &allow_item, 0, "2026-11-29T00:00:00Z").unwrap();
        assert!(client.put_item("../backup", &req).is_err());

        // 11. Symlinked audit log refused on Unix
        #[cfg(unix)]
        {
            let sym_dir = temp_store_dir("symlink");
            let target = sym_dir.join("victim.txt");
            fs::write(&target, "untouched").unwrap();
            std::os::unix::fs::symlink(&target, sym_dir.join("mcp-audit.jsonl")).unwrap();
            assert!(
                approval::log_audit(&sym_dir, "id", "title", &["password".into()], "r", "allowed")
                    .is_err()
            );
            assert_eq!(fs::read_to_string(&target).unwrap(), "untouched");
            let _ = fs::remove_dir_all(&sym_dir);
        }

        let _ = fs::remove_dir_all(&dir);
    }
}

const PW_HINT: &str = "--password or FLAREPASS_MASTER_PASSWORD";

/// Prompts on the terminal; without one (scripts, agents) says which flag or env var to use instead.
fn ask(prompt: &str, alternative: &str) -> Result<String> {
    rpassword::prompt_password(prompt)
        .map_err(|_| anyhow!("No terminal to ask for the {}. Pass {alternative} instead.", prompt.trim_end_matches(": ").to_lowercase()))
}
