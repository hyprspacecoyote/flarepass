use std::io::{self, BufRead, Read, Write};

use anyhow::Result;
use chrono::Utc;
use serde_json::{Value, json};
use flarepass_core::{
    AgentPolicy, ItemType, VaultItem, VaultItemSummary,
    model::domain::normalize_host,
    search_items,
    sync::SyncEngine,
    totp::generate_totp_at,
};

use crate::approval::{log_audit, prompt_user_approval};
use crate::client::WorkerClient;
use crate::storage::LocalStore;

pub const MAX_MCP_LINE_BYTES: usize = 1_048_576;

/// Reads a single newline-delimited JSON-RPC frame bounded to `MAX_MCP_LINE_BYTES`
/// so a hostile peer cannot exhaust memory with an unbounded line.
pub(crate) fn read_bounded_line<R: BufRead>(reader: &mut R) -> io::Result<Option<String>> {
    let mut buf = Vec::new();
    let n = reader
        .take((MAX_MCP_LINE_BYTES + 1) as u64)
        .read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > MAX_MCP_LINE_BYTES {
        // Drain until newline or EOF so subsequent framing doesn't desync.
        let mut sink = Vec::new();
        while !buf.ends_with(b"\n") {
            sink.clear();
            let drained = reader.take(65_536).read_until(b'\n', &mut sink)?;
            if drained == 0 || sink.ends_with(b"\n") {
                break;
            }
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "JSON-RPC message exceeds 1 MiB limit",
        ));
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 JSON-RPC frame"))
}

/// Processes one JSON-RPC 2.0 request line using a pluggable approver (production uses OS dialog).
pub(crate) fn process_jsonrpc_line_with_approver<F>(
    store: &LocalStore,
    line: &str,
    approver: F,
) -> Result<Option<Value>>
where
    F: Fn(bool, &str, &[String], &str) -> bool,
{
    if line.trim().is_empty() {
        return Ok(None);
    }
    let req: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => {
            return Ok(Some(json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": format!("Parse error: {e}") }
            })));
        }
    };

    if !req.is_object() || req.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Ok(Some(json!({
            "jsonrpc": "2.0",
            "id": req.get("id").cloned().unwrap_or(Value::Null),
            "error": { "code": -32600, "message": "Invalid Request: expected JSON-RPC 2.0 object" }
        })));
    }

    let id = req.get("id").cloned();
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or(Value::Null);

    // Notifications have no `id` and expect no response.
    if id.is_none() {
        return Ok(None);
    }

    let response = match method {
        "initialize" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "flarepass-mcp", "version": env!("CARGO_PKG_VERSION") },
                "instructions": "Flarepass holds the user's logins, API keys and 2FA codes. To give an API key to a shell command, prefer running it through `flarepass run --env VAR=\"<item title or id>\" -- <command>` so the secret goes straight into the process environment and never appears in this conversation. Use vault_search to find item titles and IDs. Use vault_get_secret only when you truly need the value itself."
            }
        }),
        "ping" => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "tools": tool_definitions() }
        }),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            match dispatch_tool_with_approver(store, name, &args, approver) {
                Ok(content) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": serde_json::to_string_pretty(&content)? }]
                    }
                }),
                Err(e) => json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "isError": true,
                        "content": [{ "type": "text", "text": e.to_string() }]
                    }
                }),
            }
        }
        _ => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("Method not found: {method}") }
        }),
    };

    Ok(Some(response))
}

/// Runs a newline-delimited JSON-RPC 2.0 MCP server over stdin/stdout.
pub fn run_stdio_mcp(store: &LocalStore) -> Result<()> {
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut stdout = io::stdout().lock();

    loop {
        let line = match read_bounded_line(&mut reader) {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(e) => {
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32600, "message": format!("Invalid frame: {e}") }
                });
                writeln!(stdout, "{err}")?;
                stdout.flush()?;
                continue;
            }
        };

        if let Some(response) =
            process_jsonrpc_line_with_approver(store, &line, prompt_user_approval)?
        {
            writeln!(stdout, "{response}")?;
            stdout.flush()?;
        }
    }

    Ok(())
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "vault_search",
            "description": "Search Flarepass items and return secret-free metadata only (id, title, domains, username, tags, agent_policy, has_totp).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Optional search query (title, domain, username, tag)" },
                    "tag": { "type": "string", "description": "Optional exact tag filter" }
                }
            }
        },
        {
            "name": "vault_get_secret",
            "description": "Retrieve specific secret fields for an item by ID (API Key items keep the key in `password`). Enforces per-item agent_policy (deny/prompt/allow) and logs every access. To pass an API key to a command, prefer `flarepass run --env VAR=<item> -- <command>` so the key never enters the conversation.",
            "inputSchema": {
                "type": "object",
                "required": ["id", "fields", "reason"],
                "properties": {
                    "id": { "type": "string" },
                    "fields": {
                        "type": "array",
                        "items": { "type": "string", "enum": ["username", "password", "totp", "notes"] }
                    },
                    "reason": { "type": "string", "description": "Why the agent needs this credential (shown in approval prompt & audit log)" }
                }
            }
        },
        {
            "name": "vault_get_totp",
            "description": "Generate the current 6-digit TOTP code for an item by ID (enforces agent_policy & audit log).",
            "inputSchema": {
                "type": "object",
                "required": ["id", "reason"],
                "properties": {
                    "id": { "type": "string" },
                    "reason": { "type": "string" }
                }
            }
        },
        {
            "name": "vault_save_item",
            "description": "Save a new login or API key item into Flarepass (requires user confirmation) and sync it to the Worker.",
            "inputSchema": {
                "type": "object",
                "required": ["title", "reason"],
                "properties": {
                    "title": { "type": "string" },
                    "domains": { "type": "array", "items": { "type": "string" } },
                    "username": { "type": "string" },
                    "password": { "type": "string" },
                    "notes": { "type": "string" },
                    "tags": { "type": "array", "items": { "type": "string" } },
                    "reason": { "type": "string" }
                }
            }
        }
    ])
}

pub(crate) fn dispatch_tool_with_approver<F>(
    store: &LocalStore,
    name: &str,
    args: &Value,
    approver: F,
) -> Result<Value>
where
    F: Fn(bool, &str, &[String], &str) -> bool,
{
    let (keys, token) = store.load_session_secrets()?;
    // Best-effort live sync pull before secret/TOTP reads so remote policy tightenings apply immediately
    // without decrypting the local cache twice.
    let items: Vec<VaultItem> = if matches!(name, "vault_get_secret" | "vault_get_totp") {
        match store.sync_pull_and_persist(&keys, &token) {
            Ok((state, _)) => state.items.into_values().collect(),
            Err(_) => store.all_items(&keys)?,
        }
    } else {
        store.all_items(&keys)?
    };

    match name {
        "vault_search" => {
            let query = args.get("query").and_then(Value::as_str).unwrap_or("");
            let tag_filter = args.get("tag").and_then(Value::as_str);
            let mut matched: Vec<VaultItemSummary> = search_items(&items, query)
                .into_iter()
                // Never expose `agent_policy = deny` items (even metadata) to AI agents.
                .filter(|item| item.agent_policy != AgentPolicy::Deny)
                .filter(|item| {
                    tag_filter.is_none_or(|t| item.tags.iter().any(|it| it.eq_ignore_ascii_case(t)))
                })
                .map(VaultItemSummary::from)
                .collect();
            matched.truncate(50);
            Ok(json!({ "items": matched }))
        }

        "vault_get_secret" => {
            let id = args
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("Missing required `id`"))?;
            let reason = args
                .get("reason")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow::anyhow!("Missing required non-empty `reason`"))?;
            let raw_fields = args
                .get("fields")
                .and_then(Value::as_array)
                .ok_or_else(|| anyhow::anyhow!("fields must be a non-empty array of strings"))?;
            let mut fields = Vec::with_capacity(raw_fields.len());
            for elem in raw_fields {
                let s = elem
                    .as_str()
                    .ok_or_else(|| anyhow::anyhow!("fields elements must be strings"))?;
                fields.push(s.to_string());
            }

            const ALLOWED_FIELDS: &[&str] = &["username", "password", "totp", "notes"];
            if fields.is_empty() || !fields.iter().all(|f| ALLOWED_FIELDS.contains(&f.as_str())) {
                return Err(anyhow::anyhow!(
                    "fields must be a non-empty subset of [username, password, totp, notes]"
                ));
            }

            let item = items
                .iter()
                .find(|i| i.id == id && !i.is_trashed())
                .ok_or_else(|| anyhow::anyhow!("Item not found"))?;

            enforce_policy(store, item, &fields, reason, &approver)?;

            let mut out = serde_json::Map::new();
            out.insert("id".into(), json!(item.id));
            out.insert("title".into(), json!(item.title));
            for f in &fields {
                match f.as_str() {
                    "username" => {
                        out.insert("username".into(), json!(item.username));
                    }
                    "password" => {
                        out.insert("password".into(), json!(item.password));
                    }
                    "notes" => {
                        out.insert("notes".into(), json!(item.notes));
                    }
                    "totp" => {
                        if let Some(cfg) = &item.totp {
                            let now = Utc::now().timestamp() as u64;
                            let code = generate_totp_at(cfg, now)?;
                            out.insert(
                                "totp".into(),
                                json!({ "code": code.code, "remaining_seconds": code.remaining_seconds }),
                            );
                        }
                    }
                    _ => {}
                }
            }
            Ok(Value::Object(out))
        }

        "vault_get_totp" => {
            let id = args
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("Missing required `id`"))?;
            let reason = args
                .get("reason")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow::anyhow!("Missing required non-empty `reason`"))?;
            let item = items
                .iter()
                .find(|i| i.id == id && !i.is_trashed())
                .ok_or_else(|| anyhow::anyhow!("Item not found"))?;

            let fields = vec!["totp".to_string()];
            enforce_policy(store, item, &fields, reason, &approver)?;

            let cfg = item
                .totp
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("Item has no TOTP configured"))?;
            let now = Utc::now().timestamp() as u64;
            let code = generate_totp_at(cfg, now)?;
            Ok(json!({
                "id": item.id,
                "title": item.title,
                "code": code.code,
                "remaining_seconds": code.remaining_seconds,
                "period": code.period
            }))
        }

        "vault_save_item" => {
            let title = args
                .get("title")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow::anyhow!("Missing required non-empty `title`"))?;
            let reason = args
                .get("reason")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow::anyhow!("Missing required non-empty `reason`"))?;

            let domains: Vec<String> = args
                .get("domains")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .filter_map(normalize_host)
                        .collect()
                })
                .unwrap_or_default();
            let username = args.get("username").and_then(Value::as_str).map(String::from);

            let mut fields = vec!["save_item".to_string()];
            if !domains.is_empty() {
                fields.push(format!("domains={}", domains.join(",")));
            }
            if let Some(ref u) = username {
                if !u.is_empty() {
                    fields.push(format!("user={u}"));
                }
            }
            if !approver(true, title, &fields, reason) {
                let _ = log_audit(store.config_dir(), "new", title, &fields, reason, "denied_by_user");
                return Err(anyhow::anyhow!("User denied saving new item"));
            }

            let now_iso = Utc::now().to_rfc3339();
            let mut item = VaultItem::new_login(title, &now_iso);
            item.item_type = ItemType::Login;
            item.domains = domains;
            item.username = username;
            item.password = args.get("password").and_then(Value::as_str).map(String::from);
            item.notes = args.get("notes").and_then(Value::as_str).map(String::from);
            if let Some(tags) = args.get("tags").and_then(Value::as_array) {
                item.tags = tags
                    .iter()
                    .filter_map(Value::as_str)
                    .map(String::from)
                    .collect();
            }

            let put_req = SyncEngine::prepare_put(&keys, &item, 0, &now_iso)?;
            let enc = flarepass_core::EncryptedItem {
                id: item.id.clone(),
                revision: put_req.item_revision,
                version: put_req.version.clone(),
                nonce_b64: put_req.nonce_b64.clone(),
                ciphertext_b64: put_req.ciphertext_b64.clone(),
                deleted: put_req.deleted,
                updated_at: put_req.updated_at.clone(),
            };
            let server_url = store.server_url()?;
            let client = WorkerClient::new(server_url, Some(token));
            let res = client.put_item(&item.id, &put_req)?;
            store.upsert_encrypted_item(&enc)?;
            store.maybe_advance_sync_seq_on_push(res.sync_seq)?;
            log_audit(store.config_dir(), &item.id, &item.title, &fields, reason, "allowed")?;

            Ok(json!({ "id": item.id, "item_revision": res.item_revision, "sync_seq": res.sync_seq }))
        }

        other => Err(anyhow::anyhow!("Unknown MCP tool: {other}")),
    }
}

pub(crate) fn enforce_policy<F>(
    store: &LocalStore,
    item: &VaultItem,
    fields: &[String],
    reason: &str,
    approver: &F,
) -> Result<()>
where
    F: Fn(bool, &str, &[String], &str) -> bool,
{
    match item.agent_policy {
        AgentPolicy::Deny => {
            // Never log or leak the title or existence of `deny`-policy items.
            let _ = log_audit(store.config_dir(), &item.id, "[REDACTED]", fields, reason, "denied_policy");
            Err(anyhow::anyhow!("Access denied"))
        }
        AgentPolicy::Prompt => {
            if approver(false, &item.title, fields, reason) {
                log_audit(store.config_dir(), &item.id, &item.title, fields, reason, "allowed_prompt")?;
                Ok(())
            } else {
                let _ = log_audit(store.config_dir(), &item.id, &item.title, fields, reason, "denied_prompt");
                Err(anyhow::anyhow!("Access denied"))
            }
        }
        AgentPolicy::Allow => {
            log_audit(store.config_dir(), &item.id, &item.title, fields, reason, "allowed_policy")?;
            Ok(())
        }
    }
}
