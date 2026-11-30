//! `flarepass run`: inject vault secrets into one child process's environment,
//! so API keys (Cloudflare, OpenAI, ...) reach a tool without ever being printed
//! into an agent transcript or shell history.

use std::collections::BTreeMap;
use std::process::Command;

use anyhow::{Result, anyhow};
use chrono::Utc;
use flarepass_core::{VaultItem, totp::generate_totp_at};

use crate::approval::prompt_user_approval;
use crate::mcp_server::enforce_policy;
use crate::storage::LocalStore;

const FIELDS: &[&str] = &["username", "password", "notes", "totp"];

/// One `NAME=ITEM[#field]` mapping.
struct EnvSpec {
    var: String,
    item_ref: String,
    field: Option<String>,
}

fn parse_spec(raw: &str) -> Result<EnvSpec> {
    let (var, rhs) = raw
        .split_once('=')
        .ok_or_else(|| anyhow!("--env expects NAME=ITEM[#field], got `{raw}`"))?;
    let var = var.trim();
    if var.is_empty() || !var.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(anyhow!("Invalid environment variable name `{var}`"));
    }
    let (item_ref, field) = match rhs.rsplit_once('#') {
        Some((item, f)) if FIELDS.contains(&f) => (item, Some(f.to_string())),
        _ => (rhs, None),
    };
    let item_ref = item_ref.trim();
    if item_ref.is_empty() {
        return Err(anyhow!("Missing item for `{var}`"));
    }
    Ok(EnvSpec { var: var.to_string(), item_ref: item_ref.to_string(), field })
}

/// Resolves an item by exact ID, then by case-insensitive exact title.
fn resolve<'a>(items: &'a [VaultItem], item_ref: &str) -> Result<&'a VaultItem> {
    let live = || items.iter().filter(|i| !i.is_trashed());
    if let Some(item) = live().find(|i| i.id == item_ref) {
        return Ok(item);
    }
    let matches: Vec<&VaultItem> = live().filter(|i| i.title.eq_ignore_ascii_case(item_ref)).collect();
    match matches.as_slice() {
        [one] => Ok(one),
        [] => Err(anyhow!("No item titled `{item_ref}` (use `flarepass search` to find its ID)")),
        _ => Err(anyhow!("`{item_ref}` matches {} items; use the item ID instead", matches.len())),
    }
}

fn field_value(item: &VaultItem, field: Option<&str>) -> Result<String> {
    let field = field.unwrap_or(if item.password.is_some() { "password" } else { "notes" });
    let value = match field {
        "username" => item.username.clone(),
        "password" => item.password.clone(),
        "notes" => item.notes.clone(),
        "totp" => match &item.totp {
            Some(cfg) => Some(generate_totp_at(cfg, Utc::now().timestamp() as u64)?.code),
            None => None,
        },
        _ => None,
    };
    value
        .filter(|v| !v.is_empty())
        .ok_or_else(|| anyhow!("`{}` has no {field}", item.title))
}

pub fn run_with_secrets(store: &LocalStore, env: &[String], command: &[String]) -> Result<()> {
    let (program, args) = command
        .split_first()
        .ok_or_else(|| anyhow!("Missing command. Usage: flarepass run --env NAME=ITEM -- <command> [args...]"))?;
    if env.is_empty() {
        return Err(anyhow!("Pass at least one --env NAME=ITEM[#field]"));
    }
    let specs = env.iter().map(|s| parse_spec(s)).collect::<Result<Vec<_>>>()?;

    let (keys, token) = store.load_session_secrets()?;
    // Pull first so a policy tightened on another device applies immediately.
    let items: Vec<VaultItem> = match store.sync_pull_and_persist(&keys, &token) {
        Ok((state, _)) => state.items.into_values().collect(),
        Err(_) => store.all_items(&keys)?,
    };

    let mut shown = command.join(" ");
    if shown.chars().count() > 120 {
        shown = shown.chars().take(117).collect::<String>() + "...";
    }
    let reason = format!("Run: {shown}");

    // One approval per item, listing every field the command will receive from it.
    let mut by_item: BTreeMap<String, (&VaultItem, Vec<String>)> = BTreeMap::new();
    for spec in &specs {
        let item = resolve(&items, &spec.item_ref)?;
        let field = spec.field.clone().unwrap_or_else(|| {
            if item.password.is_some() { "password".into() } else { "notes".into() }
        });
        let entry = by_item.entry(item.id.clone()).or_insert((item, Vec::new()));
        if !entry.1.contains(&field) {
            entry.1.push(field);
        }
    }
    for (item, fields) in by_item.values() {
        enforce_policy(store, item, fields, &reason, &prompt_user_approval)?;
    }

    let mut cmd = Command::new(program);
    cmd.args(args);
    // Never forward Flarepass's own credentials to the child.
    cmd.env_remove("FLAREPASS_MASTER_PASSWORD").env_remove("FLAREPASS_SETUP_TOKEN");
    for spec in &specs {
        let item = resolve(&items, &spec.item_ref)?;
        cmd.env(&spec.var, field_value(item, spec.field.as_deref())?);
    }
    drop(items);

    let status = cmd
        .status()
        .map_err(|e| anyhow!("Failed to start `{program}`: {e}"))?;
    std::process::exit(status.code().unwrap_or(1));
}

#[cfg(test)]
mod tests {
    use super::parse_spec;

    #[test]
    fn parses_env_specs() {
        let s = parse_spec("CLOUDFLARE_API_TOKEN=Cloudflare API#password").unwrap();
        assert_eq!(s.var, "CLOUDFLARE_API_TOKEN");
        assert_eq!(s.item_ref, "Cloudflare API");
        assert_eq!(s.field.as_deref(), Some("password"));

        // A `#` that isn't a known field stays part of the title.
        let s = parse_spec("TOKEN=Team #3").unwrap();
        assert_eq!(s.item_ref, "Team #3");
        assert!(s.field.is_none());

        assert!(parse_spec("NOEQUALS").is_err());
        assert!(parse_spec("BAD-NAME=x").is_err());
        assert!(parse_spec("X=").is_err());
    }
}
