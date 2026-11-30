//! `flarepass mcp install`: register this binary as a stdio MCP server with the
//! coding agents installed on this machine.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, anyhow};
use serde_json::{Value, json};

pub const CLIENTS: &[&str] = &["claude-code", "codex", "cursor", "claude-desktop"];

fn exe_path() -> Result<String> {
    let exe = std::env::current_exe().context("Cannot locate the flarepass binary")?;
    let exe = exe.canonicalize().unwrap_or(exe);
    exe.to_str()
        .map(str::to_string)
        .ok_or_else(|| anyhow!("flarepass binary path is not valid UTF-8"))
}

pub fn config_snippet() -> Result<Value> {
    Ok(json!({ "mcpServers": { "flarepass": { "command": exe_path()?, "args": ["mcp"] } } }))
}

fn on_path(bin: &str) -> bool {
    Command::new(bin).arg("--version").output().map(|o| o.status.success()).unwrap_or(false)
}

/// Adds `mcpServers.flarepass` to a JSON config file, keeping everything else.
fn merge_json(path: &Path, exe: &str) -> Result<()> {
    let mut root: Value = match fs::read_to_string(path) {
        Ok(s) if !s.trim().is_empty() => serde_json::from_str(&s)
            .with_context(|| format!("{} is not valid JSON; not touching it", path.display()))?,
        _ => json!({}),
    };
    let obj = root
        .as_object_mut()
        .ok_or_else(|| anyhow!("{} is not a JSON object", path.display()))?;
    let servers = obj.entry("mcpServers").or_insert_with(|| json!({}));
    servers
        .as_object_mut()
        .ok_or_else(|| anyhow!("`mcpServers` in {} is not an object", path.display()))?
        .insert("flarepass".into(), json!({ "command": exe, "args": ["mcp"] }));
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    fs::write(path, serde_json::to_string_pretty(&root)? + "\n")?;
    Ok(())
}

fn toml_string(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

fn install_codex(home: &Path, exe: &str) -> Result<String> {
    let path = home.join(".codex").join("config.toml");
    let existing = fs::read_to_string(&path).unwrap_or_default();
    if existing.lines().any(|l| l.trim() == "[mcp_servers.flarepass]") {
        return Ok(format!("already registered in {}", path.display()));
    }
    let mut out = existing;
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&format!(
        "\n[mcp_servers.flarepass]\ncommand = {}\nargs = [\"mcp\"]\n",
        toml_string(exe)
    ));
    fs::create_dir_all(home.join(".codex"))?;
    fs::write(&path, out)?;
    Ok(format!("added to {}", path.display()))
}

fn install_one(client: &str, home: &Path, exe: &str) -> Result<String> {
    match client {
        "claude-code" => {
            if !on_path("claude") {
                return Err(anyhow!("`claude` CLI not found"));
            }
            // Replace any older registration so the binary path stays current.
            let _ = Command::new("claude")
                .args(["mcp", "remove", "--scope", "user", "flarepass"])
                .output();
            let out = Command::new("claude")
                .args(["mcp", "add", "--scope", "user", "flarepass", "--", exe, "mcp"])
                .output()?;
            if !out.status.success() {
                return Err(anyhow!(String::from_utf8_lossy(&out.stderr).trim().to_string()));
            }
            Ok("added with `claude mcp add --scope user`".into())
        }
        "codex" => install_codex(home, exe),
        "cursor" => {
            let path = home.join(".cursor").join("mcp.json");
            merge_json(&path, exe)?;
            Ok(format!("added to {}", path.display()))
        }
        "claude-desktop" => {
            let path = dirs::config_dir()
                .ok_or_else(|| anyhow!("no config directory"))?
                .join("Claude")
                .join("claude_desktop_config.json");
            merge_json(&path, exe)?;
            Ok(format!("added to {} (restart Claude Desktop)", path.display()))
        }
        other => Err(anyhow!("Unknown client `{other}` (choose from {})", CLIENTS.join(", "))),
    }
}

fn detected(client: &str, home: &Path) -> bool {
    match client {
        "claude-code" => on_path("claude"),
        "codex" => home.join(".codex").is_dir() || on_path("codex"),
        "cursor" => home.join(".cursor").is_dir(),
        "claude-desktop" => dirs::config_dir().is_some_and(|d| d.join("Claude").is_dir()),
        _ => false,
    }
}

/// Registers with the named clients, or with every detected client when none are named.
pub fn install(clients: &[String]) -> Result<()> {
    let exe = exe_path()?;
    let home: PathBuf = dirs::home_dir().ok_or_else(|| anyhow!("Cannot find home directory"))?;
    let targets: Vec<String> = if clients.is_empty() {
        CLIENTS.iter().filter(|c| detected(c, &home)).map(|c| c.to_string()).collect()
    } else {
        clients.to_vec()
    };

    if targets.is_empty() {
        println!("No supported agents found. Add this to your agent's MCP config:\n");
        println!("{}", serde_json::to_string_pretty(&config_snippet()?)?);
        return Ok(());
    }

    let mut failed = false;
    for client in &targets {
        match install_one(client, &home, &exe) {
            Ok(msg) => println!("✓ {client}: {msg}"),
            Err(e) => {
                failed = true;
                println!("✗ {client}: {e}");
            }
        }
    }
    if failed {
        println!("\nFor other agents, use:\n{}", serde_json::to_string_pretty(&config_snippet()?)?);
    }
    Ok(())
}
