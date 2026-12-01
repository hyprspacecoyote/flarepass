use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::Result;
use chrono::Utc;
use serde::Serialize;

#[derive(Serialize)]
struct AuditEntry<'a> {
    timestamp: String,
    item_id: &'a str,
    title: &'a str,
    fields: &'a [String],
    reason: &'a str,
    decision: &'a str,
}

fn open_private_append(path: &Path) -> std::io::Result<std::fs::File> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing to write audit log through a symlink",
            ));
        }
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "audit log target is not a regular file",
        ));
    }
    Ok(file)
}

pub fn log_audit(
    config_dir: &Path,
    item_id: &str,
    title: &str,
    fields: &[String],
    reason: &str,
    decision: &str,
) -> Result<()> {
    let path = config_dir.join("mcp-audit.jsonl");
    let mut file = open_private_append(&path)?;
    let entry = AuditEntry {
        timestamp: Utc::now().to_rfc3339(),
        item_id,
        title,
        fields,
        reason,
        decision,
    };
    writeln!(file, "{}", serde_json::to_string(&entry)?)?;
    Ok(())
}

fn is_unsafe_dialog_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{FEFF}'
                | '\u{FFF9}'..='\u{FFFB}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

pub(crate) fn sanitize_dialog_text(input: &str, max_chars: usize) -> String {
    input
        .chars()
        .map(|c| if is_unsafe_dialog_char(c) { ' ' } else { c })
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

static DIALOG_LOCK: Mutex<Option<Instant>> = Mutex::new(None);
const DENY_COOLDOWN: Duration = Duration::from_secs(2);

fn show_native_approval_dialog(dialog_title: &str, msg: &str) -> bool {
    // Serialize native dialogs so parallel requests (e.g. `git fetch`) cannot stack dialogs
    // or spam the user into accidental approval, and enforce a brief cooldown after a Deny.
    let mut last_deny = DIALOG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(ts) = *last_deny
        && ts.elapsed() < DENY_COOLDOWN
    {
        return false;
    }

    let approved = show_native_approval_dialog_inner(dialog_title, msg);
    if !approved {
        *last_deny = Some(Instant::now());
    }
    approved
}

fn show_native_approval_dialog_inner(dialog_title: &str, msg: &str) -> bool {
    #[cfg(target_os = "macos")]
    {
        // Pass title & message strictly via argv (never interpolated into AppleScript source).
        // `giving up after 60` prevents an unanswered dialog from pinning a client slot forever.
        let out = Command::new("osascript")
            .args([
                "-e",
                "on run argv",
                "-e",
                "display dialog (item 1 of argv) with title (item 2 of argv) buttons {\"Deny\", \"Allow\"} default button \"Deny\" giving up after 60",
                "-e",
                "end run",
                "--",
                msg,
                dialog_title,
            ])
            .output();
        if let Ok(out) = out {
            let stdout = String::from_utf8_lossy(&out.stdout);
            return out.status.success()
                && stdout.contains("button returned:Allow")
                && !stdout.contains("gave up:true");
        }
        false
    }

    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = Command::new("zenity")
            .args([
                "--question",
                "--no-markup",
                "--timeout=60",
                &format!("--title={dialog_title}"),
                &format!("--text={msg}"),
            ])
            .status()
        {
            return status.success();
        }
        if let Ok(status) = Command::new("kdialog")
            .args(["--title", dialog_title, "--yesno", msg])
            .status()
        {
            return status.success();
        }
        false
    }

    #[cfg(target_os = "windows")]
    {
        // Pass title & message strictly via environment variables (eliminates PowerShell quote/Unicode injection).
        let ps = "Add-Type -AssemblyName PresentationFramework; if ([System.Windows.MessageBox]::Show($env:VW_APPROVAL_MSG, $env:VW_APPROVAL_TITLE, 'YesNo', 'Warning') -eq 'Yes') { exit 0 } else { exit 1 }";
        if let Ok(status) = Command::new("powershell")
            .env("VW_APPROVAL_MSG", msg)
            .env("VW_APPROVAL_TITLE", dialog_title)
            .args(["-NoProfile", "-Command", ps])
            .status()
        {
            return status.success();
        }
        false
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (dialog_title, msg);
        false
    }
}

/// Prompts the local user with a native OS approval dialog before releasing a `prompt`-policy secret
/// or saving a new item. Never interpolates untrusted text into shell/script source code
/// (passes text strictly via argv or environment variables). Fails closed on headless systems.
pub fn prompt_user_approval(
    is_save: bool,
    title: &str,
    fields: &[String],
    reason: &str,
) -> bool {
    let safe_title = sanitize_dialog_text(title, 120);
    let safe_reason = sanitize_dialog_text(reason, 200);
    let safe_fields = sanitize_dialog_text(&fields.join(", "), 120);

    let msg = if is_save {
        format!(
            "An AI agent wants to SAVE a new item to Flarepass:\n\nTitle: {safe_title}\nReason: {safe_reason}\n\nAllow saving this item?"
        )
    } else if let Some(cmd) = safe_reason.strip_prefix("Run: ") {
        format!(
            "A command started with `flarepass run` wants a Flarepass secret:\n\nItem: {safe_title}\nFields: {safe_fields}\nCommand: {cmd}\n\nAllow this request?"
        )
    } else {
        format!(
            "An AI agent is requesting access to a Flarepass secret:\n\nItem: {safe_title}\nFields: {safe_fields}\nReason: {safe_reason}\n\nAllow this request?"
        )
    };

    show_native_approval_dialog("Flarepass Agent Request", &msg)
}

/// Prompts the local user before signing an SSH challenge with a `prompt`-policy SSH key.
pub fn prompt_ssh_approval(key_title: &str, fingerprint: &str, context: &str) -> bool {
    let safe_title = sanitize_dialog_text(key_title, 120);
    let safe_fp = sanitize_dialog_text(fingerprint, 120);
    let safe_ctx = sanitize_dialog_text(context, 200);
    let msg = format!(
        "An SSH client wants to sign using a Flarepass SSH key:\n\nKey: {safe_title}\nFingerprint: {safe_fp}\nRequest: {safe_ctx}\n\nAllow this SSH signature?"
    );
    show_native_approval_dialog("Flarepass SSH Agent", &msg)
}

#[cfg(test)]
mod tests {
    use super::sanitize_dialog_text;

    #[test]
    fn regression_d12fc2e7_c1_sanitize_dialog_text_strips_controls_and_truncates() {
        let evil = "GitHub\n\"\ndo shell script \"id\"\r\x00\x1b[31m";
        let safe = sanitize_dialog_text(evil, 40);
        assert!(!safe.chars().any(|c| c.is_control()));
        assert!(safe.chars().count() <= 40);
    }
}
