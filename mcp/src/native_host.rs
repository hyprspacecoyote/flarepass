use std::fs;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::Command;

use anyhow::{Result, anyhow};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::storage::LocalStore;

pub const NATIVE_HOST_NAME: &str = "com.flarepass.host";
const MAX_NATIVE_MSG_LEN: usize = 1_048_576;

#[derive(Debug, Deserialize)]
struct NativeRequest {
    action: String,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Serialize)]
struct NativeResponse {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<Value>,
}

pub(crate) fn read_native_message<R: Read>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    let mut read_so_far = 0usize;
    while read_so_far < 4 {
        match reader.read(&mut len_buf[read_so_far..])? {
            0 if read_so_far == 0 => return Ok(None),
            0 => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated native message length prefix",
                ));
            }
            n => read_so_far += n,
        }
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_NATIVE_MSG_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid native message length: {len}"),
        ));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    Ok(Some(buf))
}

fn write_native_message<W: Write>(writer: &mut W, resp: &NativeResponse) -> io::Result<()> {
    let bytes = Zeroizing::new(serde_json::to_vec(resp).map_err(io::Error::other)?);
    let len = (bytes.len() as u32).to_le_bytes();
    writer.write_all(&len)?;
    writer.write_all(&bytes)?;
    writer.flush()
}

pub(crate) fn validate_firefox_extension_id(id: &str) -> Result<()> {
    let trimmed = id.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(anyhow!("invalid Firefox extension ID length"));
    }
    if trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('*')
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(anyhow!("invalid characters in Firefox extension ID"));
    }
    // Valid Gecko add-on ID is either `{uuid}` or `local@domain`.
    if trimmed.starts_with('{') && trimmed.ends_with('}') {
        let inner = &trimmed[1..trimmed.len() - 1];
        flarepass_core::crypto::validate_uuid(inner)
            .map_err(|_| anyhow!("invalid Firefox UUID extension ID"))?;
        return Ok(());
    }
    let Some((local, domain)) = trimmed.split_once('@') else {
        return Err(anyhow!("Firefox extension ID must be {{uuid}} or local@domain"));
    };
    if local.is_empty()
        || domain.is_empty()
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || !local
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
        || !domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
    {
        return Err(anyhow!("invalid Firefox email-style extension ID"));
    }
    Ok(())
}

/// Prompts the user with OS biometric verification (Touch ID on macOS when available,
/// falling back to native OS approval dialog on Linux/Windows or headless).
pub fn verify_biometric_or_os_approval(reason: &str) -> bool {
    let safe_reason = crate::approval::sanitize_dialog_text(reason, 160);

    #[cfg(target_os = "macos")]
    {
        // Try LocalAuthentication (Touch ID / Apple Watch / device passcode) via swift one-liner
        // with reason passed strictly via environment variable (no code injection).
        let swift_code = r#"
import Foundation
import LocalAuthentication
let ctx = LAContext()
let reason = ProcessInfo.processInfo.environment["VW_BIO_REASON"] ?? "Unlock Flarepass"
var err: NSError?
let policy: LAPolicy = ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err)
    ? .deviceOwnerAuthenticationWithBiometrics
    : .deviceOwnerAuthentication
let sem = DispatchSemaphore(value: 0)
var ok = false
ctx.evaluatePolicy(policy, localizedReason: reason) { success, _ in
    ok = success
    sem.signal()
}
_ = sem.wait(timeout: .now() + 60)
exit(ok ? 0 : 1)
"#;
        if let Ok(status) = Command::new("/usr/bin/swift")
            .env("VW_BIO_REASON", &safe_reason)
            .args(["-e", swift_code])
            .status()
        {
            return status.success();
        }
        return crate::approval::prompt_user_approval(
            false,
            "Browser Extension Biometric Unlock",
            &["vault_key".into()],
            &safe_reason,
        );
    }

    #[cfg(not(target_os = "macos"))]
    {
        crate::approval::prompt_user_approval(
            false,
            "Browser Extension Unlock",
            &["vault_key".into()],
            &safe_reason,
        )
    }
}

/// Runs the Chrome/Firefox Native Messaging host loop on stdio.
pub fn run_native_host(store: &LocalStore) -> Result<()> {
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();

    while let Some(raw) = read_native_message(&mut stdin)? {
        let req: NativeRequest = match serde_json::from_slice(&raw) {
            Ok(r) => r,
            Err(e) => {
                write_native_message(
                    &mut stdout,
                    &NativeResponse {
                        ok: false,
                        error: Some(format!("invalid request JSON: {e}")),
                        data: None,
                    },
                )?;
                continue;
            }
        };

        let resp = match req.action.as_str() {
            "ping" => NativeResponse {
                ok: true,
                error: None,
                data: Some(json!({ "host": NATIVE_HOST_NAME, "version": env!("CARGO_PKG_VERSION") })),
            },
            "unlock_with_biometrics" => {
                let reason = req
                    .reason
                    .as_deref()
                    .unwrap_or("Unlock Flarepass browser extension");
                if !verify_biometric_or_os_approval(reason) {
                    NativeResponse {
                        ok: false,
                        error: Some("Biometric verification cancelled or failed".into()),
                        data: None,
                    }
                } else {
                    match (store.load_session_secrets(), store.server_url()) {
                        (Ok((keys, token)), Ok(server_url)) => NativeResponse {
                            ok: true,
                            error: None,
                            data: Some(json!({
                                "server_url": server_url,
                                "token": token,
                                "vault_key_b64": B64.encode(keys.vault_key_bytes()),
                            })),
                        },
                        (Err(e), _) | (_, Err(e)) => NativeResponse {
                            ok: false,
                            error: Some(format!("Local Flarepass is locked or unconfigured: {e}")),
                            data: None,
                        },
                    }
                }
            }
            other => NativeResponse {
                ok: false,
                error: Some(format!("unknown native host action: {other}")),
                data: None,
            },
        };

        write_native_message(&mut stdout, &resp)?;
    }

    Ok(())
}

/// A browser's native-messaging locations: macOS and Linux manifest folders (relative to home)
/// and the Windows registry key under HKCU.
struct BrowserHost {
    mac_dir: &'static str,
    linux_dir: &'static str,
    windows_key: &'static str,
}

const CHROMIUM_BROWSERS: &[BrowserHost] = &[
    BrowserHost { mac_dir: "Library/Application Support/Google/Chrome/NativeMessagingHosts", linux_dir: ".config/google-chrome/NativeMessagingHosts", windows_key: r"Software\Google\Chrome\NativeMessagingHosts" },
    BrowserHost { mac_dir: "Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts", linux_dir: ".config/BraveSoftware/Brave-Browser/NativeMessagingHosts", windows_key: r"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts" },
    BrowserHost { mac_dir: "Library/Application Support/Microsoft Edge/NativeMessagingHosts", linux_dir: ".config/microsoft-edge/NativeMessagingHosts", windows_key: r"Software\Microsoft\Edge\NativeMessagingHosts" },
    BrowserHost { mac_dir: "Library/Application Support/Arc/User Data/NativeMessagingHosts", linux_dir: "", windows_key: "" },
    BrowserHost { mac_dir: "Library/Application Support/Chromium/NativeMessagingHosts", linux_dir: ".config/chromium/NativeMessagingHosts", windows_key: r"Software\Chromium\NativeMessagingHosts" },
    BrowserHost { mac_dir: "Library/Application Support/Vivaldi/NativeMessagingHosts", linux_dir: ".config/vivaldi/NativeMessagingHosts", windows_key: r"Software\Vivaldi\NativeMessagingHosts" },
];

/// Firefox and Zen share Mozilla's locations; Zen also checks its own folder.
const GECKO_BROWSERS: &[BrowserHost] = &[
    BrowserHost { mac_dir: "Library/Application Support/Mozilla/NativeMessagingHosts", linux_dir: ".mozilla/native-messaging-hosts", windows_key: r"Software\Mozilla\NativeMessagingHosts" },
    BrowserHost { mac_dir: "Library/Application Support/zen/NativeMessagingHosts", linux_dir: ".zen/native-messaging-hosts", windows_key: "" },
];

/// Writes the manifest where each browser looks for it. On Windows browsers find it through a
/// registry value that points at one manifest file; elsewhere each browser has its own folder.
fn register_manifest(
    home: &std::path::Path,
    wrapper_dir: &std::path::Path,
    manifest: &serde_json::Value,
    browsers: &[BrowserHost],
    family: &str,
) -> Result<Vec<PathBuf>> {
    let body = serde_json::to_string_pretty(manifest)?;
    let mut written = Vec::new();
    if cfg!(windows) {
        let path = wrapper_dir.join(format!("{NATIVE_HOST_NAME}.{family}.json"));
        fs::write(&path, &body)?;
        for b in browsers.iter().filter(|b| !b.windows_key.is_empty()) {
            let key = format!(r"HKCU\{}\{NATIVE_HOST_NAME}", b.windows_key);
            let status = std::process::Command::new("reg")
                .args(["add", &key, "/ve", "/t", "REG_SZ", "/d"])
                .arg(&path)
                .arg("/f")
                .stdout(std::process::Stdio::null())
                .status()?;
            if !status.success() {
                return Err(anyhow!("Could not write registry key {key}"));
            }
        }
        written.push(path);
    } else {
        for b in browsers {
            let rel = if cfg!(target_os = "macos") { b.mac_dir } else { b.linux_dir };
            if rel.is_empty() {
                continue;
            }
            let dir = home.join(rel);
            // Only register with browsers that are installed (their profile folder's parent exists).
            if dir.parent().is_some_and(|p| !p.exists()) {
                continue;
            }
            fs::create_dir_all(&dir)?;
            let path = dir.join(format!("{NATIVE_HOST_NAME}.json"));
            fs::write(&path, &body)?;
            written.push(path);
        }
    }
    Ok(written)
}

/// Installs Chrome-family and/or Firefox-family Native Messaging manifests pointing to this executable.
pub fn install_native_host_manifests(
    chrome_extension_id: Option<&str>,
    firefox_extension_id: Option<&str>,
) -> Result<Vec<PathBuf>> {
    let cid = chrome_extension_id.map(str::trim).filter(|s| !s.is_empty());
    let ff_id = firefox_extension_id.map(str::trim).filter(|s| !s.is_empty());
    if cid.is_none() && ff_id.is_none() {
        return Err(anyhow!(
            "Specify at least one explicit --chrome-id or --firefox-id (no default extension ID is allowed)"
        ));
    }
    if let Some(id) = cid {
        if id.len() != 32 || !id.bytes().all(|b| (b'a'..=b'p').contains(&b)) {
            return Err(anyhow!("invalid Chrome extension ID (expected 32 chars in a-p)"));
        }
    }
    if let Some(id) = ff_id {
        validate_firefox_extension_id(id)?;
    }

    let exe = std::env::current_exe()?;
    let exe_str = exe
        .to_str()
        .ok_or_else(|| anyhow!("non-UTF-8 executable path"))?;

    // Write a tiny wrapper script because Chrome/Firefox Native Messaging manifests do not accept argv args.
    let home = dirs::home_dir().ok_or_else(|| anyhow!("cannot resolve home directory"))?;
    let wrapper_dir = dirs::config_dir()
        .unwrap_or_else(|| home.join(".config"))
        .join("flarepass");
    fs::create_dir_all(&wrapper_dir)?;

    #[cfg(windows)]
    let wrapper_path = {
        if exe_str.chars().any(|c| "\"%!&|<>\r\n".contains(c)) {
            return Err(anyhow!("executable path contains unsafe Windows shell characters"));
        }
        let p = wrapper_dir.join("flarepass-native-host.bat");
        fs::write(&p, format!("@echo off\r\n\"{exe_str}\" native-host\r\n"))?;
        p
    };
    #[cfg(not(windows))]
    let wrapper_path = {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&wrapper_dir, fs::Permissions::from_mode(0o700))?;
        let escaped = exe_str.replace('\'', "'\\''");
        let p = wrapper_dir.join("flarepass-native-host.sh");
        fs::write(&p, format!("#!/bin/sh\nexec '{escaped}' native-host\n"))?;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700))?;
        p
    };
    let wrapper_str = wrapper_path.to_string_lossy().to_string();

    let mut installed = Vec::new();

    if let Some(chrome_id) = chrome_extension_id.filter(|s| !s.trim().is_empty()) {
        let cid = chrome_id.trim();
        if cid.len() != 32 || !cid.bytes().all(|b| (b'a'..=b'p').contains(&b)) {
            return Err(anyhow!("invalid Chrome extension ID (expected 32 chars in a-p)"));
        }
        let manifest = json!({
            "name": NATIVE_HOST_NAME,
            "description": "Flarepass Native Biometric Unlock Bridge",
            "path": wrapper_str,
            "type": "stdio",
            "allowed_origins": [format!("chrome-extension://{cid}/")]
        });
        installed.extend(register_manifest(&home, &wrapper_dir, &manifest, CHROMIUM_BROWSERS, "chromium")?);
    }

    if let Some(ff_id) = firefox_extension_id.filter(|s| !s.trim().is_empty()) {
        let ff_id = ff_id.trim();
        validate_firefox_extension_id(ff_id)?;
        let ff_manifest = json!({
            "name": NATIVE_HOST_NAME,
            "description": "Flarepass Native Biometric Unlock Bridge",
            "path": wrapper_str,
            "type": "stdio",
            "allowed_extensions": [ff_id]
        });
        installed.extend(register_manifest(&home, &wrapper_dir, &ff_manifest, GECKO_BROWSERS, "gecko")?);
    }

    if installed.is_empty() {
        return Err(anyhow!(
            "Specify at least one explicit --chrome-id or --firefox-id (no default extension ID is allowed)"
        ));
    }

    Ok(installed)
}
