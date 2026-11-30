use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

static CLIPBOARD_GEN: AtomicU64 = AtomicU64::new(0);

/// Copies `text` to the OS clipboard with optional concealed/transient flags and background auto-clear.
pub fn copy_secret(text: &str, concealed: bool, clear_seconds: u64) -> Result<(), String> {
    write_os_clipboard(text, concealed)?;
    let generation = CLIPBOARD_GEN.fetch_add(1, Ordering::SeqCst) + 1;
    if clear_seconds > 0 {
        thread::spawn(move || {
            thread::sleep(Duration::from_secs(clear_seconds));
            if CLIPBOARD_GEN.load(Ordering::SeqCst) == generation {
                let _ = write_os_clipboard("", false);
            }
        });
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn pipe_stdin(cmd: &str, args: &[&str], data: &str) -> Result<(), String> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let mut child = Command::new(cmd)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("failed to spawn {cmd}: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(data.as_bytes()).map_err(|e| format!("failed writing stdin to {cmd}: {e}"))?;
    }
    let status = child.wait().map_err(|e| e.to_string())?;
    status.success().then_some(()).ok_or_else(|| format!("{cmd} exited with status {status}"))
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn vw_macos_copy_clipboard(utf8: *const u8, len: usize, concealed: std::ffi::c_int) -> std::ffi::c_int;
}

fn write_os_clipboard(text: &str, concealed: bool) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let b = text.as_bytes();
        return if unsafe { vw_macos_copy_clipboard(b.as_ptr(), b.len(), i32::from(concealed)) } != 0 {
            Ok(())
        } else {
            Err("NSPasteboard write failed".into())
        };
    }
    #[cfg(target_os = "windows")]
    {
        let _ = concealed;
        return pipe_stdin("powershell", &["-NoProfile", "-Command", "$s = [Console]::In.ReadToEnd(); Set-Clipboard -Value $s"], text);
    }
    #[cfg(target_os = "linux")]
    {
        let _ = concealed;
        return pipe_stdin("wl-copy", &[], text).or_else(|_| pipe_stdin("xclip", &["-selection", "clipboard"], text));
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        let _ = (text, concealed);
        Err("clipboard not supported on this platform".into())
    }
}
