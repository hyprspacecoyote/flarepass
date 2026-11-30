use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use serde::{Deserialize, Serialize};
use flarepass_core::UnlockedKeys;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const KEYRING_SERVICE: &str = "app.flarepass.desktop";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DesktopSettings {
    pub auto_lock_minutes: u64,
    pub biometric_unlock_enabled: bool,
    pub pin_unlock_enabled: bool,
    pub pin_require_master_on_restart: bool,
    pub lock_on_sleep: bool,
    pub lock_on_screen_lock: bool,
    pub clipboard_clear_seconds: u64,
    pub concealed_clipboard_enabled: bool,
    pub totp_rollover_seconds: u64,
    pub quick_access_enabled: bool,
    pub trash_retention_days: u64,
}

impl Default for DesktopSettings {
    fn default() -> Self {
        Self {
            auto_lock_minutes: 15,
            biometric_unlock_enabled: false,
            pin_unlock_enabled: false,
            pin_require_master_on_restart: true,
            lock_on_sleep: true,
            lock_on_screen_lock: true,
            clipboard_clear_seconds: 30,
            concealed_clipboard_enabled: true,
            totp_rollover_seconds: 5,
            quick_access_enabled: true,
            trash_retention_days: 30,
        }
    }
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn vw_macos_is_screen_locked() -> std::ffi::c_int;
    fn vw_macos_keychain_set_bio(
        service: *const std::ffi::c_char,
        account: *const std::ffi::c_char,
        data: *const u8,
        len: usize,
    ) -> std::ffi::c_int;
    fn vw_macos_keychain_get_bio(
        service: *const std::ffi::c_char,
        account: *const std::ffi::c_char,
        prompt: *const std::ffi::c_char,
        out_buf: *mut *mut u8,
        out_len: *mut usize,
    ) -> std::ffi::c_int;
    fn vw_macos_keychain_delete_bio(
        service: *const std::ffi::c_char,
        account: *const std::ffi::c_char,
    );
    fn vw_macos_free_secret(buf: *mut u8, len: usize);
}

pub fn decode_key32(b64: &str, label: &str) -> Result<[u8; 32], String> {
    Zeroizing::new(B64.decode(b64).map_err(|e| e.to_string())?)
        .as_slice()
        .try_into()
        .map_err(|_| format!("Invalid {label} length"))
}

fn keyring_entry(key: &str) -> Result<keyring::Entry, String> {
    keyring::Entry::new(KEYRING_SERVICE, key).map_err(|e| e.to_string())
}

#[cfg(target_os = "macos")]
const KEYRING_SERVICE_C: &std::ffi::CStr = c"app.flarepass.desktop";
#[cfg(target_os = "macos")]
const BIO_BUNDLE_ACCOUNT_C: &std::ffi::CStr = c"biometric_session_v2";
const PIN_PEPPER_ACCOUNT: &str = "pin_pepper_v1";
const PIN_ATTEMPTS_ACCOUNT: &str = "pin_attempts_v1";

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct BioSessionBlob {
    vault_key: String,
    auth_key: String,
    session_token: String,
    server_url: String,
}

pub fn save_biometric_keyring_session(keys: &UnlockedKeys, token: &str, server_url: &str) -> Result<(), String> {
    let blob = BioSessionBlob {
        vault_key: B64.encode(keys.vault_key_bytes()),
        auth_key: (*keys.auth_key_b64()).clone(),
        session_token: token.to_string(),
        server_url: server_url.to_string(),
    };
    let json = Zeroizing::new(serde_json::to_vec(&blob).map_err(|e| e.to_string())?);
    #[cfg(target_os = "macos")]
    {
        let st = unsafe {
            vw_macos_keychain_set_bio(KEYRING_SERVICE_C.as_ptr(), BIO_BUNDLE_ACCOUNT_C.as_ptr(), json.as_ptr(), json.len())
        };
        if st == 0 {
            return Ok(());
        }
        if st == -34018 {
            return Err("Touch ID Keychain requires a signed macOS app with Data Protection Keychain entitlement (OSStatus -34018 in unsigned dev builds)".into());
        }
        return Err(format!("Failed to store Touch ID-bound Keychain item (OSStatus {st})"));
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = json;
        Err("OS biometric unlock is not supported on this platform yet".into())
    }
}

pub fn load_biometric_keyring_session(reason: &str) -> Result<(UnlockedKeys, String, String), String> {
    #[cfg(target_os = "macos")]
    {
        let safe: String = reason.chars().map(|c| if c.is_control() || c == '\0' { ' ' } else { c }).take(160).collect();
        let prompt = std::ffi::CString::new(safe).unwrap_or_else(|_| std::ffi::CString::new("Unlock Flarepass").unwrap());
        let mut ptr: *mut u8 = std::ptr::null_mut();
        let mut len: usize = 0;
        let ok = unsafe {
            vw_macos_keychain_get_bio(KEYRING_SERVICE_C.as_ptr(), BIO_BUNDLE_ACCOUNT_C.as_ptr(), prompt.as_ptr(), &mut ptr, &mut len)
        };
        if ok == 0 || ptr.is_null() || len == 0 {
            return Err("Biometric unlock failed or no Touch ID session saved".into());
        }
        let raw = Zeroizing::new(unsafe { std::slice::from_raw_parts(ptr, len).to_vec() });
        unsafe { vw_macos_free_secret(ptr, len) };
        let blob: BioSessionBlob = serde_json::from_slice(&raw).map_err(|_| "Corrupt biometric session")?;
        let vk = decode_key32(&blob.vault_key, "vault key")?;
        let ak = decode_key32(&blob.auth_key, "auth key")?;
        let server_url = flarepass_core::normalize_server_origin(&blob.server_url).map_err(|e| e.to_string())?;
        Ok((UnlockedKeys::from_parts(ak, vk), blob.session_token.clone(), server_url))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = reason;
        Err("OS biometric unlock is not supported on this platform yet".into())
    }
}

pub fn clear_biometric_keyring_session() {
    #[cfg(target_os = "macos")]
    {
        unsafe { vw_macos_keychain_delete_bio(KEYRING_SERVICE_C.as_ptr(), BIO_BUNDLE_ACCOUNT_C.as_ptr()) };
    }
    for k in ["vault_key", "auth_key", "session_token"] {
        if let Ok(e) = keyring_entry(k) {
            let _ = e.delete_credential();
        }
    }
}

/// Generates & stores a full 256-bit OS-CSPRNG Keychain pepper mixed into persisted PIN derivation
/// so an offline copy of `desktop-cache.db` alone cannot brute-force a PIN.
pub fn create_and_save_pin_pepper() -> Result<Zeroizing<String>, String> {
    let bytes = Zeroizing::new(flarepass_core::crypto::aead::random_bytes::<32>().map_err(|e| e.to_string())?);
    let b64 = Zeroizing::new(B64.encode(&*bytes));
    keyring_entry(PIN_PEPPER_ACCOUNT)?.set_password(&b64).map_err(|e| e.to_string())?;
    set_pin_attempts(0)?;
    Ok(b64)
}

pub fn load_pin_pepper() -> Result<Zeroizing<String>, String> {
    keyring_entry(PIN_PEPPER_ACCOUNT)?
        .get_password()
        .map(Zeroizing::new)
        .map_err(|_| "PIN pepper missing from OS Keychain; unlock with master password".into())
}

pub fn get_pin_attempts() -> Result<u32, String> {
    let entry = keyring_entry(PIN_ATTEMPTS_ACCOUNT)?;
    match entry.get_password() {
        Ok(s) => s.parse::<u32>().map_err(|_| "Corrupt PIN attempt counter in OS Keychain".into()),
        Err(keyring::Error::NoEntry) => Ok(0),
        Err(e) => Err(format!("Failed to read PIN attempt counter from OS Keychain: {e}")),
    }
}

pub fn set_pin_attempts(count: u32) -> Result<(), String> {
    keyring_entry(PIN_ATTEMPTS_ACCOUNT)?
        .set_password(&count.to_string())
        .map_err(|e| e.to_string())
}

pub fn clear_pin_pepper() {
    for k in [PIN_PEPPER_ACCOUNT, PIN_ATTEMPTS_ACCOUNT] {
        if let Ok(e) = keyring_entry(k) {
            let _ = e.delete_credential();
        }
    }
}

pub fn is_screen_locked() -> bool {
    #[cfg(target_os = "macos")]
    { unsafe { vw_macos_is_screen_locked() != 0 } }
    #[cfg(not(target_os = "macos"))]
    { false }
}
