use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PasswordStrength {
    /// zxcvbn score 0..=4 (0 = very weak, 4 = very strong).
    pub score: u8,
    pub crack_time_display: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

/// Evaluates password strength locally using `zxcvbn` (zero network).
#[cfg(not(target_arch = "wasm32"))]
pub fn evaluate_password_strength(password: &str, user_inputs: &[&str]) -> PasswordStrength {
    let est = zxcvbn::zxcvbn(password, user_inputs);
    let warning = est
        .feedback()
        .and_then(|f| f.warning())
        .map(|w| w.to_string());
    PasswordStrength {
        score: u8::from(est.score()),
        crack_time_display: est
            .crack_times()
            .offline_slow_hashing_1e4_per_second()
            .to_string(),
        warning,
    }
}

/// The browser build leaves zxcvbn out (its dictionaries are ~1 MB of WebAssembly), so it rates
/// every password 4 and vault health there flags weak passwords by length (< 12) alone, as the
/// extension always has.
#[cfg(target_arch = "wasm32")]
pub fn evaluate_password_strength(_password: &str, _user_inputs: &[&str]) -> PasswordStrength {
    PasswordStrength { score: 4, crack_time_display: String::new(), warning: None }
}

/// Computes the uppercase hex SHA-1 `(5-char prefix, 35-char suffix)` for HIBP k-anonymity.
/// Only the 5-character prefix is ever sent to `https://api.pwnedpasswords.com/range/{prefix}`.
pub fn hibp_sha1_prefix_and_suffix(password: &str) -> (String, String) {
    let mut hasher = Sha1::new();
    hasher.update(password.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(40);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02X}");
    }
    let (prefix, suffix) = hex.split_at(5);
    (prefix.to_string(), suffix.to_string())
}

/// Parses a `GET https://api.pwnedpasswords.com/range/{prefix}` response body (including
/// `Add-Padding: true` 0-count lines) and returns the breach count for `suffix` (0 if unbreached).
pub fn parse_hibp_range_response(body: &str, suffix: &str) -> u64 {
    let target = suffix.trim().to_ascii_uppercase();
    for line in body.lines() {
        let Some((cand, count_str)) = line.trim().split_once(':') else {
            continue;
        };
        if cand.trim().eq_ignore_ascii_case(&target) {
            return count_str.trim().parse::<u64>().unwrap_or(0);
        }
    }
    0
}
