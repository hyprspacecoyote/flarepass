use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use url::Url;

use crate::error::{Result, VaultError};
use crate::model::{TotpAlgorithm, TotpConfig};

const B32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub const DEFAULT_TOTP_ROLLOVER_THRESHOLD_SECS: u64 = 5;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TotpCode {
    pub code: String,
    /// Next time-step TOTP code (Ente Auth-style rollover preview & smart copy).
    pub next_code: String,
    pub remaining_seconds: u64,
    pub period: u64,
}

impl TotpCode {
    /// Returns `(code_to_use, rolled_over_to_next)`.
    /// When `rollover_threshold_secs > 0` and `remaining_seconds <= rollover_threshold_secs`,
    /// returns `next_code` so autofill/copy isn't caught off-guard by a TOTP step changeover.
    pub fn effective_code(&self, rollover_threshold_secs: u64) -> (&str, bool) {
        if rollover_threshold_secs > 0 && self.remaining_seconds <= rollover_threshold_secs {
            (&self.next_code, true)
        } else {
            (&self.code, false)
        }
    }
}

/// Lenient RFC 4648 base32 decoder (tolerates missing padding and nonzero trailing bits
/// issued by some real-world 2FA providers).
pub fn decode_base32_lenient(raw: &str) -> Result<Vec<u8>> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();

    if cleaned.is_empty() {
        return Err(VaultError::Totp("empty TOTP secret".into()));
    }

    let mut bits: u32 = 0;
    let mut value: u32 = 0;
    let mut out = Vec::with_capacity((cleaned.len() * 5) / 8);

    for b in cleaned.bytes() {
        let idx = B32_ALPHABET
            .iter()
            .position(|&c| c == b)
            .ok_or_else(|| VaultError::Totp(format!("invalid base32 character: {}", b as char)))?
            as u32;
        value = (value << 5) | idx;
        bits += 5;
        if bits >= 8 {
            out.push(((value >> (bits - 8)) & 0xff) as u8);
            bits -= 8;
        }
    }

    if out.is_empty() {
        return Err(VaultError::Totp("TOTP secret decoded to 0 bytes".into()));
    }
    Ok(out)
}

/// Normalizes a user-supplied base32 secret (strips whitespace, hyphens, padding, uppercases)
/// and validates it decodes to at least 1 byte.
pub fn normalize_base32_secret(raw: &str) -> Result<String> {
    let _ = decode_base32_lenient(raw)?;
    Ok(raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect())
}

fn compute_totp_for_counter(key: &[u8], config: &TotpConfig, counter: u64) -> Result<String> {
    let counter_bytes = counter.to_be_bytes();
    let hash: Vec<u8> = match config.algorithm {
        TotpAlgorithm::Sha1 => {
            let mut mac = <Hmac<Sha1>>::new_from_slice(key)
                .map_err(|e| VaultError::Totp(e.to_string()))?;
            mac.update(&counter_bytes);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha256 => {
            let mut mac = <Hmac<Sha256>>::new_from_slice(key)
                .map_err(|e| VaultError::Totp(e.to_string()))?;
            mac.update(&counter_bytes);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha512 => {
            let mut mac = <Hmac<Sha512>>::new_from_slice(key)
                .map_err(|e| VaultError::Totp(e.to_string()))?;
            mac.update(&counter_bytes);
            mac.finalize().into_bytes().to_vec()
        }
    };

    let offset = (hash[hash.len() - 1] & 0x0f) as usize;
    let binary = ((u32::from(hash[offset]) & 0x7f) << 24)
        | (u32::from(hash[offset + 1]) << 16)
        | (u32::from(hash[offset + 2]) << 8)
        | u32::from(hash[offset + 3]);

    let modulo = 10u32.pow(config.digits);
    let value = binary % modulo;
    Ok(format!("{:0width$}", value, width = config.digits as usize))
}

/// Generates an RFC 6238 TOTP code (and next-step code for Ente-style rollover) for `unix_seconds`.
pub fn generate_totp_at(config: &TotpConfig, unix_seconds: u64) -> Result<TotpCode> {
    if config.period == 0 {
        return Err(VaultError::Totp("period must be > 0".into()));
    }
    if !(6..=8).contains(&config.digits) {
        return Err(VaultError::Totp("digits must be between 6 and 8".into()));
    }

    let key = decode_base32_lenient(&config.secret)?;
    let counter = unix_seconds / config.period;
    let code = compute_totp_for_counter(&key, config, counter)?;
    let next_code = compute_totp_for_counter(&key, config, counter.saturating_add(1))?;
    let remaining_seconds = config.period - (unix_seconds % config.period);

    Ok(TotpCode {
        code,
        next_code,
        remaining_seconds,
        period: config.period,
    })
}

/// Parses an `otpauth://totp/...` URI into a `TotpConfig`.
pub fn parse_otpauth_uri(uri: &str) -> Result<TotpConfig> {
    let parsed = Url::parse(uri.trim())
        .map_err(|e| VaultError::Totp(format!("invalid otpauth URI: {e}")))?;
    if parsed.scheme() != "otpauth" {
        return Err(VaultError::Totp("URI scheme must be otpauth".into()));
    }
    if parsed.host_str() != Some("totp") {
        return Err(VaultError::Totp("only otpauth://totp is supported".into()));
    }

    let raw_label = parsed.path().trim_start_matches('/');
    let decoded_label = percent_decode(raw_label);
    let (label_issuer, label_account) = match decoded_label.split_once(':') {
        Some((iss, acc)) => (
            Some(iss.trim().to_string()).filter(|s| !s.is_empty()),
            Some(acc.trim().to_string()).filter(|s| !s.is_empty()),
        ),
        None => (
            None,
            Some(decoded_label.trim().to_string()).filter(|s| !s.is_empty()),
        ),
    };

    let mut secret: Option<String> = None;
    let mut query_issuer: Option<String> = None;
    let mut digits: u32 = 6;
    let mut period: u64 = 30;
    let mut algorithm = TotpAlgorithm::Sha1;

    for (k, v) in parsed.query_pairs() {
        match k.as_ref() {
            "secret" => secret = Some(normalize_base32_secret(&v)?),
            "issuer" if !v.trim().is_empty() => query_issuer = Some(v.trim().to_string()),
            "digits" => {
                digits = v
                    .parse::<u32>()
                    .map_err(|_| VaultError::Totp(format!("invalid digits: {v}")))?;
            }
            "period" => {
                period = v
                    .parse::<u64>()
                    .map_err(|_| VaultError::Totp(format!("invalid period: {v}")))?;
            }
            "algorithm" => {
                algorithm = match v.to_ascii_uppercase().replace('-', "").as_str() {
                    "SHA1" => TotpAlgorithm::Sha1,
                    "SHA256" => TotpAlgorithm::Sha256,
                    "SHA512" => TotpAlgorithm::Sha512,
                    other => return Err(VaultError::Totp(format!("unsupported algorithm: {other}"))),
                };
            }
            _ => {}
        }
    }

    let secret = secret.ok_or_else(|| VaultError::Totp("missing secret parameter".into()))?;
    if !(6..=8).contains(&digits) || period == 0 {
        return Err(VaultError::Totp("invalid digits or period".into()));
    }

    Ok(TotpConfig {
        secret,
        issuer: query_issuer.or(label_issuer),
        account: label_account,
        digits,
        period,
        algorithm,
    })
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}
