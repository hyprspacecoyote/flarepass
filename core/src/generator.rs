use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{Result, VaultError};
use crate::generator_words::DICEWARE_WORDS;

const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const LOWER_UNAMBIGUOUS: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const UPPER_UNAMBIGUOUS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
const DIGITS_UNAMBIGUOUS: &[u8] = b"23456789";
const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{}|;:,.<>?";

/// zxcvbn score of a generated value. The browser build skips it: zxcvbn's dictionaries
/// would add ~3 MB to the extension, and the extension never shows a generator score.
#[cfg(not(target_arch = "wasm32"))]
fn strength_score(value: &str) -> u8 {
    u8::from(zxcvbn::zxcvbn(value, &[]).score())
}

#[cfg(target_arch = "wasm32")]
fn strength_score(_value: &str) -> u8 {
    0
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordGeneratorOptions {
    #[serde(default = "default_pw_length")]
    pub length: usize,
    #[serde(default = "default_true")]
    pub uppercase: bool,
    #[serde(default = "default_true")]
    pub lowercase: bool,
    #[serde(default = "default_true")]
    pub digits: bool,
    #[serde(default = "default_true")]
    pub symbols: bool,
    #[serde(default = "default_min_digits")]
    pub min_digits: usize,
    #[serde(default = "default_min_symbols")]
    pub min_symbols: usize,
    #[serde(default)]
    pub exclude_ambiguous: bool,
}

impl Default for PasswordGeneratorOptions {
    fn default() -> Self {
        Self {
            length: default_pw_length(),
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: true,
            min_digits: default_min_digits(),
            min_symbols: default_min_symbols(),
            exclude_ambiguous: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassphraseGeneratorOptions {
    #[serde(default = "default_word_count")]
    pub word_count: usize,
    #[serde(default = "default_separator")]
    pub separator: String,
    #[serde(default = "default_true")]
    pub capitalize: bool,
    #[serde(default = "default_true")]
    pub include_number: bool,
}

impl Default for PassphraseGeneratorOptions {
    fn default() -> Self {
        Self {
            word_count: default_word_count(),
            separator: default_separator(),
            capitalize: true,
            include_number: true,
        }
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct GeneratedSecret {
    pub value: String,
    #[zeroize(skip)]
    pub entropy_bits: f64,
    /// zxcvbn score 0..=4.
    #[zeroize(skip)]
    pub score: u8,
    pub mode: String,
}

impl std::fmt::Debug for GeneratedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeneratedSecret")
            .field("value", &"[REDACTED]")
            .field("entropy_bits", &self.entropy_bits)
            .field("score", &self.score)
            .field("mode", &self.mode)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct GeneratorHistoryEntry {
    pub value: String,
    pub mode: String,
    pub created_at: String,
}

impl std::fmt::Debug for GeneratorHistoryEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeneratorHistoryEntry")
            .field("value", &"[REDACTED]")
            .field("mode", &self.mode)
            .field("created_at", &self.created_at)
            .finish()
    }
}

fn default_pw_length() -> usize {
    20
}
fn default_min_digits() -> usize {
    2
}
fn default_min_symbols() -> usize {
    2
}
fn default_word_count() -> usize {
    5
}
fn default_separator() -> String {
    "-".to_string()
}
fn default_true() -> bool {
    true
}

/// Unbiased CSPRNG uniform integer in `0..bound` using rejection sampling.
fn random_index(bound: usize) -> Result<usize> {
    if bound == 0 {
        return Err(VaultError::Rng("zero bound".into()));
    }
    if bound == 1 {
        return Ok(0);
    }
    let bound_u64 = bound as u64;
    let limit = u64::MAX - (u64::MAX % bound_u64);
    let mut buf = [0u8; 8];
    loop {
        getrandom::getrandom(&mut buf).map_err(|e| VaultError::Rng(e.to_string()))?;
        let val = u64::from_le_bytes(buf);
        if val < limit {
            return Ok((val % bound_u64) as usize);
        }
    }
}

fn pick_char(charset: &[u8]) -> Result<char> {
    let idx = random_index(charset.len())?;
    Ok(charset[idx] as char)
}

fn shuffle_chars(chars: &mut [char]) -> Result<()> {
    for i in (1..chars.len()).rev() {
        let j = random_index(i + 1)?;
        chars.swap(i, j);
    }
    Ok(())
}

/// Generates a random password honoring charset flags, minimum digits/symbols, and ambiguity exclusion.
pub fn generate_password(opts: &PasswordGeneratorOptions) -> Result<GeneratedSecret> {
    let length = opts.length.clamp(6, 128);
    let lower = if opts.exclude_ambiguous {
        LOWER_UNAMBIGUOUS
    } else {
        LOWER
    };
    let upper = if opts.exclude_ambiguous {
        UPPER_UNAMBIGUOUS
    } else {
        UPPER
    };
    let digits = if opts.exclude_ambiguous {
        DIGITS_UNAMBIGUOUS
    } else {
        DIGITS
    };

    let mut pool: Vec<u8> = Vec::new();
    let mut required: Vec<char> = Vec::with_capacity(length);

    if opts.lowercase {
        pool.extend_from_slice(lower);
        required.push(pick_char(lower)?);
    }
    if opts.uppercase {
        pool.extend_from_slice(upper);
        required.push(pick_char(upper)?);
    }
    if opts.digits {
        pool.extend_from_slice(digits);
        let need = opts.min_digits.max(1).min(length);
        for _ in 0..need {
            required.push(pick_char(digits)?);
        }
    }
    if opts.symbols {
        pool.extend_from_slice(SYMBOLS);
        let need = opts.min_symbols.max(1).min(length);
        for _ in 0..need {
            required.push(pick_char(SYMBOLS)?);
        }
    }

    if pool.is_empty() {
        return Err(VaultError::Import(
            "at least one character class must be enabled".into(),
        ));
    }

    // If required counts exceed target length, trim back proportionally to fit `length`.
    required.truncate(length);
    while required.len() < length {
        required.push(pick_char(&pool)?);
    }
    shuffle_chars(&mut required)?;

    let value: String = required.into_iter().collect();
    let entropy_bits = (length as f64) * (pool.len() as f64).log2();
    let score = strength_score(&value);

    Ok(GeneratedSecret {
        value,
        entropy_bits: (entropy_bits * 10.0).round() / 10.0,
        score,
        mode: "password".into(),
    })
}

/// Generates an EFF-style Diceware passphrase using the embedded wordlist.
pub fn generate_passphrase(opts: &PassphraseGeneratorOptions) -> Result<GeneratedSecret> {
    let word_count = opts.word_count.clamp(3, 12);
    let mut words: Vec<String> = Vec::with_capacity(word_count);
    for _ in 0..word_count {
        let raw = DICEWARE_WORDS[random_index(DICEWARE_WORDS.len())?];
        let mut word = if opts.capitalize {
            let mut chars = raw.chars();
            match chars.next() {
                Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
                None => String::new(),
            }
        } else {
            raw.to_string()
        };
        words.push(std::mem::take(&mut word));
    }

    if opts.include_number {
        let target_idx = random_index(word_count)?;
        let digit = random_index(10)?;
        words[target_idx].push(char::from(b'0' + digit as u8));
    }

    let value = words.join(&opts.separator);
    let mut entropy_bits = (word_count as f64) * (DICEWARE_WORDS.len() as f64).log2();
    if opts.include_number {
        entropy_bits += (10.0 * word_count as f64).log2();
    }
    let score = strength_score(&value);

    Ok(GeneratedSecret {
        value,
        entropy_bits: (entropy_bits * 10.0).round() / 10.0,
        score,
        mode: "passphrase".into(),
    })
}
