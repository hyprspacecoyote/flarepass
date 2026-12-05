pub mod domain;
pub mod index;
pub mod organize;

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemType {
    Login,
    Note,
    Card,
    ApiKey,
    Identity,
    SshKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentPolicy {
    /// Require explicit OS biometric/approval prompt before releasing secrets to an agent.
    #[default]
    Prompt,
    /// Allow local agents to read secrets automatically while vault is unlocked.
    Allow,
    /// Never expose secrets to agents via MCP.
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum TotpAlgorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct TotpConfig {
    /// Base32-encoded shared secret (uppercase, unpadded).
    pub secret: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    #[zeroize(skip)]
    #[serde(default = "default_totp_digits")]
    pub digits: u32,
    #[zeroize(skip)]
    #[serde(default = "default_totp_period")]
    pub period: u64,
    #[zeroize(skip)]
    #[serde(default)]
    pub algorithm: TotpAlgorithm,
}

impl std::fmt::Debug for TotpConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TotpConfig")
            .field("secret", &"[REDACTED]")
            .field("issuer", &self.issuer)
            .field("account", &self.account)
            .field("digits", &self.digits)
            .field("period", &self.period)
            .field("algorithm", &self.algorithm)
            .finish()
    }
}

fn default_totp_digits() -> u32 {
    6
}

fn default_totp_period() -> u64 {
    30
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(tag = "format", content = "value", rename_all = "snake_case")]
pub enum PasskeyPrivateKey {
    Jwk(String),
    Pkcs8B64(String),
}

impl std::fmt::Debug for PasskeyPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Jwk(_) => write!(f, "PasskeyPrivateKey::Jwk([REDACTED])"),
            Self::Pkcs8B64(_) => write!(f, "PasskeyPrivateKey::Pkcs8B64([REDACTED])"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PasskeyRecord {
    /// Base64url-encoded credential ID.
    pub credential_id: String,
    pub rp_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rp_name: Option<String>,
    /// Base64url-encoded user handle.
    pub user_handle: String,
    pub user_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_display_name: Option<String>,
    pub private_key: PasskeyPrivateKey,
    #[zeroize(skip)]
    #[serde(default)]
    pub sign_count: u32,
    pub created_at: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CardDetails {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cardholder_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub number: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brand: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp_month: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp_year: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

impl std::fmt::Debug for CardDetails {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CardDetails")
            .field("cardholder_name", &self.cardholder_name)
            .field("number", &self.number.as_ref().map(|_| "[REDACTED]"))
            .field("brand", &self.brand)
            .field("exp_month", &self.exp_month)
            .field("exp_year", &self.exp_year)
            .field("code", &self.code.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UriMatchMode {
    #[default]
    BaseDomain,
    Host,
    StartsWith,
    Exact,
    Regex,
    Never,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct UriRule {
    pub uri: String,
    #[zeroize(skip)]
    #[serde(default)]
    pub match_mode: UriMatchMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct IdentityDetails {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub company: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address1: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address2: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub postal_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SshKeyDetails {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
}

impl std::fmt::Debug for SshKeyDetails {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshKeyDetails")
            .field("public_key", &self.public_key)
            .field("private_key", &self.private_key.as_ref().map(|_| "[REDACTED]"))
            .field("fingerprint", &self.fingerprint)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PasswordHistoryEntry {
    pub password: String,
    pub changed_at: String,
}

impl std::fmt::Debug for PasswordHistoryEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordHistoryEntry")
            .field("password", &"[REDACTED]")
            .field("changed_at", &self.changed_at)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct AttachmentMeta {
    pub id: String,
    pub filename: String,
    pub mime_type: String,
    #[zeroize(skip)]
    pub size_bytes: u64,
    pub created_at: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CustomField {
    pub label: String,
    pub value: String,
    #[zeroize(skip)]
    #[serde(default)]
    pub hidden: bool,
}

impl std::fmt::Debug for CustomField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CustomField")
            .field("label", &self.label)
            .field("value", if self.hidden { &"[REDACTED]" } else { &self.value })
            .field("hidden", &self.hidden)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultItem {
    pub id: String,
    #[zeroize(skip)]
    #[serde(rename = "type")]
    pub item_type: ItemType,
    pub title: String,
    /// Normalized web hostnames (`http`/`https` only; never mobile app IDs).
    #[serde(default)]
    pub domains: Vec<String>,
    /// Structured per-URI match rules (`host:port`, `starts_with`, `exact`, `regex`, `never`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uris: Vec<UriRule>,
    /// Native mobile app identifiers (e.g. `androidapp://...`, `iosapp://...`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub app_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub password_history: Vec<PasswordHistoryEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp: Option<TotpConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub passkeys: Vec<PasskeyRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card: Option<CardDetails>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<IdentityDetails>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_key: Option<SshKeyDetails>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<AttachmentMeta>,
    #[zeroize(skip)]
    #[serde(default)]
    pub favorite: bool,
    #[zeroize(skip)]
    #[serde(default)]
    pub preferred_for_domain: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[zeroize(skip)]
    #[serde(default)]
    pub agent_policy: AgentPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_fields: Vec<CustomField>,
    /// Row icon: absent = two-letter monogram, "site" = the site's favicon, otherwise a symbol name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trashed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

impl std::fmt::Debug for VaultItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultItem")
            .field("id", &self.id)
            .field("item_type", &self.item_type)
            .field("title", &self.title)
            .field("domains", &self.domains)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("password_history_len", &self.password_history.len())
            .field("totp", &self.totp)
            .field("passkey_count", &self.passkeys.len())
            .field("card", &self.card)
            .field("ssh_key", &self.ssh_key)
            .field("notes", &self.notes.as_ref().map(|_| "[REDACTED]"))
            .field("custom_fields", &self.custom_fields)
            .field("agent_policy", &self.agent_policy)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// Secret-free metadata projection safe for UI lists and MCP `vault_search` responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultItemSummary {
    pub id: String,
    #[serde(rename = "type")]
    pub item_type: ItemType,
    pub title: String,
    pub domains: Vec<String>,
    pub username: Option<String>,
    pub has_password: bool,
    pub has_totp: bool,
    pub passkey_count: usize,
    pub attachment_count: usize,
    pub has_card: bool,
    pub has_identity: bool,
    pub has_ssh_key: bool,
    pub favorite: bool,
    pub preferred_for_domain: bool,
    pub tags: Vec<String>,
    /// Site addresses (no secrets), for port detection and the site icon.
    pub uris: Vec<String>,
    pub icon: Option<String>,
    pub agent_policy: AgentPolicy,
    pub trashed_at: Option<String>,
    pub updated_at: String,
}

impl From<&VaultItem> for VaultItemSummary {
    fn from(item: &VaultItem) -> Self {
        Self {
            id: item.id.clone(),
            item_type: item.item_type,
            title: item.title.clone(),
            domains: item.domains.clone(),
            username: item.username.clone(),
            has_password: item.password.as_deref().is_some_and(|p| !p.is_empty()),
            has_totp: item.totp.is_some(),
            passkey_count: item.passkeys.len(),
            attachment_count: item.attachments.len(),
            has_card: item.card.is_some(),
            has_identity: item.identity.is_some(),
            has_ssh_key: item.ssh_key.is_some(),
            favorite: item.favorite,
            preferred_for_domain: item.preferred_for_domain,
            tags: item.tags.clone(),
            uris: item.uris.iter().map(|u| u.uri.clone()).collect(),
            icon: item.icon.clone(),
            agent_policy: item.agent_policy,
            trashed_at: item.trashed_at.clone(),
            updated_at: item.updated_at.clone(),
        }
    }
}

/// `String.prototype.trim` semantics (JS whitespace + line terminators, including U+FEFF),
/// so values imported here match what browsers and spreadsheets consider blank.
pub fn js_trim(s: &str) -> &str {
    s.trim_matches(|c: char| {
        matches!(
            c,
            '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}'
                | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}' | '\u{feff}'
        )
    })
}

/// The key titles sort by: lower case without accents, so "Écoute" sorts with the E's.
pub fn title_sort_key(title: &str) -> String {
    let lower = title.to_lowercase();
    if lower.is_ascii() {
        return lower;
    }
    icu_normalizer::DecomposingNormalizerBorrowed::new_nfd()
        .normalize(&lower)
        .chars()
        .filter(|c| !('\u{300}'..='\u{36f}').contains(c))
        .collect()
}

/// Fast in-memory search over non-trashed vault items by title, domain, URI, username, or tag.
pub fn search_items<'a>(items: &'a [VaultItem], query: &str) -> Vec<&'a VaultItem> {
    search_items_with_trashed(items, query, false)
}

/// [`search_items`], optionally including trashed items (the Trash view searches those).
pub fn search_items_with_trashed<'a>(
    items: impl IntoIterator<Item = &'a VaultItem>,
    query: &str,
    include_trashed: bool,
) -> Vec<&'a VaultItem> {
    search_items_ranked(items, query, include_trashed, |i| i.last_used_at.clone())
}

/// [`search_items_with_trashed`], ranking recent use by `last_used` (the session adds the uses
/// recorded on the device to the item's own `last_used_at`).
pub fn search_items_ranked<'a>(
    items: impl IntoIterator<Item = &'a VaultItem>,
    query: &str,
    include_trashed: bool,
    last_used: impl Fn(&VaultItem) -> Option<String>,
) -> Vec<&'a VaultItem> {
    let q = js_trim(query).to_lowercase();
    if q.is_empty() {
        let mut all: Vec<&'a VaultItem> = items.into_iter().filter(|i| include_trashed || !i.is_trashed()).collect();
        // Stable: equal keys keep the callers' (id) order.
        all.sort_by_cached_key(|i| (std::cmp::Reverse(i.favorite), std::cmp::Reverse(last_used(i)), title_sort_key(&i.title)));
        return all;
    }

    let mut scored: Vec<(u8, &'a VaultItem)> = items
        .into_iter()
        .filter(|i| include_trashed || !i.is_trashed())
        .filter_map(|item| {
            let title_lc = item.title.to_lowercase();
            let score = if title_lc == q {
                4
            } else if title_lc.starts_with(&q) {
                3
            } else if title_lc.contains(&q)
                || item.domains.iter().any(|d| d.to_lowercase().contains(&q))
                || item.uris.iter().any(|u| u.uri.to_lowercase().contains(&q))
            {
                2
            } else if item
                .username
                .as_deref()
                .is_some_and(|u| u.to_lowercase().contains(&q))
                || item.tags.iter().any(|t| t.to_lowercase().contains(&q))
            {
                1
            } else {
                0
            };
            (score > 0).then_some((score, item))
        })
        .collect();

    scored.sort_by_cached_key(|(score, i)| {
        (std::cmp::Reverse(*score), std::cmp::Reverse(i.preferred_for_domain), std::cmp::Reverse(i.favorite), title_sort_key(&i.title))
    });
    scored.into_iter().map(|(_, i)| i).collect()
}

impl VaultItem {
    pub fn is_trashed(&self) -> bool {
        self.trashed_at.is_some()
    }

    /// Updates `self.password` and automatically records the previous non-empty password
    /// in `self.password_history` (capped at 20 entries).
    pub fn set_password(&mut self, new_password: Option<String>, now_iso: &str) {
        let normalized = new_password.filter(|p| !p.is_empty());
        if self.password != normalized {
            if let Some(prev) = self.password.as_deref().filter(|p| !p.is_empty()) {
                let already_top = self
                    .password_history
                    .first()
                    .is_some_and(|e| e.password == prev);
                if !already_top {
                    self.password_history.insert(
                        0,
                        PasswordHistoryEntry {
                            password: prev.to_string(),
                            changed_at: now_iso.to_string(),
                        },
                    );
                    self.password_history.truncate(20);
                }
            }
            self.password = normalized;
        }
    }

    pub fn new_login(title: impl Into<String>, now_iso: impl Into<String>) -> Self {
        let now = now_iso.into();
        Self {
            id: Uuid::new_v4().to_string(),
            item_type: ItemType::Login,
            title: title.into(),
            domains: Vec::new(),
            uris: Vec::new(),
            app_ids: Vec::new(),
            username: None,
            password: None,
            password_history: Vec::new(),
            totp: None,
            passkeys: Vec::new(),
            card: None,
            identity: None,
            ssh_key: None,
            attachments: Vec::new(),
            favorite: false,
            preferred_for_domain: false,
            tags: Vec::new(),
            agent_policy: AgentPolicy::Prompt,
            notes: None,
            custom_fields: Vec::new(),
            icon: None,
            trashed_at: None,
            last_used_at: None,
            created_at: now.clone(),
            updated_at: now,
        }
    }
}
