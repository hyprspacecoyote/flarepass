use std::collections::HashMap;
use serde::Deserialize;
use uuid::Uuid;

use crate::error::{Result, VaultError};
use crate::model::{
    AgentPolicy, CardDetails, CustomField, IdentityDetails, ItemType, PasskeyPrivateKey,
    PasskeyRecord, PasswordHistoryEntry, SshKeyDetails, TotpAlgorithm, TotpConfig, UriMatchMode,
    UriRule, VaultItem, domain::normalize_host,
};
use crate::totp::{normalize_base32_secret, parse_otpauth_uri};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitwardenImportReport {
    pub items: Vec<VaultItem>,
    pub warnings: Vec<String>,
}

fn untitled() -> String {
    "Untitled".to_string()
}

/// Bitwarden writes `"name": null` for some item types; treat it like a missing name.
fn null_as_untitled<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<String, D::Error> {
    Ok(Option::<String>::deserialize(d)?.unwrap_or_else(untitled))
}

#[derive(Debug, Deserialize)]
struct BwExport {
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    folders: Vec<BwFolder>,
    #[serde(default)]
    items: Vec<BwItem>,
}

#[derive(Debug, Deserialize)]
struct BwFolder {
    id: String,
    name: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BwItem {
    #[serde(default)]
    id: Option<String>,
    #[serde(rename = "type")]
    item_type: u8,
    #[serde(default = "untitled", deserialize_with = "null_as_untitled")]
    name: String,
    #[serde(default)]
    notes: Option<String>,
    #[serde(default)]
    favorite: bool,
    #[serde(default)]
    folder_id: Option<String>,
    #[serde(default)]
    login: Option<BwLogin>,
    #[serde(default)]
    card: Option<BwCard>,
    #[serde(default)]
    identity: Option<BwIdentity>,
    #[serde(default)]
    ssh_key: Option<BwSshKey>,
    #[serde(default)]
    password_history: Vec<BwPasswordHistory>,
    #[serde(default)]
    fields: Vec<BwField>,
    #[serde(default)]
    creation_date: Option<String>,
    #[serde(default)]
    revision_date: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BwIdentity {
    #[serde(default)]
    first_name: Option<String>,
    #[serde(default)]
    last_name: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    phone: Option<String>,
    #[serde(default)]
    company: Option<String>,
    #[serde(default)]
    address1: Option<String>,
    #[serde(default)]
    address2: Option<String>,
    #[serde(default)]
    city: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    postal_code: Option<String>,
    #[serde(default)]
    country: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BwSshKey {
    #[serde(default)]
    public_key: Option<String>,
    #[serde(default)]
    private_key: Option<String>,
    #[serde(default)]
    key_fingerprint: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BwPasswordHistory {
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    last_used_date: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BwCard {
    #[serde(default)]
    cardholder_name: Option<String>,
    #[serde(default)]
    number: Option<String>,
    #[serde(default)]
    brand: Option<String>,
    #[serde(default)]
    exp_month: Option<String>,
    #[serde(default)]
    exp_year: Option<String>,
    #[serde(default)]
    code: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BwLogin {
    #[serde(default)]
    uris: Vec<BwUri>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    totp: Option<String>,
    #[serde(default)]
    fido2_credentials: Vec<BwFido2>,
}

#[derive(Debug, Deserialize)]
struct BwUri {
    #[serde(default)]
    uri: Option<String>,
    #[serde(rename = "match", default)]
    match_type: Option<u8>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BwFido2 {
    credential_id: String,
    #[serde(default)]
    key_value: String,
    rp_id: String,
    #[serde(default)]
    rp_name: Option<String>,
    #[serde(default)]
    user_handle: String,
    #[serde(default)]
    user_name: String,
    #[serde(default)]
    user_display_name: Option<String>,
    #[serde(default)]
    counter: Option<String>,
    #[serde(default)]
    creation_date: Option<String>,
}

#[derive(Debug, Deserialize)]
struct BwField {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    value: Option<String>,
    #[serde(rename = "type", default)]
    field_type: u8,
}

/// Imports an unencrypted Bitwarden JSON export into `VaultItem`s.
/// Collects per-item warnings (e.g., unsupported TOTP format) instead of aborting the whole import.
pub fn import_bitwarden_json(json_str: &str, now_iso: &str) -> Result<BitwardenImportReport> {
    let export: BwExport = serde_json::from_str(json_str)?;
    if export.encrypted {
        return Err(VaultError::Import(
            "encrypted Bitwarden exports are not supported; export unencrypted JSON locally and delete after import".into(),
        ));
    }

    let folder_map: HashMap<String, String> = export
        .folders
        .into_iter()
        .map(|f| (f.id, f.name))
        .collect();

    let mut items = Vec::with_capacity(export.items.len());
    let mut warnings = Vec::new();

    for raw in export.items {
        let item_type = match raw.item_type {
            1 => ItemType::Login,
            2 => ItemType::Note,
            3 => ItemType::Card,
            4 => ItemType::Identity,
            5 => ItemType::SshKey,
            other => {
                warnings.push(format!("Item '{}': unknown Bitwarden type {other}, imported as note", raw.name));
                ItemType::Note
            }
        };

        let mut domains = Vec::new();
        let mut uris = Vec::new();
        let mut app_ids = Vec::new();
        let mut username = None;
        let mut password = None;
        let mut totp = None;
        let mut passkeys = Vec::new();

        if let Some(login) = raw.login {
            for u in login.uris {
                let Some(uri_str) = u.uri else { continue };
                let trimmed = uri_str.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if trimmed.starts_with("androidapp://") || trimmed.starts_with("iosapp://") {
                    if !app_ids.contains(&trimmed.to_string()) {
                        app_ids.push(trimmed.to_string());
                    }
                } else {
                    let match_mode = match u.match_type {
                        Some(1) => UriMatchMode::Host,
                        Some(2) => UriMatchMode::StartsWith,
                        Some(3) => UriMatchMode::Exact,
                        Some(4) => UriMatchMode::Regex,
                        Some(5) => UriMatchMode::Never,
                        _ => UriMatchMode::BaseDomain,
                    };
                    uris.push(UriRule {
                        uri: trimmed.to_string(),
                        match_mode,
                    });
                    if let Some(host) = normalize_host(trimmed) {
                        if !domains.contains(&host) {
                            domains.push(host);
                        }
                    }
                }
            }
            username = login.username.filter(|s| !s.is_empty());
            password = login.password.filter(|s| !s.is_empty());
            if let Some(raw_totp) = login.totp.filter(|s| !s.trim().is_empty()) {
                match parse_bitwarden_totp(&raw_totp) {
                    Ok(cfg) => totp = Some(cfg),
                    Err(e) => warnings.push(format!("Item '{}': skipped TOTP ({e})", raw.name)),
                }
            }
            for pk in login.fido2_credentials {
                let sign_count = pk
                    .counter
                    .as_deref()
                    .and_then(|c| c.parse::<u32>().ok())
                    .unwrap_or(0);
                passkeys.push(PasskeyRecord {
                    credential_id: normalize_bitwarden_credential_id(&pk.credential_id),
                    rp_id: pk.rp_id,
                    rp_name: pk.rp_name,
                    user_handle: pk.user_handle,
                    user_name: pk.user_name,
                    user_display_name: pk.user_display_name,
                    private_key: PasskeyPrivateKey::Pkcs8B64(pk.key_value),
                    sign_count,
                    created_at: pk.creation_date.unwrap_or_else(|| now_iso.to_string()),
                });
            }
        }

        let card = raw.card.map(|c| CardDetails {
            cardholder_name: c.cardholder_name.filter(|s| !s.is_empty()),
            number: c.number.filter(|s| !s.is_empty()),
            brand: c.brand.filter(|s| !s.is_empty()),
            exp_month: c.exp_month.filter(|s| !s.is_empty()),
            exp_year: c.exp_year.filter(|s| !s.is_empty()),
            code: c.code.filter(|s| !s.is_empty()),
        });

        let identity = raw.identity.map(|idn| {
            let full_name = match (
                idn.first_name.as_deref().map(str::trim).filter(|s| !s.is_empty()),
                idn.last_name.as_deref().map(str::trim).filter(|s| !s.is_empty()),
            ) {
                (Some(f), Some(l)) => Some(format!("{f} {l}")),
                (Some(f), None) => Some(f.to_string()),
                (None, Some(l)) => Some(l.to_string()),
                (None, None) => None,
            };
            IdentityDetails {
                full_name,
                email: idn.email.filter(|s| !s.is_empty()),
                phone: idn.phone.filter(|s| !s.is_empty()),
                company: idn.company.filter(|s| !s.is_empty()),
                address1: idn.address1.filter(|s| !s.is_empty()),
                address2: idn.address2.filter(|s| !s.is_empty()),
                city: idn.city.filter(|s| !s.is_empty()),
                state: idn.state.filter(|s| !s.is_empty()),
                postal_code: idn.postal_code.filter(|s| !s.is_empty()),
                country: idn.country.filter(|s| !s.is_empty()),
            }
        });

        let ssh_key = raw.ssh_key.map(|k| SshKeyDetails {
            public_key: k.public_key.filter(|s| !s.is_empty()),
            private_key: k.private_key.filter(|s| !s.is_empty()),
            fingerprint: k.key_fingerprint.filter(|s| !s.is_empty()),
        });

        let password_history = raw
            .password_history
            .into_iter()
            .filter_map(|h| {
                let pw = h.password.filter(|s| !s.is_empty())?;
                Some(PasswordHistoryEntry {
                    password: pw,
                    changed_at: h.last_used_date.unwrap_or_else(|| now_iso.to_string()),
                })
            })
            .collect();

        let mut tags = Vec::new();
        if let Some(fid) = raw.folder_id {
            if let Some(fname) = folder_map.get(&fid) {
                tags.push(fname.clone());
            }
        }

        let custom_fields = raw
            .fields
            .into_iter()
            .filter_map(|f| {
                let label = f.name?;
                let value = f.value.unwrap_or_default();
                Some(CustomField {
                    label,
                    value,
                    hidden: f.field_type == 1,
                })
            })
            .collect();

        // Ensure item ID is a valid UUID (generate fresh UUID if Bitwarden export lacks one or uses non-UUID).
        let id = raw
            .id
            .filter(|s| Uuid::parse_str(s).is_ok())
            .unwrap_or_else(|| Uuid::new_v4().to_string());

        items.push(VaultItem {
            id,
            item_type,
            title: raw.name,
            domains,
            uris,
            app_ids,
            username,
            password,
            password_history,
            totp,
            passkeys,
            card,
            identity,
            ssh_key,
            attachments: Vec::new(),
            favorite: raw.favorite,
            preferred_for_domain: false,
            tags,
            agent_policy: AgentPolicy::Prompt,
            notes: raw.notes.filter(|s| !s.is_empty()),
            custom_fields,
            icon: None,
            trashed_at: None,
            last_used_at: None,
            created_at: raw.creation_date.unwrap_or_else(|| now_iso.to_string()),
            updated_at: raw.revision_date.unwrap_or_else(|| now_iso.to_string()),
        });
    }

    Ok(BitwardenImportReport { items, warnings })
}

fn normalize_bitwarden_credential_id(raw: &str) -> String {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("b64.") {
        return rest.to_string();
    }
    if let Ok(uuid) = Uuid::parse_str(trimmed) {
        return URL_SAFE_NO_PAD.encode(uuid.as_bytes());
    }
    trimmed.to_string()
}

fn parse_bitwarden_totp(raw: &str) -> Result<TotpConfig> {
    let trimmed = raw.trim();
    if trimmed.starts_with("otpauth://") {
        parse_otpauth_uri(trimmed)
    } else {
        let secret = normalize_base32_secret(trimmed)?;
        Ok(TotpConfig {
            secret,
            issuer: None,
            account: None,
            digits: 6,
            period: 30,
            algorithm: TotpAlgorithm::Sha1,
        })
    }
}
