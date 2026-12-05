//! 1Password `.1pux` (`export.data` JSON) import.

use serde::Deserialize;

use crate::error::{Result, VaultError};
use crate::import_export::{ImportReport, js_trim};
use crate::model::{ItemType, VaultItem, domain::normalize_host};
use crate::totp::parse_otpauth_uri;

#[derive(Deserialize)]
struct Export {
    accounts: Option<Vec<Account>>,
}
#[derive(Deserialize, Default)]
struct Account {
    #[serde(default)]
    vaults: Vec<Vault>,
}
#[derive(Deserialize, Default)]
struct Vault {
    attrs: Option<VaultAttrs>,
    #[serde(default)]
    items: Vec<Item>,
}
#[derive(Deserialize, Default)]
struct VaultAttrs {
    name: Option<String>,
}
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct Item {
    fav_index: Option<f64>,
    category_uuid: Option<String>,
    #[serde(default)]
    overview: Overview,
    #[serde(default)]
    details: Details,
}
#[derive(Deserialize, Default)]
struct Overview {
    title: Option<String>,
    url: Option<String>,
    #[serde(default)]
    urls: Vec<Url>,
    #[serde(default)]
    tags: Vec<String>,
}
#[derive(Deserialize, Default)]
struct Url {
    url: Option<String>,
}
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct Details {
    notes_plain: Option<String>,
    #[serde(default)]
    login_fields: Vec<LoginField>,
    #[serde(default)]
    sections: Vec<Section>,
}
#[derive(Deserialize, Default)]
struct LoginField {
    designation: Option<String>,
    value: Option<String>,
}
#[derive(Deserialize, Default)]
struct Section {
    #[serde(default)]
    fields: Vec<Field>,
}
#[derive(Deserialize, Default)]
struct Field {
    value: Option<FieldValue>,
}
#[derive(Deserialize, Default)]
struct FieldValue {
    totp: Option<String>,
}

pub fn import_onepassword_json(json_str: &str, now_iso: &str) -> Result<ImportReport> {
    let data: Export = serde_json::from_str(json_str)?;
    let accounts = data
        .accounts
        .ok_or_else(|| VaultError::Import("Not a valid 1Password 1PUX export.data JSON file.".into()))?;
    let mut items = Vec::new();
    let mut warnings = Vec::new();
    for vault in accounts.into_iter().flat_map(|a| a.vaults) {
        let vault_tag = vault
            .attrs
            .and_then(|a| a.name)
            .map(|n| js_trim(&n).to_string())
            .filter(|n| !n.is_empty());
        for raw in vault.items {
            let ov = raw.overview;
            let mut domains: Vec<String> = Vec::new();
            for u in ov.url.iter().chain(ov.urls.iter().filter_map(|u| u.url.as_ref())) {
                if u.is_empty() {
                    continue;
                }
                if let Some(host) = normalize_host(u) {
                    if !domains.contains(&host) {
                        domains.push(host);
                    }
                }
            }
            let mut username = None;
            let mut password = None;
            for f in raw.details.login_fields {
                match (f.designation.as_deref(), f.value.filter(|v| !v.is_empty())) {
                    (Some("username"), Some(v)) => username = Some(v),
                    (Some("password"), Some(v)) => password = Some(v),
                    _ => {}
                }
            }
            let title_for_warning = ov.title.clone().unwrap_or_else(|| "undefined".into());
            let mut totp = None;
            for t in raw.details.sections.iter().flat_map(|s| &s.fields).filter_map(|f| f.value.as_ref()?.totp.as_ref()) {
                if t.is_empty() || totp.is_some() {
                    continue;
                }
                match parse_otpauth_uri(t) {
                    Ok(cfg) => totp = Some(cfg),
                    Err(e) => warnings.push(format!("'{title_for_warning}': skipped TOTP ({e})")),
                }
            }
            let mut tags: Vec<String> = Vec::new();
            for t in ov.tags.into_iter().chain(vault_tag.clone()) {
                if !t.is_empty() && !tags.contains(&t) {
                    tags.push(t);
                }
            }
            let title = ov.title.filter(|t| !t.is_empty()).or_else(|| domains.first().cloned()).unwrap_or_else(|| "Untitled".into());
            let mut item = VaultItem::new_login(title, now_iso);
            if raw.category_uuid.as_deref() == Some("003") {
                item.item_type = ItemType::Note;
            }
            item.domains = domains;
            item.username = username;
            item.password = password;
            item.totp = totp;
            item.notes = raw.details.notes_plain.filter(|n| !n.is_empty());
            item.favorite = raw.fav_index.is_some_and(|f| f > 0.0);
            item.tags = tags;
            items.push(item);
        }
    }
    Ok(ImportReport { items, warnings })
}
