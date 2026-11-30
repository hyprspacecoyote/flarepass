use crate::model::{TotpConfig, VaultItem, domain::site_group_key};
use crate::totp::parse_otpauth_uri;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnteMergeSummary {
    pub merged_into_existing: usize,
    pub created_new: usize,
    pub ambiguous_created_new: usize,
    pub skipped_lines: usize,
    pub warnings: Vec<String>,
}

/// Parses Ente Auth's plain-text export (one `otpauth://totp/...` URI per line).
/// Skips unsupported lines (e.g., `otpauth://hotp/...`, `steam://`) and records warnings
/// instead of aborting the entire import.
pub fn parse_ente_export(text: &str) -> (Vec<TotpConfig>, usize, Vec<String>) {
    let mut configs = Vec::new();
    let mut skipped = 0;
    let mut warnings = Vec::new();

    for (line_no, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !line.starts_with("otpauth://") {
            skipped += 1;
            continue;
        }
        match parse_otpauth_uri(line) {
            Ok(cfg) => configs.push(cfg),
            Err(e) => {
                skipped += 1;
                warnings.push(format!("Line {}: skipped ({e})", line_no + 1));
            }
        }
    }

    (configs, skipped, warnings)
}

/// Merges Ente Auth TOTP entries into existing `items` ONLY when there is a single,
/// unambiguous match (exact normalized title or exact domain eTLD+1 + matching account).
/// Ambiguous or unmatched entries are created as standalone items so 2FA is never attached
/// to the wrong login. Importing never invalidates Ente Auth.
pub fn merge_ente_export(
    items: &mut Vec<VaultItem>,
    ente_export_text: &str,
    now_iso: &str,
) -> EnteMergeSummary {
    let (configs, skipped_lines, mut warnings) = parse_ente_export(ente_export_text);
    let mut merged_into_existing = 0;
    let mut created_new = 0;
    let mut ambiguous_created_new = 0;

    for cfg in configs {
        let matches = find_matching_items(items, &cfg);
        if matches.len() == 1 {
            let idx = matches[0];
            items[idx].totp = Some(cfg);
            items[idx].updated_at = now_iso.to_string();
            merged_into_existing += 1;
        } else {
            let is_ambiguous = matches.len() > 1;
            let title = cfg
                .issuer
                .clone()
                .or_else(|| cfg.account.clone())
                .unwrap_or_else(|| "Imported 2FA".to_string());
            if is_ambiguous {
                warnings.push(format!(
                    "TOTP '{title}': matched {} logins ambiguously; created standalone item",
                    matches.len()
                ));
                ambiguous_created_new += 1;
            } else {
                created_new += 1;
            }
            let mut item = VaultItem::new_login(title, now_iso);
            item.username = cfg.account.clone();
            item.totp = Some(cfg);
            item.tags = vec!["ente-import".to_string()];
            items.push(item);
        }
    }

    EnteMergeSummary {
        merged_into_existing,
        created_new,
        ambiguous_created_new,
        skipped_lines,
        warnings,
    }
}

fn find_matching_items(items: &[VaultItem], cfg: &TotpConfig) -> Vec<usize> {
    let Some(issuer) = cfg.issuer.as_deref() else {
        return Vec::new();
    };
    let issuer_lc = issuer.trim().to_ascii_lowercase();
    if issuer_lc.is_empty() {
        return Vec::new();
    }
    let account_lc = cfg
        .account
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    items
        .iter()
        .enumerate()
        .filter_map(|(idx, item)| {
            if item.totp.is_some() {
                return None;
            }

            let title_lc = item.title.trim().to_ascii_lowercase();
            let exact_title = title_lc == issuer_lc;
            let domain_label_match = item.domains.iter().any(|d| {
                let Some(group) = site_group_key(d) else {
                    return false;
                };
                let label = group.split('.').next().unwrap_or("");
                group == issuer_lc || label == issuer_lc
            });

            if !exact_title && !domain_label_match {
                return None;
            }

            let account_match = match (&account_lc, &item.username) {
                (Some(acc), Some(user)) => user.trim().to_ascii_lowercase() == *acc,
                (None, None) => true,
                _ => false,
            };

            if account_match { Some(idx) } else { None }
        })
        .collect()
}
