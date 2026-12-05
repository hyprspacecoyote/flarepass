//! Generic password CSV import (Chrome, 1Password, LastPass and Bitwarden CSV exports).

use crate::error::{Result, VaultError};
use crate::import_export::{ImportReport, js_trim, loose_totp};
use crate::model::{VaultItem, domain::normalize_host};

/// Parses RFC 4180 CSV: quoted fields, escaped quotes, embedded newlines, CRLF or LF rows.
/// Rows whose cells are all blank are dropped.
fn parse_rows(text: &str) -> Vec<Vec<String>> {
    let src = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut rows = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut chars = src.chars().peekable();
    let keep = |row: &Vec<String>| row.iter().any(|c| !js_trim(c).is_empty());
    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    field.push('"');
                    chars.next();
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(ch);
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch == ',' {
            row.push(std::mem::take(&mut field));
        } else if ch == '\r' || ch == '\n' {
            if ch == '\r' && chars.peek() == Some(&'\n') {
                chars.next();
            }
            row.push(std::mem::take(&mut field));
            if keep(&row) {
                rows.push(std::mem::take(&mut row));
            } else {
                row.clear();
            }
        } else {
            field.push(ch);
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        if keep(&row) {
            rows.push(row);
        }
    }
    rows
}

pub fn import_generic_csv(csv_text: &str, now_iso: &str) -> Result<ImportReport> {
    let rows = parse_rows(csv_text);
    if rows.len() < 2 {
        return Err(VaultError::Import("CSV must contain a header row and at least one entry.".into()));
    }
    let header: Vec<String> = rows[0]
        .iter()
        .map(|h| {
            js_trim(h)
                .to_lowercase()
                .chars()
                .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '_')
                .collect()
        })
        .collect();
    let col = |names: &[&str]| header.iter().position(|h| names.contains(&h.as_str()));
    let i_title = col(&["name", "title", "login_name"]);
    let i_url = col(&["url", "website", "login_uri", "origin", "hostname"]);
    let i_user = col(&["username", "login_username", "email", "user"]);
    let i_pass = col(&["password", "login_password", "pass"]);
    let i_notes = col(&["note", "notes", "extra", "comment"]);
    let i_totp = col(&["totp", "login_totp", "otp", "otpauth"]);
    let i_folder = col(&["grouping", "folder", "vault", "tags"]);

    let mut items = Vec::new();
    let mut warnings = Vec::new();
    for (r, cells) in rows.iter().enumerate().skip(1) {
        let get = |idx: Option<usize>| {
            idx.and_then(|i| cells.get(i)).map(|c| js_trim(c).to_string()).unwrap_or_default()
        };
        let non_empty = |s: String| (!s.is_empty()).then_some(s);
        let raw_url = get(i_url);
        let username = non_empty(get(i_user));
        let host = if raw_url.is_empty() { None } else { normalize_host(&raw_url) };
        let title = non_empty(get(i_title))
            .or_else(|| host.clone())
            .or_else(|| username.clone())
            .unwrap_or_else(|| format!("Imported Row {r}"));
        let mut item = VaultItem::new_login(title.clone(), now_iso);
        let raw_totp = get(i_totp);
        if !raw_totp.is_empty() {
            match loose_totp(&raw_totp) {
                Ok(cfg) => item.totp = Some(cfg),
                Err(e) => warnings.push(format!("Row {r} '{title}': skipped TOTP ({e})")),
            }
        }
        item.domains = host.into_iter().collect();
        item.username = username;
        item.password = non_empty(get(i_pass));
        item.notes = non_empty(get(i_notes));
        item.tags = non_empty(get(i_folder)).into_iter().collect();
        items.push(item);
    }
    Ok(ImportReport { items, warnings })
}
