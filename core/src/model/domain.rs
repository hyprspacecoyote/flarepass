use std::collections::BTreeMap;
use regex::RegexBuilder;
use url::Url;

use crate::error::{Result, VaultError};
use crate::model::{UriMatchMode, UriRule, VaultItem, title_sort_key};

const MAX_REGEX_LEN: usize = 160;
const MAX_REGEX_TARGET_CHARS: usize = 512;

/// Validates and normalizes a Flarepass server URL to its canonical origin (`https://...`,
/// or `http://localhost` / `http://127.0.0.1` for local dev). Rejects plaintext HTTP to remote hosts.
pub fn normalize_server_origin(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(VaultError::Input("Enter your Flarepass server address".into()));
    }
    // Accept a bare host ("flarepass.you.workers.dev") as well as a full URL with any path.
    // A bare localhost address means a local dev server, which only speaks plain http.
    let bare_host = trimmed.split(['/', ':']).next().unwrap_or("").to_ascii_lowercase();
    let default_scheme = if bare_host == "localhost" || bare_host == "127.0.0.1" { "http" } else { "https" };
    let with_scheme = if trimmed.contains("://") { trimmed.to_string() } else { format!("{default_scheme}://{trimmed}") };
    let parsed = Url::parse(&with_scheme)
        .map_err(|_| VaultError::Input(format!("\"{trimmed}\" is not a server address")))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| VaultError::Input(format!("\"{trimmed}\" is not a server address")))?;
    let is_local = host == "localhost" || host == "127.0.0.1";
    if parsed.scheme() != "https" && !(is_local && parsed.scheme() == "http") {
        return Err(VaultError::Input(
            "Server URL must use HTTPS (or http://localhost for local development)".into(),
        ));
    }
    Ok(parsed.origin().ascii_serialization())
}

fn parse_web_url(input: &str) -> Option<Url> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Some((scheme, _)) = trimmed.split_once("://") {
        let scheme_lc = scheme.to_ascii_lowercase();
        if scheme_lc != "http" && scheme_lc != "https" {
            return None;
        }
        Url::parse(trimmed).ok()
    } else if trimmed.contains('@') {
        // Reject bare email addresses like `user@example.com`.
        None
    } else if trimmed.contains(':') && !trimmed.starts_with('[') {
        // Bare host:port is allowed only if the part after `:` is strictly ASCII digits (valid u16 port).
        let (_, after) = trimmed.split_once(':')?;
        let port_part = after.split('/').next().unwrap_or("");
        if port_part.is_empty()
            || !port_part.bytes().all(|b| b.is_ascii_digit())
            || port_part.parse::<u16>().is_err()
        {
            return None;
        }
        Url::parse(&format!("https://{trimmed}")).ok()
    } else {
        Url::parse(&format!("https://{trimmed}")).ok()
    }
}

/// Strips one leading `www.` when it is just a label inside a site: the host's registrable
/// domain (by the Public Suffix List) must be shorter than the host. So `www.github.com` ->
/// `github.com`, but `www.github.io`, `www.co.uk`, `www.com` and `www.localhost` stay as they
/// are: there `www` is itself the registrable label, owned by someone other than the suffix.
fn strip_leading_www(host: &str) -> &str {
    match host.strip_prefix("www.") {
        Some(rest) if psl::domain_str(host).is_some_and(|site| site.len() < host.len()) => rest,
        _ => host,
    }
}

/// eTLD+1 of an already-normalized host; the host itself for IPs, `localhost` and bare suffixes.
fn group_of_host(host: &str) -> String {
    let unbracketed = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(host);
    if host == "localhost" || unbracketed.parse::<std::net::IpAddr>().is_ok() {
        return host.to_string();
    }
    psl::domain_str(host).unwrap_or(host).to_string()
}

fn has_explicit_port(normalized_host_with_port: &str) -> bool {
    if normalized_host_with_port.starts_with('[') {
        normalized_host_with_port.contains("]:")
    } else {
        normalized_host_with_port.contains(':')
    }
}

fn is_safe_regex_pattern(raw: &str) -> bool {
    if raw.chars().count() > MAX_REGEX_LEN {
        return false;
    }
    let bytes = raw.as_bytes();
    for i in 0..bytes.len().saturating_sub(1) {
        if bytes[i] == b'\\' && (b'1'..=b'9').contains(&bytes[i + 1]) {
            return false;
        }
    }
    // Reject nested quantifiers matching `/\([^)]*[+*][^)]*\)[+*?{]/` for parity with JS/Swift engines.
    if let Ok(nested) = RegexBuilder::new(r"\([^)]*[+*][^)]*\)[+*?{]").build() {
        if nested.is_match(raw) {
            return false;
        }
    }
    true
}

/// Normalizes an `http://`, `https://`, or bare web hostname into a lowercase host
/// (stripping scheme, port, path, trailing dots, and leading `www.` when safe).
/// Rejects non-web schemes such as `androidapp://`, `iosapp://`, `chrome-extension://`, etc.
pub fn normalize_host(input: &str) -> Option<String> {
    let parsed = parse_web_url(input)?;
    let host = parsed.host_str()?.to_ascii_lowercase();
    let host = host.trim_end_matches('.');
    if host.is_empty() {
        return None;
    }
    Some(strip_leading_www(host).to_string())
}

/// Computes the grouping key (eTLD+1) for a URL or hostname using the Public Suffix List.
/// Falls back to the normalized host for IPs, `localhost`, or private/bare suffixes.
pub fn site_group_key(input: &str) -> Option<String> {
    normalize_host(input).map(|host| group_of_host(&host))
}

/// WebAuthn §5.1.3 relying-party check: `rp_id` must be a registrable domain (not a bare
/// public suffix such as `co.uk` or `github.io`) equal to, or a parent of, `origin_host`.
/// `localhost` and IP origins only accept an exactly equal `rp_id`.
pub fn is_valid_rp_id_for_origin(rp_id: &str, origin_host: &str) -> bool {
    if rp_id.is_empty() || origin_host.is_empty() {
        return false;
    }
    if rp_id.chars().any(|c| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '@' | '\\' | ':' | '\0'..='\u{1f}'))
        || rp_id.starts_with('.')
        || rp_id.ends_with("..")
    {
        return false;
    }
    let canon = |raw: &str| -> Option<String> {
        let url = Url::parse(&format!("https://{raw}")).ok()?;
        Some(url.host_str()?.to_ascii_lowercase().trim_end_matches('.').to_string())
    };
    let (Some(rp), Some(host)) = (canon(rp_id), canon(origin_host)) else {
        return false;
    };
    if rp.is_empty() || host.is_empty() || rp.starts_with('.') || host.starts_with('.') {
        return false;
    }
    let unbracketed = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(&host);
    if host == "localhost" || unbracketed.parse::<std::net::IpAddr>().is_ok() {
        return rp == host;
    }
    if psl::domain_str(&rp).is_none() {
        return false;
    }
    rp == host || host.ends_with(&format!(".{rp}"))
}

/// Normalizes a URL or host:port while preserving explicit non-default ports
/// (e.g. `http://192.168.1.50:8096/web` -> `192.168.1.50:8096`, `https://github.com:443/` -> `github.com`).
pub fn normalize_host_with_port(input: &str) -> Option<String> {
    let parsed = parse_web_url(input)?;
    let host = parsed.host_str()?.to_ascii_lowercase();
    let host = host.trim_end_matches('.');
    if host.is_empty() {
        return None;
    }
    let host = strip_leading_www(host);
    match parsed.port() {
        Some(port) => Some(format!("{host}:{port}")),
        None => Some(host.to_string()),
    }
}

fn starts_with_http_scheme(s: &str) -> bool {
    s.trim().as_bytes().get(..7).is_some_and(|p| p.eq_ignore_ascii_case(b"http://"))
}

fn is_local_or_lan_host(host: &str) -> bool {
    if matches!(host, "localhost" | "127.0.0.1" | "[::1]")
        || host.ends_with(".local")
        || host.ends_with(".lan")
        || host.ends_with(".home.arpa")
    {
        return true;
    }
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        let [a, b, _, _] = ip.octets();
        return a == 10
            || a == 127
            || (a == 192 && b == 168)
            || (a == 172 && (16..=31).contains(&b))
            || (a == 100 && (64..=127).contains(&b));
    }
    false
}

/// Refuses matching an `http://` target against an `https://` or schemeless rule/domain
/// (prevents sslstrip/plain-HTTP credential downgrade), except for loopback & private LAN/Tailscale hosts.
fn is_scheme_compatible(stored_raw: &str, target_raw: &str, target_host: &str) -> bool {
    if starts_with_http_scheme(target_raw) {
        starts_with_http_scheme(stored_raw) || is_local_or_lan_host(target_host)
    } else {
        true
    }
}

/// Evaluates a single `UriRule` against `target_url`.
/// Returns `Some(tier)` (higher is more specific: Exact=5, StartsWith/Regex=4, Host=3, ExactHostBaseDomain=2, eTLD+1=1)
/// or `None` if it does not match (or is `Never`).
pub fn match_uri_rule(rule: &UriRule, target_url: &str) -> Option<u8> {
    let raw = rule.uri.trim();
    if raw.is_empty() {
        return None;
    }
    // Every mode: only web pages, and no plain-http page unless the rule itself says http://
    // (or the page is on loopback / a private LAN). Regex and exact rules included.
    let target_host = normalize_host(target_url)?;
    if !is_scheme_compatible(raw, target_url, &target_host) {
        return None;
    }
    match rule.match_mode {
        UriMatchMode::Never => None,
        UriMatchMode::Exact => {
            if target_url.trim().trim_end_matches('/') == raw.trim_end_matches('/') {
                Some(5)
            } else {
                None
            }
        }
        UriMatchMode::StartsWith => {
            let rule_url = Url::parse(raw).ok()?;
            if rule_url.scheme() != "http" && rule_url.scheme() != "https" {
                return None;
            }
            let target_parsed = Url::parse(target_url.trim()).ok()?;
            if target_parsed.scheme() != "http" && target_parsed.scheme() != "https" {
                return None;
            }
            if rule_url.origin() != target_parsed.origin() {
                return None;
            }
            if target_parsed
                .as_str()
                .starts_with(rule_url.as_str().trim_end_matches('/'))
            {
                Some(4)
            } else {
                None
            }
        }
        UriMatchMode::Regex => {
            if !is_safe_regex_pattern(raw) {
                return None;
            }
            let re = RegexBuilder::new(raw).size_limit(1 << 16).build().ok()?;
            let truncated: String = target_url.chars().take(MAX_REGEX_TARGET_CHARS).collect();
            if re.is_match(&truncated) {
                Some(4)
            } else {
                None
            }
        }
        UriMatchMode::Host => {
            let rule_hp = normalize_host_with_port(raw)?;
            let target_hp = normalize_host_with_port(target_url)?;
            if rule_hp == target_hp {
                Some(3)
            } else {
                None
            }
        }
        UriMatchMode::BaseDomain => {
            let rule_host = normalize_host(raw)?;
            if rule_host == target_host {
                Some(2)
            } else {
                // Groups come from the normalized hosts directly: normalizing twice would strip a
                // second `www.` and cross into another registrable domain.
                let target_group = group_of_host(&target_host);
                let rule_group = group_of_host(&rule_host);
                if rule_group == target_group {
                    Some(1)
                } else {
                    None
                }
            }
        }
    }
}

/// Returns true if `target_url` matches any entry in the global never-fill blocklist.
pub fn is_never_fill_url(target_url: &str, never_fill_domains: &[String]) -> bool {
    let Some(target_host) = normalize_host(target_url) else {
        return false;
    };
    let target_hp = normalize_host_with_port(target_url);
    never_fill_domains.iter().any(|entry| {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            return false;
        }
        if let Some(hp) = normalize_host_with_port(trimmed) {
            if has_explicit_port(&hp) {
                return target_hp.as_deref() == Some(hp.as_str());
            }
        }
        if let Some(h) = normalize_host(trimmed) {
            return h == target_host || target_host.ends_with(&format!(".{h}"));
        }
        false
    })
}

/// Groups non-trashed items automatically by their primary eTLD+1 site key (or `"other"` if no domain).
pub fn group_items_by_site<'a>(items: &'a [VaultItem]) -> BTreeMap<String, Vec<&'a VaultItem>> {
    let mut groups: BTreeMap<String, Vec<&'a VaultItem>> = BTreeMap::new();
    for item in items.iter().filter(|i| !i.is_trashed()) {
        let key = item
            .domains
            .first()
            .and_then(|d| site_group_key(d))
            .or_else(|| item.uris.first().and_then(|u| site_group_key(&u.uri)))
            .unwrap_or_else(|| "other".to_string());
        groups.entry(key).or_default().push(item);
    }

    for list in groups.values_mut() {
        list.sort_by(|a, b| {
            b.preferred_for_domain
                .cmp(&a.preferred_for_domain)
                .then_with(|| b.favorite.cmp(&a.favorite))
                .then_with(|| b.last_used_at.cmp(&a.last_used_at))
                .then_with(|| title_sort_key(&a.title).cmp(&title_sort_key(&b.title)))
        });
    }

    groups
}

/// Finds and ranks all matching non-trashed vault items for a target browser URL,
/// honoring per-URI match modes (`exact`, `starts_with`, `regex`, `host` w/ port, `base_domain`, `never`)
/// and the global never-fill blocklist.
pub fn match_items_for_url_with_rules<'a>(
    items: impl IntoIterator<Item = &'a VaultItem>,
    target_url: &str,
    never_fill_domains: &[String],
) -> Vec<&'a VaultItem> {
    match_items_for_url_ranked(items, target_url, never_fill_domains, |i| i.last_used_at.clone())
}

/// [`match_items_for_url_with_rules`], ranking recent use by `last_used` (the session adds the
/// uses recorded on the device). Which items match never depends on it, only their order.
pub fn match_items_for_url_ranked<'a>(
    items: impl IntoIterator<Item = &'a VaultItem>,
    target_url: &str,
    never_fill_domains: &[String],
    last_used: impl Fn(&VaultItem) -> Option<String>,
) -> Vec<&'a VaultItem> {
    if is_never_fill_url(target_url, never_fill_domains) {
        return Vec::new();
    }
    let Some(target_host) = normalize_host(target_url) else {
        return Vec::new();
    };
    let target_group = Some(group_of_host(&target_host));

    let scored: Vec<(u8, &'a VaultItem)> = items
        .into_iter()
        .filter(|item| !item.is_trashed())
        .filter_map(|item| {
            let mut best_tier: u8 = 0;

            if !item.uris.is_empty() {
                for rule in &item.uris {
                    if let Some(tier) = match_uri_rule(rule, target_url) {
                        best_tier = best_tier.max(tier);
                    }
                }
            } else {
                for raw in &item.domains {
                    if !is_scheme_compatible(raw, target_url, &target_host) {
                        continue;
                    }
                    let Some(h) = normalize_host(raw) else {
                        continue;
                    };
                    if h == target_host {
                        best_tier = best_tier.max(2);
                    } else if target_group.as_deref() == Some(group_of_host(&h).as_str()) {
                        best_tier = best_tier.max(1);
                    }
                }
            }

            if best_tier > 0 {
                Some((best_tier, item))
            } else {
                None
            }
        })
        .collect();

    let mut ranked: Vec<(u8, Option<String>, &'a VaultItem)> = scored.into_iter().map(|(tier, item)| (tier, last_used(item), item)).collect();
    ranked.sort_by(|(tier_a, used_a, a), (tier_b, used_b, b)| {
        tier_b
            .cmp(tier_a)
            .then_with(|| b.preferred_for_domain.cmp(&a.preferred_for_domain))
            .then_with(|| b.favorite.cmp(&a.favorite))
            .then_with(|| used_b.as_deref().unwrap_or("").cmp(used_a.as_deref().unwrap_or("")))
            .then_with(|| b.updated_at.cmp(&a.updated_at))
            .then_with(|| a.id.cmp(&b.id))
    });

    ranked.into_iter().map(|(_, _, item)| item).collect()
}

/// Finds and ranks all matching vault items for a target browser URL (no global never-fill list).
pub fn match_items_for_url<'a>(items: &'a [VaultItem], target_url: &str) -> Vec<&'a VaultItem> {
    match_items_for_url_with_rules(items, target_url, &[])
}
