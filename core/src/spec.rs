//! The autofill invariant as executable properties, shared by the property tests
//! (`core/tests/autofill_invariant.rs`) and the fuzzer (`fuzz/fuzz_targets/autofill.rs`).
//!
//! **Invariant.** A saved login is offered on a page (`match_items_for_url_with_rules`) if and
//! only if the page is an http(s) URL that is not on the never-fill list, the login is not in
//! Trash, and at least one of its rules matches (its `uris`, or its `domains` read as
//! `base_domain` rules when it has no `uris`). A rule never matches:
//!
//! - across a **PSL boundary**: `base_domain` needs the same registrable domain (eTLD+1, by the
//!   Public Suffix List with private suffixes, so `alice.github.io` never matches
//!   `bob.github.io`) and `host` needs the same host and port;
//! - between an **IP address and a hostname**, or two different IPs (IPs and `localhost` have
//!   no registrable domain: only the identical host matches);
//! - across an **IDN homograph**: hosts compare as their ASCII (Punycode) form, so
//!   `раypal.com` (Cyrillic) is `xn--ypal-43da.com`, a different site from `paypal.com`;
//! - on a **scheme downgrade**: an `http://` page only matches a rule written with `http://`,
//!   or a page on a loopback / private-LAN / `.local` / `.lan` / `.home.arpa` host;
//! - through **userinfo, trailing dots or case**: `https://bank.com@evil.net/` is `evil.net`;
//!   `Bank.COM.` is `bank.com`.
//!
//! `starts_with` and `exact` rules also require the same origin (scheme, host, port); `regex`
//! rules are the user's own pattern, bound by the same downgrade rule. Each property below
//! returns the violated clause, or None.

use url::Url;

use crate::model::domain::{match_uri_rule, normalize_host, normalize_host_with_port, site_group_key};
use crate::model::{UriMatchMode, UriRule, VaultItem};

/// Host of an http(s) URL or bare host in ASCII form (what browsers compare), without `www.`.
fn ascii_host(input: &str) -> Option<String> {
    normalize_host(input)
}

fn is_ip_or_localhost(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    host == "localhost" || h.parse::<std::net::IpAddr>().is_ok()
}

/// The private/loopback hosts on which plain http may be filled.
pub fn is_lan(host: &str) -> bool {
    if matches!(host, "localhost" | "[::1]") || [".local", ".lan", ".home.arpa"].iter().any(|s| host.ends_with(s)) {
        return true;
    }
    match host.parse::<std::net::Ipv4Addr>() {
        Ok(ip) => {
            let [a, b, _, _] = ip.octets();
            a == 10 || a == 127 || (a == 192 && b == 168) || (a == 172 && (16..=31).contains(&b)) || (a == 100 && (64..=127).contains(&b))
        }
        Err(_) => false,
    }
}

/// Registrable domain by the PSL (ICANN + private), or the host itself for IPs / localhost /
/// bare public suffixes. Computed straight from `psl`, independently of `site_group_key`.
fn registrable(host: &str) -> String {
    if is_ip_or_localhost(host) {
        return host.to_string();
    }
    psl::domain_str(host).unwrap_or(host).to_string()
}

fn web_scheme(url: &str) -> Option<String> {
    let t = url.trim();
    let (scheme, _) = t.split_once("://")?;
    let s = scheme.to_ascii_lowercase();
    (s == "http" || s == "https").then_some(s)
}

/// Checks one rule against one page. `None` = no clause of the invariant is violated.
pub fn check_rule(rule: &UriRule, target: &str) -> Option<String> {
    let tier = match_uri_rule(rule, target).unwrap_or(0);
    let matched = tier > 0;
    let raw = rule.uri.trim();
    let target_host = ascii_host(target);

    if rule.match_mode == UriMatchMode::Never && matched {
        return Some("never rule matched".into());
    }
    if matched {
        // Only web pages can match at all.
        let Some(th) = target_host.as_deref() else {
            return Some("matched a non-web page".into());
        };
        // No scheme downgrade, whatever the mode.
        if web_scheme(target).as_deref() == Some("http") && !is_lan(th) && !raw.to_ascii_lowercase().starts_with("http://") {
            return Some(format!("http downgrade: rule {raw:?} matched {target:?}"));
        }
        match rule.match_mode {
            UriMatchMode::BaseDomain => {
                let rh = ascii_host(raw)?;
                if rh != th && registrable(&rh) != registrable(th) {
                    return Some(format!("PSL boundary: {rh} ({}) vs {th} ({})", registrable(&rh), registrable(th)));
                }
                if is_ip_or_localhost(&rh) != is_ip_or_localhost(th) || (is_ip_or_localhost(th) && rh != *th) {
                    return Some(format!("IP/hostname crossed: {rh} vs {th}"));
                }
            }
            UriMatchMode::Host => {
                if normalize_host_with_port(raw) != normalize_host_with_port(target) {
                    return Some(format!("host+port differ: {raw:?} vs {target:?}"));
                }
            }
            UriMatchMode::StartsWith => {
                let (Ok(r), Ok(t)) = (Url::parse(raw), Url::parse(target.trim())) else {
                    return Some("starts_with matched an unparsable URL".into());
                };
                if r.origin() != t.origin() {
                    return Some(format!("origin differs: {raw:?} vs {target:?}"));
                }
            }
            // `exact` is string equality (checked below), which implies the same origin.
            UriMatchMode::Exact => {}
            UriMatchMode::Regex | UriMatchMode::Never => {}
        }
        if rule.match_mode == UriMatchMode::Exact && target.trim().trim_end_matches('/') != raw.trim_end_matches('/') {
            return Some("exact matched a different URL".into());
        }
    } else if matches!(rule.match_mode, UriMatchMode::BaseDomain | UriMatchMode::Host) {
        // Completeness: the identical host (and port, for `host`) on https always matches.
        if let (Some(rh), Some(th)) = (ascii_host(raw), target_host.as_deref()) {
            let same = match rule.match_mode {
                UriMatchMode::Host => normalize_host_with_port(raw) == normalize_host_with_port(target),
                _ => rh == *th,
            };
            if same && web_scheme(target).as_deref() == Some("https") && !raw.contains('@') {
                return Some(format!("missed identical host: {raw:?} on {target:?}"));
            }
        }
    }
    None
}

/// Checks whole-item behaviour: trash, never-fill, and that an item is offered iff one of its
/// rules (or `domains` as `base_domain` rules) matches.
pub fn check_item(item: &VaultItem, target: &str, never_fill: &[String]) -> Option<String> {
    let offered = !crate::model::domain::match_items_for_url_with_rules(std::slice::from_ref(item), target, never_fill).is_empty();
    let rules: Vec<UriRule> = if item.uris.is_empty() {
        item.domains.iter().map(|d| UriRule { uri: d.clone(), match_mode: UriMatchMode::BaseDomain }).collect()
    } else {
        item.uris.clone()
    };
    for rule in &rules {
        if let Some(v) = check_rule(rule, target) {
            return Some(v);
        }
    }
    let any_rule = rules.iter().any(|r| match_uri_rule(r, target).is_some());
    let blocked = crate::model::domain::is_never_fill_url(target, never_fill);
    if let Some(th) = ascii_host(target) {
        for nf in never_fill {
            if let Some(nh) = ascii_host(nf) {
                let has_port = normalize_host_with_port(nf).is_some_and(|hp| hp != nh);
                if !has_port && (th == nh || th.ends_with(&format!(".{nh}"))) && !blocked {
                    return Some(format!("never-fill {nf:?} did not block {target:?}"));
                }
            }
        }
    }
    let want = any_rule && !blocked && !item.is_trashed() && ascii_host(target).is_some();
    if offered != want {
        return Some(format!(
            "offered={offered} but rules={any_rule} blocked={blocked} trashed={} for {target:?}",
            item.is_trashed()
        ));
    }
    let _ = site_group_key; // the spec deliberately recomputes groups from `psl` (see `registrable`)
    None
}

/// Every host of `test-vectors/psl-v1.tsv` (all Public Suffix List rules, plus one and two
/// labels below each) and the hosts the PSL never covers.
pub fn host_pool() -> &'static [&'static str] {
    static POOL: std::sync::OnceLock<Vec<&'static str>> = std::sync::OnceLock::new();
    POOL.get_or_init(build_pool)
}

fn build_pool() -> Vec<&'static str> {
    const PSL: &str = include_str!("../../test-vectors/psl-v1.tsv");
    let mut hosts: Vec<&'static str> = PSL
        .lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.split('\t').next())
        .collect();
    hosts.extend([
        "github.com", "paypal.com", "bank.example.com", "alice.github.io", "money.x.com", "localhost",
        "127.0.0.1", "10.0.0.1", "192.168.1.50", "172.16.0.9", "100.64.1.1", "8.8.8.8", "[::1]",
        "[2001:db8::1]", "[::ffff:192.168.1.1]", "nas.local", "router.lan", "printer.home.arpa",
        "xn--mnchen-3ya.de", "co.uk", "github.io",
    ]);
    hosts
}

/// Deterministic choices from fuzzer bytes (cycling once exhausted).
pub struct Choices<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Choices<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, at: 0 }
    }
    fn byte(&mut self) -> u8 {
        if self.data.is_empty() {
            return 0;
        }
        let b = self.data[self.at % self.data.len()] ^ (self.at / self.data.len()) as u8;
        self.at += 1;
        b
    }
    fn below(&mut self, n: usize) -> usize {
        let v = u32::from_le_bytes([self.byte(), self.byte(), self.byte(), self.byte()]);
        v as usize % n.max(1)
    }
    fn pick<'b, T>(&mut self, xs: &'b [T]) -> &'b T {
        &xs[self.below(xs.len())]
    }
    fn chance(&mut self, percent: u8) -> bool {
        self.byte() % 100 < percent
    }
}

const HOMOGLYPHS: &[(char, char)] = &[('a', 'а'), ('e', 'е'), ('o', 'о'), ('p', 'р'), ('c', 'с'), ('x', 'х'), ('y', 'у'), ('i', 'і')];

/// A host related to `base` in one of the ways the invariant cares about.
fn mutate_host(c: &mut Choices, base: &str, pool: &[&str]) -> String {
    match c.below(12) {
        0 | 1 => base.to_string(),
        2 => format!("{}.{base}", c.pick(&["www", "login", "a.b", "evil", "x-y"])),
        3 => match base.split_once('.') {
            Some((_, rest)) if rest.contains('.') || c.chance(50) => format!("{}.{rest}", c.pick(&["evil", "victim", "other"])),
            _ => format!("evil{base}"),
        },
        4 => {
            let mut s: String = base.to_string();
            if let Some(&(from, to)) = HOMOGLYPHS.iter().find(|(f, _)| s.contains(*f)) {
                s = s.replacen(from, &to.to_string(), 1);
            }
            s
        }
        5 => base.to_ascii_uppercase(),
        6 => format!("{base}{}", c.pick(&[".", "..", ""])),
        7 => format!("{base}.{}", c.pick(&["evil.net", "attacker.example", "co.uk", "github.io"])),
        8 => c.pick(&["127.0.0.1", "0x7f000001", "2130706433", "127.1", "192.168.1.50", "8.8.8.8", "[::1]", "[0:0:0:0:0:0:0:1]", "localhost"]).to_string(),
        9 => c.pick(pool).to_string(),
        10 => format!("{}@{}", base, c.pick(&["evil.net", "attacker.example"])),
        _ => format!("{}@{base}", c.pick(&["user", "user:pass", "github.com"])),
    }
}

fn url_for(c: &mut Choices, host: &str) -> String {
    let scheme = *c.pick(&["https://", "https://", "http://", "", "HTTPS://"]);
    let port = *c.pick(&["", "", ":443", ":80", ":8080", ":8443", ":8096"]);
    let path = *c.pick(&["", "/", "/login", "/app/x?y=1#z", "/%2e%2e/admin"]);
    let (userinfo, host) = match host.rsplit_once('@') {
        Some((u, h)) => (format!("{u}@"), h),
        None => (String::new(), host),
    };
    if scheme.is_empty() && !userinfo.is_empty() {
        return format!("https://{userinfo}{host}{port}{path}");
    }
    format!("{scheme}{userinfo}{host}{port}{path}")
}

/// One (item, page URL, never-fill list) case.
pub fn case(c: &mut Choices, pool: &[&str]) -> (VaultItem, String, Vec<String>) {
    let base = *c.pick(pool);
    let rule_host = mutate_host(c, base, pool);
    let page_host = mutate_host(c, base, pool);
    let target = url_for(c, &page_host);
    let mut item = VaultItem::new_login("case", "2026-12-01T00:00:00Z");
    let rule_uri = if c.chance(50) { url_for(c, &rule_host) } else { rule_host.trim_end_matches('.').to_string() };
    if c.chance(30) {
        item.domains = vec![rule_uri];
    } else {
        let mode = *c.pick(&[
            UriMatchMode::BaseDomain, UriMatchMode::BaseDomain, UriMatchMode::Host, UriMatchMode::StartsWith,
            UriMatchMode::Exact, UriMatchMode::Regex, UriMatchMode::Never,
        ]);
        let uri = match mode {
            UriMatchMode::Regex => c.pick(&["^https://bank\\.example\\.com/", "github", "^https?://", ".*", "(a+)+$"]).to_string(),
            UriMatchMode::Exact if c.chance(50) => target.clone(),
            _ => rule_uri,
        };
        item.uris = vec![UriRule { uri, match_mode: mode }];
        if c.chance(20) {
            item.domains = vec![base.to_string()];
        }
    }
    if c.chance(10) {
        item.trashed_at = Some("2026-12-01T00:00:00Z".into());
    }
    let never_fill = if c.chance(15) { vec![mutate_host(c, base, pool)] } else { Vec::new() };
    (item, target, never_fill)
}
