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

use crate::model::domain::{match_uri_rule, normalize_host};
use crate::model::{UriMatchMode, UriRule, VaultItem};

/// Whether the matcher accepts `input` as a web page at all (http(s) URL or bare host). Only
/// input acceptance comes from the code under test; hosts and sites below are derived
/// independently.
fn is_web(input: &str) -> bool {
    normalize_host(input).is_some()
}

/// Host as a browser shows it: parsed by the URL standard (bare hosts as https), ASCII
/// (Punycode), lower case, trailing dots removed. No `www.` handling.
fn raw_host(input: &str) -> Option<String> {
    let t = input.trim();
    let url = if t.contains("://") { Url::parse(t).ok()? } else { Url::parse(&format!("https://{t}")).ok()? };
    let host = url.host_str()?.to_ascii_lowercase();
    let host = host.trim_end_matches('.');
    (!host.is_empty()).then(|| host.to_string())
}

fn raw_port(input: &str) -> Option<u16> {
    let t = input.trim();
    let url = if t.contains("://") { Url::parse(t).ok()? } else { Url::parse(&format!("https://{t}")).ok()? };
    url.port()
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

/// Registrable domain by the PSL (ICANN + private), straight from `psl` on the raw host; the
/// host itself for IPs, `localhost` and bare public suffixes.
fn registrable(host: &str) -> String {
    if is_ip_or_localhost(host) {
        return host.to_string();
    }
    psl::domain_str(host).unwrap_or(host).to_string()
}

/// Same host once each side drops at most one leading `www.` label, and only where that label
/// is not itself the registrable domain (`www.github.io`, `www.co.uk` keep theirs).
fn same_host(a: &str, b: &str) -> bool {
    let strip = |h: &str| -> String {
        match h.strip_prefix("www.") {
            Some(rest) if registrable(h) != h => rest.to_string(),
            _ => h.to_string(),
        }
    };
    strip(a) == strip(b)
}

fn web_scheme(url: &str) -> Option<String> {
    let t = url.trim();
    let (scheme, _) = t.split_once("://")?;
    let s = scheme.to_ascii_lowercase();
    (s == "http" || s == "https").then_some(s)
}

fn downgrade_ok(rule_raw: &str, target: &str, target_host: &str) -> bool {
    web_scheme(target).as_deref() != Some("http") || is_lan(target_host) || rule_raw.to_ascii_lowercase().starts_with("http://")
}

/// What the invariant says this rule should do on this page, computed without the matcher.
/// `None` for `regex` rules, which are the user's own pattern (only the clauses checked in
/// `check_rule` bind them).
fn expected(rule: &UriRule, target: &str) -> Option<bool> {
    let raw = rule.uri.trim();
    let th = raw_host(target);
    let web = is_web(target) && th.is_some();
    let th = th.unwrap_or_default();
    let base = web && !raw.is_empty() && downgrade_ok(raw, target, &th);
    Some(match rule.match_mode {
        UriMatchMode::Never => false,
        UriMatchMode::Regex => return None,
        UriMatchMode::Exact => base && target.trim().trim_end_matches('/') == raw.trim_end_matches('/'),
        UriMatchMode::StartsWith => {
            base && match (Url::parse(raw), Url::parse(target.trim())) {
                (Ok(r), Ok(t)) => {
                    matches!(r.scheme(), "http" | "https")
                        && matches!(t.scheme(), "http" | "https")
                        && r.origin() == t.origin()
                        && t.as_str().starts_with(r.as_str().trim_end_matches('/'))
                }
                _ => false,
            }
        }
        UriMatchMode::Host => {
            base && is_web(raw) && raw_host(raw).is_some_and(|rh| same_host(&rh, &th) && raw_port(raw) == raw_port(target))
        }
        UriMatchMode::BaseDomain => {
            base && is_web(raw)
                && raw_host(raw).is_some_and(|rh| {
                    same_host(&rh, &th) || (!is_ip_or_localhost(&rh) && !is_ip_or_localhost(&th) && registrable(&rh) == registrable(&th))
                })
        }
    })
}

/// Checks one rule against one page. `None` = no clause of the invariant is violated.
pub fn check_rule(rule: &UriRule, target: &str) -> Option<String> {
    let matched = match_uri_rule(rule, target).is_some();
    let raw = rule.uri.trim();
    if let Some(want) = expected(rule, target) {
        if matched != want {
            return Some(format!("{:?} rule {raw:?} on {target:?}: matcher {matched}, invariant {want}", rule.match_mode));
        }
    }
    if matched {
        // Clauses that bind every mode, regex included.
        let Some(th) = raw_host(target).filter(|_| is_web(target)) else {
            return Some("matched a non-web page".into());
        };
        if !downgrade_ok(raw, target, &th) {
            return Some(format!("http downgrade: rule {raw:?} matched {target:?}"));
        }
        if rule.match_mode == UriMatchMode::Never {
            return Some("never rule matched".into());
        }
        // An `exact` or `starts_with` match never leaves the rule's own scheme, host and port.
        if matches!(rule.match_mode, UriMatchMode::Exact | UriMatchMode::StartsWith) {
            let same_origin = raw_host(raw).is_some_and(|rh| rh == th)
                && raw_port(raw) == raw_port(target)
                && web_scheme(raw) == web_scheme(target);
            if !same_origin {
                return Some(format!("{:?} rule {raw:?} matched another origin: {target:?}", rule.match_mode));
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
    let any_rule = rules.iter().any(|r| expected(r, target).unwrap_or_else(|| match_uri_rule(r, target).is_some()));
    let blocked = crate::model::domain::is_never_fill_url(target, never_fill);
    if let Some(th) = raw_host(target).filter(|_| is_web(target)) {
        for nf in never_fill {
            if let Some(nh) = raw_host(nf).filter(|_| is_web(nf)) {
                // The entry's own host and everything under it must be blocked (the matcher may
                // block more, e.g. the bare site for a `www.` entry).
                let has_port = raw_port(nf).is_some();
                if !has_port && (th == nh || th.ends_with(&format!(".{nh}"))) && !blocked {
                    return Some(format!("never-fill {nf:?} did not block {target:?}"));
                }
            }
        }
    }
    let want = any_rule && !blocked && !item.is_trashed() && is_web(target);
    if offered != want {
        return Some(format!("offered={offered} but rules={any_rule} blocked={blocked} trashed={} for {target:?}", item.is_trashed()));
    }
    // The extension and iOS match through the session's site index: it must agree exactly.
    let mut session = crate::session::VaultSession::new([0; 32]);
    session.stage(&item.id, Some(item.clone()));
    let via_index = !session.match_url(target, never_fill).is_empty();
    if via_index != offered {
        return Some(format!("site index disagrees: indexed={via_index} stateless={offered} for {target:?}"));
    }
    None
}

/// Public Suffix List rules the generator builds hosts on when no list file is given: ICANN and
/// private-section rules, one to three labels, wildcard and exception rules, and IDN suffixes.
const SAMPLE_RULES: &[&str] = &[
    "com", "net", "org", "io", "app", "dev", "uk", "co.uk", "ac.uk", "gov.uk", "ltd.uk", "com.au", "net.au",
    "jp", "co.jp", "tokyo.jp", "de", "fr", "gouv.fr", "br", "com.br", "cn", "com.cn", "in", "co.in", "us",
    "ny.us", "k12.ny.us", "github.io", "gitlab.io", "herokuapp.com", "blogspot.com", "appspot.com",
    "cloudfront.net", "s3.amazonaws.com", "pages.dev", "workers.dev", "vercel.app", "netlify.app",
    "azurewebsites.net", "*.ck", "!www.ck", "*.kawasaki.jp", "!city.kawasaki.jp", "*.compute.amazonaws.com",
    "рф", "中国", "公司.cn", "xn--p1ai", "москва",
];

/// The Public Suffix List rules to test: every rule of the list at `FLAREPASS_PSL_FILE` (a copy of
/// <https://publicsuffix.org/list/public_suffix_list.dat>) when set, otherwise `SAMPLE_RULES`.
pub fn psl_rules() -> Vec<String> {
    match std::env::var("FLAREPASS_PSL_FILE") {
        Ok(path) => std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("FLAREPASS_PSL_FILE={path}: {e}"))
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with("//"))
            .map(str::to_string)
            .collect(),
        Err(_) => SAMPLE_RULES.iter().map(|r| r.to_string()).collect(),
    }
}

/// Hosts built on one rule, each with the registrable domain it belongs to (`None` for a bare
/// public suffix): the suffix itself and one and two labels below it. A wildcard rule `*.x` gets
/// a label in place of `*`; an exception rule `!y.x` makes `y.x` itself registrable. Hosts are
/// ASCII (Punycode). `None` when the bundled `psl` crate does not know the rule (a list file
/// newer than the crate).
pub fn rule_hosts(rule: &str) -> Option<Vec<(String, Option<String>)>> {
    let ascii = |h: &str| -> Option<String> {
        let url = url::Url::parse(&format!("https://{h}/")).ok()?;
        Some(url.host_str()?.to_string())
    };
    if let Some(exception) = rule.strip_prefix('!') {
        let site = ascii(exception)?;
        if psl::domain_str(&site) != Some(site.as_str()) {
            return None;
        }
        return Some(vec![(site.clone(), Some(site.clone())), (format!("fp-b.{site}"), Some(site))]);
    }
    let suffix = ascii(&rule.replacen("*.", "fp-w.", 1))?;
    let site = format!("fp-a.{suffix}");
    if psl::suffix_str(&site) != Some(suffix.as_str()) {
        return None;
    }
    let mut hosts = vec![(site.clone(), Some(site.clone())), (format!("fp-b.{site}"), Some(site))];
    if !rule.starts_with("*.") {
        hosts.push((suffix, None));
    }
    Some(hosts)
}

/// The hosts of `psl_rules()` and the hosts the PSL never covers.
pub fn host_pool() -> &'static [&'static str] {
    static POOL: std::sync::OnceLock<Vec<&'static str>> = std::sync::OnceLock::new();
    POOL.get_or_init(build_pool)
}

fn build_pool() -> Vec<&'static str> {
    let mut hosts: Vec<&'static str> = psl_rules()
        .iter()
        .filter_map(|r| rule_hosts(r))
        .flatten()
        .map(|(h, _)| &*Box::leak(h.into_boxed_str()))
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
        5 if c.chance(50) => base.to_ascii_uppercase(),
        5 => format!("{}{base}", c.pick(&["www.", "www.www.", "WWW."])),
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
