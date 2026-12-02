//! Phase 2 proof bar: the autofill invariant (see `flarepass_core::spec`) holds for every
//! generated (saved login, page, never-fill list). Cases default to 50,000; set
//! FLAREPASS_SPEC_CASES for longer runs. The same properties run under cargo-fuzz
//! (`fuzz/fuzz_targets/autofill.rs`).
use flarepass_core::spec::{Choices, case, check_item, host_pool};
use proptest::prelude::*;

fn cases() -> u32 {
    std::env::var("FLAREPASS_SPEC_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(50_000)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: cases(), failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn autofill_offers_a_login_iff_its_rules_match_and_never_across_site_boundaries(seed in proptest::collection::vec(any::<u8>(), 8..64)) {
        let pool = host_pool();
        let (item, target, never_fill) = case(&mut Choices::new(&seed), pool);
        if let Some(violation) = check_item(&item, &target, &never_fill) {
            prop_assert!(false, "{violation}\n  rules: {:?} {:?}\n  page: {target}\n  never_fill: {never_fill:?}", item.uris, item.domains);
        }
    }
}

/// Every Public Suffix List rule (a built-in sample; all of them with `FLAREPASS_PSL_FILE`): a
/// login saved for a host under a public suffix is never offered on a sibling registrable domain
/// under the same suffix, nor a login for the bare suffix on `www.<suffix>`.
#[test]
fn no_login_crosses_any_public_suffix_boundary() {
    use flarepass_core::model::domain::match_items_for_url_with_rules;
    use flarepass_core::spec::{psl_rules, rule_hosts};
    use flarepass_core::VaultItem;
    let rules = psl_rules();
    let (mut checked, mut unknown) = (0, 0);
    for rule in &rules {
        let Some(hosts) = rule_hosts(rule) else {
            unknown += 1;
            continue;
        };
        for (host, site) in hosts {
            let Some(site) = site else { continue }; // a bare suffix has no registrable domain to cross
            // `host` sits inside registrable domain `site`; a sibling registrable domain under the
            // same public suffix must never be offered its login.
            let suffix = site.split_once('.').map(|(_, s)| s).unwrap_or(&site);
            // Under a wildcard (`*.ck` beside `!www.ck`), `fp-sibling.ck` is itself a public
            // suffix: go one label deeper so the sibling is a registrable domain.
            let mut sibling = format!("fp-sibling.{suffix}");
            if psl::domain_str(&sibling) != Some(sibling.as_str()) {
                sibling = format!("fp-s.{sibling}");
            }
            assert_eq!(psl::domain_str(&sibling), Some(sibling.as_str()), "{sibling} is not a registrable domain");
            let mut item = VaultItem::new_login("x", "t");
            item.domains = vec![host.clone()];
            assert!(
                match_items_for_url_with_rules([&item], &format!("https://{sibling}/"), &[]).is_empty(),
                "login for {host} (site {site}) was offered on {sibling}"
            );
            assert!(
                !match_items_for_url_with_rules([&item], &format!("https://{host}/"), &[]).is_empty(),
                "login for {host} was not offered on its own host"
            );
            // `www.` in front of a bare public suffix is its own registrable domain.
            let mut bare = VaultItem::new_login("x", "t");
            bare.domains = vec![suffix.to_string()];
            assert!(
                match_items_for_url_with_rules([&bare], &format!("https://www.{suffix}/"), &[]).is_empty(),
                "login for the suffix {suffix} was offered on www.{suffix}"
            );
        }
        checked += 1;
    }
    eprintln!("PSL boundary: {checked} rules checked, {unknown} not known to the bundled psl crate");
    // The matcher uses the same crate: a rule it does not know is a suffix whose tenants it would
    // treat as one site. Update `psl` until every rule is known.
    assert_eq!(unknown, 0, "{unknown} of {} rules are unknown to the bundled psl crate: update it", rules.len());
}

/// Each counterexample found while proving the invariant, plus the boundary cases it names,
/// as a permanent vector (also replayed on WebAssembly and Swift by the differential oracle).
#[test]
fn autofill_regression_vectors() {
    let rows = include_str!("../../test-vectors/autofill-regressions.jsonl");
    for line in rows.lines().filter(|l| !l.trim().is_empty()) {
        let row: serde_json::Value = serde_json::from_str(line).unwrap();
        let out: serde_json::Value = serde_json::from_str(&flarepass_core::bridge::call(&row["req"].to_string())).unwrap();
        assert_eq!(out["result"]["ids"], row["expect_ids"], "{}", row["desc"]);
    }
}
