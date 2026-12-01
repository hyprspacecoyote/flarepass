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

/// Every Public Suffix List entry, both ways round: a login saved for a host under a public
/// suffix is never offered on a sibling registrable domain under the same suffix.
#[test]
fn no_login_crosses_any_public_suffix_boundary() {
    use flarepass_core::model::domain::match_items_for_url_with_rules;
    use flarepass_core::VaultItem;
    let rows = include_str!("../../test-vectors/psl-v1.tsv");
    let mut checked = 0;
    for line in rows.lines().filter(|l| !l.starts_with('#')) {
        let mut cols = line.split('\t');
        let (Some(host), Some(group)) = (cols.next(), cols.next()) else { continue };
        if host == group {
            continue; // the bare suffix itself has no registrable domain to cross
        }
        // `host` sits inside registrable domain `group`; a sibling registrable domain under the
        // same public suffix must never be offered its login.
        let suffix = group.split_once('.').map(|(_, s)| s).unwrap_or(group);
        let sibling = format!("fp-sibling.{suffix}");
        let mut item = VaultItem::new_login("x", "t");
        item.domains = vec![host.to_string()];
        assert!(
            match_items_for_url_with_rules([&item], &format!("https://{sibling}/"), &[]).is_empty(),
            "login for {host} (site {group}) was offered on {sibling}"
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
        checked += 1;
    }
    assert!(checked > 10_000, "only {checked} PSL rows checked");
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
