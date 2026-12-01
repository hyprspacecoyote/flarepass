use flarepass_core::{
    DecryptedEntry, ItemType, KdfParams, SmartView, UnlockedKeys, UriMatchMode, UriRule, VaultItem,
    VaultItemSummary, VaultSearchIndex,
    crypto::validate_uuid,
    import_export::bitwarden::import_bitwarden_json,
    model::domain::{
        is_never_fill_url, match_items_for_url, match_uri_rule, normalize_host,
        normalize_host_with_port, normalize_server_origin, site_group_key,
    },
    search_items,
    sync::{ConflictResolution, LocalVaultState, PendingOp, SyncEngine, SyncPullResponse},
    totp::parse_otpauth_uri,
};

fn test_keys() -> UnlockedKeys {
    UnlockedKeys::from_parts([0x11u8; 32], [0x22u8; 32])
}

#[test]
fn regression_d12fc2e7_normalize_server_origin_and_bitwarden_passkey_cred_id() {
    // Rejects plaintext HTTP to remote hosts; allows https and localhost/127.0.0.1
    assert!(normalize_server_origin("http://vault.example.com").is_err());
    assert!(normalize_server_origin("ftp://vault.example.com").is_err());
    assert_eq!(
        normalize_server_origin("https://vault.example.com/api/").unwrap(),
        "https://vault.example.com"
    );
    assert_eq!(
        normalize_server_origin("http://localhost:8787/").unwrap(),
        "http://localhost:8787"
    );
    assert_eq!(
        normalize_server_origin("http://127.0.0.1:8787").unwrap(),
        "http://127.0.0.1:8787"
    );
    // Bare addresses: https for real hosts, http for a local dev server.
    assert_eq!(normalize_server_origin("vault.example.com").unwrap(), "https://vault.example.com");
    assert_eq!(normalize_server_origin("localhost:8787").unwrap(), "http://localhost:8787");

    // Bitwarden passkey credentialId normalization (b64. prefix & UUID -> base64url)
    let bw = r#"{
        "encrypted": false,
        "items": [{
            "id": "11111111-1111-4111-8111-111111111111",
            "type": 1,
            "name": "Passkey Site",
            "login": {
                "uris": [{ "uri": "https://example.com" }],
                "fido2Credentials": [
                    {
                        "credentialId": "b64.YWJjZGVm",
                        "keyValue": "cGtjczg=",
                        "rpId": "example.com",
                        "userHandle": "dXNlcg==",
                        "userName": "nick",
                        "counter": "7"
                    },
                    {
                        "credentialId": "11111111-1111-4111-8111-111111111111",
                        "keyValue": "cGtjczg=",
                        "rpId": "example.com",
                        "userHandle": "dXNlcg==",
                        "userName": "nick2",
                        "counter": "0"
                    }
                ]
            }
        }]
    }"#;
    let rep = import_bitwarden_json(bw, "2026-11-29T00:00:00Z").unwrap();
    assert_eq!(rep.items[0].passkeys.len(), 2);
    assert_eq!(rep.items[0].passkeys[0].credential_id, "YWJjZGVm");
    assert_eq!(rep.items[0].passkeys[0].sign_count, 7);
    assert_eq!(
        rep.items[0].passkeys[1].credential_id,
        "ERERERERQRGBEREREREREQ"
    );
}

#[test]
fn regression_683217dd_and_e0d5d8f8_domain_email_starts_with_origin_and_ipv6_never_fill() {
    // 683217dd: bare emails rejected in normalize_host; hyphenated TOTP algorithms accepted
    assert_eq!(normalize_host("nick@example.com"), None);
    assert_eq!(normalize_host_with_port("nick@example.com"), None);
    let cfg = parse_otpauth_uri(
        "otpauth://totp/Test:nick?secret=JBSWY3DPEHPK3PXP&algorithm=SHA-256",
    )
    .unwrap();
    assert_eq!(cfg.algorithm, flarepass_core::TotpAlgorithm::Sha256);

    // e0d5d8f8: StartsWith MUST check origin (never match https://example.com.evil.com!)
    let rule = UriRule {
        uri: "https://example.com".into(),
        match_mode: UriMatchMode::StartsWith,
    };
    assert_eq!(match_uri_rule(&rule, "https://example.com/login"), Some(4));
    assert_eq!(match_uri_rule(&rule, "https://example.com.evil.com/login"), None);
    assert_eq!(match_uri_rule(&rule, "http://example.com/login"), None);

    // e0d5d8f8 + differential fix: is_never_fill_url must not misread scheme or IPv6 colons as ports
    assert!(is_never_fill_url("https://sub.example.com/a", &["https://example.com".into()]));
    assert!(is_never_fill_url("http://[::1]:8080/a", &["[::1]".into()]));
    assert!(!is_never_fill_url("http://[::1]:9000/a", &["[::1]:8080".into()]));
    assert!(is_never_fill_url("http://[::1]:8080/a", &["[::1]:8080".into()]));

    // Differential fix: www. stripping must NOT collapse 2-label domains to bare TLDs or localhost
    assert_eq!(normalize_host("www.com"), Some("www.com".into()));
    assert_eq!(normalize_host("www.ck"), Some("www.ck".into()));
    assert_eq!(normalize_host("www.localhost"), Some("www.localhost".into()));
    assert!(!is_never_fill_url("https://github.com", &["www.com".into()]));
    assert_eq!(site_group_key("www.ck"), Some("www.ck".into()));

    // Differential fix: ReDoS regex guard parity
    assert_eq!(
        match_uri_rule(
            &UriRule { uri: "(a+)+$".into(), match_mode: UriMatchMode::Regex },
            "https://example.com/aaaaa"
        ),
        None
    );
    assert_eq!(
        match_uri_rule(
            &UriRule { uri: "a".repeat(161), match_mode: UriMatchMode::Regex },
            &"a".repeat(200)
        ),
        None
    );
}

#[test]
fn regression_canonical_uuid_and_kdf_bounds() {
    assert!(validate_uuid("11111111-1111-4111-8111-111111111111").is_ok());
    assert!(validate_uuid("11111111111141118111111111111111").is_err());
    assert!(validate_uuid("{11111111-1111-4111-8111-111111111111}").is_err());
    assert!(validate_uuid("urn:uuid:11111111-1111-4111-8111-111111111111").is_err());

    let over_mem = KdfParams {
        algorithm: "argon2id".into(),
        memory_kib: 524_288,
        iterations: 3,
        parallelism: 1,
        salt_b64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
    };
    assert!(over_mem.validate().is_err());
}

#[test]
fn regression_sync_engine_terminal_tombstones_atomicity_and_deterministic_conflict_contract() {
    let keys = test_keys();
    let mut state = LocalVaultState::default();

    let mut base = VaultItem::new_login("GitHub", "2026-11-29T00:00:00Z");
    base.domains = vec!["github.com".into()];
    base.username = Some("nick".into());
    base.password = Some("pw-v1".into());
    base.notes = Some("original".into());
    base.tags = vec!["dev".into()];

    let enc1 = keys.encrypt_item(&base, 1, "2026-11-29T00:00:00Z").unwrap();
    let tomb2 = keys.encrypt_tombstone(&base.id, 2, "2026-11-29T00:01:00Z").unwrap();
    let zombie3 = keys.encrypt_item(&base, 3, "2026-11-29T00:02:00Z").unwrap();

    SyncEngine::apply_pull(
        &keys,
        &mut state,
        &SyncPullResponse { latest_sync_seq: 1, items: vec![enc1.clone()] },
    )
    .unwrap();
    SyncEngine::apply_pull(
        &keys,
        &mut state,
        &SyncPullResponse { latest_sync_seq: 2, items: vec![tomb2] },
    )
    .unwrap();
    assert!(state.tombstoned.contains(&base.id));
    assert!(state.items.is_empty());

    // Attempting to resurrect tombstoned ID at rev 3 MUST be rejected atomically!
    let res = SyncEngine::apply_pull(
        &keys,
        &mut state,
        &SyncPullResponse { latest_sync_seq: 3, items: vec![zombie3] },
    );
    assert!(res.is_err());
    assert_eq!(state.last_sync_seq, 2);
    assert!(state.items.is_empty());

    // Disjoint concurrent edits preserve BOTH sides + losing password preserved in password_history
    let mut dev_a = base.clone();
    dev_a.notes = Some("edited-by-a".into());
    dev_a.tags.push("work".into());
    dev_a.password = Some("pw-from-a".into());
    dev_a.updated_at = "2026-11-29T00:05:00Z".into();

    let mut dev_b = base.clone();
    dev_b.username = Some("nick-b".into());
    dev_b.tags.push("personal".into());
    dev_b.password = Some("pw-from-b".into());
    dev_b.updated_at = "2026-11-29T00:06:00Z".into();

    let merged = SyncEngine::merge_conflicting_items(Some(&base), &dev_a, &dev_b);
    assert_eq!(merged.notes.as_deref(), Some("edited-by-a"));
    assert_eq!(merged.username.as_deref(), Some("nick-b"));
    assert_eq!(merged.password.as_deref(), Some("pw-from-b")); // later updated_at wins LWW
    assert!(merged.password_history.iter().any(|h| h.password == "pw-from-a")); // losing pw preserved!
    assert!(merged.tags.contains(&"work".into()) && merged.tags.contains(&"personal".into()));

    // Edit-vs-Tombstone race: tombstone stays terminal; local edit forked as deterministic conflict copy
    let tomb_entry = DecryptedEntry::Tombstone(flarepass_core::Tombstone {
        id: base.id.clone(),
        deleted_at: "2026-11-29T00:07:00Z".into(),
    });
    match SyncEngine::resolve_conflict(
        PendingOp::Upsert { base: Some(Box::new(base.clone())), local: Box::new(dev_a.clone()) },
        2,
        &tomb_entry,
    ) {
        ConflictResolution::AcceptTombstoneAndFork { tombstone_id, conflict_copy, .. } => {
            assert_eq!(tombstone_id, base.id);
            assert_ne!(conflict_copy.id, base.id);
            assert!(conflict_copy.title.ends_with(" (Conflict Copy)"));
            assert_eq!(conflict_copy.password.as_deref(), Some("pw-from-a"));
        }
        other => panic!("Expected AcceptTombstoneAndFork, got {other:?}"),
    }
}

#[test]
fn regression_a662e1d7_and_815f872c_search_index_and_parallel_decrypt_parity() {
    let keys = test_keys();
    let mut items = Vec::new();
    let mut encs = Vec::new();
    for i in 0..50 {
        let mut it = VaultItem::new_login(format!("Service {i}"), "2026-11-29T00:00:00Z");
        it.item_type = ItemType::Login;
        it.domains = vec![format!("svc{i}.example.com")];
        it.username = Some(format!("user{i}"));
        it.password = Some(format!("secret-{i}"));
        it.favorite = i % 5 == 0;
        if i == 10 {
            it.trashed_at = Some("2026-11-29T00:00:00Z".into());
        }
        encs.push(keys.encrypt_item(&it, 1, "2026-11-29T00:00:00Z").unwrap());
        items.push(it);
    }

    // Parallel decrypt recovers all 50 items cleanly
    let dec = keys.decrypt_entries_parallel(&encs);
    assert_eq!(dec.len(), 50);
    assert!(dec.iter().all(|r| r.is_ok()));

    // VaultItemSummary never exposes passwords
    let summary = VaultItemSummary::from(&items[0]);
    let summary_json = serde_json::to_string(&summary).unwrap();
    assert!(!summary_json.contains("secret-0"));

    // VaultSearchIndex matches search_items identically
    let index = VaultSearchIndex::build(items.iter());
    for q in ["", "Service 1", "svc25", "user7", "Service 10"] {
        let linear: Vec<&str> = search_items(&items, q).into_iter().map(|i| i.id.as_str()).collect();
        let indexed: Vec<&str> = index
            .query(SmartView::All, q, None, None)
            .into_iter()
            .map(|s| s.id.as_str())
            .collect();
        assert_eq!(indexed, linear, "Search mismatch for query {q:?}");
    }

    // match_items_for_url excludes trashed item 10
    let matched_10 = match_items_for_url(&items, "https://svc10.example.com");
    assert!(!matched_10.iter().any(|i| i.id == items[10].id));
    let matched_11 = match_items_for_url(&items, "https://svc11.example.com");
    assert_eq!(matched_11[0].id, items[11].id);
}
