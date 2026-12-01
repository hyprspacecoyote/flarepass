pub mod bridge;
pub mod session;
#[cfg(feature = "spec")]
pub mod spec;
pub mod crypto;
pub mod error;
pub mod generator;
mod generator_words;
pub mod health;
pub mod import_export;
pub mod json;
pub mod model;
pub mod sync;
pub mod totp;

pub use crypto::{
    DecryptedEntry, ENVELOPE_VERSION, EncryptedItem, PinWrappedKey, Tombstone, UnlockedKeys,
    WrappedVaultKey, create_vault_keys, kdf::KdfParams, unlock_vault_keys,
    unlock_vault_keys_with_master, unwrap_bytes_for_local_pin, unwrap_local_pin,
    wrap_bytes_for_local_pin,
};
pub use error::{Result, VaultError};
pub use generator::{
    GeneratedSecret, GeneratorHistoryEntry, PassphraseGeneratorOptions, PasswordGeneratorOptions,
    generate_passphrase, generate_password,
};
pub use health::{
    PasswordStrength, evaluate_password_strength, hibp_sha1_prefix_and_suffix,
    parse_hibp_range_response,
};
pub use model::{
    AgentPolicy, AttachmentMeta, CardDetails, CustomField, IdentityDetails, ItemType,
    PasskeyPrivateKey, PasskeyRecord, PasswordHistoryEntry, SshKeyDetails, TotpAlgorithm,
    TotpConfig, UriMatchMode, UriRule, VaultItem, VaultItemSummary,
    domain::{
        is_never_fill_url, match_items_for_url, match_items_for_url_with_rules, match_uri_rule,
        normalize_host_with_port, normalize_server_origin,
    },
    index::VaultSearchIndex,
    organize::{
        DEFAULT_TRASH_RETENTION_DAYS, SmartView, TagCount, VaultHealthReport,
        analyze_vault_health, analyze_vault_health_cached, compute_tag_counts,
        expired_trash_item_ids, filter_smart_view,
    },
    search_items,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{create_vault_keys_for_tests, unlock_vault_keys_for_tests};
    use crate::import_export::{
        bitwarden::import_bitwarden_json,
        ente::merge_ente_export,
        export_encrypted_backup, restore_encrypted_backup_for_tests,
    };
    use crate::model::domain::{
        group_items_by_site, match_items_for_url, normalize_host, site_group_key,
    };
    use crate::sync::{LocalVaultState, SyncEngine, SyncPullResponse};
    use crate::totp::{generate_totp_at, parse_otpauth_uri};

    #[test]
    fn crypto_roundtrip_aad_deleted_binding_and_kdf_downgrade_rejection() {
        let weak_kdf = KdfParams::fast_for_tests().unwrap();
        // Production KDF validation must reject weak params.
        assert!(weak_kdf.validate().is_err());
        assert!(create_vault_keys("pw", &weak_kdf).is_err());

        let strong_kdf = KdfParams::default_secure().unwrap();
        assert!(strong_kdf.validate().is_ok());
        assert!(KdfParams::assert_no_downgrade(&strong_kdf, &weak_kdf).is_err());

        let (keys, wrapped) = create_vault_keys_for_tests("correct-horse", &weak_kdf).unwrap();
        let mut item = VaultItem::new_login("GitHub", "2026-11-29T00:00:00Z");
        item.domains = vec!["github.com".into()];
        item.username = Some("nick".into());
        item.password = Some("s3cr3t!".into());

        let enc = keys.encrypt_item(&item, 1, "2026-11-29T00:01:00Z").unwrap();
        assert_eq!(keys.decrypt_item(&enc).unwrap(), item);

        // Wrong password fails.
        assert!(unlock_vault_keys_for_tests("wrong", &weak_kdf, &wrapped).is_err());

        // Flipping `deleted` flag must fail AAD authentication!
        let mut flipped_del = enc.clone();
        flipped_del.deleted = true;
        assert!(keys.decrypt_entry(&flipped_del).is_err());

        // Tampering with revision must fail AAD authentication!
        let mut tampered_rev = enc.clone();
        tampered_rev.revision = 2;
        assert!(keys.decrypt_entry(&tampered_rev).is_err());

        // Tombstone roundtrip + SyncEngine rollback rejection.
        let mut state = LocalVaultState::default();
        let pull1 = SyncPullResponse {
            latest_sync_seq: 1,
            items: vec![enc.clone()],
        };
        let out1 = SyncEngine::apply_pull(&keys, &mut state, &pull1).unwrap();
        assert_eq!(out1.upserted_ids, vec![item.id.clone()]);

        let tomb = keys
            .encrypt_tombstone(&item.id, 2, "2026-11-29T00:02:00Z")
            .unwrap();
        let pull2 = SyncPullResponse {
            latest_sync_seq: 2,
            items: vec![tomb],
        };
        let out2 = SyncEngine::apply_pull(&keys, &mut state, &pull2).unwrap();
        assert_eq!(out2.deleted_ids, vec![item.id.clone()]);
        assert!(state.items.is_empty());

        // Replaying rev 1 after rev 2 must be rejected as a rollback!
        let replay_pull = SyncPullResponse {
            latest_sync_seq: 3,
            items: vec![enc],
        };
        assert!(SyncEngine::apply_pull(&keys, &mut state, &replay_pull).is_err());
    }

    #[test]
    fn totp_rfc6238_sha1_vector_and_otpauth_parse() {
        let uri = "otpauth://totp/GitHub:nick%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub&digits=8&period=30&algorithm=SHA1";
        let cfg = parse_otpauth_uri(uri).unwrap();
        assert_eq!(cfg.issuer.as_deref(), Some("GitHub"));
        assert_eq!(cfg.account.as_deref(), Some("nick@example.com"));
        assert_eq!(cfg.digits, 8);

        let code = generate_totp_at(&cfg, 59).unwrap();
        assert_eq!(code.code, "94287082");
        assert_eq!(code.remaining_seconds, 1);
    }

    #[test]
    fn domain_normalization_rejects_mobile_app_schemes_and_ranks_correctly() {
        assert_eq!(
            normalize_host("https://WWW.Money.X.com:443/pay"),
            Some("money.x.com".into())
        );
        assert_eq!(normalize_host("androidapp://com.foo.app"), None);
        assert_eq!(normalize_host("iosapp://com.foo.app"), None);
        assert_eq!(site_group_key("https://money.x.com/pay"), Some("x.com".into()));
        assert_eq!(
            site_group_key("https://app.example.co.uk"),
            Some("example.co.uk".into())
        );

        let mut work = VaultItem::new_login("X Work", "2026-11-29T00:00:00Z");
        work.domains = vec!["x.com".into()];
        let mut personal = VaultItem::new_login("X Personal", "2026-11-29T00:00:00Z");
        personal.domains = vec!["x.com".into()];
        personal.preferred_for_domain = true;
        let mut money = VaultItem::new_login("X Money", "2026-11-29T00:00:00Z");
        money.domains = vec!["money.x.com".into()];

        let items = vec![work, personal, money];
        let grouped = group_items_by_site(&items);
        assert_eq!(grouped.get("x.com").unwrap().len(), 3);
        assert_eq!(grouped.get("x.com").unwrap()[0].title, "X Personal");

        let matched = match_items_for_url(&items, "https://money.x.com/send");
        assert_eq!(matched[0].title, "X Money");
        assert_eq!(matched[1].title, "X Personal");
        assert_eq!(matched[2].title, "X Work");
    }

    #[test]
    fn bitwarden_import_ente_safe_merge_and_backup_partial_recovery() {
        let bw_json = r#"{
            "encrypted": false,
            "folders": [{ "id": "f1", "name": "Dev" }],
            "items": [{
                "id": "11111111-1111-4111-8111-111111111111",
                "type": 1,
                "name": "GitHub",
                "favorite": true,
                "folderId": "f1",
                "login": {
                    "uris": [
                        { "uri": "https://github.com/login" },
                        { "uri": "androidapp://com.github.android" }
                    ],
                    "username": "nick@example.com",
                    "password": "pw1"
                }
            }, {
                "id": "22222222-2222-4222-8222-222222222222",
                "type": 1,
                "name": "Dropbox",
                "login": {
                    "uris": [{ "uri": "https://dropbox.com" }],
                    "username": "nick@example.com",
                    "password": "pw2"
                }
            }]
        }"#;

        let report = import_bitwarden_json(bw_json, "2026-11-29T00:00:00Z").unwrap();
        let mut items = report.items;
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].domains, vec!["github.com"]);
        assert_eq!(items[0].app_ids, vec!["androidapp://com.github.android"]);

        // "X" must NOT match "Dropbox"! And unsupported hotp line must warn, not abort.
        let ente_txt = "\
otpauth://totp/GitHub:nick%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub
otpauth://totp/X:nick%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=X
otpauth://hotp/Legacy:nick?secret=JBSWY3DPEHPK3PXP
";
        let summary = merge_ente_export(&mut items, ente_txt, "2026-11-29T01:00:00Z");
        assert_eq!(summary.merged_into_existing, 1);
        assert_eq!(summary.created_new, 1);
        assert_eq!(summary.skipped_lines, 1);
        assert!(items[0].totp.is_some());
        assert!(items[1].totp.is_none(), "X must not merge into Dropbox");

        let kdf = KdfParams::fast_for_tests().unwrap();
        let (keys, wrapped) = create_vault_keys_for_tests("backup-pass", &kdf).unwrap();
        let pairs: Vec<(&VaultItem, u64)> = items.iter().map(|i| (i, 1)).collect();
        let mut backup =
            export_encrypted_backup(&keys, kdf, wrapped, &pairs, "2026-11-29T02:00:00Z").unwrap();
        // Corrupt one item; restore should still recover the other 2 items cleanly.
        backup.items[1].ciphertext_b64 = "AAAA".into();
        let restored = restore_encrypted_backup_for_tests(&backup, "backup-pass").unwrap();
        assert_eq!(restored.items.len(), 2);
        assert_eq!(restored.failed_item_ids.len(), 1);
    }

    #[test]
    fn golden_vector_cross_platform_vw_v1_compatibility() {
        use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
        use zeroize::Zeroizing;

        #[derive(serde::Deserialize)]
        struct Golden {
            master_key_b64: String,
            expected_auth_key_b64: String,
            wrapped_vault_key: WrappedVaultKey,
            encrypted_item: EncryptedItem,
            expected_title: String,
            expected_password: String,
        }

        let raw = include_str!("../../test-vectors/vw-v1-golden.json");
        let g: Golden = serde_json::from_str(raw).unwrap();
        let master_bytes: [u8; 32] = B64.decode(&g.master_key_b64).unwrap().try_into().unwrap();
        let keys = unlock_vault_keys_with_master(&Zeroizing::new(master_bytes), &g.wrapped_vault_key).unwrap();
        assert_eq!(*keys.auth_key_b64(), g.expected_auth_key_b64);

        let item = keys.decrypt_item(&g.encrypted_item).unwrap();
        assert_eq!(item.title, g.expected_title);
        assert_eq!(item.password.as_deref(), Some(g.expected_password.as_str()));
    }

    #[test]
    fn generator_totp_rollover_uri_rules_trash_history_hibp_and_attachments() {
        // 1. Password & Passphrase generator
        let pw = generate_password(&PasswordGeneratorOptions {
            length: 24,
            min_digits: 3,
            min_symbols: 3,
            exclude_ambiguous: true,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(pw.value.len(), 24);
        assert!(!pw.value.chars().any(|c| "0OIl1".contains(c)));
        assert!(pw.value.chars().filter(|c| c.is_ascii_digit()).count() >= 3);

        let phrase = generate_passphrase(&PassphraseGeneratorOptions {
            word_count: 5,
            separator: "-".into(),
            capitalize: true,
            include_number: true,
        })
        .unwrap();
        assert_eq!(phrase.value.split('-').count(), 5);
        assert!(phrase.value.chars().any(|c| c.is_ascii_digit()));

        // 2. Ente-style TOTP rollover (at t=59, remaining=1s <= 5s -> effective_code returns next_code)
        let cfg = parse_otpauth_uri(
            "otpauth://totp/GitHub:nick?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30",
        )
        .unwrap();
        let at_59 = generate_totp_at(&cfg, 59).unwrap();
        let at_60 = generate_totp_at(&cfg, 60).unwrap();
        assert_eq!(at_59.next_code, at_60.code);
        assert_eq!(at_59.effective_code(5), (at_60.code.as_str(), true));
        assert_eq!(at_60.effective_code(5), (at_60.code.as_str(), false));

        // 3. Per-URI Host (with port) separation + Never-Fill blocklist
        let mut jellyfin = VaultItem::new_login("Jellyfin", "2026-11-29T00:00:00Z");
        jellyfin.uris = vec![UriRule {
            uri: "http://192.168.1.50:8096".into(),
            match_mode: UriMatchMode::Host,
        }];
        let mut portainer = VaultItem::new_login("Portainer", "2026-11-29T00:00:00Z");
        portainer.uris = vec![UriRule {
            uri: "http://192.168.1.50:9000".into(),
            match_mode: UriMatchMode::Host,
        }];
        let items = vec![jellyfin.clone(), portainer];
        let matched = match_items_for_url(&items, "http://192.168.1.50:8096/web/index.html");
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].title, "Jellyfin");
        assert!(
            match_items_for_url_with_rules(
                &items,
                "http://192.168.1.50:8096/web",
                &["192.168.1.50:8096".into()]
            )
            .is_empty()
        );

        // 4. Password history + Soft-delete Trash + expiry
        jellyfin.set_password(Some("old-pass-1".into()), "2026-11-01T00:00:00Z");
        jellyfin.set_password(Some("new-pass-2".into()), "2026-11-10T00:00:00Z");
        assert_eq!(jellyfin.password_history.len(), 1);
        assert_eq!(jellyfin.password_history[0].password, "old-pass-1");
        jellyfin.trashed_at = Some("2026-10-01T00:00:00Z".into());
        assert!(filter_smart_view(&[jellyfin.clone()], SmartView::All).is_empty());
        assert_eq!(filter_smart_view(&[jellyfin.clone()], SmartView::Trash).len(), 1);
        assert_eq!(
            expired_trash_item_ids(&[jellyfin.clone()], "2026-11-01T00:00:00Z"),
            vec![jellyfin.id.clone()]
        );

        // 5. HIBP k-anonymity SHA-1 prefix/suffix + range response parsing
        let (prefix, suffix) = hibp_sha1_prefix_and_suffix("password");
        assert_eq!(prefix, "5BAA6");
        assert_eq!(suffix, "1E4C9B93F3F0682250B6CF8331B7EE68FD8");
        let body = format!("{suffix}:999999\r\n00000000000000000000000000000000000:0\r\n");
        assert_eq!(parse_hibp_range_response(&body, &suffix), 999999);

        // 6. Encrypted attachment roundtrip + AAD item-binding check
        let kdf = KdfParams::fast_for_tests().unwrap();
        let (keys, _) = create_vault_keys_for_tests("pw", &kdf).unwrap();
        let att_id = uuid::Uuid::new_v4().to_string();
        let other_item_id = uuid::Uuid::new_v4().to_string();
        let (nonce, ct) = keys
            .encrypt_attachment(&att_id, &jellyfin.id, b"recovery-codes-1234")
            .unwrap();
        assert_eq!(
            keys.decrypt_attachment(&att_id, &jellyfin.id, &nonce, &ct).unwrap(),
            b"recovery-codes-1234"
        );
        assert!(keys.decrypt_attachment(&att_id, &other_item_id, &nonce, &ct).is_err());
    }

    #[test]
    fn redteam_hostile_server_sync_and_crypto_invariants() {
        let kdf = KdfParams::fast_for_tests().unwrap();
        let (keys, wrapped) = create_vault_keys_for_tests("redteam-master-pw", &kdf).unwrap();
        let (other_keys, _) = create_vault_keys_for_tests("attacker-pw", &kdf).unwrap();

        let mut item_a = VaultItem::new_login("Bank A", "2026-11-29T00:00:00Z");
        item_a.password = Some("UltraSecret-BankA-99!".into());
        let mut item_b = VaultItem::new_login("Bank B", "2026-11-29T00:00:00Z");
        item_b.password = Some("UltraSecret-BankB-88!".into());

        let enc_a1 = keys.encrypt_item(&item_a, 1, "2026-11-29T00:00:00Z").unwrap();
        let enc_b1 = keys.encrypt_item(&item_b, 1, "2026-11-29T00:00:00Z").unwrap();
        let tomb_a2 = keys.encrypt_tombstone(&item_a.id, 2, "2026-11-29T00:01:00Z").unwrap();

        // 1. Compromised Worker cannot decrypt item or unwrap VaultKey with wrong key
        assert!(other_keys.decrypt_entry(&enc_a1).is_err());
        assert!(unlock_vault_keys_for_tests("wrong-password", &kdf, &wrapped).is_err());

        // 2. Ciphertext swap between item IDs fails AAD verification
        let mut swapped = enc_a1.clone();
        swapped.id = item_b.id.clone();
        assert!(keys.decrypt_entry(&swapped).is_err());

        // 3. Revision tampering fails AAD verification
        let mut bumped = enc_a1.clone();
        bumped.revision = 2;
        assert!(keys.decrypt_entry(&bumped).is_err());

        // 4. Flipping deleted flag on live item or tombstone fails AAD verification
        let mut flipped_tomb = tomb_a2.clone();
        flipped_tomb.deleted = false;
        assert!(keys.decrypt_entry(&flipped_tomb).is_err());

        // 5. Intra-batch tombstone resurrection & revision rollback rejected atomically
        let mut state = LocalVaultState::default();
        let hostile_intra_batch = SyncPullResponse {
            latest_sync_seq: 5,
            items: vec![tomb_a2.clone(), enc_a1.clone()],
        };
        assert!(SyncEngine::apply_pull(&keys, &mut state, &hostile_intra_batch).is_err());
        assert_eq!(state.last_sync_seq, 0);
        assert!(state.items.is_empty());

        // 6. Duplicate same-revision entry in one batch rejected
        let hostile_dup = SyncPullResponse {
            latest_sync_seq: 2,
            items: vec![enc_b1.clone(), enc_b1.clone()],
        };
        assert!(SyncEngine::apply_pull(&keys, &mut state, &hostile_dup).is_err());
        assert_eq!(state.last_sync_seq, 0);

        // 7. Invalid revision 0 rejected even if encrypted with rev=0
        let enc_rev0 = keys.encrypt_item(&item_b, 0, "2026-11-29T00:00:00Z").unwrap();
        let hostile_rev0 = SyncPullResponse {
            latest_sync_seq: 1,
            items: vec![enc_rev0],
        };
        assert!(SyncEngine::apply_pull(&keys, &mut state, &hostile_rev0).is_err());

        // 8. Cross-pull tombstone resurrection & stale version replay rejected
        SyncEngine::apply_pull(
            &keys,
            &mut state,
            &SyncPullResponse {
                latest_sync_seq: 2,
                items: vec![enc_a1.clone(), tomb_a2.clone()],
            },
        )
        .unwrap();
        assert!(!state.items.contains_key(&item_a.id));
        assert_eq!(state.revisions.get(&item_a.id), Some(&2));

        // Attempt to resurrect A by replaying rev 1 at higher sync_seq
        let resurrect_pull = SyncPullResponse {
            latest_sync_seq: 3,
            items: vec![enc_a1.clone()],
        };
        assert!(SyncEngine::apply_pull(&keys, &mut state, &resurrect_pull).is_err());
        assert!(!state.items.contains_key(&item_a.id));
        assert_eq!(state.last_sync_seq, 2);

        // Attempt sync_seq cursor regression
        let seq_regress = SyncPullResponse {
            latest_sync_seq: 1,
            items: vec![],
        };
        assert!(SyncEngine::apply_pull(&keys, &mut state, &seq_regress).is_err());

        // 9. Attachment forgery / cross-item swap / cross-id swap rejected
        let att_id = uuid::Uuid::new_v4().to_string();
        let other_att_id = uuid::Uuid::new_v4().to_string();
        let (att_nonce, att_ct) = keys
            .encrypt_attachment(&att_id, &item_a.id, b"top-secret-keyfile")
            .unwrap();
        assert!(keys.decrypt_attachment(&att_id, &item_b.id, &att_nonce, &att_ct).is_err());
        assert!(keys.decrypt_attachment(&other_att_id, &item_a.id, &att_nonce, &att_ct).is_err());
        assert!(other_keys.decrypt_attachment(&att_id, &item_a.id, &att_nonce, &att_ct).is_err());

        // 10. KDF downgrade & policy bounds (Argon2id >= 64 MiB, >= 3 iter, 16..=64 byte salt)
        let pinned = KdfParams::default_secure().unwrap();
        assert!(pinned.validate().is_ok());
        for bad in [
            KdfParams { memory_kib: 65_535, ..pinned.clone() },
            KdfParams { memory_kib: 16_384, ..pinned.clone() },
            KdfParams { iterations: 2, ..pinned.clone() },
            KdfParams { iterations: 0, ..pinned.clone() },
            KdfParams { parallelism: 0, ..pinned.clone() },
            KdfParams { algorithm: "pbkdf2".into(), ..pinned.clone() },
            KdfParams { salt_b64: "c2hvcnQ=".into(), ..pinned.clone() },
            KdfParams { salt_b64: base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [7u8; 65]), ..pinned.clone() },
        ] {
            assert!(bad.validate().is_err(), "expected KDF policy rejection for {bad:?}");
            assert!(KdfParams::assert_no_downgrade(&pinned, &bad).is_err());
        }
        // Downgrade below stronger pinned params (128 MiB -> 64 MiB) must also fail
        let strong_pinned = KdfParams { memory_kib: 131_072, iterations: 4, ..pinned.clone() };
        assert!(KdfParams::assert_no_downgrade(&strong_pinned, &pinned).is_err());
    }

    #[test]
    fn redteam_secret_hygiene_debug_redaction_and_idn_psl_isolation() {
        let mut item = VaultItem::new_login("Corp SSO", "2026-11-29T00:00:00Z");
        item.password = Some("CANARY_PW_9f8e7d6c".into());
        item.notes = Some("CANARY_NOTE_5a4b3c".into());
        item.totp = Some(TotpConfig {
            secret: "JBSWY3DPEHPK3PXP".into(),
            issuer: Some("Corp".into()),
            account: Some("alice".into()),
            digits: 6,
            period: 30,
            algorithm: TotpAlgorithm::Sha1,
        });
        item.card = Some(CardDetails {
            cardholder_name: Some("Alice".into()),
            number: Some("4111222233334444".into()),
            brand: Some("Visa".into()),
            exp_month: Some("12".into()),
            exp_year: Some("2029".into()),
            code: Some("987".into()),
        });
        item.ssh_key = Some(SshKeyDetails {
            public_key: Some("ssh-ed25519 AAAA...".into()),
            private_key: Some("CANARY_SSH_PRIVKEY".into()),
            fingerprint: Some("SHA256:abc".into()),
        });
        item.custom_fields = vec![CustomField {
            label: "API Secret".into(),
            value: "CANARY_CUSTOM_SECRET".into(),
            hidden: true,
        }];
        item.set_password(Some("CANARY_PW_NEW_1122".into()), "2026-11-29T00:02:00Z");

        let dbg = format!("{item:?}");
        for canary in [
            "CANARY_PW_9f8e7d6c",
            "CANARY_PW_NEW_1122",
            "CANARY_NOTE_5a4b3c",
            "JBSWY3DPEHPK3PXP",
            "4111222233334444",
            "987",
            "CANARY_SSH_PRIVKEY",
            "CANARY_CUSTOM_SECRET",
        ] {
            assert!(!dbg.contains(canary), "Debug output leaked canary {canary}: {dbg}");
        }

        // UnlockedKeys Debug must never leak key bytes
        let keys = UnlockedKeys::from_parts([0xAB; 32], [0xCD; 32]);
        let kdbg = format!("{keys:?}");
        assert!(kdbg.contains("REDACTED"));
        assert!(!kdbg.contains("171") && !kdbg.contains("205"));

        // VaultItemSummary JSON must never contain secrets
        let summary_json = serde_json::to_string(&VaultItemSummary::from(&item)).unwrap();
        assert!(!summary_json.contains("CANARY_"));
        assert!(!summary_json.contains("JBSWY3DPEHPK3PXP"));

        // GeneratedSecret & GeneratorHistoryEntry Debug redaction
        let generated = generate_password(&PasswordGeneratorOptions::default()).unwrap();
        assert!(!format!("{generated:?}").contains(&generated.value));

        // IDN / Punycode lookalike & private PSL domain isolation
        let mut paypal = VaultItem::new_login("PayPal", "2026-11-29T00:00:00Z");
        paypal.domains = vec!["paypal.com".into()];
        let mut gh_pages = VaultItem::new_login("Alice Pages", "2026-11-29T00:00:00Z");
        gh_pages.domains = vec!["alice.github.io".into()];
        let pool = vec![paypal, gh_pages];

        // Cyrillic 'р' (U+0440) + 'а' (U+0430) lookalike must NEVER match paypal.com
        assert!(match_items_for_url(&pool, "https://\u{0440}\u{0430}ypal.com/login").is_empty());
        assert!(match_items_for_url(&pool, "https://paypal.com.evil.com/login").is_empty());
        // Private PSL suffix isolation: evil.github.io must NEVER match alice.github.io
        assert!(match_items_for_url(&pool, "https://evil.github.io/").is_empty());
        assert_eq!(match_items_for_url(&pool, "https://alice.github.io/").len(), 1);
    }
}
