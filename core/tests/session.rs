//! The unlocked-vault session every non-Rust client drives through `bridge::call`.
use flarepass_core::bridge::call;
use flarepass_core::model::domain::match_items_for_url_with_rules;
use flarepass_core::session::VaultSession;
use flarepass_core::sync::SyncPullResponse;
use flarepass_core::{UnlockedKeys, UriMatchMode, UriRule, VaultItem};
use serde_json::{Value, json};

const KEY: [u8; 32] = [7; 32];
const NONE: &[String] = &[];

fn item(id: &str, domain: &str) -> VaultItem {
    let mut it = VaultItem::new_login(format!("item {id}"), "2026-12-01T00:00:00Z");
    it.id = id.to_string();
    it.domains = vec![domain.to_string()];
    it
}

fn id(n: u8) -> String {
    format!("{n:08x}-0000-4000-8000-000000000000")
}

fn keys() -> UnlockedKeys {
    UnlockedKeys::from_parts([0; 32], KEY)
}

#[test]
fn queued_offline_delete_does_not_turn_a_later_server_edit_into_a_resurrection() {
    let mut s = VaultSession::new(KEY);
    let a = item(&id(1), "github.com");
    let rev1 = keys().encrypt_item(&a, 1, "t1").unwrap();
    s.apply_pull(&SyncPullResponse { latest_sync_seq: 1, items: vec![rev1] }).unwrap();

    // Deleted offline: hidden locally, but the server still has it live.
    s.stage(&a.id, None);
    assert!(s.get(&a.id).is_none());
    assert!(s.match_url("https://github.com/login", NONE).is_empty());

    // Another device edits it; that pull is legitimate, not a resurrection.
    let rev2 = keys().encrypt_item(&a, 2, "t2").unwrap();
    s.apply_pull(&SyncPullResponse { latest_sync_seq: 2, items: vec![rev2] }).unwrap();
    assert!(s.get(&a.id).is_none(), "the queued delete still wins locally until it is committed");
    assert_eq!(s.server_item(&a.id).map(|i| i.id.as_str()), Some(a.id.as_str()));

    // The server's tombstone makes the id terminal.
    let tomb = keys().encrypt_tombstone(&a.id, 3, "t3").unwrap();
    s.commit(&tomb, None).unwrap();
    assert!(s.is_tombstoned(&a.id));
    let rev4 = keys().encrypt_item(&a, 4, "t4").unwrap();
    assert!(s.apply_pull(&SyncPullResponse { latest_sync_seq: 3, items: vec![rev4] }).is_err());
}

#[test]
fn commit_rejects_an_envelope_that_does_not_match_the_item() {
    let mut s = VaultSession::new(KEY);
    let a = item(&id(1), "github.com");
    let enc = keys().encrypt_item(&a, 1, "t").unwrap();
    assert!(s.commit(&enc, Some(item(&id(2), "github.com"))).is_err());
    assert!(s.commit(&enc, None).is_err(), "a live envelope cannot be committed as a delete");
    assert!(s.commit(&enc, Some(a)).is_ok());
}

#[test]
fn indexed_matching_equals_the_stateless_matcher() {
    let mut s = VaultSession::new(KEY);
    let mut items = vec![
        item(&id(1), "github.com"),
        item(&id(2), "gist.github.com"),
        item(&id(3), "192.168.1.50"),
        item(&id(4), "evil.github.io"),
        item(&id(5), "alice.github.io"),
    ];
    items[2].uris = vec![UriRule { uri: "http://192.168.1.50:8096".into(), match_mode: UriMatchMode::Host }];
    items[3].uris = vec![UriRule { uri: "^https://money\\.x\\.com/".into(), match_mode: UriMatchMode::Regex }];
    for it in &items {
        s.stage(&it.id, Some(it.clone()));
    }
    for url in [
        "https://github.com/login",
        "https://gist.github.com/x",
        "http://192.168.1.50:8096/web",
        "http://192.168.1.50:9000/web",
        "https://money.x.com/pay",
        "https://alice.github.io/",
        "https://bob.github.io/",
        "http://github.com/login",
    ] {
        let got: Vec<&str> = s.match_url(url, NONE).iter().map(|i| i.id.as_str()).collect();
        let want: Vec<&str> = match_items_for_url_with_rules(&items, url, NONE).iter().map(|i| i.id.as_str()).collect();
        assert_eq!(got, want, "{url}");
    }
}

#[test]
fn bridge_sessions_are_independent_and_closing_forgets_the_key() {
    let open = |k: [u8; 32]| -> u64 {
        let r: Value = serde_json::from_str(&call(&json!({"op": "session_open", "vault_key_b64": base64(k)}).to_string())).unwrap();
        r["result"]["handle"].as_u64().unwrap()
    };
    let (a, b) = (open([1; 32]), open([2; 32]));
    assert_ne!(a, b);
    let search = |h: u64| -> Value { serde_json::from_str(&call(&json!({"op": "session_search", "handle": h, "query": ""}).to_string())).unwrap() };
    call(&json!({"op": "session_close", "handle": b}).to_string());
    assert_eq!(search(a)["ok"], true);
    assert_eq!(search(b)["ok"], false);
    assert_eq!(search(b)["error"], "vault is locked");
    let no_handle: Value = serde_json::from_str(&call(r#"{"op":"session_search","query":""}"#)).unwrap();
    assert_eq!(no_handle["ok"], false);
    call(&json!({"op": "session_close", "handle": a}).to_string());
}

fn base64(k: [u8; 32]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(k)
}

#[test]
fn saving_a_new_password_records_the_old_one_once() {
    use flarepass_core::session::Push;
    let mut s = VaultSession::new(KEY);
    let mut a = item(&id(1), "github.com");
    a.password = Some("old".into());
    s.stage(&a.id, Some(a.clone()));
    let mut edit = a.clone();
    edit.password = Some("new".into());
    let saved = s.prepare_save(edit.clone(), "t2");
    assert_eq!(saved.password_history.iter().map(|h| h.password.as_str()).collect::<Vec<_>>(), ["old"]);
    s.stage(&a.id, Some(saved.clone()));
    // Saving again without a change adds nothing; a second change stacks newest first.
    assert_eq!(s.prepare_save(saved.clone(), "t3").password_history.len(), 1);
    let mut again = saved;
    again.password = Some("newer".into());
    let hist: Vec<String> = s.prepare_save(again, "t4").password_history.iter().map(|h| h.password.clone()).collect();
    assert_eq!(hist, ["new", "old"]);

    // 409 on an item the server deleted: a conflict copy under a deterministic new id.
    let tomb = keys().encrypt_tombstone(&a.id, 9, "t9").unwrap();
    s.commit(&tomb, None).unwrap();
    let pushes = s.plan_flush(&a.id, Some(a.clone()), None, Some(1), "t10", "t10");
    let again = s.plan_flush(&a.id, Some(a.clone()), None, Some(1), "t10", "t10");
    match (&pushes[..], &again[..]) {
        ([Push::Upsert { item: copy }], [Push::Upsert { item: same }]) => {
            assert_ne!(copy.id, a.id);
            assert_eq!(copy.id, same.id, "retries must not create a second copy");
            assert!(copy.title.ends_with(" (Conflict Copy)"));
        }
        other => panic!("{other:?}"),
    }
    assert!(s.plan_flush(&a.id, None, None, Some(1), "t10", "t10").is_empty(), "both deleted: nothing to push");
}

#[test]
fn concurrent_edits_merge_instead_of_dropping_the_other_device() {
    use flarepass_core::session::Push;
    let mut s = VaultSession::new(KEY);
    let mut base = item(&id(1), "github.com");
    base.password = Some("p1".into());
    let rev1 = keys().encrypt_item(&base, 1, "t1").unwrap();
    s.apply_pull(&SyncPullResponse { latest_sync_seq: 1, items: vec![rev1] }).unwrap();
    // Another device renames it; this one changed the password offline.
    let mut theirs = base.clone();
    theirs.title = "Renamed on phone".into();
    theirs.updated_at = "2026-12-02T00:00:00Z".into();
    let rev2 = keys().encrypt_item(&theirs, 2, "t2").unwrap();
    s.apply_pull(&SyncPullResponse { latest_sync_seq: 2, items: vec![rev2] }).unwrap();
    let mut mine = base.clone();
    mine.password = Some("p2".into());
    mine.updated_at = "2026-12-01T12:00:00Z".into();
    // Queued at revision 1; the server is at 2 by flush time, so the plan merges.
    match &s.plan_flush(&base.id, Some(mine), Some(base.clone()), Some(1), "t3", "t3")[..] {
        [Push::Upsert { item }] => {
            assert_eq!(item.title, "Renamed on phone", "the other device's rename survives");
            assert_eq!(item.password.as_deref(), Some("p2"), "this device's password change survives");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn removals_survive_a_merge_and_unmoved_servers_take_the_edit_as_is() {
    use flarepass_core::model::{PasskeyPrivateKey, PasskeyRecord};
    use flarepass_core::session::Push;
    let pk = |id: &str| PasskeyRecord {
        credential_id: id.into(),
        rp_id: "github.com".into(),
        rp_name: None,
        user_handle: "u".into(),
        user_name: "n".into(),
        user_display_name: None,
        private_key: PasskeyPrivateKey::Jwk("{}".into()),
        sign_count: 0,
        created_at: "t".into(),
    };
    let mut s = VaultSession::new(KEY);
    let mut base = item(&id(1), "github.com");
    base.passkeys = vec![pk("keep"), pk("compromised")];
    base.uris = vec![UriRule { uri: "https://github.com".into(), match_mode: UriMatchMode::BaseDomain }];
    s.apply_pull(&SyncPullResponse { latest_sync_seq: 1, items: vec![keys().encrypt_item(&base, 1, "t1").unwrap()] }).unwrap();

    // Server unmoved: the edit goes out as it is.
    let mut mine = base.clone();
    mine.passkeys = vec![pk("keep")];
    assert!(matches!(&s.plan_flush(&base.id, Some(mine.clone()), Some(base.clone()), Some(1), "t", "t")[..], [Push::Upsert { item }] if item == &mine));

    // Server renamed it meanwhile: merged, and the removed passkey stays removed.
    let mut theirs = base.clone();
    theirs.title = "Renamed".into();
    theirs.updated_at = "2026-12-31T00:00:00Z".into();
    s.apply_pull(&SyncPullResponse { latest_sync_seq: 2, items: vec![keys().encrypt_item(&theirs, 2, "t2").unwrap()] }).unwrap();
    match &s.plan_flush(&base.id, Some(mine), Some(base.clone()), Some(1), "t", "t")[..] {
        [Push::Upsert { item }] => {
            assert_eq!(item.title, "Renamed");
            assert_eq!(item.passkeys.iter().map(|p| p.credential_id.as_str()).collect::<Vec<_>>(), ["keep"]);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn merge_keeps_a_changed_field_from_the_older_side_and_duplicate_labels() {
    use flarepass_core::model::CustomField;
    use flarepass_core::sync::SyncEngine;
    let f = |l: &str, v: &str| CustomField { label: l.into(), value: v.into(), hidden: true };
    let mut base = item(&id(1), "github.com");
    base.custom_fields = vec![f("Recovery", "OLD"), f("Q", "a1"), f("Q", "a2")];
    // The server (older) changed one secret; the newer local edit only renamed the item.
    let mut server = base.clone();
    server.custom_fields[0] = f("Recovery", "NEW-SERVER-SECRET");
    server.updated_at = "2026-12-01T00:00:00Z".into();
    let mut local = base.clone();
    local.title = "Renamed".into();
    local.updated_at = "2026-12-31T00:00:00Z".into();
    let merged = SyncEngine::merge_conflicting_items(Some(&base), &local, &server);
    assert_eq!(merged.title, "Renamed");
    let fields: Vec<(&str, &str)> = merged.custom_fields.iter().map(|c| (c.label.as_str(), c.value.as_str())).collect();
    assert_eq!(fields, [("Recovery", "NEW-SERVER-SECRET"), ("Q", "a1"), ("Q", "a2")]);
}
