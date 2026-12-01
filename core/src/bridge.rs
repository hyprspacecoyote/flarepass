//! One JSON-in / JSON-out entry point over the whole core.
//!
//! Every non-Rust client (the browser extension through WASM, iOS through UniFFI) and the
//! differential oracle call [`call`] with `{"op": "...", ...}` and get back
//! `{"ok": true, "result": ...}` or `{"ok": false, "error": "..."}`. Keeping one dispatcher
//! means the vault format, domain matching, TOTP, generator and importers exist exactly once.

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::crypto::aead::{KEY_LEN, decrypt_aes_gcm, encrypt_aes_gcm};
use crate::crypto::kdf::{KdfParams, derive_master_key, split_master_key};
use crate::crypto::{
    DecryptedEntry, ENVELOPE_VERSION, EncryptedItem, PinWrappedKey, UnlockedKeys, WrappedVaultKey,
    unwrap_bytes_for_local_pin, validate_uuid, wrap_bytes_for_local_pin,
};
use crate::generator::{
    PassphraseGeneratorOptions, PasswordGeneratorOptions, generate_passphrase, generate_password,
};
use crate::import_export::{bitwarden::import_bitwarden_json, csv, ente::merge_ente_export, onepassword};
use crate::model::domain::{
    is_never_fill_url, is_valid_rp_id_for_origin, match_items_for_url_with_rules, match_uri_rule,
    normalize_host, normalize_host_with_port, site_group_key,
};
use crate::model::{TotpConfig, UriRule, VaultItem, search_items_with_trashed};
use crate::totp::{decode_base32_lenient, generate_totp_at, parse_otpauth_uri};

const VAULT_KEY_AAD: &[u8] = b"vw-v1:vault-key";

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Request {
    // ---- keys -------------------------------------------------------------------------
    DefaultKdf {},
    ValidateKdf { kdf: KdfParams },
    KdfNoDowngrade { pinned: KdfParams, incoming: KdfParams },
    DeriveMasterKey { password: String, kdf: KdfParams },
    SplitMasterKey { master_key_b64: String },
    WrapVaultKey { wrap_key_b64: String, vault_key_b64: String },
    UnwrapVaultKey { wrap_key_b64: String, wrapped: WrappedVaultKey },
    UnlockFromMaster { master_key_b64: String, wrapped: WrappedVaultKey },
    NewVaultKey { wrap_key_b64: String },
    PinWrap { payload_b64: String, pin: String },
    PinUnwrap { pin: String, blob: PinWrappedKey },
    // ---- envelopes ----------------------------------------------------------------------
    Seal { key_b64: String, plaintext_b64: String, aad: String },
    Open { key_b64: String, nonce_b64: String, ciphertext_b64: String, aad: String },
    EncryptItem { vault_key_b64: String, item: VaultItem, revision: u64, updated_at: String },
    EncryptTombstone { vault_key_b64: String, item_id: String, revision: u64, deleted_at: String },
    DecryptEntry { vault_key_b64: String, encrypted: EncryptedItem },
    DecryptEntries { vault_key_b64: String, encrypted: Vec<EncryptedItem> },
    EncryptAttachment { vault_key_b64: String, att_id: String, item_id: String, plaintext_b64: String },
    DecryptAttachment {
        vault_key_b64: String,
        att_id: String,
        item_id: String,
        nonce_b64: String,
        ciphertext_b64: String,
    },
    ValidateUuid { id: String },
    // ---- TOTP ---------------------------------------------------------------------------
    TotpGenerate { config: TotpConfig, unix_seconds: u64, rollover_threshold: u64 },
    TotpParseUri { uri: String },
    TotpDecodeBase32 { secret: String },
    // ---- domains ------------------------------------------------------------------------
    DomainNormalize { input: String },
    DomainMatchRule { rule: UriRule, target_url: String },
    DomainNeverFill { target_url: String, never_fill_domains: Vec<String> },
    DomainMatchItems { items: Vec<VaultItem>, target_url: String, never_fill_domains: Vec<String> },
    RpIdValid { rp_id: String, origin_host: String },
    SearchItems {
        items: Vec<VaultItem>,
        query: String,
        #[serde(default)]
        include_trashed: bool,
    },
    // ---- generator ----------------------------------------------------------------------
    GeneratePassword { opts: PasswordGeneratorOptions },
    GeneratePassphrase { opts: PassphraseGeneratorOptions },
    // ---- importers ----------------------------------------------------------------------
    ImportBitwarden { json: String, now: String },
    ImportOnepassword { json: String, now: String },
    ImportCsv { csv: String, now: String },
    MergeEnte { items: Vec<VaultItem>, text: String, now: String },
}

#[derive(Serialize)]
struct Response {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// Runs one request and returns the JSON response line (never panics on bad input).
pub fn call(request_json: &str) -> String {
    let resp = match serde_json::from_str::<Request>(request_json) {
        Ok(req) => match handle(req) {
            Ok(result) => Response { ok: true, result: Some(result), error: None },
            Err(e) => Response { ok: false, result: None, error: Some(e) },
        },
        Err(e) => Response { ok: false, result: None, error: Some(format!("decode request: {e}")) },
    };
    serde_json::to_string(&resp).unwrap_or_else(|_| r#"{"ok":false,"error":"encode response"}"#.into())
}

type R = Result<Value, String>;

fn err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

fn key32(b64: &str) -> Result<Zeroizing<[u8; KEY_LEN]>, String> {
    let bytes = Zeroizing::new(B64.decode(b64).map_err(err)?);
    let arr: [u8; KEY_LEN] = bytes.as_slice().try_into().map_err(|_| "key must be 32 bytes".to_string())?;
    Ok(Zeroizing::new(arr))
}

fn keys(vault_key_b64: &str) -> Result<UnlockedKeys, String> {
    Ok(UnlockedKeys::from_parts([0u8; KEY_LEN], *key32(vault_key_b64)?))
}

fn entry_json(entry: DecryptedEntry) -> Value {
    match entry {
        DecryptedEntry::Item(item) => json!({ "kind": "item", "item": item }),
        DecryptedEntry::Tombstone(t) => json!({ "kind": "tombstone", "tombstone": t }),
    }
}

fn ids(items: &[&VaultItem]) -> Value {
    json!({ "ids": items.iter().map(|i| i.id.as_str()).collect::<Vec<_>>() })
}

fn handle(req: Request) -> R {
    match req {
        Request::DefaultKdf {} => Ok(json!({ "kdf": KdfParams::default_secure().map_err(err)? })),
        Request::ValidateKdf { kdf } => kdf.validate().map(|_| json!({})).map_err(err),
        Request::KdfNoDowngrade { pinned, incoming } => {
            KdfParams::assert_no_downgrade(&pinned, &incoming).map(|_| json!({})).map_err(err)
        }
        Request::DeriveMasterKey { password, kdf } => {
            let mk = derive_master_key(&password, &kdf).map_err(err)?;
            Ok(json!({ "master_key_b64": B64.encode(*mk) }))
        }
        Request::SplitMasterKey { master_key_b64 } => {
            let (auth, wrap) = split_master_key(&*key32(&master_key_b64)?).map_err(err)?;
            Ok(json!({ "auth_key_b64": B64.encode(*auth), "wrap_key_b64": B64.encode(*wrap) }))
        }
        Request::WrapVaultKey { wrap_key_b64, vault_key_b64 } => {
            let wrap = key32(&wrap_key_b64)?;
            let vk = key32(&vault_key_b64)?;
            let (nonce_b64, ciphertext_b64) = encrypt_aes_gcm(&wrap, &*vk, VAULT_KEY_AAD).map_err(err)?;
            Ok(json!({ "wrapped": WrappedVaultKey { version: ENVELOPE_VERSION.into(), nonce_b64, ciphertext_b64 } }))
        }
        Request::UnwrapVaultKey { wrap_key_b64, wrapped } => {
            let vk = unwrap_vault_key(&*key32(&wrap_key_b64)?, &wrapped)?;
            Ok(json!({ "vault_key_b64": B64.encode(*vk) }))
        }
        Request::UnlockFromMaster { master_key_b64, wrapped } => {
            let (auth, wrap) = split_master_key(&*key32(&master_key_b64)?).map_err(err)?;
            let vk = unwrap_vault_key(&wrap, &wrapped)?;
            Ok(json!({ "auth_key_b64": B64.encode(*auth), "vault_key_b64": B64.encode(*vk) }))
        }
        Request::NewVaultKey { wrap_key_b64 } => {
            let wrap = key32(&wrap_key_b64)?;
            let vk = Zeroizing::new(crate::crypto::aead::random_bytes::<KEY_LEN>().map_err(err)?);
            let (nonce_b64, ciphertext_b64) = encrypt_aes_gcm(&wrap, &*vk, VAULT_KEY_AAD).map_err(err)?;
            let wrapped = WrappedVaultKey { version: ENVELOPE_VERSION.into(), nonce_b64, ciphertext_b64 };
            // Self-verify so a faulty wrap can never overwrite the server copy.
            if *unwrap_vault_key(&wrap, &wrapped)? != *vk {
                return Err("vault key wrap self-verification failed".into());
            }
            Ok(json!({ "vault_key_b64": B64.encode(*vk), "wrapped": wrapped }))
        }
        Request::PinWrap { payload_b64, pin } => {
            let payload = Zeroizing::new(B64.decode(payload_b64).map_err(err)?);
            Ok(json!({ "blob": wrap_bytes_for_local_pin(&payload, &pin).map_err(err)? }))
        }
        Request::PinUnwrap { pin, blob } => {
            let raw = unwrap_bytes_for_local_pin(&pin, &blob).map_err(err)?;
            Ok(json!({ "payload_b64": B64.encode(&*raw) }))
        }
        Request::Seal { key_b64, plaintext_b64, aad } => {
            let pt = Zeroizing::new(B64.decode(plaintext_b64).map_err(err)?);
            let (nonce_b64, ciphertext_b64) = encrypt_aes_gcm(&*key32(&key_b64)?, &pt, aad.as_bytes()).map_err(err)?;
            Ok(json!({ "nonce_b64": nonce_b64, "ciphertext_b64": ciphertext_b64 }))
        }
        Request::Open { key_b64, nonce_b64, ciphertext_b64, aad } => {
            let pt = Zeroizing::new(
                decrypt_aes_gcm(&*key32(&key_b64)?, &nonce_b64, &ciphertext_b64, aad.as_bytes()).map_err(err)?,
            );
            Ok(json!({ "plaintext_b64": B64.encode(&*pt) }))
        }
        Request::EncryptItem { vault_key_b64, item, revision, updated_at } => {
            let enc = keys(&vault_key_b64)?.encrypt_item(&item, revision, updated_at).map_err(err)?;
            Ok(json!({ "encrypted": enc }))
        }
        Request::EncryptTombstone { vault_key_b64, item_id, revision, deleted_at } => {
            let enc = keys(&vault_key_b64)?.encrypt_tombstone(&item_id, revision, deleted_at).map_err(err)?;
            Ok(json!({ "encrypted": enc }))
        }
        Request::DecryptEntry { vault_key_b64, encrypted } => {
            Ok(entry_json(keys(&vault_key_b64)?.decrypt_entry(&encrypted).map_err(err)?))
        }
        Request::DecryptEntries { vault_key_b64, encrypted } => {
            // All-or-nothing: one bad envelope fails the whole batch.
            let k = keys(&vault_key_b64)?;
            let mut out = Vec::with_capacity(encrypted.len());
            for enc in &encrypted {
                out.push(entry_json(k.decrypt_entry(enc).map_err(|e| format!("{}: {e}", enc.id))?));
            }
            Ok(json!({ "entries": out }))
        }
        Request::EncryptAttachment { vault_key_b64, att_id, item_id, plaintext_b64 } => {
            let pt = Zeroizing::new(B64.decode(plaintext_b64).map_err(err)?);
            let (nonce_b64, ciphertext_b64) =
                keys(&vault_key_b64)?.encrypt_attachment(&att_id, &item_id, &pt).map_err(err)?;
            Ok(json!({ "nonce_b64": nonce_b64, "ciphertext_b64": ciphertext_b64 }))
        }
        Request::DecryptAttachment { vault_key_b64, att_id, item_id, nonce_b64, ciphertext_b64 } => {
            let pt = keys(&vault_key_b64)?
                .decrypt_attachment(&att_id, &item_id, &nonce_b64, &ciphertext_b64)
                .map_err(err)?;
            Ok(json!({ "plaintext_b64": B64.encode(&*pt) }))
        }
        Request::ValidateUuid { id } => validate_uuid(&id).map(|_| json!({})).map_err(err),
        Request::TotpGenerate { config, unix_seconds, rollover_threshold } => {
            let res = generate_totp_at(&config, unix_seconds).map_err(err)?;
            let (eff, rolled_over) = res.effective_code(rollover_threshold);
            Ok(json!({
                "code": res.code,
                "next_code": res.next_code,
                "remaining_seconds": res.remaining_seconds,
                "period": res.period,
                "effective_code": eff,
                "rolled_over": rolled_over,
            }))
        }
        Request::TotpParseUri { uri } => Ok(json!({ "config": parse_otpauth_uri(&uri).map_err(err)? })),
        Request::TotpDecodeBase32 { secret } => {
            Ok(json!({ "bytes_b64": B64.encode(decode_base32_lenient(&secret).map_err(err)?) }))
        }
        Request::DomainNormalize { input } => Ok(json!({
            "host": normalize_host(&input),
            "host_with_port": normalize_host_with_port(&input),
            "site_group_key": site_group_key(&input),
        })),
        Request::DomainMatchRule { rule, target_url } => {
            Ok(json!({ "tier": match_uri_rule(&rule, &target_url).unwrap_or(0) }))
        }
        Request::DomainNeverFill { target_url, never_fill_domains } => {
            Ok(json!({ "blocked": is_never_fill_url(&target_url, &never_fill_domains) }))
        }
        Request::DomainMatchItems { items, target_url, never_fill_domains } => {
            Ok(ids(&match_items_for_url_with_rules(&items, &target_url, &never_fill_domains)))
        }
        Request::RpIdValid { rp_id, origin_host } => {
            Ok(json!({ "valid": is_valid_rp_id_for_origin(&rp_id, &origin_host) }))
        }
        Request::SearchItems { items, query, include_trashed } => {
            Ok(ids(&search_items_with_trashed(&items, &query, include_trashed)))
        }
        Request::GeneratePassword { opts } => {
            let g = generate_password(&opts).map_err(err)?;
            Ok(json!({ "value": g.value, "entropy_bits": g.entropy_bits, "score": g.score }))
        }
        Request::GeneratePassphrase { opts } => {
            let g = generate_passphrase(&opts).map_err(err)?;
            Ok(json!({ "value": g.value, "entropy_bits": g.entropy_bits, "score": g.score }))
        }
        Request::ImportBitwarden { json, now } => {
            let r = import_bitwarden_json(&json, &now).map_err(err)?;
            Ok(json!({ "items": r.items, "warnings": r.warnings }))
        }
        Request::ImportOnepassword { json, now } => {
            let r = onepassword::import_onepassword_json(&json, &now).map_err(err)?;
            Ok(json!({ "items": r.items, "warnings": r.warnings }))
        }
        Request::ImportCsv { csv, now } => {
            let r = csv::import_generic_csv(&csv, &now).map_err(err)?;
            Ok(json!({ "items": r.items, "warnings": r.warnings }))
        }
        Request::MergeEnte { mut items, text, now } => {
            let s = merge_ente_export(&mut items, &text, &now);
            Ok(json!({
                "items": items,
                "merged": s.merged_into_existing,
                "created": s.created_new + s.ambiguous_created_new,
                "warnings": s.warnings,
            }))
        }
    }
}

fn unwrap_vault_key(wrap: &[u8; KEY_LEN], wrapped: &WrappedVaultKey) -> Result<Zeroizing<[u8; KEY_LEN]>, String> {
    if wrapped.version != ENVELOPE_VERSION {
        return Err(format!("unsupported version: {}", wrapped.version));
    }
    let raw = Zeroizing::new(
        decrypt_aes_gcm(wrap, &wrapped.nonce_b64, &wrapped.ciphertext_b64, VAULT_KEY_AAD).map_err(err)?,
    );
    let arr: [u8; KEY_LEN] =
        raw.as_slice().try_into().map_err(|_| format!("invalid unwrapped key length: {}", raw.len()))?;
    Ok(Zeroizing::new(arr))
}
