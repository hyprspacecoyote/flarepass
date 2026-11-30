use std::io::{self, BufRead, Write};

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use flarepass_core::{
    DecryptedEntry, ENVELOPE_VERSION, EncryptedItem, TotpConfig, UnlockedKeys, UriRule, VaultItem,
    WrappedVaultKey,
    crypto::{
        aead::{decrypt_aes_gcm, encrypt_aes_gcm},
        kdf::split_master_key,
    },
    model::domain::{
        is_never_fill_url, match_items_for_url_with_rules, match_uri_rule, normalize_host,
        normalize_host_with_port, site_group_key,
    },
    totp::{generate_totp_at, parse_otpauth_uri},
};

const VAULT_KEY_AAD: &[u8] = b"vw-v1:vault-key";

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Request {
    SplitMasterKey {
        master_key_b64: String,
    },
    WrapVaultKey {
        wrap_key_b64: String,
        vault_key_b64: String,
    },
    UnwrapVaultKey {
        wrap_key_b64: String,
        wrapped: WrappedVaultKey,
    },
    EncryptItem {
        vault_key_b64: String,
        item: VaultItem,
        revision: u64,
        updated_at: String,
    },
    EncryptTombstone {
        vault_key_b64: String,
        item_id: String,
        revision: u64,
        deleted_at: String,
    },
    DecryptEntry {
        vault_key_b64: String,
        encrypted: EncryptedItem,
    },
    EncryptAttachment {
        vault_key_b64: String,
        att_id: String,
        item_id: String,
        plaintext_b64: String,
    },
    DecryptAttachment {
        vault_key_b64: String,
        att_id: String,
        item_id: String,
        nonce_b64: String,
        ciphertext_b64: String,
    },
    TotpGenerate {
        config: TotpConfig,
        unix_seconds: u64,
        rollover_threshold: u64,
    },
    TotpParseUri {
        uri: String,
    },
    DomainNormalize {
        input: String,
    },
    DomainMatchRule {
        rule: UriRule,
        target_url: String,
    },
    DomainNeverFill {
        target_url: String,
        never_fill_domains: Vec<String>,
    },
    DomainMatchItems {
        items: Vec<VaultItem>,
        target_url: String,
        never_fill_domains: Vec<String>,
    },
}

#[derive(Serialize)]
struct Response {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn decode_key32(b64: &str) -> Result<[u8; 32], String> {
    let bytes = B64.decode(b64).map_err(|e| e.to_string())?;
    bytes
        .try_into()
        .map_err(|_| "key must be 32 bytes".to_string())
}

fn item_utf8_bytes_b64(item: &VaultItem) -> Value {
    json!({
        "title": B64.encode(item.title.as_bytes()),
        "username": item.username.as_deref().map(|s| B64.encode(s.as_bytes())),
        "password": item.password.as_deref().map(|s| B64.encode(s.as_bytes())),
        "notes": item.notes.as_deref().map(|s| B64.encode(s.as_bytes())),
    })
}

fn handle(req: Request) -> Result<Value, String> {
    match req {
        Request::SplitMasterKey { master_key_b64 } => {
            let mk = decode_key32(&master_key_b64)?;
            let (auth, wrap) = split_master_key(&mk).map_err(|e| e.to_string())?;
            Ok(json!({
                "auth_key_b64": B64.encode(*auth),
                "wrap_key_b64": B64.encode(*wrap),
            }))
        }
        Request::WrapVaultKey {
            wrap_key_b64,
            vault_key_b64,
        } => {
            let wrap = decode_key32(&wrap_key_b64)?;
            let vk = decode_key32(&vault_key_b64)?;
            let (nonce_b64, ciphertext_b64) =
                encrypt_aes_gcm(&wrap, &vk, VAULT_KEY_AAD).map_err(|e| e.to_string())?;
            Ok(json!({
                "wrapped": WrappedVaultKey {
                    version: ENVELOPE_VERSION.to_string(),
                    nonce_b64,
                    ciphertext_b64,
                }
            }))
        }
        Request::UnwrapVaultKey {
            wrap_key_b64,
            wrapped,
        } => {
            if wrapped.version != ENVELOPE_VERSION {
                return Err(format!("unsupported version: {}", wrapped.version));
            }
            let wrap = decode_key32(&wrap_key_b64)?;
            let raw = decrypt_aes_gcm(&wrap, &wrapped.nonce_b64, &wrapped.ciphertext_b64, VAULT_KEY_AAD)
                .map_err(|e| e.to_string())?;
            if raw.len() != 32 {
                return Err(format!("invalid unwrapped key length: {}", raw.len()));
            }
            Ok(json!({ "vault_key_b64": B64.encode(raw) }))
        }
        Request::EncryptItem {
            vault_key_b64,
            item,
            revision,
            updated_at,
        } => {
            let vk = decode_key32(&vault_key_b64)?;
            let keys = UnlockedKeys::from_parts([0u8; 32], vk);
            let enc = keys
                .encrypt_item(&item, revision, updated_at)
                .map_err(|e| e.to_string())?;
            Ok(json!({ "encrypted": enc }))
        }
        Request::EncryptTombstone {
            vault_key_b64,
            item_id,
            revision,
            deleted_at,
        } => {
            let vk = decode_key32(&vault_key_b64)?;
            let keys = UnlockedKeys::from_parts([0u8; 32], vk);
            let enc = keys
                .encrypt_tombstone(&item_id, revision, deleted_at)
                .map_err(|e| e.to_string())?;
            Ok(json!({ "encrypted": enc }))
        }
        Request::DecryptEntry {
            vault_key_b64,
            encrypted,
        } => {
            let vk = decode_key32(&vault_key_b64)?;
            let keys = UnlockedKeys::from_parts([0u8; 32], vk);
            let entry = keys.decrypt_entry(&encrypted).map_err(|e| e.to_string())?;
            match entry {
                DecryptedEntry::Item(item) => Ok(json!({
                    "kind": "item",
                    "item": item,
                    "utf8_b64": item_utf8_bytes_b64(&item),
                })),
                DecryptedEntry::Tombstone(tomb) => Ok(json!({
                    "kind": "tombstone",
                    "tombstone": tomb,
                })),
            }
        }
        Request::EncryptAttachment {
            vault_key_b64,
            att_id,
            item_id,
            plaintext_b64,
        } => {
            let vk = decode_key32(&vault_key_b64)?;
            let keys = UnlockedKeys::from_parts([0u8; 32], vk);
            let pt = B64.decode(&plaintext_b64).map_err(|e| e.to_string())?;
            let (nonce_b64, ciphertext_b64) = keys
                .encrypt_attachment(&att_id, &item_id, &pt)
                .map_err(|e| e.to_string())?;
            Ok(json!({
                "nonce_b64": nonce_b64,
                "ciphertext_b64": ciphertext_b64,
            }))
        }
        Request::DecryptAttachment {
            vault_key_b64,
            att_id,
            item_id,
            nonce_b64,
            ciphertext_b64,
        } => {
            let vk = decode_key32(&vault_key_b64)?;
            let keys = UnlockedKeys::from_parts([0u8; 32], vk);
            let pt = keys
                .decrypt_attachment(&att_id, &item_id, &nonce_b64, &ciphertext_b64)
                .map_err(|e| e.to_string())?;
            Ok(json!({ "plaintext_b64": B64.encode(pt) }))
        }
        Request::TotpGenerate {
            config,
            unix_seconds,
            rollover_threshold,
        } => {
            let res = generate_totp_at(&config, unix_seconds).map_err(|e| e.to_string())?;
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
        Request::TotpParseUri { uri } => {
            let cfg = parse_otpauth_uri(&uri).map_err(|e| e.to_string())?;
            Ok(json!({ "config": cfg }))
        }
        Request::DomainNormalize { input } => Ok(json!({
            "host": normalize_host(&input),
            "host_with_port": normalize_host_with_port(&input),
            "site_group_key": site_group_key(&input),
        })),
        Request::DomainMatchRule { rule, target_url } => Ok(json!({
            "tier": match_uri_rule(&rule, &target_url).unwrap_or(0),
        })),
        Request::DomainNeverFill {
            target_url,
            never_fill_domains,
        } => Ok(json!({
            "blocked": is_never_fill_url(&target_url, &never_fill_domains),
        })),
        Request::DomainMatchItems {
            items,
            target_url,
            never_fill_domains,
        } => {
            let matched = match_items_for_url_with_rules(&items, &target_url, &never_fill_domains);
            let ids: Vec<&str> = matched.iter().map(|i| i.id.as_str()).collect();
            Ok(json!({ "ids": ids }))
        }
    }
}

fn main() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());

    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<Request>(trimmed) {
            Ok(req) => match handle(req) {
                Ok(result) => Response {
                    ok: true,
                    result: Some(result),
                    error: None,
                },
                Err(e) => Response {
                    ok: false,
                    result: None,
                    error: Some(e),
                },
            },
            Err(e) => Response {
                ok: false,
                result: None,
                error: Some(format!("decode request: {e}")),
            },
        };
        let _ = serde_json::to_writer(&mut out, &resp);
        let _ = writeln!(out);
        let _ = out.flush();
    }
}
