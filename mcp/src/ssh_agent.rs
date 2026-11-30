use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Result, anyhow};
use rsa::traits::PublicKeyParts;
use signature::{RandomizedSigner, SignatureEncoding, Signer, Verifier};
use ssh_key::{
    Algorithm, HashAlg, PrivateKey, PublicKey, Signature,
    private::KeypairData,
    public::KeyData as PublicKeyData,
    rand_core::OsRng,
};
use flarepass_core::{AgentPolicy, ItemType};

use crate::approval::{log_audit, prompt_ssh_approval, sanitize_dialog_text};
use crate::storage::LocalStore;

// OpenSSH Agent Protocol constants (draft-miller-ssh-agent).
pub const SSH_AGENT_FAILURE: u8 = 5;
pub const SSH_AGENT_SUCCESS: u8 = 6;
pub const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
pub const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
pub const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
pub const SSH_AGENT_SIGN_RESPONSE: u8 = 14;
pub const SSH_AGENTC_EXTENSION: u8 = 27;

pub const SSH_AGENT_RSA_SHA2_256: u32 = 0x02;
pub const SSH_AGENT_RSA_SHA2_512: u32 = 0x04;

/// Matches OpenSSH's `AGENT_MAX_LEN` (256 KiB) to prevent memory exhaustion from a local peer.
pub const MAX_AGENT_MSG_BYTES: usize = 262_144;
const MAX_AUDIT_CONTEXT_CHARS: usize = 200;
const MIN_RSA_BITS: usize = 2048;

#[cfg(unix)]
const MAX_CONCURRENT_CLIENTS: usize = 16;
#[cfg(unix)]
const CLIENT_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// Default socket path: `~/.flarepass/agent.sock` (no spaces on macOS, well under 104-byte sun_path).
/// When an explicit `--config-dir` is passed, uses `<config_dir>/agent.sock`.
pub fn default_socket_path(explicit_config_dir: Option<&Path>) -> PathBuf {
    if let Some(dir) = explicit_config_dir {
        return dir.join("agent.sock");
    }
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".flarepass")
        .join("agent.sock")
}

struct WireReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos == self.buf.len()
    }

    fn read_u8(&mut self) -> Result<u8> {
        let b = *self
            .buf
            .get(self.pos)
            .ok_or_else(|| anyhow!("Truncated SSH agent message (u8)"))?;
        self.pos += 1;
        Ok(b)
    }

    fn read_u32(&mut self) -> Result<u32> {
        let end = self
            .pos
            .checked_add(4)
            .ok_or_else(|| anyhow!("Offset overflow"))?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or_else(|| anyhow!("Truncated SSH agent message (u32)"))?;
        self.pos = end;
        Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    fn read_bytes(&mut self) -> Result<&'a [u8]> {
        let len = self.read_u32()? as usize;
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| anyhow!("Length overflow"))?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or_else(|| anyhow!("Truncated SSH agent string"))?;
        self.pos = end;
        Ok(slice)
    }
}

struct WireWriter {
    buf: Vec<u8>,
}

impl WireWriter {
    fn new() -> Self {
        Self { buf: Vec::new() }
    }

    fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn write_bytes(&mut self, data: &[u8]) -> Result<()> {
        let len = u32::try_from(data.len()).map_err(|_| anyhow!("Wire string exceeds u32"))?;
        self.write_u32(len);
        self.buf.extend_from_slice(data);
        Ok(())
    }

    fn write_str(&mut self, s: &str) -> Result<()> {
        self.write_bytes(s.as_bytes())
    }

    fn into_vec(self) -> Vec<u8> {
        self.buf
    }
}

pub(crate) fn read_frame<R: Read>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_AGENT_MSG_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("SSH agent frame length out of bounds: {len}"),
        ));
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    Ok(Some(payload))
}

pub(crate) fn write_frame<W: Write>(writer: &mut W, payload: &[u8]) -> io::Result<()> {
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Response too large"))?;
    writer.write_all(&len.to_be_bytes())?;
    writer.write_all(payload)?;
    writer.flush()
}

/// Per-connection OpenSSH `session-bind@openssh.com` state.
#[derive(Default)]
pub(crate) struct SessionState {
    bindings: Vec<SessionBinding>,
}

struct SessionBinding {
    host_key_fp: String,
    session_id: Vec<u8>,
    is_forwarding: bool,
}

impl SessionState {
    fn is_forwarded(&self) -> bool {
        self.bindings.iter().any(|b| b.is_forwarding)
    }

    fn last_host_fp(&self) -> Option<&str> {
        self.bindings.last().map(|b| b.host_key_fp.as_str())
    }

    /// Per OpenSSH PROTOCOL.agent §4.7: a non-forwarding binding ties this connection to one
    /// session_id; a subsequent userauth request with a different session_id must be rejected.
    fn allows_userauth_session(&self, req_session_id: &[u8]) -> bool {
        if self.bindings.is_empty() || self.is_forwarded() {
            return true;
        }
        self.bindings
            .iter()
            .any(|b| b.session_id.as_slice() == req_session_id)
    }
}

/// Metadata for an eligible SSH key without decrypting passphrase-protected private material.
struct KeySummary {
    item_id: String,
    title: String,
    policy: AgentPolicy,
    fingerprint: String,
    public_blob: Vec<u8>,
}

fn policy_rank(p: AgentPolicy) -> u8 {
    match p {
        AgentPolicy::Allow => 0,
        AgentPolicy::Prompt => 1,
        AgentPolicy::Deny => 2,
    }
}

fn is_signable_public_key(pub_key: &PublicKey) -> bool {
    match pub_key.key_data() {
        PublicKeyData::Ed25519(_) | PublicKeyData::Ecdsa(_) => true,
        PublicKeyData::Rsa(rsa_pub) => rsa_pub
            .n
            .as_positive_bytes()
            .map(|b| {
                let leading_zeros = b.first().map(|v| v.leading_zeros() as usize).unwrap_or(0);
                b.len().saturating_mul(8).saturating_sub(leading_zeros) >= MIN_RSA_BITS
            })
            .unwrap_or(false),
        _ => false,
    }
}

/// Lists deduplicated, signable SSH keys from the local vault without running bcrypt-pbkdf on
/// passphrase-protected PEMs. Duplicate keys (identical `public_blob`) inherit the strictest
/// policy across all copies (`Deny > Prompt > Allow`); any `Deny` copy hides the key completely.
fn load_ssh_key_summaries(store: &LocalStore) -> Vec<KeySummary> {
    let Ok((keys, _)) = store.load_session_secrets() else {
        return Vec::new();
    };
    let Ok(items) = store.all_items(&keys) else {
        return Vec::new();
    };

    let mut by_blob: BTreeMap<Vec<u8>, KeySummary> = BTreeMap::new();
    for item in items {
        if item.is_trashed() || item.item_type != ItemType::SshKey {
            continue;
        }
        let Some(ref ssh) = item.ssh_key else {
            continue;
        };
        let Some(ref pem) = ssh.private_key else {
            continue;
        };
        // Parsing the OpenSSH PEM header reads the public key without decrypting the private key.
        let Ok(parsed) = PrivateKey::from_openssh(pem.trim()) else {
            continue;
        };
        if !is_signable_public_key(parsed.public_key()) {
            continue;
        }
        if parsed.is_encrypted() && item.password.as_deref().unwrap_or("").is_empty() {
            continue;
        }
        let Ok(public_blob) = parsed.public_key().to_bytes() else {
            continue;
        };
        let fingerprint = parsed.fingerprint(HashAlg::Sha256).to_string();

        by_blob
            .entry(public_blob.clone())
            .and_modify(|existing| {
                if policy_rank(item.agent_policy) > policy_rank(existing.policy) {
                    existing.policy = item.agent_policy;
                    existing.item_id = item.id.clone();
                    existing.title = item.title.clone();
                } else if policy_rank(item.agent_policy) == policy_rank(existing.policy)
                    && item.id < existing.item_id
                {
                    existing.item_id = item.id.clone();
                    existing.title = item.title.clone();
                }
            })
            .or_insert_with(|| KeySummary {
                item_id: item.id.clone(),
                title: item.title.clone(),
                policy: item.agent_policy,
                fingerprint,
                public_blob,
            });
    }

    by_blob
        .into_values()
        .filter(|k| k.policy != AgentPolicy::Deny)
        .collect()
}

/// Re-verifies the vault is still unlocked, re-checks strictest policy across duplicates, and
/// decrypts ONLY the matched private key (zeroized on drop by `ssh_key::PrivateKey`).
fn load_decrypted_key_for_signing(
    store: &LocalStore,
    target_blob: &[u8],
) -> Result<(PrivateKey, AgentPolicy)> {
    let (keys, _) = store.load_session_secrets()?;
    let items = store.all_items(&keys)?;

    let mut strictest: Option<AgentPolicy> = None;
    let mut candidate: Option<(PrivateKey, Option<String>)> = None;

    for item in items {
        if item.is_trashed() || item.item_type != ItemType::SshKey {
            continue;
        }
        let Some(ref ssh) = item.ssh_key else {
            continue;
        };
        let Some(ref pem) = ssh.private_key else {
            continue;
        };
        let Ok(parsed) = PrivateKey::from_openssh(pem.trim()) else {
            continue;
        };
        let Ok(blob) = parsed.public_key().to_bytes() else {
            continue;
        };
        if blob.as_slice() != target_blob {
            continue;
        }
        strictest = Some(match strictest {
            Some(prev) if policy_rank(prev) >= policy_rank(item.agent_policy) => prev,
            _ => item.agent_policy,
        });
        if candidate.is_none() {
            candidate = Some((parsed, item.password.clone()));
        }
    }

    let policy = strictest.ok_or_else(|| anyhow!("Matching SSH key not found"))?;
    if policy == AgentPolicy::Deny {
        return Err(anyhow!("SSH key is denied by policy"));
    }
    let (parsed, pass) = candidate.ok_or_else(|| anyhow!("Matching SSH key not found"))?;
    let decrypted = if parsed.is_encrypted() {
        let pw = pass.ok_or_else(|| anyhow!("Encrypted SSH key missing passphrase"))?;
        parsed
            .decrypt(pw.as_bytes())
            .map_err(|e| anyhow!("Failed to decrypt SSH private key: {e}"))?
    } else {
        parsed
    };
    Ok((decrypted, policy))
}

fn encode_ssh_signature(sig: &Signature) -> Result<Vec<u8>> {
    let mut w = WireWriter::new();
    w.write_str(sig.algorithm().as_str())?;
    w.write_bytes(sig.as_bytes())?;
    Ok(w.into_vec())
}

fn decode_ssh_signature(blob: &[u8]) -> Result<Signature> {
    let mut r = WireReader::new(blob);
    let algo_str = std::str::from_utf8(r.read_bytes()?)
        .map_err(|_| anyhow!("Non-UTF-8 SSH signature algorithm"))?;
    let sig_bytes = r.read_bytes()?;
    if !r.is_empty() {
        return Err(anyhow!("Trailing bytes in SSH signature blob"));
    }
    let algo = Algorithm::new(algo_str).map_err(|e| anyhow!("Unknown SSH algorithm: {e}"))?;
    Signature::new(algo, sig_bytes).map_err(|e| anyhow!("Invalid SSH signature: {e}"))
}

/// Produces an OpenSSH wire-format signature blob (`[string algo][string sig_bytes]`).
fn sign_with_key(key: &PrivateKey, data: &[u8], flags: u32) -> Result<Vec<u8>> {
    match key.key_data() {
        KeypairData::Ed25519(_) | KeypairData::Ecdsa(_) => {
            // OpenSSH ignores sign flags for non-RSA keys (Ed25519 / ECDSA).
            let sig = key
                .try_sign(data)
                .map_err(|e| anyhow!("SSH signing failed: {e}"))?;
            encode_ssh_signature(&sig)
        }
        KeypairData::Rsa(rsa_kp) => {
            let allowed_mask = SSH_AGENT_RSA_SHA2_256 | SSH_AGENT_RSA_SHA2_512;
            if flags & !allowed_mask != 0 {
                return Err(anyhow!("Unsupported RSA SSH agent sign flags: {flags:#x}"));
            }
            if flags == 0 {
                return Err(anyhow!(
                    "Refusing legacy SHA-1 ssh-rsa signature; require rsa-sha2-256 or rsa-sha2-512"
                ));
            }
            // Build `rsa::RsaPrivateKey` directly with `[p, q]` to bypass ssh-key 0.6.7's
            // upstream TryFrom bug (which passes `[p, p]`).
            let n = rsa::BigUint::from_bytes_be(
                rsa_kp
                    .public
                    .n
                    .as_positive_bytes()
                    .ok_or_else(|| anyhow!("Invalid RSA modulus"))?,
            );
            let e = rsa::BigUint::from_bytes_be(
                rsa_kp
                    .public
                    .e
                    .as_positive_bytes()
                    .ok_or_else(|| anyhow!("Invalid RSA public exponent"))?,
            );
            let d_bytes = rsa_kp
                .private
                .d
                .as_positive_bytes()
                .ok_or_else(|| anyhow!("Invalid RSA private exponent"))?;
            let p_bytes = rsa_kp
                .private
                .p
                .as_positive_bytes()
                .ok_or_else(|| anyhow!("Invalid RSA prime p"))?;
            let q_bytes = rsa_kp
                .private
                .q
                .as_positive_bytes()
                .ok_or_else(|| anyhow!("Invalid RSA prime q"))?;
            let rsa_priv = rsa::RsaPrivateKey::from_components(
                n,
                e,
                rsa::BigUint::from_bytes_be(d_bytes),
                vec![
                    rsa::BigUint::from_bytes_be(p_bytes),
                    rsa::BigUint::from_bytes_be(q_bytes),
                ],
            )
            .map_err(|err| anyhow!("Invalid RSA key components: {err}"))?;
            if rsa_priv.size().saturating_mul(8) < MIN_RSA_BITS {
                return Err(anyhow!("Refusing to sign with RSA key smaller than 2048 bits"));
            }

            // Match OpenSSH `agent_decode_alg` precedence (SHA-256 before SHA-512 if both set)
            // and use `RandomizedSigner::sign_with_rng` for RSA blinding (mitigates RUSTSEC-2023-0071).
            let (algo, sig_bytes): (&str, Vec<u8>) = if flags & SSH_AGENT_RSA_SHA2_256 != 0 {
                let sk = rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(rsa_priv);
                (
                    "rsa-sha2-256",
                    sk.sign_with_rng(&mut OsRng, data).to_bytes().to_vec(),
                )
            } else {
                let sk = rsa::pkcs1v15::SigningKey::<sha2::Sha512>::new(rsa_priv);
                (
                    "rsa-sha2-512",
                    sk.sign_with_rng(&mut OsRng, data).to_bytes().to_vec(),
                )
            };

            let mut w = WireWriter::new();
            w.write_str(algo)?;
            w.write_bytes(&sig_bytes)?;
            Ok(w.into_vec())
        }
        _ => Err(anyhow!("Unsupported SSH key algorithm")),
    }
}

pub(crate) struct ParsedSignRequest<'a> {
    pub(crate) description: String,
    pub(crate) userauth_session_id: Option<&'a [u8]>,
}

/// Extracts a safe, human-readable description of an SSH signature payload for `prompt` dialogs
/// and audit logs, supporting both standard RFC 4252 `publickey`, OpenSSH 8.9+
/// `publickey-hostbound-v00@openssh.com`, and `SSHSIG` (e.g. `git commit -S`).
pub(crate) fn parse_sign_request(data: &[u8]) -> ParsedSignRequest<'_> {
    if let Some(rest) = data.strip_prefix(b"SSHSIG") {
        let mut r = WireReader::new(rest);
        if let Ok(ns_bytes) = r.read_bytes()
            && let Ok(ns) = std::str::from_utf8(ns_bytes)
        {
            return ParsedSignRequest {
                description: format!("SSHSIG (namespace: {ns})"),
                userauth_session_id: None,
            };
        }
    }

    // RFC 4252 §7 / OpenSSH hostbound publickey userauth:
    // string session_id || byte 50 || string username || string service || string method || ...
    let mut r = WireReader::new(data);
    if let Ok(session_id) = r.read_bytes()
        && r.read_u8().ok() == Some(50)
        && let Ok(user_b) = r.read_bytes()
        && let Ok(svc_b) = r.read_bytes()
        && let Ok(method_b) = r.read_bytes()
        && let (Ok(user), Ok(svc)) = (std::str::from_utf8(user_b), std::str::from_utf8(svc_b))
    {
        if method_b == b"publickey-hostbound-v00@openssh.com" {
            // bool TRUE || string pubkey_alg || string pubkey_blob || string server_host_key_blob
            let host_fp = if r.read_u8().ok() == Some(1)
                && r.read_bytes().is_ok()
                && r.read_bytes().is_ok()
                && let Ok(host_key_blob) = r.read_bytes()
                && let Ok(host_pub) = PublicKey::from_bytes(host_key_blob)
            {
                Some(host_pub.fingerprint(HashAlg::Sha256).to_string())
            } else {
                None
            };
            let desc = match host_fp {
                Some(fp) => format!("SSH login as '{user}' ({svc}, host {fp})"),
                None => format!("SSH login as '{user}' ({svc}, hostbound)"),
            };
            return ParsedSignRequest {
                description: desc,
                userauth_session_id: Some(session_id),
            };
        }
        if method_b == b"publickey" {
            return ParsedSignRequest {
                description: format!("SSH login as '{user}' ({svc})"),
                userauth_session_id: Some(session_id),
            };
        }
    }

    ParsedSignRequest {
        description: format!("SSH signature request ({} bytes)", data.len()),
        userauth_session_id: None,
    }
}

#[cfg(test)]
pub(crate) fn describe_sign_request(data: &[u8]) -> String {
    parse_sign_request(data).description
}

/// Handles OpenSSH `session-bind@openssh.com` extension (PROTOCOL.agent §4.7).
fn handle_session_bind(r: &mut WireReader<'_>, session: &mut SessionState) -> u8 {
    let Ok(host_key_blob) = r.read_bytes() else {
        return SSH_AGENT_FAILURE;
    };
    let Ok(session_id) = r.read_bytes() else {
        return SSH_AGENT_FAILURE;
    };
    let Ok(sig_blob) = r.read_bytes() else {
        return SSH_AGENT_FAILURE;
    };
    let Ok(is_forwarding_byte) = r.read_u8() else {
        return SSH_AGENT_FAILURE;
    };
    if !r.is_empty() || (is_forwarding_byte != 0 && is_forwarding_byte != 1) {
        return SSH_AGENT_FAILURE;
    }
    let is_forwarding = is_forwarding_byte == 1;

    // A connection already bound as non-forwarding cannot be re-bound to another session.
    if !session.bindings.is_empty() && !session.is_forwarded() {
        return SSH_AGENT_FAILURE;
    }

    let Ok(host_pub) = PublicKey::from_bytes(host_key_blob) else {
        return SSH_AGENT_FAILURE;
    };
    let Ok(sig) = decode_ssh_signature(sig_blob) else {
        return SSH_AGENT_FAILURE;
    };
    if host_pub.key_data().verify(session_id, &sig).is_err() {
        return SSH_AGENT_FAILURE;
    }

    session.bindings.push(SessionBinding {
        host_key_fp: host_pub.fingerprint(HashAlg::Sha256).to_string(),
        session_id: session_id.to_vec(),
        is_forwarding,
    });
    SSH_AGENT_SUCCESS
}

/// Processes a single OpenSSH agent message frame and returns the response frame payload.
pub(crate) fn handle_agent_message<F>(
    store: &LocalStore,
    session: &mut SessionState,
    msg: &[u8],
    approver: &F,
) -> Vec<u8>
where
    F: Fn(&str, &str, &str) -> bool,
{
    let mut r = WireReader::new(msg);
    let Ok(msg_type) = r.read_u8() else {
        return vec![SSH_AGENT_FAILURE];
    };

    match msg_type {
        SSH_AGENTC_REQUEST_IDENTITIES => {
            if !r.is_empty() {
                return vec![SSH_AGENT_FAILURE];
            }
            let keys = load_ssh_key_summaries(store);
            let mut w = WireWriter::new();
            w.write_u8(SSH_AGENT_IDENTITIES_ANSWER);
            w.write_u32(keys.len() as u32);
            for k in &keys {
                if w.write_bytes(&k.public_blob).is_err() || w.write_str(&k.title).is_err() {
                    return vec![SSH_AGENT_FAILURE];
                }
            }
            w.into_vec()
        }

        SSH_AGENTC_SIGN_REQUEST => {
            let Ok(key_blob) = r.read_bytes() else {
                return vec![SSH_AGENT_FAILURE];
            };
            let Ok(data) = r.read_bytes() else {
                return vec![SSH_AGENT_FAILURE];
            };
            let Ok(flags) = r.read_u32() else {
                return vec![SSH_AGENT_FAILURE];
            };
            if !r.is_empty() {
                return vec![SSH_AGENT_FAILURE];
            }

            let parsed_req = parse_sign_request(data);
            if let Some(req_sid) = parsed_req.userauth_session_id
                && !session.allows_userauth_session(req_sid)
            {
                return vec![SSH_AGENT_FAILURE];
            }

            let summaries = load_ssh_key_summaries(store);
            let Some(matched) = summaries.iter().find(|k| k.public_blob == key_blob) else {
                return vec![SSH_AGENT_FAILURE];
            };

            let raw_context = if session.is_forwarded() {
                match session.last_host_fp() {
                    Some(fp) => format!("{} [via forwarded agent: {fp}]", parsed_req.description),
                    None => format!("{} [via forwarded agent]", parsed_req.description),
                }
            } else {
                parsed_req.description
            };
            let context = sanitize_dialog_text(&raw_context, MAX_AUDIT_CONTEXT_CHARS);
            let fields = vec!["ssh_key.private_key".to_string()];

            match matched.policy {
                AgentPolicy::Deny => {
                    let _ = log_audit(
                        store.config_dir(),
                        &matched.item_id,
                        &matched.title,
                        &fields,
                        &context,
                        "ssh_sign_denied_policy",
                    );
                    return vec![SSH_AGENT_FAILURE];
                }
                AgentPolicy::Prompt => {
                    if !approver(&matched.title, &matched.fingerprint, &context) {
                        let _ = log_audit(
                            store.config_dir(),
                            &matched.item_id,
                            &matched.title,
                            &fields,
                            &context,
                            "ssh_sign_denied_user",
                        );
                        return vec![SSH_AGENT_FAILURE];
                    }
                }
                AgentPolicy::Allow => {}
            }

            // Fail-closed audit log BEFORE decrypting or signing.
            if log_audit(
                store.config_dir(),
                &matched.item_id,
                &matched.title,
                &fields,
                &context,
                "ssh_sign_allowed",
            )
            .is_err()
            {
                return vec![SSH_AGENT_FAILURE];
            }

            // Re-verify vault is still unlocked and decrypt ONLY the matched key after approval.
            let Ok((private_key, _)) = load_decrypted_key_for_signing(store, key_blob) else {
                let _ = log_audit(
                    store.config_dir(),
                    &matched.item_id,
                    &matched.title,
                    &fields,
                    &context,
                    "ssh_sign_error",
                );
                return vec![SSH_AGENT_FAILURE];
            };

            match sign_with_key(&private_key, data, flags) {
                Ok(sig_blob) => {
                    let mut w = WireWriter::new();
                    w.write_u8(SSH_AGENT_SIGN_RESPONSE);
                    if w.write_bytes(&sig_blob).is_err() {
                        return vec![SSH_AGENT_FAILURE];
                    }
                    w.into_vec()
                }
                Err(_) => {
                    let _ = log_audit(
                        store.config_dir(),
                        &matched.item_id,
                        &matched.title,
                        &fields,
                        &context,
                        "ssh_sign_error",
                    );
                    vec![SSH_AGENT_FAILURE]
                }
            }
        }

        SSH_AGENTC_EXTENSION => {
            let Ok(ext_name) = r.read_bytes() else {
                return vec![SSH_AGENT_FAILURE];
            };
            if ext_name == b"session-bind@openssh.com" {
                vec![handle_session_bind(&mut r, session)]
            } else {
                vec![SSH_AGENT_FAILURE]
            }
        }

        // Mutating requests (ADD_IDENTITY, REMOVE_IDENTITY, LOCK, UNLOCK) return FAILURE
        // because keys are vault-managed.
        _ => vec![SSH_AGENT_FAILURE],
    }
}

#[cfg(any(unix, test))]
pub(crate) fn serve_connection<R: Read, W: Write, F>(
    store: &LocalStore,
    reader: &mut R,
    writer: &mut W,
    approver: &F,
) -> io::Result<()>
where
    F: Fn(&str, &str, &str) -> bool,
{
    let mut session = SessionState::default();
    while let Some(frame) = read_frame(reader)? {
        let resp = handle_agent_message(store, &mut session, &frame, approver);
        write_frame(writer, &resp)?;
    }
    Ok(())
}

#[cfg(unix)]
mod unix_server {
    use super::*;
    use anyhow::Context;
    use std::fs;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use std::os::unix::io::AsRawFd;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::thread;
    use std::time::Duration;

    static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

    extern "C" fn handle_shutdown_signal(_sig: libc::c_int) {
        SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
    }

    fn install_signal_handlers() {
        SHUTDOWN_REQUESTED.store(false, Ordering::SeqCst);
        unsafe {
            libc::signal(
                libc::SIGINT,
                handle_shutdown_signal as *const () as libc::sighandler_t,
            );
            libc::signal(
                libc::SIGTERM,
                handle_shutdown_signal as *const () as libc::sighandler_t,
            );
            libc::signal(
                libc::SIGHUP,
                handle_shutdown_signal as *const () as libc::sighandler_t,
            );
        }
    }

    fn verify_peer_uid(stream: &UnixStream) -> bool {
        let my_uid = unsafe { libc::geteuid() };
        let fd = stream.as_raw_fd();

        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        {
            let mut euid: libc::uid_t = 0;
            let mut egid: libc::gid_t = 0;
            let rc = unsafe { libc::getpeereid(fd, &mut euid, &mut egid) };
            rc == 0 && euid == my_uid
        }

        #[cfg(target_os = "linux")]
        {
            let mut cred = libc::ucred {
                pid: 0,
                uid: 0,
                gid: 0,
            };
            let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
            let rc = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_PEERCRED,
                    (&mut cred as *mut libc::ucred).cast(),
                    &mut len,
                )
            };
            rc == 0 && cred.uid == my_uid
        }

        #[cfg(not(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly",
            target_os = "linux"
        )))]
        {
            let _ = (fd, my_uid);
            false
        }
    }

    pub(crate) fn prepare_socket_path(raw_path: &Path) -> Result<PathBuf> {
        let socket_path = if raw_path.is_absolute() {
            raw_path.to_path_buf()
        } else {
            std::env::current_dir()?.join(raw_path)
        };

        if socket_path.as_os_str().len() >= 100 {
            return Err(anyhow!(
                "SSH agent socket path is too long ({} bytes; keep under 100 bytes for Unix sun_path): {}",
                socket_path.as_os_str().len(),
                socket_path.display()
            ));
        }

        let parent = socket_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| anyhow!("Socket path has no parent directory"))?;

        // Only create and chmod the parent directory if it doesn't already exist.
        // Never follow symlinks or mutate permissions on an existing directory we didn't create.
        if fs::symlink_metadata(parent).is_err() {
            fs::create_dir_all(parent)?;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        }

        let parent_meta = fs::symlink_metadata(parent)?;
        if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
            return Err(anyhow!(
                "Refusing to bind SSH agent socket inside non-directory or symlink: {}",
                parent.display()
            ));
        }
        let my_uid = unsafe { libc::geteuid() };
        if parent_meta.uid() != my_uid {
            return Err(anyhow!(
                "Refusing to bind SSH agent socket in directory not owned by current user: {}",
                parent.display()
            ));
        }
        if parent_meta.mode() & 0o077 != 0 {
            return Err(anyhow!(
                "Refusing to bind SSH agent socket in group/world-accessible directory (chmod 700 {}): {}",
                parent.display(),
                parent.display()
            ));
        }

        if let Ok(meta) = fs::symlink_metadata(&socket_path) {
            if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                return Err(anyhow!(
                    "Refusing to remove existing non-socket file at {}",
                    socket_path.display()
                ));
            }
            if UnixStream::connect(&socket_path).is_ok() {
                return Err(anyhow!(
                    "An SSH agent is already listening on {}",
                    socket_path.display()
                ));
            }
            fs::remove_file(&socket_path).with_context(|| {
                format!("Failed to remove stale socket {}", socket_path.display())
            })?;
        }
        Ok(socket_path)
    }

    struct SocketGuard {
        path: PathBuf,
    }

    impl Drop for SocketGuard {
        fn drop(&mut self) {
            if let Ok(meta) = fs::symlink_metadata(&self.path)
                && !meta.file_type().is_symlink()
                && meta.file_type().is_socket()
            {
                let _ = fs::remove_file(&self.path);
            }
        }
    }

    struct ClientSlot {
        active: Arc<AtomicUsize>,
    }

    impl ClientSlot {
        fn try_acquire(active: &Arc<AtomicUsize>) -> Option<Self> {
            let mut cur = active.load(Ordering::Acquire);
            loop {
                if cur >= MAX_CONCURRENT_CLIENTS {
                    return None;
                }
                match active.compare_exchange_weak(
                    cur,
                    cur + 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => {
                        return Some(Self {
                            active: Arc::clone(active),
                        });
                    }
                    Err(actual) => cur = actual,
                }
            }
        }
    }

    impl Drop for ClientSlot {
        fn drop(&mut self) {
            self.active.fetch_sub(1, Ordering::AcqRel);
        }
    }

    pub fn run_unix_agent(
        config_dir: PathBuf,
        allow_insecure_file_keystore: bool,
        raw_socket_path: &Path,
    ) -> Result<()> {
        let socket_path = prepare_socket_path(raw_socket_path)?;
        let listener = UnixListener::bind(&socket_path)
            .with_context(|| format!("Failed to bind SSH agent socket {}", socket_path.display()))?;
        let _guard = SocketGuard {
            path: socket_path.clone(),
        };
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))?;

        listener.set_nonblocking(true)?;
        install_signal_handlers();

        eprintln!("Flarepass SSH agent listening on {}", socket_path.display());
        eprintln!("Add to ~/.ssh/config:");
        eprintln!("  Host *");
        eprintln!("    IdentityAgent {}", socket_path.display());
        eprintln!("Or in your shell:");
        eprintln!("  export SSH_AUTH_SOCK=\"{}\"", socket_path.display());

        let active = Arc::new(AtomicUsize::new(0));
        while !SHUTDOWN_REQUESTED.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _addr)) => {
                    if !verify_peer_uid(&stream) {
                        drop(stream);
                        continue;
                    }
                    let Some(slot) = ClientSlot::try_acquire(&active) else {
                        drop(stream);
                        continue;
                    };
                    let dir = config_dir.clone();
                    thread::spawn(move || {
                        let _slot = slot;
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(CLIENT_IO_TIMEOUT));
                        let _ = stream.set_write_timeout(Some(CLIENT_IO_TIMEOUT));
                        let Ok(store) = LocalStore::open_at(dir, allow_insecure_file_keystore) else {
                            return;
                        };
                        let Ok(mut writer) = stream.try_clone() else {
                            return;
                        };
                        let mut reader = stream;
                        let _ =
                            serve_connection(&store, &mut reader, &mut writer, &prompt_ssh_approval);
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(50));
                }
                Err(_) => {
                    thread::sleep(Duration::from_millis(100));
                }
            }
        }
        eprintln!("Flarepass SSH agent stopped.");
        Ok(())
    }
}

pub fn run_ssh_agent(
    store: &LocalStore,
    allow_insecure_file_keystore: bool,
    socket_path: &Path,
) -> Result<()> {
    #[cfg(unix)]
    {
        unix_server::run_unix_agent(
            store.config_dir().clone(),
            allow_insecure_file_keystore,
            socket_path,
        )
    }
    #[cfg(not(unix))]
    {
        let _ = (store, allow_insecure_file_keystore, socket_path);
        Err(anyhow!(
            "Flarepass SSH agent currently requires a Unix domain socket (macOS/Linux)"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::time::{SystemTime, UNIX_EPOCH};
    use flarepass_core::{SshKeyDetails, UnlockedKeys, VaultItem, sync::SyncEngine};

    fn test_store(tag: &str) -> (LocalStore, UnlockedKeys) {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vw-ssh-{tag}-{}-{nanos}", std::process::id()));
        let store = LocalStore::open_at(dir, true).unwrap();
        let keys = UnlockedKeys::from_parts([0x11; 32], [0x22; 32]);
        store.save_session_secrets(&keys, "test-token").unwrap();
        (store, keys)
    }

    fn insert_ssh_item(
        store: &LocalStore,
        keys: &UnlockedKeys,
        title: &str,
        priv_key: &PrivateKey,
        policy: AgentPolicy,
        passphrase: Option<&str>,
    ) {
        let pem = if let Some(pass) = passphrase {
            priv_key
                .encrypt(&mut OsRng, pass)
                .unwrap()
                .to_openssh(ssh_key::LineEnding::LF)
                .unwrap()
                .to_string()
        } else {
            priv_key
                .to_openssh(ssh_key::LineEnding::LF)
                .unwrap()
                .to_string()
        };
        let mut item = VaultItem::new_login(title, "2026-11-30T00:00:00Z");
        item.item_type = ItemType::SshKey;
        item.agent_policy = policy;
        item.password = passphrase.map(|s| s.to_string());
        item.ssh_key = Some(SshKeyDetails {
            public_key: Some(priv_key.public_key().to_openssh().unwrap()),
            private_key: Some(pem),
            fingerprint: Some(priv_key.fingerprint(HashAlg::Sha256).to_string()),
        });
        let req = SyncEngine::prepare_put(keys, &item, 0, "2026-11-30T00:00:00Z").unwrap();
        let enc = flarepass_core::EncryptedItem {
            id: item.id.clone(),
            revision: req.item_revision,
            version: req.version,
            nonce_b64: req.nonce_b64,
            ciphertext_b64: req.ciphertext_b64,
            deleted: false,
            updated_at: req.updated_at,
        };
        store.upsert_encrypted_item(&enc).unwrap();
    }

    fn make_sign_request(pub_blob: &[u8], data: &[u8], flags: u32) -> Vec<u8> {
        let mut w = WireWriter::new();
        w.write_u8(SSH_AGENTC_SIGN_REQUEST);
        w.write_bytes(pub_blob).unwrap();
        w.write_bytes(data).unwrap();
        w.write_u32(flags);
        w.into_vec()
    }

    #[test]
    fn ssh_agent_ed25519_and_ecdsa_p256_sign_verify_and_lock_revocation() {
        let (store, keys) = test_store("ed25519-ecdsa");
        let sk_ed = PrivateKey::random(&mut OsRng, ssh_key::Algorithm::Ed25519).unwrap();
        let sk_ec = PrivateKey::random(
            &mut OsRng,
            ssh_key::Algorithm::Ecdsa {
                curve: ssh_key::EcdsaCurve::NistP256,
            },
        )
        .unwrap();
        insert_ssh_item(&store, &keys, "Homelab Ed25519", &sk_ed, AgentPolicy::Allow, None);
        insert_ssh_item(&store, &keys, "Homelab ECDSA", &sk_ec, AgentPolicy::Allow, None);

        let mut session = SessionState::default();
        let resp = handle_agent_message(
            &store,
            &mut session,
            &[SSH_AGENTC_REQUEST_IDENTITIES],
            &|_, _, _| false,
        );
        let mut r = WireReader::new(&resp);
        assert_eq!(r.read_u8().unwrap(), SSH_AGENT_IDENTITIES_ANSWER);
        assert_eq!(r.read_u32().unwrap(), 2);

        let challenge = b"test-ssh-session-challenge-bytes";
        for sk in [&sk_ed, &sk_ec] {
            let pub_blob = sk.public_key().to_bytes().unwrap();
            let req = make_sign_request(&pub_blob, challenge, 0);
            let sign_resp = handle_agent_message(&store, &mut session, &req, &|_, _, _| false);
            let mut sr = WireReader::new(&sign_resp);
            assert_eq!(sr.read_u8().unwrap(), SSH_AGENT_SIGN_RESPONSE);
            let sig_blob = sr.read_bytes().unwrap();
            let ssh_sig = decode_ssh_signature(sig_blob).unwrap();
            sk.public_key().key_data().verify(challenge, &ssh_sig).unwrap();
        }

        // Locking vault immediately revokes identities and signing.
        store.clear_session_secrets().unwrap();
        let locked_list = handle_agent_message(
            &store,
            &mut session,
            &[SSH_AGENTC_REQUEST_IDENTITIES],
            &|_, _, _| true,
        );
        let mut lr = WireReader::new(&locked_list);
        assert_eq!(lr.read_u8().unwrap(), SSH_AGENT_IDENTITIES_ANSWER);
        assert_eq!(lr.read_u32().unwrap(), 0);

        let req = make_sign_request(&sk_ed.public_key().to_bytes().unwrap(), challenge, 0);
        assert_eq!(
            handle_agent_message(&store, &mut session, &req, &|_, _, _| true),
            vec![SSH_AGENT_FAILURE]
        );
    }

    #[test]
    fn ssh_agent_duplicate_keys_enforce_strictest_policy_and_post_approval_lock_check() {
        let (store, keys) = test_store("policy-dup");
        let sk_prompt = PrivateKey::random(&mut OsRng, ssh_key::Algorithm::Ed25519).unwrap();
        let sk_dup_deny = PrivateKey::random(&mut OsRng, ssh_key::Algorithm::Ed25519).unwrap();

        insert_ssh_item(
            &store,
            &keys,
            "Prod Key",
            &sk_prompt,
            AgentPolicy::Prompt,
            Some("key-passphrase-123"),
        );
        // Same key stored twice: one Allow, one Deny => Deny MUST win deterministically.
        insert_ssh_item(&store, &keys, "Dup Allow", &sk_dup_deny, AgentPolicy::Allow, None);
        insert_ssh_item(&store, &keys, "Dup Deny", &sk_dup_deny, AgentPolicy::Deny, None);

        let mut session = SessionState::default();
        let list_resp = handle_agent_message(
            &store,
            &mut session,
            &[SSH_AGENTC_REQUEST_IDENTITIES],
            &|_, _, _| true,
        );
        let mut r = WireReader::new(&list_resp);
        assert_eq!(r.read_u8().unwrap(), SSH_AGENT_IDENTITIES_ANSWER);
        assert_eq!(r.read_u32().unwrap(), 1);
        assert_eq!(
            r.read_bytes().unwrap(),
            sk_prompt.public_key().to_bytes().unwrap().as_slice()
        );

        // Duplicate Deny key cannot be signed even if requested directly.
        let deny_req = make_sign_request(&sk_dup_deny.public_key().to_bytes().unwrap(), b"x", 0);
        assert_eq!(
            handle_agent_message(&store, &mut session, &deny_req, &|_, _, _| true),
            vec![SSH_AGENT_FAILURE]
        );

        // Prompt key: denied by user => FAILURE.
        let req = make_sign_request(&sk_prompt.public_key().to_bytes().unwrap(), b"challenge", 0);
        assert_eq!(
            handle_agent_message(&store, &mut session, &req, &|_, _, _| false),
            vec![SSH_AGENT_FAILURE]
        );

        // Prompt key: approved by user => valid signature (even with encrypted PEM).
        let approved = handle_agent_message(&store, &mut session, &req, &|title, fp, _| {
            title == "Prod Key" && fp.starts_with("SHA256:")
        });
        assert_eq!(approved[0], SSH_AGENT_SIGN_RESPONSE);

        // If vault is locked while the Prompt dialog is open, signing MUST fail even if approved.
        let locked_mid_prompt = handle_agent_message(&store, &mut session, &req, &|_, _, _| {
            store.clear_session_secrets().unwrap();
            true
        });
        assert_eq!(locked_mid_prompt, vec![SSH_AGENT_FAILURE]);
    }

    #[test]
    fn ssh_agent_rsa_sha2_flags_rejects_sha1_and_bounds_frames() {
        let (store, keys) = test_store("rsa");
        let sk = PrivateKey::random(&mut OsRng, ssh_key::Algorithm::Rsa { hash: None }).unwrap();
        let pub_blob = sk.public_key().to_bytes().unwrap();
        insert_ssh_item(&store, &keys, "Legacy RSA", &sk, AgentPolicy::Allow, None);

        let mut session = SessionState::default();

        // Legacy SHA-1 (flags == 0) is refused.
        let sha1_req = make_sign_request(&pub_blob, b"rsa-challenge", 0);
        assert_eq!(
            handle_agent_message(&store, &mut session, &sha1_req, &|_, _, _| false),
            vec![SSH_AGENT_FAILURE]
        );

        // RSA SHA2-256 (0x02) and SHA2-512 (0x04) both succeed with blinded signing.
        for (flag, expected_algo) in [
            (SSH_AGENT_RSA_SHA2_256, b"rsa-sha2-256".as_slice()),
            (SSH_AGENT_RSA_SHA2_512, b"rsa-sha2-512".as_slice()),
        ] {
            let req = make_sign_request(&pub_blob, b"rsa-challenge", flag);
            let resp = handle_agent_message(&store, &mut session, &req, &|_, _, _| false);
            let mut sr = WireReader::new(&resp);
            assert_eq!(sr.read_u8().unwrap(), SSH_AGENT_SIGN_RESPONSE);
            let sig_blob = sr.read_bytes().unwrap();
            let mut sig_r = WireReader::new(sig_blob);
            assert_eq!(sig_r.read_bytes().unwrap(), expected_algo);
            assert!(!sig_r.read_bytes().unwrap().is_empty());
        }

        // Oversized wire frame is rejected before allocation.
        let huge = ((MAX_AGENT_MSG_BYTES as u32) + 1).to_be_bytes();
        let mut cursor = Cursor::new(huge.to_vec());
        let err = read_frame(&mut cursor).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn ssh_agent_hostbound_userauth_sshsig_and_session_bind() {
        let (store, keys) = test_store("session-bind");
        let user_sk = PrivateKey::random(&mut OsRng, ssh_key::Algorithm::Ed25519).unwrap();
        let host_sk = PrivateKey::random(&mut OsRng, ssh_key::Algorithm::Ed25519).unwrap();
        insert_ssh_item(&store, &keys, "Main Key", &user_sk, AgentPolicy::Prompt, None);

        // Hostbound userauth description includes server host key fingerprint.
        let host_pub_blob = host_sk.public_key().to_bytes().unwrap();
        let host_fp = host_sk.fingerprint(HashAlg::Sha256).to_string();
        let mut hb = WireWriter::new();
        hb.write_bytes(b"sid-1").unwrap();
        hb.write_u8(50);
        hb.write_str("nick").unwrap();
        hb.write_str("ssh-connection").unwrap();
        hb.write_str("publickey-hostbound-v00@openssh.com").unwrap();
        hb.write_u8(1);
        hb.write_str("ssh-ed25519").unwrap();
        hb.write_bytes(&user_sk.public_key().to_bytes().unwrap()).unwrap();
        hb.write_bytes(&host_pub_blob).unwrap();
        let hb_data = hb.into_vec();
        assert_eq!(
            describe_sign_request(&hb_data),
            format!("SSH login as 'nick' (ssh-connection, host {host_fp})")
        );

        // SSHSIG description.
        let mut sw = WireWriter::new();
        sw.buf.extend_from_slice(b"SSHSIG");
        sw.write_str("git").unwrap();
        assert_eq!(describe_sign_request(&sw.into_vec()), "SSHSIG (namespace: git)");

        // Bind session as forwarded (`is_forwarding = 1`) and verify dialog context flags it.
        let sid = b"bound-session-id";
        let bind_sig = encode_ssh_signature(&host_sk.try_sign(sid).unwrap()).unwrap();
        let mut ext = WireWriter::new();
        ext.write_u8(SSH_AGENTC_EXTENSION);
        ext.write_str("session-bind@openssh.com").unwrap();
        ext.write_bytes(&host_pub_blob).unwrap();
        ext.write_bytes(sid).unwrap();
        ext.write_bytes(&bind_sig).unwrap();
        ext.write_u8(1); // is_forwarding = true

        let mut session = SessionState::default();
        let bind_resp =
            handle_agent_message(&store, &mut session, &ext.into_vec(), &|_, _, _| false);
        assert_eq!(bind_resp, vec![SSH_AGENT_SUCCESS]);

        let req = make_sign_request(&user_sk.public_key().to_bytes().unwrap(), &hb_data, 0);
        let resp = handle_agent_message(&store, &mut session, &req, &|_, _, ctx| {
            ctx.contains("via forwarded agent") && ctx.contains(&host_fp)
        });
        assert_eq!(resp[0], SSH_AGENT_SIGN_RESPONSE);
    }
}
