#![forbid(unsafe_code)]

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use smc_core::{Result, SmcError};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const AUDIT_FORMAT_VERSION: u32 = 2;
const AUDIT_FORMAT_VERSION_V1: u32 = 1;
const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditEventKind {
    SessionStart,
    CommandExec,
    FileDelta,
    McpCall,
    NetworkEgress,
    CanaryTrigger,
    GovernorTrip,
    KillSwitch,
    PolicyDecision,
    SessionEnd,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub timestamp_ms: u128,
    pub kind: AuditEventKind,
    pub summary: String,
    pub detail: Value,
    pub prev_hash: String,
    pub entry_hash: String,
    pub signature_b64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditReceipt {
    pub version: u32,
    pub session_id: String,
    pub public_key_b64: Option<String>,
    pub merkle_root: String,
    pub entries: Vec<AuditEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyReport {
    pub session_id: String,
    pub entry_count: usize,
    pub signed: bool,
    pub merkle_root: String,
}

/// Persistent Ed25519 signing key store (`<config_dir>/audit.key`, mode `0600` on Unix).
pub struct AuditKeyStore;

impl AuditKeyStore {
    pub fn load_or_create(dir: &Path) -> Result<SigningKey> {
        fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        }
        let key_path = dir.join("audit.key");
        let load_existing = |p: &Path| -> Result<SigningKey> {
            let raw = fs::read_to_string(p)?;
            let bytes = B64
                .decode(raw.trim())
                .map_err(|e| SmcError::Runtime(format!("corrupt audit.key: {e}")))?;
            let seed: [u8; 32] = bytes
                .try_into()
                .map_err(|_| SmcError::Runtime("audit.key must decode to 32 bytes".into()))?;
            Ok(SigningKey::from_bytes(&seed))
        };
        if key_path.exists() {
            return load_existing(&key_path);
        }
        let sk = SigningKey::generate(&mut OsRng);
        let encoded = B64.encode(sk.to_bytes());
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&key_path) {
            Ok(mut f) => {
                use std::io::Write;
                f.write_all(encoded.as_bytes())?;
                set_mode_0600(&key_path);
                Ok(sk)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => load_existing(&key_path),
            Err(e) => Err(SmcError::Io(e)),
        }
    }

    #[must_use]
    pub fn public_key_b64(sk: &SigningKey) -> String {
        B64.encode(sk.verifying_key().to_bytes())
    }
}

pub struct MerkleAuditLog {
    receipt: AuditReceipt,
    signing_key: Option<SigningKey>,
}

impl MerkleAuditLog {
    #[must_use]
    pub fn new(session_id: impl Into<String>, sign_ed25519: bool) -> Self {
        let sk = if sign_ed25519 {
            Some(SigningKey::generate(&mut OsRng))
        } else {
            None
        };
        Self::with_signing_key(session_id, sk)
    }

    #[must_use]
    pub fn with_signing_key(
        session_id: impl Into<String>,
        signing_key: Option<SigningKey>,
    ) -> Self {
        let public_key_b64 = signing_key.as_ref().map(AuditKeyStore::public_key_b64);

        Self {
            receipt: AuditReceipt {
                version: AUDIT_FORMAT_VERSION,
                session_id: session_id.into(),
                public_key_b64,
                merkle_root: GENESIS_HASH.to_string(),
                entries: Vec::new(),
            },
            signing_key,
        }
    }

    pub fn append(
        &mut self,
        kind: AuditEventKind,
        summary: impl Into<String>,
        detail: Value,
    ) -> u64 {
        let seq = (self.receipt.entries.len() as u64) + 1;
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let prev_hash = self
            .receipt
            .entries
            .last()
            .map(|e| e.entry_hash.clone())
            .unwrap_or_else(|| GENESIS_HASH.to_string());
        let summary_str = summary.into();
        let entry_hash =
            compute_entry_hash_v2(seq, timestamp_ms, kind, &summary_str, &detail, &prev_hash);

        let signature_b64 = self
            .signing_key
            .as_ref()
            .map(|sk| B64.encode(sk.sign(entry_hash.as_bytes()).to_bytes()));

        self.receipt.entries.push(AuditEntry {
            seq,
            timestamp_ms,
            kind,
            summary: summary_str,
            detail,
            prev_hash,
            entry_hash,
            signature_b64,
        });
        self.receipt.merkle_root = compute_merkle_root_v2(&self.receipt.entries);
        seq
    }

    #[must_use]
    pub fn receipt(&self) -> &AuditReceipt {
        &self.receipt
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        self.receipt.save(path)
    }
}

impl AuditReceipt {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path).map_err(|e| {
            SmcError::Runtime(format!(
                "failed to read audit receipt '{}': {e}",
                path.display()
            ))
        })?;
        serde_json::from_str(&raw)
            .map_err(|e| SmcError::Runtime(format!("corrupt audit receipt JSON: {e}")))
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let encoded = serde_json::to_string_pretty(self)
            .map_err(|e| SmcError::Runtime(format!("audit receipt encode failed: {e}")))?;
        fs::write(path, encoded)?;
        set_mode_0600(path);
        Ok(())
    }

    /// Verify receipt integrity AND enforce that it was signed by the exact pinned Ed25519 public key (base64).
    pub fn verify_with_pinned_pubkey(&self, expected_pubkey_b64: &str) -> Result<VerifyReport> {
        let expected = expected_pubkey_b64.trim();
        match self.public_key_b64.as_deref() {
            Some(actual) if actual == expected => self.verify(),
            Some(actual) => Err(SmcError::Policy(format!(
                "audit receipt public key mismatch: expected '{expected}', found '{actual}'"
            ))),
            None => Err(SmcError::Policy(
                "audit receipt is unsigned but a pinned --pubkey was required".into(),
            )),
        }
    }

    pub fn verify(&self) -> Result<VerifyReport> {
        if self.version != AUDIT_FORMAT_VERSION && self.version != AUDIT_FORMAT_VERSION_V1 {
            return Err(SmcError::Runtime(format!(
                "unsupported audit receipt version {}",
                self.version
            )));
        }

        let verifying_key = match &self.public_key_b64 {
            Some(pk_b64) => {
                let bytes = B64
                    .decode(pk_b64)
                    .map_err(|e| SmcError::Runtime(format!("invalid Ed25519 public key: {e}")))?;
                let arr: [u8; 32] = bytes
                    .try_into()
                    .map_err(|_| SmcError::Runtime("Ed25519 public key must be 32 bytes".into()))?;
                Some(
                    VerifyingKey::from_bytes(&arr)
                        .map_err(|e| SmcError::Runtime(format!("bad Ed25519 key: {e}")))?,
                )
            }
            None => None,
        };

        let mut expected_prev = GENESIS_HASH.to_string();
        for (idx, entry) in self.entries.iter().enumerate() {
            let expected_seq = (idx as u64) + 1;
            if entry.seq != expected_seq {
                return Err(SmcError::Runtime(format!(
                    "audit chain broken at seq {}: expected seq {expected_seq}",
                    entry.seq
                )));
            }
            if entry.prev_hash != expected_prev {
                return Err(SmcError::Runtime(format!(
                    "audit chain broken at seq {}: prev_hash mismatch",
                    entry.seq
                )));
            }
            let recomputed = if self.version == AUDIT_FORMAT_VERSION_V1 {
                compute_entry_hash_v1(
                    entry.seq,
                    entry.timestamp_ms,
                    entry.kind,
                    &entry.summary,
                    &entry.detail,
                    &entry.prev_hash,
                )
            } else {
                compute_entry_hash_v2(
                    entry.seq,
                    entry.timestamp_ms,
                    entry.kind,
                    &entry.summary,
                    &entry.detail,
                    &entry.prev_hash,
                )
            };
            if recomputed != entry.entry_hash {
                return Err(SmcError::Runtime(format!(
                    "audit entry tampered at seq {}: BLAKE3 hash mismatch",
                    entry.seq
                )));
            }
            if let Some(vk) = &verifying_key {
                let sig_b64 = entry.signature_b64.as_deref().ok_or_else(|| {
                    SmcError::Runtime(format!(
                        "audit entry missing Ed25519 signature at seq {}",
                        entry.seq
                    ))
                })?;
                let sig_bytes = B64.decode(sig_b64).map_err(|e| {
                    SmcError::Runtime(format!(
                        "invalid signature base64 at seq {}: {e}",
                        entry.seq
                    ))
                })?;
                let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
                    SmcError::Runtime(format!(
                        "invalid Ed25519 signature length at seq {}",
                        entry.seq
                    ))
                })?;
                let sig = Signature::from_bytes(&sig_arr);
                vk.verify(entry.entry_hash.as_bytes(), &sig).map_err(|_| {
                    SmcError::Runtime(format!(
                        "Ed25519 signature verification failed at seq {}",
                        entry.seq
                    ))
                })?;
            }
            expected_prev = entry.entry_hash.clone();
        }

        let recomputed_root = if self.version == AUDIT_FORMAT_VERSION_V1 {
            compute_merkle_root_v1(&self.entries)
        } else {
            compute_merkle_root_v2(&self.entries)
        };
        if recomputed_root != self.merkle_root {
            return Err(SmcError::Runtime(format!(
                "Merkle root mismatch: expected {}, got {}",
                self.merkle_root, recomputed_root
            )));
        }

        Ok(VerifyReport {
            session_id: self.session_id.clone(),
            entry_count: self.entries.len(),
            signed: verifying_key.is_some(),
            merkle_root: self.merkle_root.clone(),
        })
    }

    #[must_use]
    pub fn export_markdown(&self) -> String {
        let mut out = format!(
            "# ShellMind Cage Audit Receipt\n\n- **Session ID:** `{}`\n- **Merkle Root (BLAKE3):** `{}`\n- **Ed25519 Signed:** `{}`\n- **Total Events:** {}\n\n| Seq | Kind | Summary | Entry Hash (prefix) |\n|---|---|---|---|\n",
            self.session_id,
            self.merkle_root,
            self.public_key_b64.is_some(),
            self.entries.len()
        );
        for e in &self.entries {
            let short = &e.entry_hash[..12.min(e.entry_hash.len())];
            out.push_str(&format!(
                "| {} | `{:?}` | {} | `{}` |\n",
                e.seq,
                e.kind,
                e.summary.replace('|', "\\|"),
                short
            ));
        }
        out
    }

    #[must_use]
    pub fn export_sarif(&self) -> Value {
        let results: Vec<Value> = self
            .entries
            .iter()
            .map(|e| {
                let level = match e.kind {
                    AuditEventKind::CanaryTrigger
                    | AuditEventKind::GovernorTrip
                    | AuditEventKind::KillSwitch => "error",
                    AuditEventKind::PolicyDecision | AuditEventKind::NetworkEgress => "warning",
                    _ => "note",
                };
                json!({
                    "ruleId": format!("SMC-AUDIT-{:?}", e.kind).to_ascii_uppercase(),
                    "level": level,
                    "message": { "text": e.summary },
                    "properties": {
                        "seq": e.seq,
                        "entry_hash": e.entry_hash,
                        "detail": e.detail
                    }
                })
            })
            .collect();

        json!({
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "ShellMind Cage",
                        "version": env!("CARGO_PKG_VERSION"),
                        "informationUri": "https://github.com/qira-dev/ShellMind-Cage"
                    }
                },
                "properties": {
                    "session_id": self.session_id,
                    "merkle_root": self.merkle_root,
                    "signed": self.public_key_b64.is_some()
                },
                "results": results
            }]
        })
    }
}

fn compute_entry_hash_v1(
    seq: u64,
    timestamp_ms: u128,
    kind: AuditEventKind,
    summary: &str,
    detail: &Value,
    prev_hash: &str,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&seq.to_le_bytes());
    hasher.update(&timestamp_ms.to_le_bytes());
    hasher.update(format!("{kind:?}").as_bytes());
    hasher.update(b"|");
    hasher.update(summary.as_bytes());
    hasher.update(b"|");
    hasher.update(detail.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(prev_hash.as_bytes());
    hasher.finalize().to_hex().to_string()
}

/// Version 2 entry hash: length-prefixed domain-separated framing (prevents delimiter ambiguity).
fn compute_entry_hash_v2(
    seq: u64,
    timestamp_ms: u128,
    kind: AuditEventKind,
    summary: &str,
    detail: &Value,
    prev_hash: &str,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"smc-audit-entry-v2");
    hasher.update(&seq.to_le_bytes());
    hasher.update(&timestamp_ms.to_le_bytes());
    let kind_str = format!("{kind:?}");
    let detail_str = detail.to_string();
    for field in [
        kind_str.as_bytes(),
        summary.as_bytes(),
        detail_str.as_bytes(),
        prev_hash.as_bytes(),
    ] {
        hasher.update(&(field.len() as u64).to_le_bytes());
        hasher.update(field);
    }
    hasher.finalize().to_hex().to_string()
}

fn compute_merkle_root_v1(entries: &[AuditEntry]) -> String {
    if entries.is_empty() {
        return GENESIS_HASH.to_string();
    }
    let mut layer: Vec<String> = entries.iter().map(|e| e.entry_hash.clone()).collect();
    while layer.len() > 1 {
        let mut next = Vec::with_capacity(layer.len().div_ceil(2));
        for pair in layer.chunks(2) {
            let left = &pair[0];
            let right = pair.get(1).unwrap_or(left);
            let mut h = blake3::Hasher::new();
            h.update(left.as_bytes());
            h.update(right.as_bytes());
            next.push(h.finalize().to_hex().to_string());
        }
        layer = next;
    }
    layer.pop().unwrap_or_else(|| GENESIS_HASH.to_string())
}

/// Version 2 domain-separated Merkle tree (`0x00` leaf prefix, `0x01` internal node prefix;
/// odd nodes are promoted directly without sibling duplication to prevent second-preimage attacks).
fn compute_merkle_root_v2(entries: &[AuditEntry]) -> String {
    if entries.is_empty() {
        return GENESIS_HASH.to_string();
    }
    let mut layer: Vec<[u8; 32]> = entries
        .iter()
        .map(|e| {
            let mut h = blake3::Hasher::new();
            h.update(&[0x00]);
            h.update(e.entry_hash.as_bytes());
            *h.finalize().as_bytes()
        })
        .collect();
    while layer.len() > 1 {
        let mut next = Vec::with_capacity(layer.len().div_ceil(2));
        for pair in layer.chunks(2) {
            if pair.len() == 2 {
                let mut h = blake3::Hasher::new();
                h.update(&[0x01]);
                h.update(&pair[0]);
                h.update(&pair[1]);
                next.push(*h.finalize().as_bytes());
            } else {
                next.push(pair[0]);
            }
        }
        layer = next;
    }
    layer
        .pop()
        .map(|b| blake3::Hash::from_bytes(b).to_hex().to_string())
        .unwrap_or_else(|| GENESIS_HASH.to_string())
}

#[cfg(unix)]
fn set_mode_0600(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn set_mode_0600(_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_merkle_chain_verifies_and_detects_single_byte_tamper() {
        let mut log = MerkleAuditLog::new("sess-audit-1", true);
        log.append(AuditEventKind::SessionStart, "Started session", json!({}));
        log.append(
            AuditEventKind::CommandExec,
            "Ran cargo test",
            json!({"exit_code": 0}),
        );
        log.append(
            AuditEventKind::SessionEnd,
            "Completed session",
            json!({"ok": true}),
        );

        let report = log.receipt().verify().expect("valid chain must verify");
        assert_eq!(report.entry_count, 3);
        assert!(report.signed);

        // Tamper 1 byte in entry #2 summary -> must fail at seq 2!
        let mut tampered = log.receipt().clone();
        tampered.entries[1].summary = "Ran cargo tesX".into();
        let err = tampered.verify().unwrap_err().to_string();
        assert!(err.contains("seq 2"), "expected seq 2 failure, got: {err}");
    }
}
