use argon2::Argon2;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use smc_core::{Result, SmcError};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

const VAULT_VERSION: u32 = 1;

#[derive(Debug, Serialize, Deserialize)]
struct VaultEnvelope {
    version: u32,
    kdf: String,
    salt_b64: String,
    nonce_b64: String,
    ciphertext_b64: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct VaultPayload {
    secrets: BTreeMap<String, String>,
}

impl Drop for VaultPayload {
    fn drop(&mut self) {
        for v in self.secrets.values_mut() {
            v.zeroize();
        }
    }
}

#[derive(Debug, Default)]
pub struct EncryptedVault {
    payload: VaultPayload,
}

impl EncryptedVault {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn load(path: &Path, passphrase: &str) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::new());
        }
        let raw = fs::read_to_string(path)?;
        let env: VaultEnvelope = serde_json::from_str(&raw)
            .map_err(|e| SmcError::Runtime(format!("corrupt vault envelope: {e}")))?;
        if env.version != VAULT_VERSION {
            return Err(SmcError::Runtime(format!(
                "unsupported vault version {}",
                env.version
            )));
        }
        let salt = B64
            .decode(&env.salt_b64)
            .map_err(|e| SmcError::Runtime(format!("invalid vault salt: {e}")))?;
        if salt.len() < 16 {
            return Err(SmcError::Runtime(
                "invalid vault salt length (expected >= 16 bytes)".into(),
            ));
        }
        let nonce_bytes = B64
            .decode(&env.nonce_b64)
            .map_err(|e| SmcError::Runtime(format!("invalid vault nonce: {e}")))?;
        let nonce_arr: [u8; 24] = nonce_bytes.try_into().map_err(|_| {
            SmcError::Runtime("invalid vault nonce length (expected 24 bytes)".into())
        })?;
        let ciphertext = B64
            .decode(&env.ciphertext_b64)
            .map_err(|e| SmcError::Runtime(format!("invalid vault ciphertext: {e}")))?;

        let key = derive_key(passphrase, &salt)?;
        let cipher = XChaCha20Poly1305::new(key.as_ref().into());
        let nonce = XNonce::from(nonce_arr);
        let plaintext =
            Zeroizing::new(cipher.decrypt(&nonce, ciphertext.as_ref()).map_err(|_| {
                SmcError::Policy(
                    "vault decryption failed (wrong passphrase or tampered file)".into(),
                )
            })?);

        let payload: VaultPayload = serde_json::from_slice(&plaintext)
            .map_err(|e| SmcError::Runtime(format!("invalid vault payload: {e}")))?;
        Ok(Self { payload })
    }

    pub fn save(&self, path: &Path, passphrase: &str) -> Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
                set_dir_permissions_0700(parent)?;
            }
        }

        let mut salt = [0u8; 16];
        let mut nonce_bytes = [0u8; 24];
        let mut tmp_rand = [0u8; 8];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce_bytes);
        OsRng.fill_bytes(&mut tmp_rand);

        let key = derive_key(passphrase, &salt)?;
        let cipher = XChaCha20Poly1305::new(key.as_ref().into());
        let plaintext = Zeroizing::new(
            serde_json::to_vec(&self.payload)
                .map_err(|e| SmcError::Runtime(format!("vault serialize failed: {e}")))?,
        );
        let ciphertext = cipher
            .encrypt(&XNonce::from(nonce_bytes), plaintext.as_slice())
            .map_err(|_| SmcError::Runtime("vault encryption failed".into()))?;

        let env = VaultEnvelope {
            version: VAULT_VERSION,
            kdf: "argon2id".into(),
            salt_b64: B64.encode(salt),
            nonce_b64: B64.encode(nonce_bytes),
            ciphertext_b64: B64.encode(ciphertext),
        };
        let encoded = serde_json::to_string_pretty(&env)
            .map_err(|e| SmcError::Runtime(format!("vault envelope encode failed: {e}")))?;

        let rand_hex = u64::from_le_bytes(tmp_rand);
        let tmp = path.with_extension(format!(
            "smc-vault.tmp.{}.{rand_hex:016x}",
            std::process::id()
        ));
        {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(&tmp)?;
            file.write_all(encoded.as_bytes())?;
            file.sync_all()?;
        }
        fs::rename(&tmp, path)?;
        set_file_permissions_0600(path)?;
        Ok(())
    }

    pub fn set(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.payload.secrets.insert(name.into(), value.into());
    }

    #[must_use]
    pub fn get(&self, name: &str) -> Option<&str> {
        self.payload.secrets.get(name).map(String::as_str)
    }

    pub fn remove(&mut self, name: &str) -> bool {
        if let Some(mut old) = self.payload.secrets.remove(name) {
            old.zeroize();
            true
        } else {
            false
        }
    }

    #[must_use]
    pub fn list_names(&self) -> Vec<String> {
        self.payload.secrets.keys().cloned().collect()
    }
}

fn derive_key(passphrase: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::default()
        .hash_password_into(passphrase.as_bytes(), salt, out.as_mut())
        .map_err(|e| SmcError::Runtime(format!("argon2id KDF failed: {e}")))?;
    Ok(out)
}

#[cfg(unix)]
fn set_dir_permissions_0700(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_dir_permissions_0700(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn set_file_permissions_0600(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_file_permissions_0600(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_encrypts_decrypts_and_rejects_wrong_passphrase() {
        let dir = std::env::temp_dir().join(format!("smc_vault_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("test.smc-vault");

        let mut v = EncryptedVault::new();
        v.set("anthropic_prod", "sk-ant-real-secret-value-9999");
        v.save(&path, "master-pass-123").expect("save vault");

        let raw_disk = fs::read_to_string(&path).unwrap();
        assert!(!raw_disk.contains("sk-ant-real-secret-value-9999"));

        let loaded = EncryptedVault::load(&path, "master-pass-123").expect("load vault");
        assert_eq!(
            loaded.get("anthropic_prod"),
            Some("sk-ant-real-secret-value-9999")
        );
        assert_eq!(loaded.list_names(), vec!["anthropic_prod".to_string()]);

        assert!(EncryptedVault::load(&path, "wrong-pass").is_err());

        // Malformed 4-byte nonce must return Err, never panic!
        let bad_path = dir.join("bad_nonce.smc-vault");
        fs::write(
            &bad_path,
            r#"{"version":1,"kdf":"argon2id","salt_b64":"AAAAAAAAAAAAAAAAAAAAAA==","nonce_b64":"AAAA","ciphertext_b64":"AAAA"}"#,
        )
        .unwrap();
        assert!(EncryptedVault::load(&bad_path, "master-pass-123").is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
