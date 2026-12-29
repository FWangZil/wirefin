//! Encrypted local credential vault for SSH host passwords (`ssh_password`, `sudo_password`,
//! `jump_password`).
//!
//! Uses AES-256-GCM with per-entry random 96-bit nonces, label-bound AAD, and a HKDF-SHA256
//! derived key combining a random 256-bit local master key (`ssh_vault.key`) with host/user
//! environment context. Both `ssh_vault.key` and `ssh_vault.enc` are written atomically with
//! `0o600` permissions on Unix.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

const VAULT_FILE_NAME: &str = "ssh_vault.enc";
const KEY_FILE_NAME: &str = "ssh_vault.key";
const VAULT_VERSION: u32 = 1;
const MASTER_KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const HKDF_SALT: &[u8] = b"wirefin-ssh-vault-salt-v1";
const HKDF_INFO: &[u8] = b"wirefin-ssh-vault-aes256gcm-v1";

/// Stored SSH credentials for a single saved host profile.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredSshCreds {
    #[serde(default)]
    pub ssh_password: String,
    #[serde(default)]
    pub sudo_password: String,
    #[serde(default)]
    pub jump_password: String,
}

impl StoredSshCreds {
    /// Returns `true` when all credential fields are empty.
    pub fn is_empty(&self) -> bool {
        self.ssh_password.is_empty()
            && self.sudo_password.is_empty()
            && self.jump_password.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultEntry {
    nonce_hex: String,
    ciphertext_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultEnvelope {
    version: u32,
    #[serde(default)]
    entries: HashMap<String, VaultEntry>,
}

impl Default for VaultEnvelope {
    fn default() -> Self {
        Self {
            version: VAULT_VERSION,
            entries: HashMap::new(),
        }
    }
}

/// Resolves the Wirefin configuration directory (`dirs::config_dir()/wirefin` or home fallback).
fn vault_dir() -> Option<PathBuf> {
    if let Some(dir) = dirs::config_dir() {
        return Some(dir.join("wirefin"));
    }
    dirs::home_dir().map(|home| home.join(".config").join("wirefin"))
}

fn fill_random_bytes(out: &mut [u8]) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::io::Read;
        let mut f =
            fs::File::open("/dev/urandom").map_err(|e| format!("open /dev/urandom failed: {e}"))?;
        f.read_exact(out)
            .map_err(|e| format!("read /dev/urandom failed: {e}"))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        use sha2::Digest;
        use std::collections::hash_map::RandomState;
        use std::hash::{BuildHasher, Hasher};
        use std::time::{SystemTime, UNIX_EPOCH};

        let mut counter: u64 = 0;
        let mut offset = 0usize;
        while offset < out.len() {
            let mut hasher = Sha256::new();
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            hasher.update(now.to_le_bytes());
            hasher.update(std::process::id().to_le_bytes());
            hasher.update(counter.to_le_bytes());
            for i in 0..4u64 {
                let state = RandomState::new();
                let mut h = state.build_hasher();
                h.write_u64(counter.wrapping_add(i));
                hasher.update(h.finish().to_le_bytes());
            }
            let digest = hasher.finalize();
            let take = (out.len() - offset).min(digest.len());
            out[offset..offset + take].copy_from_slice(&digest[..take]);
            offset += take;
            counter = counter.wrapping_add(1);
        }
        Ok(())
    }
}

fn enforce_owner_only_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn atomic_write_secret_file(path: &Path, contents: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create vault dir failed: {e}"))?;
    }
    let tmp_name = format!(
        "{}.tmp.{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("vault"),
        std::process::id()
    );
    let tmp_path = path.with_file_name(tmp_name);
    fs::write(&tmp_path, contents).map_err(|e| format!("write vault temp file failed: {e}"))?;
    enforce_owner_only_permissions(&tmp_path);
    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!("commit vault file failed: {e}")
    })?;
    enforce_owner_only_permissions(path);
    Ok(())
}

fn load_master_key(dir: &Path) -> Result<Option<[u8; MASTER_KEY_LEN]>, String> {
    let key_path = dir.join(KEY_FILE_NAME);
    if !key_path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&key_path).map_err(|e| format!("read vault key failed: {e}"))?;
    let bytes = hex::decode(raw.trim()).map_err(|e| format!("decode vault key failed: {e}"))?;
    if bytes.len() != MASTER_KEY_LEN {
        return Err(format!(
            "invalid vault key length: expected {MASTER_KEY_LEN}, got {}",
            bytes.len()
        ));
    }
    let mut key = [0u8; MASTER_KEY_LEN];
    key.copy_from_slice(&bytes);
    Ok(Some(key))
}

fn load_or_create_master_key(dir: &Path) -> Result<[u8; MASTER_KEY_LEN], String> {
    if let Some(existing) = load_master_key(dir)? {
        return Ok(existing);
    }
    let mut key = [0u8; MASTER_KEY_LEN];
    fill_random_bytes(&mut key)?;
    let encoded = hex::encode(key);
    let key_path = dir.join(KEY_FILE_NAME);
    atomic_write_secret_file(&key_path, encoded.as_bytes())?;
    Ok(key)
}

fn host_user_context() -> Vec<u8> {
    let host = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_default();
    let user = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_default();
    format!("{user}@{host}").into_bytes()
}

fn derive_cipher(master_key: &[u8; MASTER_KEY_LEN]) -> Result<Aes256Gcm, String> {
    let mut ikm = Vec::with_capacity(MASTER_KEY_LEN + 64);
    ikm.extend_from_slice(master_key);
    ikm.extend_from_slice(&host_user_context());

    let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT), &ikm);
    let mut okm = [0u8; 32];
    hk.expand(HKDF_INFO, &mut okm)
        .map_err(|e| format!("hkdf expand failed: {e}"))?;
    Aes256Gcm::new_from_slice(&okm).map_err(|e| format!("init aes-256-gcm failed: {e}"))
}

fn entry_aad(label: &str) -> Vec<u8> {
    format!("wirefin-ssh-vault-v1:{label}").into_bytes()
}

fn load_envelope(dir: &Path) -> Result<VaultEnvelope, String> {
    let path = dir.join(VAULT_FILE_NAME);
    if !path.exists() {
        return Ok(VaultEnvelope::default());
    }
    let raw = fs::read_to_string(&path).map_err(|e| format!("read vault file failed: {e}"))?;
    let env: VaultEnvelope =
        serde_json::from_str(&raw).map_err(|e| format!("parse vault envelope failed: {e}"))?;
    if env.version != VAULT_VERSION {
        return Err(format!("unsupported vault version: {}", env.version));
    }
    Ok(env)
}

fn save_envelope(dir: &Path, env: &VaultEnvelope) -> Result<(), String> {
    let path = dir.join(VAULT_FILE_NAME);
    let body = serde_json::to_vec_pretty(env)
        .map_err(|e| format!("serialize vault envelope failed: {e}"))?;
    atomic_write_secret_file(&path, &body)
}

fn encrypt_entry(
    cipher: &Aes256Gcm,
    label: &str,
    creds: &StoredSshCreds,
) -> Result<VaultEntry, String> {
    let mut nonce_bytes = [0u8; NONCE_LEN];
    fill_random_bytes(&mut nonce_bytes)?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let plaintext =
        serde_json::to_vec(creds).map_err(|e| format!("serialize ssh creds failed: {e}"))?;
    let aad = entry_aad(label);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .map_err(|e| format!("encrypt ssh creds failed: {e}"))?;

    Ok(VaultEntry {
        nonce_hex: hex::encode(nonce_bytes),
        ciphertext_hex: hex::encode(ciphertext),
    })
}

fn decrypt_entry(
    cipher: &Aes256Gcm,
    label: &str,
    entry: &VaultEntry,
) -> Result<StoredSshCreds, String> {
    let nonce_bytes =
        hex::decode(entry.nonce_hex.trim()).map_err(|e| format!("decode nonce failed: {e}"))?;
    if nonce_bytes.len() != NONCE_LEN {
        return Err(format!(
            "invalid nonce length: expected {NONCE_LEN}, got {}",
            nonce_bytes.len()
        ));
    }
    let ciphertext = hex::decode(entry.ciphertext_hex.trim())
        .map_err(|e| format!("decode ciphertext failed: {e}"))?;
    let aad = entry_aad(label);
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| "decrypt ssh creds failed (authentication error)".to_string())?;
    serde_json::from_slice(&plaintext).map_err(|e| format!("parse ssh creds failed: {e}"))
}

/// Loads stored SSH credentials for `label` from an explicit vault directory.
#[cfg(test)]
pub fn load_ssh_creds_in(dir: &Path, label: &str) -> StoredSshCreds {
    if label.trim().is_empty() {
        return StoredSshCreds::default();
    }
    let Ok(Some(master_key)) = load_master_key(dir) else {
        return StoredSshCreds::default();
    };
    let Ok(cipher) = derive_cipher(&master_key) else {
        return StoredSshCreds::default();
    };
    let Ok(env) = load_envelope(dir) else {
        return StoredSshCreds::default();
    };
    let Some(entry) = env.entries.get(label) else {
        return StoredSshCreds::default();
    };
    decrypt_entry(&cipher, label, entry).unwrap_or_default()
}

/// Loads all decryptable SSH credentials from an explicit vault directory.
pub fn load_all_ssh_creds_in(dir: &Path) -> HashMap<String, StoredSshCreds> {
    let mut out = HashMap::new();
    let Ok(Some(master_key)) = load_master_key(dir) else {
        return out;
    };
    let Ok(cipher) = derive_cipher(&master_key) else {
        return out;
    };
    let Ok(env) = load_envelope(dir) else {
        return out;
    };
    for (label, entry) in env.entries {
        if let Ok(creds) = decrypt_entry(&cipher, &label, &entry)
            && !creds.is_empty()
        {
            out.insert(label, creds);
        }
    }
    out
}

/// Saves SSH credentials for `label` in an explicit vault directory.
/// If `creds.is_empty()`, removes any existing entry instead.
pub fn save_ssh_creds_in(dir: &Path, label: &str, creds: &StoredSshCreds) -> Result<(), String> {
    let trimmed = label.trim();
    if trimmed.is_empty() {
        return Err("ssh vault label must not be empty".to_string());
    }
    if creds.is_empty() {
        return delete_ssh_creds_in(dir, trimmed);
    }
    let master_key = load_or_create_master_key(dir)?;
    let cipher = derive_cipher(&master_key)?;
    let mut env = load_envelope(dir).unwrap_or_default();
    let entry = encrypt_entry(&cipher, trimmed, creds)?;
    env.entries.insert(trimmed.to_string(), entry);
    save_envelope(dir, &env)
}

/// Deletes stored SSH credentials for `label` from an explicit vault directory.
pub fn delete_ssh_creds_in(dir: &Path, label: &str) -> Result<(), String> {
    let path = dir.join(VAULT_FILE_NAME);
    if !path.exists() {
        return Ok(());
    }
    let mut env = load_envelope(dir)?;
    if env.entries.remove(label).is_some() {
        save_envelope(dir, &env)?;
    }
    Ok(())
}

/// Loads all decryptable SSH credentials from the default Wirefin config directory.
pub fn load_all_ssh_creds() -> HashMap<String, StoredSshCreds> {
    let Some(dir) = vault_dir() else {
        return HashMap::new();
    };
    load_all_ssh_creds_in(&dir)
}

/// Saves SSH credentials for `label` in the default Wirefin config directory.
/// If `creds.is_empty()`, removes any existing entry instead.
pub fn save_ssh_creds(label: &str, creds: &StoredSshCreds) -> Result<(), String> {
    let dir = vault_dir().ok_or_else(|| "unable to resolve config dir".to_string())?;
    save_ssh_creds_in(&dir, label, creds)
}

/// Deletes stored SSH credentials for `label` from the default Wirefin config directory.
pub fn delete_ssh_creds(label: &str) -> Result<(), String> {
    let dir = vault_dir().ok_or_else(|| "unable to resolve config dir".to_string())?;
    delete_ssh_creds_in(&dir, label)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_vault_dir(tag: &str) -> PathBuf {
        use std::time::{SystemTime, UNIX_EPOCH};
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "wirefin-ssh-vault-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn roundtrip_save_load_all_and_delete() {
        let dir = temp_vault_dir("roundtrip");
        let creds1 = StoredSshCreds {
            ssh_password: "ssh-super-secret-password".to_string(),
            sudo_password: "sudo-root-password".to_string(),
            jump_password: "bastion-jump-password".to_string(),
        };
        let creds2 = StoredSshCreds {
            ssh_password: "second-host-password".to_string(),
            sudo_password: String::new(),
            jump_password: String::new(),
        };

        save_ssh_creds_in(&dir, "ops@prod-01", &creds1).unwrap();
        save_ssh_creds_in(&dir, "admin@edge-02", &creds2).unwrap();

        assert_eq!(load_ssh_creds_in(&dir, "ops@prod-01"), creds1);
        assert_eq!(load_ssh_creds_in(&dir, "admin@edge-02"), creds2);
        assert!(load_ssh_creds_in(&dir, "missing").is_empty());

        let all = load_all_ssh_creds_in(&dir);
        assert_eq!(all.len(), 2);
        assert_eq!(all.get("ops@prod-01"), Some(&creds1));
        assert_eq!(all.get("admin@edge-02"), Some(&creds2));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let key_mode = fs::metadata(dir.join(KEY_FILE_NAME))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            let enc_mode = fs::metadata(dir.join(VAULT_FILE_NAME))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(key_mode, 0o600);
            assert_eq!(enc_mode, 0o600);
        }

        delete_ssh_creds_in(&dir, "ops@prod-01").unwrap();
        assert!(load_ssh_creds_in(&dir, "ops@prod-01").is_empty());
        assert_eq!(load_all_ssh_creds_in(&dir).len(), 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn saving_empty_creds_deletes_existing_entry() {
        let dir = temp_vault_dir("empty-delete");
        let creds = StoredSshCreds {
            ssh_password: "secret".to_string(),
            sudo_password: String::new(),
            jump_password: String::new(),
        };
        save_ssh_creds_in(&dir, "root@box", &creds).unwrap();
        assert_eq!(load_ssh_creds_in(&dir, "root@box"), creds);

        save_ssh_creds_in(&dir, "root@box", &StoredSshCreds::default()).unwrap();
        assert!(load_ssh_creds_in(&dir, "root@box").is_empty());
        assert!(load_all_ssh_creds_in(&dir).is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ciphertext_contains_no_plaintext_password_bytes() {
        let dir = temp_vault_dir("no-plaintext");
        let creds = StoredSshCreds {
            ssh_password: "ULTRA_SECRET_SSH_PW_987654".to_string(),
            sudo_password: "ULTRA_SECRET_SUDO_PW_123456".to_string(),
            jump_password: "ULTRA_SECRET_JUMP_PW_555555".to_string(),
        };
        save_ssh_creds_in(&dir, "ops@secret-host", &creds).unwrap();

        let raw_enc = fs::read_to_string(dir.join(VAULT_FILE_NAME)).unwrap();
        assert!(!raw_enc.contains("ULTRA_SECRET_SSH_PW_987654"));
        assert!(!raw_enc.contains("ULTRA_SECRET_SUDO_PW_123456"));
        assert!(!raw_enc.contains("ULTRA_SECRET_JUMP_PW_555555"));
        assert!(!raw_enc.contains(&hex::encode("ULTRA_SECRET_SSH_PW_987654")));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampering_ciphertext_fails_cleanly() {
        let dir = temp_vault_dir("tamper");
        let creds = StoredSshCreds {
            ssh_password: "tamper-test-password".to_string(),
            ..StoredSshCreds::default()
        };
        save_ssh_creds_in(&dir, "ops@tamper", &creds).unwrap();

        let mut env = load_envelope(&dir).unwrap();
        let entry = env.entries.get_mut("ops@tamper").unwrap();
        let mut ct = hex::decode(&entry.ciphertext_hex).unwrap();
        ct[0] ^= 0xff;
        entry.ciphertext_hex = hex::encode(ct);
        save_envelope(&dir, &env).unwrap();

        assert!(load_ssh_creds_in(&dir, "ops@tamper").is_empty());
        assert!(load_all_ssh_creds_in(&dir).is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wrong_label_aad_fails_cleanly() {
        let dir = temp_vault_dir("aad");
        let creds = StoredSshCreds {
            ssh_password: "aad-bound-password".to_string(),
            ..StoredSshCreds::default()
        };
        save_ssh_creds_in(&dir, "ops@host-a", &creds).unwrap();

        // Copy encrypted entry from host-a to host-b without re-encrypting under host-b's AAD.
        let mut env = load_envelope(&dir).unwrap();
        let cloned = env.entries.get("ops@host-a").unwrap().clone();
        env.entries.insert("ops@host-b".to_string(), cloned);
        save_envelope(&dir, &env).unwrap();

        assert_eq!(load_ssh_creds_in(&dir, "ops@host-a"), creds);
        assert!(load_ssh_creds_in(&dir, "ops@host-b").is_empty());

        let _ = fs::remove_dir_all(&dir);
    }
}
