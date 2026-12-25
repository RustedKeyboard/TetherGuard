use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use ring::digest;
use ring::hkdf::{Salt, HKDF_SHA256};
use ring::pbkdf2::{self, PBKDF2_HMAC_SHA256};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::fs;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

pub const ENVELOPE_FORMAT: &str = "tether-enc-v1";
pub const ENVELOPE_ALG: &str = "chacha20-poly1305-hkdf-sha256";
pub const DEFAULT_MASTER_KEY_ENV: &str = "TETHER_MASTER_KEY";
const PBKDF2_ITERS: u32 = 200_000;
const MASTER_KEY_KDF_SALT: &[u8] = b"Tether-MasterKey-KDF-v1";

/// Compute lowercase hex SHA-256 digest.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let d = digest::digest(&digest::SHA256, bytes);
    hex::encode(d.as_ref())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MasterKeySource {
    EnvVar(String),
    KeyFile(PathBuf),
    Memory,
}

impl MasterKeySource {
    pub fn label(&self) -> String {
        match self {
            Self::EnvVar(name) => format!("{} env var", name),
            Self::KeyFile(p) => format!("keyfile ({})", p.display()),
            Self::Memory => "in-memory key".to_string(),
        }
    }
}

#[derive(Clone)]
pub struct MasterKey {
    key: [u8; 32],
    source: MasterKeySource,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EncryptedEnvelope {
    pub format: String,
    pub alg: String,
    pub salt: String,
    pub nonce: String,
    pub ciphertext: String,
}

impl MasterKey {
    /// Load master encryption key from `TETHER_MASTER_KEY` environment variable if set,
    /// otherwise load or auto-generate `<data_dir>/master.key` with 0600 permissions.
    pub fn load_or_create(data_dir: &Path) -> Result<Self, String> {
        Self::load_or_create_with_env(data_dir, DEFAULT_MASTER_KEY_ENV)
    }

    /// Load master encryption key from the specified environment variable if non-empty,
    /// otherwise load or auto-generate `<data_dir>/master.key` with 0600 permissions.
    pub fn load_or_create_with_env(data_dir: &Path, env_var: &str) -> Result<Self, String> {
        fs::create_dir_all(data_dir).map_err(|e| {
            format!(
                "Failed to create data directory '{}': {}",
                data_dir.display(),
                e
            )
        })?;
        set_private_dir_permissions(data_dir);

        if !env_var.trim().is_empty() {
            if let Ok(raw_env) = std::env::var(env_var) {
                let trimmed = raw_env.trim();
                if !trimmed.is_empty() {
                    let key = derive_key_from_secret(trimmed);
                    return Ok(Self {
                        key,
                        source: MasterKeySource::EnvVar(env_var.to_string()),
                    });
                }
            }
        }

        let key_path = data_dir.join("master.key");
        if key_path.exists() {
            let raw = fs::read_to_string(&key_path)
                .map_err(|e| format!("Failed to read '{}': {}", key_path.display(), e))?;
            let decoded = hex::decode(raw.trim()).map_err(|e| {
                format!(
                    "Master key file '{}' is corrupted (expected 64 hex chars): {}",
                    key_path.display(),
                    e
                )
            })?;
            if decoded.len() != 32 {
                return Err(format!(
                    "Master key file '{}' must contain 32 bytes (got {})",
                    key_path.display(),
                    decoded.len()
                ));
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&decoded);
            set_private_file_permissions(&key_path);
            return Ok(Self {
                key,
                source: MasterKeySource::KeyFile(key_path),
            });
        }

        let rng = SystemRandom::new();
        let mut key = [0u8; 32];
        rng.fill(&mut key)
            .map_err(|_| "CSPRNG failure generating master key".to_string())?;
        let tmp = key_path.with_extension("key.tmp");
        fs::write(&tmp, format!("{}\n", hex::encode(key)).as_bytes())
            .map_err(|e| format!("Failed to write '{}': {}", tmp.display(), e))?;
        set_private_file_permissions(&tmp);
        fs::rename(&tmp, &key_path)
            .map_err(|e| format!("Failed to persist '{}': {}", key_path.display(), e))?;
        set_private_file_permissions(&key_path);

        Ok(Self {
            key,
            source: MasterKeySource::KeyFile(key_path),
        })
    }

    /// Construct a `MasterKey` directly from 32 raw key bytes.
    pub fn from_raw_bytes(key: [u8; 32], source: MasterKeySource) -> Self {
        Self { key, source }
    }

    /// Derive a 32-byte `MasterKey` from a 64-char hex string or arbitrary passphrase.
    pub fn from_secret(secret: &str, source: MasterKeySource) -> Self {
        Self {
            key: derive_key_from_secret(secret.trim()),
            source,
        }
    }

    pub fn source(&self) -> &MasterKeySource {
        &self.source
    }

    /// Derive a domain-separated 32-byte subkey using HKDF-SHA256.
    pub fn derive_subkey(&self, salt_bytes: &[u8], info: &[u8]) -> Result<[u8; 32], String> {
        derive_subkey(&self.key, salt_bytes, info)
    }

    /// Encrypt arbitrary plaintext bytes with per-message random salt (HKDF-SHA256)
    /// and random 96-bit nonce (ChaCha20-Poly1305 AEAD).
    pub fn seal_bytes(&self, aad: &[u8], plaintext: &[u8]) -> Result<EncryptedEnvelope, String> {
        let rng = SystemRandom::new();
        let mut salt_bytes = [0u8; 16];
        let mut nonce_bytes = [0u8; 12];
        rng.fill(&mut salt_bytes)
            .map_err(|_| "CSPRNG failure generating salt".to_string())?;
        rng.fill(&mut nonce_bytes)
            .map_err(|_| "CSPRNG failure generating nonce".to_string())?;

        let subkey = derive_subkey(&self.key, &salt_bytes, aad)?;
        let unbound = UnboundKey::new(&CHACHA20_POLY1305, &subkey)
            .map_err(|_| "Failed to initialize AEAD cipher".to_string())?;
        let sealing_key = LessSafeKey::new(unbound);
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);

        let mut in_out = plaintext.to_vec();
        sealing_key
            .seal_in_place_append_tag(nonce, Aad::from(aad), &mut in_out)
            .map_err(|_| "AEAD encryption failed".to_string())?;

        Ok(EncryptedEnvelope {
            format: ENVELOPE_FORMAT.to_string(),
            alg: ENVELOPE_ALG.to_string(),
            salt: hex::encode(salt_bytes),
            nonce: hex::encode(nonce_bytes),
            ciphertext: hex::encode(in_out),
        })
    }

    /// Decrypt and authenticate an `EncryptedEnvelope` produced by `seal_bytes`.
    pub fn open_bytes(&self, aad: &[u8], env: &EncryptedEnvelope) -> Result<Vec<u8>, String> {
        if env.format != ENVELOPE_FORMAT {
            return Err(format!("Unsupported encrypted format '{}'", env.format));
        }
        let salt_bytes = hex::decode(&env.salt).map_err(|_| "Invalid salt hex".to_string())?;
        let nonce_vec = hex::decode(&env.nonce).map_err(|_| "Invalid nonce hex".to_string())?;
        if nonce_vec.len() != 12 {
            return Err("Invalid AEAD nonce length".to_string());
        }
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes.copy_from_slice(&nonce_vec);

        let mut ct =
            hex::decode(&env.ciphertext).map_err(|_| "Invalid ciphertext hex".to_string())?;
        let subkey = derive_subkey(&self.key, &salt_bytes, aad)?;
        let unbound = UnboundKey::new(&CHACHA20_POLY1305, &subkey)
            .map_err(|_| "Failed to initialize AEAD cipher".to_string())?;
        let opening_key = LessSafeKey::new(unbound);
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);

        let pt = opening_key
            .open_in_place(nonce, Aad::from(aad), &mut ct)
            .map_err(|_| {
                "Failed to decrypt encrypted store (wrong master key or tampered file)".to_string()
            })?;
        Ok(pt.to_vec())
    }
}

pub fn derive_key_from_secret(secret: &str) -> [u8; 32] {
    if secret.len() == 64 {
        if let Ok(raw) = hex::decode(secret) {
            if raw.len() == 32 {
                let mut key = [0u8; 32];
                key.copy_from_slice(&raw);
                return key;
            }
        }
    }
    let mut key = [0u8; 32];
    let iters = NonZeroU32::new(PBKDF2_ITERS).unwrap();
    pbkdf2::derive(
        PBKDF2_HMAC_SHA256,
        iters,
        MASTER_KEY_KDF_SALT,
        secret.as_bytes(),
        &mut key,
    );
    key
}

fn derive_subkey(master: &[u8; 32], salt_bytes: &[u8], info: &[u8]) -> Result<[u8; 32], String> {
    let salt = Salt::new(HKDF_SHA256, salt_bytes);
    let prk = salt.extract(master);
    let info_slices = [info];
    let okm = prk
        .expand(&info_slices, HKDF_SHA256)
        .map_err(|_| "HKDF expand failed".to_string())?;
    let mut out = [0u8; 32];
    okm.fill(&mut out)
        .map_err(|_| "HKDF fill failed".to_string())?;
    Ok(out)
}

#[cfg(unix)]
pub fn set_private_file_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
pub fn set_private_file_permissions(_path: &Path) {}

#[cfg(unix)]
pub fn set_private_dir_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
pub fn set_private_dir_permissions(_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "tether-core-crypto-{}-{}-{}",
            tag,
            std::process::id(),
            nanos
        ))
    }

    #[test]
    fn seal_open_round_trip_and_aad_binding() {
        let key = MasterKey::from_raw_bytes([0x42u8; 32], MasterKeySource::Memory);
        let env = key.seal_bytes(b"aad-v1", b"secret-payload").unwrap();
        assert_eq!(env.format, ENVELOPE_FORMAT);
        assert_eq!(env.alg, ENVELOPE_ALG);

        let opened = key.open_bytes(b"aad-v1", &env).unwrap();
        assert_eq!(opened, b"secret-payload");

        // Wrong AAD must fail authentication.
        assert!(key.open_bytes(b"wrong-aad", &env).is_err());

        // Wrong key must fail authentication.
        let other = MasterKey::from_raw_bytes([0x99u8; 32], MasterKeySource::Memory);
        assert!(other.open_bytes(b"aad-v1", &env).is_err());
    }

    #[test]
    fn keyfile_persists_and_reloads() {
        let dir = unique_temp_dir("keyfile");
        let mk1 = MasterKey::load_or_create_with_env(&dir, "").unwrap();
        assert!(matches!(mk1.source(), MasterKeySource::KeyFile(_)));

        let env = mk1.seal_bytes(b"store", b"hello").unwrap();
        let mk2 = MasterKey::load_or_create_with_env(&dir, "").unwrap();
        let pt = mk2.open_bytes(b"store", &env).unwrap();
        assert_eq!(pt, b"hello");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn subkey_derivation_is_domain_separated() {
        let key = MasterKey::from_secret("test-passphrase", MasterKeySource::Memory);
        let k1 = key.derive_subkey(b"salt-1", b"sqlite").unwrap();
        let k2 = key.derive_subkey(b"salt-1", b"snapshots").unwrap();
        assert_ne!(k1, k2);
        assert_eq!(k1, key.derive_subkey(b"salt-1", b"sqlite").unwrap());
    }

    #[test]
    fn sha256_hex_matches_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
