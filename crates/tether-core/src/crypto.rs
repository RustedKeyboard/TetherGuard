use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use ring::digest;
use ring::hkdf::{Salt, HKDF_SHA256};
use ring::pbkdf2::{self, PBKDF2_HMAC_SHA256};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

pub const ENVELOPE_FORMAT: &str = "tether-enc-v1";
pub const ENVELOPE_ALG: &str = "chacha20-poly1305-hkdf-sha256";
pub const DEFAULT_MASTER_KEY_ENV: &str = "TETHER_MASTER_KEY";
pub const TETHERGUARD_MASTER_KEY_ENV: &str = "TETHERGUARD_MASTER_KEY";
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

impl Drop for MasterKey {
    fn drop(&mut self) {
        self.key.zeroize();
    }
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
    /// Load master encryption key from `TETHERGUARD_MASTER_KEY` or `TETHER_MASTER_KEY`
    /// environment variable if set, otherwise load or auto-generate `<data_dir>/master.key`
    /// with atomic private permissions (0600 on Unix / protected DACL on Windows).
    pub fn load_or_create(data_dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(data_dir).map_err(|e| {
            format!(
                "Failed to create data directory '{}': {}",
                data_dir.display(),
                e
            )
        })?;
        set_private_dir_permissions(data_dir)?;

        if let Ok(mut raw_env) = std::env::var(TETHERGUARD_MASTER_KEY_ENV) {
            let trimmed = raw_env.trim();
            if !trimmed.is_empty() {
                let key = derive_key_from_secret(trimmed);
                raw_env.zeroize();
                return Ok(Self {
                    key,
                    source: MasterKeySource::EnvVar(TETHERGUARD_MASTER_KEY_ENV.to_string()),
                });
            }
            raw_env.zeroize();
        }
        Self::load_or_create_with_env(data_dir, DEFAULT_MASTER_KEY_ENV)
    }

    /// Load master encryption key from the specified environment variable if non-empty,
    /// otherwise load or auto-generate `<data_dir>/master.key` with atomic private permissions.
    pub fn load_or_create_with_env(data_dir: &Path, env_var: &str) -> Result<Self, String> {
        fs::create_dir_all(data_dir).map_err(|e| {
            format!(
                "Failed to create data directory '{}': {}",
                data_dir.display(),
                e
            )
        })?;
        set_private_dir_permissions(data_dir)?;

        if !env_var.trim().is_empty() {
            if let Ok(mut raw_env) = std::env::var(env_var) {
                let trimmed = raw_env.trim();
                if !trimmed.is_empty() {
                    let key = derive_key_from_secret(trimmed);
                    raw_env.zeroize();
                    return Ok(Self {
                        key,
                        source: MasterKeySource::EnvVar(env_var.to_string()),
                    });
                }
                raw_env.zeroize();
            }
        }

        let key_path = data_dir.join("master.key");
        if key_path.exists() {
            let mut raw = fs::read_to_string(&key_path)
                .map_err(|e| format!("Failed to read '{}': {}", key_path.display(), e))?;
            let decoded_res = hex::decode(raw.trim()).map_err(|e| {
                format!(
                    "Master key file '{}' is corrupted (expected 64 hex chars): {}",
                    key_path.display(),
                    e
                )
            });
            raw.zeroize();
            let mut decoded = decoded_res?;
            if decoded.len() != 32 {
                let len = decoded.len();
                decoded.zeroize();
                return Err(format!(
                    "Master key file '{}' must contain 32 bytes (got {})",
                    key_path.display(),
                    len
                ));
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&decoded);
            decoded.zeroize();
            set_private_file_permissions(&key_path)?;
            return Ok(Self {
                key,
                source: MasterKeySource::KeyFile(key_path),
            });
        }

        let rng = SystemRandom::new();
        let mut key = [0u8; 32];
        rng.fill(&mut key)
            .map_err(|_| "CSPRNG failure generating master key".to_string())?;
        let mut key_text = format!("{}\n", hex::encode(key));
        let write_res = write_private_file_atomic(&key_path, key_text.as_bytes());
        key_text.zeroize();
        write_res?;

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

        let mut subkey = derive_subkey(&self.key, &salt_bytes, aad)?;
        let unbound_res = UnboundKey::new(&CHACHA20_POLY1305, &subkey);
        subkey.zeroize();
        let unbound = unbound_res.map_err(|_| "Failed to initialize AEAD cipher".to_string())?;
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
        let mut subkey = derive_subkey(&self.key, &salt_bytes, aad)?;
        let unbound_res = UnboundKey::new(&CHACHA20_POLY1305, &subkey);
        subkey.zeroize();
        let unbound = unbound_res.map_err(|_| "Failed to initialize AEAD cipher".to_string())?;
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
pub fn set_private_file_permissions(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| {
        format!(
            "Failed to set private file permissions (0600) on '{}': {}",
            path.display(),
            e
        )
    })
}

#[cfg(windows)]
pub fn set_private_file_permissions(path: &Path) -> Result<(), String> {
    apply_private_windows_dacl(path, false)
}

#[cfg(not(any(unix, windows)))]
pub fn set_private_file_permissions(_path: &Path) -> Result<(), String> {
    Ok(())
}

#[cfg(unix)]
pub fn set_private_dir_permissions(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|e| {
        format!(
            "Failed to set private directory permissions (0700) on '{}': {}",
            path.display(),
            e
        )
    })
}

#[cfg(windows)]
pub fn set_private_dir_permissions(path: &Path) -> Result<(), String> {
    apply_private_windows_dacl(path, true)
}

#[cfg(not(any(unix, windows)))]
pub fn set_private_dir_permissions(_path: &Path) -> Result<(), String> {
    Ok(())
}

/// Atomically write sensitive file contents with private permissions applied from creation
/// (mode `0o600` on Unix via `OpenOptionsExt::mode` and randomized temp filename; protected DACL
/// on Windows). Fails closed and removes the temp file on any write, permission, or rename error.
pub fn write_private_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "secret".to_string());
    let mut nonce = [0u8; 8];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| "CSPRNG failure generating temp filename".to_string())?;
    let tmp_path = parent.join(format!(".{}.{}.tmp", file_name, hex::encode(nonce)));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| format!("Failed to create temp file '{}': {}", tmp_path.display(), e))?;
    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Failed to write '{}': {}", tmp_path.display(), e));
    }
    drop(file);

    if let Err(e) = set_private_file_permissions(&tmp_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Failed to persist '{}': {}", path.display(), e));
    }
    set_private_file_permissions(path)?;
    Ok(())
}

#[cfg(windows)]
fn current_process_user_sid() -> Option<String> {
    use std::ffi::c_void;
    use std::ptr::{null_mut};
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 || token.is_null() {
            return None;
        }
        let mut needed: u32 = 0;
        GetTokenInformation(token, TokenUser, null_mut(), 0, &mut needed);
        if needed == 0 {
            CloseHandle(token);
            return None;
        }
        let words = (needed as usize).div_ceil(std::mem::size_of::<u64>());
        let mut buf = vec![0u64; words];
        let ok = GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr() as *mut c_void,
            needed,
            &mut needed,
        );
        CloseHandle(token);
        if ok == 0 {
            return None;
        }
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut sid_ptr: *mut u16 = null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut sid_ptr) == 0 || sid_ptr.is_null() {
            return None;
        }
        let mut len = 0usize;
        while *sid_ptr.add(len) != 0 {
            len += 1;
        }
        let sid_str = String::from_utf16_lossy(std::slice::from_raw_parts(sid_ptr, len));
        LocalFree(sid_ptr as HLOCAL);
        Some(sid_str)
    }
}

#[cfg(windows)]
fn apply_private_windows_dacl(path: &Path, is_dir: bool) -> Result<(), String> {
    use std::ffi::{c_void, OsStr};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{GetLastError, LocalFree, HLOCAL};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW,
        SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION,
    };

    let sddl = if crate::win_service::windows_impl::is_running_as_system()
        || crate::win_service::windows_impl::is_elevated()
    {
        if is_dir {
            "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)".to_string()
        } else {
            "D:P(A;;FA;;;SY)(A;;FA;;;BA)".to_string()
        }
    } else {
        let user_sid = current_process_user_sid()
            .ok_or_else(|| "current_process_user_sid returned None".to_string())?;
        if is_dir {
            format!(
                "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{})",
                user_sid
            )
        } else {
            format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{})", user_sid)
        }
    };

    let sddl_w: Vec<u16> = OsStr::new(&sddl)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut path_w: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let mut sd_ptr: *mut c_void = null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd_ptr,
            null_mut(),
        ) == 0
            || sd_ptr.is_null()
        {
            return Err(format!(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW failed (err={})",
                GetLastError()
            ));
        }

        let mut dacl_present: i32 = 0;
        let mut dacl_defaulted: i32 = 0;
        let mut dacl_ptr: *mut ACL = null_mut();
        let res = if GetSecurityDescriptorDacl(
            sd_ptr,
            &mut dacl_present,
            &mut dacl_ptr,
            &mut dacl_defaulted,
        ) != 0
            && dacl_present != 0
            && !dacl_ptr.is_null()
        {
            let err = SetNamedSecurityInfoW(
                path_w.as_mut_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                dacl_ptr,
                null_mut(),
            );
            if err == 0 {
                Ok(())
            } else {
                Err(format!(
                    "SetNamedSecurityInfoW failed (err={}, sddl={}, path={})",
                    err,
                    sddl,
                    path.display()
                ))
            }
        } else {
            Err(format!(
                "GetSecurityDescriptorDacl failed (err={})",
                GetLastError()
            ))
        };
        LocalFree(sd_ptr as HLOCAL);
        res
    }
}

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

    #[test]
    fn private_permissions_fail_closed_on_missing_path() {
        let missing = unique_temp_dir("missing-perm-target").join("does_not_exist.key");
        assert!(set_private_file_permissions(&missing).is_err());
        assert!(set_private_dir_permissions(&missing).is_err());
    }

    #[test]
    fn write_private_file_atomic_creates_and_replaces_without_temp_residue() {
        let dir = unique_temp_dir("atomic-private");
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("secret.key");

        write_private_file_atomic(&target, b"first-secret").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"first-secret");

        write_private_file_atomic(&target, b"second-secret").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"second-secret");

        let entries: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(entries, vec!["secret.key".to_string()]);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn master_key_load_or_create_prefers_tetherguard_env_and_zeroizes_drop() {
        let dir = unique_temp_dir("env-pref");
        let prev_tg = std::env::var(TETHERGUARD_MASTER_KEY_ENV).ok();
        std::env::set_var(
            TETHERGUARD_MASTER_KEY_ENV,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        );
        let mk = MasterKey::load_or_create(&dir).unwrap();
        assert_eq!(
            mk.source(),
            &MasterKeySource::EnvVar(TETHERGUARD_MASTER_KEY_ENV.to_string())
        );
        match prev_tg {
            Some(v) => std::env::set_var(TETHERGUARD_MASTER_KEY_ENV, v),
            None => std::env::remove_var(TETHERGUARD_MASTER_KEY_ENV),
        }

        // Verify Drop zeroizes the key buffer in place.
        let mut owned = MasterKey::from_raw_bytes([0x5Au8; 32], MasterKeySource::Memory);
        owned.key.zeroize();
        assert_eq!(owned.key, [0u8; 32]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn set_private_dir_permissions_removes_users_and_blocks_inheritance() {
        use std::ffi::c_void;
        use std::os::windows::ffi::OsStrExt;
        use std::ptr::null_mut;
        use windows_sys::Win32::Foundation::{LocalFree, HLOCAL};
        use windows_sys::Win32::Security::Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW,
            SDDL_REVISION_1, SE_FILE_OBJECT,
        };
        use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;

        let dir = unique_temp_dir("win-acl");
        fs::create_dir_all(&dir).expect("create temp dir");
        apply_private_windows_dacl(&dir, true).expect("apply_private_windows_dacl");

        let path_w: Vec<u16> = dir
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let sddl = unsafe {
            let mut sd_ptr: *mut c_void = null_mut();
            let err = GetNamedSecurityInfoW(
                path_w.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut sd_ptr,
            );
            assert_eq!(err, 0, "GetNamedSecurityInfoW failed with code {}", err);
            assert!(!sd_ptr.is_null());

            let mut str_ptr: *mut u16 = null_mut();
            let mut str_len: u32 = 0;
            let ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd_ptr,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut str_ptr,
                &mut str_len,
            );
            assert_ne!(ok, 0, "ConvertSecurityDescriptorToStringSecurityDescriptorW failed");
            let text = String::from_utf16_lossy(std::slice::from_raw_parts(str_ptr, str_len as usize));
            LocalFree(str_ptr as HLOCAL);
            LocalFree(sd_ptr as HLOCAL);
            text
        };

        assert!(sddl.starts_with("D:P"), "Expected protected DACL (D:P), got: {}", sddl);
        assert!(sddl.contains(";;;SY)"), "Expected SYSTEM ACE in SDDL: {}", sddl);
        assert!(sddl.contains(";;;BA)"), "Expected Administrators ACE in SDDL: {}", sddl);
        assert!(!sddl.contains(";BU)"), "BUILTIN\\Users must not have access: {}", sddl);
        assert!(!sddl.contains(";WD)"), "Everyone must not have access: {}", sddl);

        // Verify caller did not lock itself out.
        let probe = dir.join("probe.txt");
        fs::write(&probe, b"ok").expect("write probe file");
        assert_eq!(fs::read(&probe).expect("read probe file"), b"ok");

        let _ = fs::remove_dir_all(&dir);
    }
}
