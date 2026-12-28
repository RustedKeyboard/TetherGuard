use crate::error::AgentError;
use guard_policy::{AgentUpdateManifest, OsFamily, SignedAgentUpdate};
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use tether_core::sha256_hex;

/// Maximum permitted agent update binary size (64 MiB).
pub const MAX_UPDATE_BYTES: u64 = 64 * 1024 * 1024;

/// Result returned after verifying an Ed25519 signed update and swapping the target binary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateApplyResult {
    pub manifest: AgentUpdateManifest,
    pub target_path: PathBuf,
    pub backup_path: Option<PathBuf>,
}

fn normalize_arch(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "x64" | "amd64" | "x86_64" => "x86_64".to_string(),
        "arm64" | "aarch64" => "aarch64".to_string(),
        other => other.to_string(),
    }
}

/// Current Unix epoch timestamp in seconds.
pub fn current_unix_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn parse_semver_parts(raw: &str) -> (Vec<u64>, bool) {
    let trimmed = raw
        .trim()
        .strip_prefix('v')
        .or_else(|| raw.trim().strip_prefix('V'))
        .unwrap_or(raw.trim());
    let without_build = trimmed.split('+').next().unwrap_or(trimmed);
    let (core, is_prerelease) = match without_build.split_once('-') {
        Some((c, _)) => (c, true),
        None => (without_build, false),
    };
    let parts = core
        .split('.')
        .map(|p| p.trim().parse::<u64>().unwrap_or(0))
        .collect();
    (parts, is_prerelease)
}

/// Compare two semver-like version strings (`"1.2.0"` vs `"1.10.0"`, `"1.2.0-rc1"` < `"1.2.0"`).
pub fn compare_semver_versions(a: &str, b: &str) -> std::cmp::Ordering {
    let (pa, pre_a) = parse_semver_parts(a);
    let (pb, pre_b) = parse_semver_parts(b);
    let max_len = pa.len().max(pb.len());
    for i in 0..max_len {
        let va = pa.get(i).copied().unwrap_or(0);
        let vb = pb.get(i).copied().unwrap_or(0);
        match va.cmp(&vb) {
            std::cmp::Ordering::Equal => continue,
            ord => return ord,
        }
    }
    match (pre_a, pre_b) {
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        _ => std::cmp::Ordering::Equal,
    }
}

/// Reject expired manifests and prevent downgrade or same-version replay attacks.
pub fn verify_update_freshness_and_version(
    manifest: &AgentUpdateManifest,
    current_version: &str,
    now_epoch: u64,
) -> Result<(), AgentError> {
    if manifest
        .expires_at_epoch
        .is_some_and(|exp| now_epoch > exp)
    {
        return Err(AgentError::Crypto(
            "Signed agent update manifest has expired".to_string(),
        ));
    }
    if compare_semver_versions(&manifest.version, current_version) != std::cmp::Ordering::Greater {
        return Err(AgentError::Crypto(format!(
            "Signed agent update rejected: version '{}' is not newer than running version '{}'",
            manifest.version, current_version
        )));
    }
    Ok(())
}

/// Reject signed updates built for a different OS family or CPU architecture than this host.
pub fn verify_update_target_matches_host(manifest: &AgentUpdateManifest) -> Result<(), AgentError> {
    let host_os = OsFamily::current();
    if manifest.os_family != host_os {
        return Err(AgentError::Crypto(format!(
            "Signed agent update OS mismatch: update is for '{}', host is '{}'",
            manifest.os_family.as_str(),
            host_os.as_str()
        )));
    }
    if !manifest.arch.trim().is_empty() {
        let want = normalize_arch(&manifest.arch);
        let host = normalize_arch(std::env::consts::ARCH);
        if want != host {
            return Err(AgentError::Crypto(format!(
                "Signed agent update architecture mismatch: update is for '{}', host is '{}'",
                manifest.arch,
                std::env::consts::ARCH
            )));
        }
    }
    Ok(())
}

/// Best-effort cleanup of stale `<exe>.bak*` and `<exe>.new*` files left by previous self-updates.
pub fn cleanup_stale_update_backups(target_exe_path: &Path) {
    let (Some(parent), Some(file_name)) = (
        target_exe_path.parent(),
        target_exe_path.file_name().and_then(|s| s.to_str()),
    ) else {
        return;
    };
    let bak_prefix = format!("{}.bak", file_name);
    let new_prefix = format!("{}.new", file_name);
    let Ok(entries) = std::fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with(&bak_prefix) || name_str.starts_with(&new_prefix) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// In-progress multi-chunk signed update transfer persisted to a temporary file under `data_dir`.
/// Automatically removes its temporary file if dropped before `finish_and_apply` succeeds.
pub struct PendingChunkedUpdate {
    signed: SignedAgentUpdate,
    manifest: AgentUpdateManifest,
    temp_path: PathBuf,
    file: Option<File>,
    received_bytes: u64,
}

impl PendingChunkedUpdate {
    /// Verify the signed manifest signature, host OS/arch compatibility, and size bounds
    /// before opening a temporary download file under `data_dir`.
    pub fn start(
        data_dir: &Path,
        signed: SignedAgentUpdate,
        trusted_pubkey: &[u8; 32],
    ) -> Result<Self, AgentError> {
        let manifest = signed.verify(trusted_pubkey).map_err(|e| {
            AgentError::Crypto(format!("Signed agent update verification failed: {}", e))
        })?;
        verify_update_target_matches_host(&manifest)?;
        if manifest.size_bytes == 0 || manifest.size_bytes > MAX_UPDATE_BYTES {
            return Err(AgentError::Crypto(format!(
                "Signed agent update size {} bytes is outside allowed range (1..={} bytes)",
                manifest.size_bytes, MAX_UPDATE_BYTES
            )));
        }
        std::fs::create_dir_all(data_dir)?;
        let temp_path = data_dir.join(format!(
            "update-download-{}.tmp",
            uuid::Uuid::new_v4().simple()
        ));
        let file = File::create(&temp_path)?;
        Ok(Self {
            signed,
            manifest,
            temp_path,
            file: Some(file),
            received_bytes: 0,
        })
    }

    /// Start a chunked update transfer after verifying signature, host OS/arch,
    /// manifest expiry, and strictly newer version against `current_version`.
    pub fn start_checked(
        data_dir: &Path,
        signed: SignedAgentUpdate,
        trusted_pubkey: &[u8; 32],
        current_version: &str,
        now_epoch: u64,
    ) -> Result<Self, AgentError> {
        let manifest = signed.verify(trusted_pubkey).map_err(|e| {
            AgentError::Crypto(format!("Signed agent update verification failed: {}", e))
        })?;
        verify_update_freshness_and_version(&manifest, current_version, now_epoch)?;
        Self::start(data_dir, signed, trusted_pubkey)
    }

    pub fn manifest(&self) -> &AgentUpdateManifest {
        &self.manifest
    }

    pub fn write_chunk(&mut self, version: &str, offset: u64, data: &[u8]) -> Result<(), AgentError> {
        if version.trim() != self.manifest.version {
            return Err(AgentError::Crypto(format!(
                "Update chunk version mismatch: expected '{}', got '{}'",
                self.manifest.version,
                version.trim()
            )));
        }
        if offset != self.received_bytes {
            return Err(AgentError::Crypto(format!(
                "Update chunk offset mismatch: expected {}, got {}",
                self.received_bytes, offset
            )));
        }
        let next_total = self.received_bytes.saturating_add(data.len() as u64);
        if next_total > self.manifest.size_bytes || next_total > MAX_UPDATE_BYTES {
            return Err(AgentError::Crypto(format!(
                "Update chunk stream exceeded declared size {} bytes",
                self.manifest.size_bytes
            )));
        }
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| AgentError::Io(std::io::Error::other("update temp file already closed")))?;
        file.write_all(data)?;
        self.received_bytes = next_total;
        Ok(())
    }

    pub fn finish_and_apply(
        mut self,
        trusted_pubkey: &[u8; 32],
        target_exe_path: &Path,
    ) -> Result<UpdateApplyResult, AgentError> {
        if let Some(mut f) = self.file.take() {
            f.flush()?;
        }
        if self.received_bytes != self.manifest.size_bytes {
            return Err(AgentError::Crypto(format!(
                "Incomplete chunked update: expected {} bytes, received {} bytes",
                self.manifest.size_bytes, self.received_bytes
            )));
        }
        let payload = std::fs::read(&self.temp_path)?;
        verify_and_apply_signed_update(&self.signed, &payload, trusted_pubkey, target_exe_path)
    }
}

impl Drop for PendingChunkedUpdate {
    fn drop(&mut self) {
        self.file.take();
        let _ = std::fs::remove_file(&self.temp_path);
    }
}

/// Verify an Ed25519-signed `SignedAgentUpdate` manifest and payload digest BEFORE atomically
/// swapping `target_exe_path`.
///
/// Safety guarantees:
/// 1. Detached Ed25519 signature over `update.manifest_json` MUST verify under `trusted_pubkey`.
/// 2. `payload_bytes.len()` MUST match `manifest.size_bytes`.
/// 3. `sha256_hex(payload_bytes)` MUST match `manifest.sha256_hex` (case-insensitive).
/// 4. Writes new binary to `<target>.new` in the same directory, backs up existing `<target>`
///    to `<target>.bak`, renames `<target>.new` -> `<target>`, and rolls back from `.bak` on error.
pub fn verify_and_apply_signed_update(
    update: &SignedAgentUpdate,
    payload_bytes: &[u8],
    trusted_pubkey: &[u8; 32],
    target_exe_path: &Path,
) -> Result<UpdateApplyResult, AgentError> {
    // 1. Verify Ed25519 signature on manifest JSON before touching disk.
    let manifest = update.verify(trusted_pubkey).map_err(|e| {
        AgentError::Crypto(format!("Signed agent update verification failed: {}", e))
    })?;

    // 2. Verify payload length and SHA-256 digest.
    let actual_size = payload_bytes.len() as u64;
    if actual_size != manifest.size_bytes {
        return Err(AgentError::Crypto(format!(
            "Signed agent update size mismatch: expected {} bytes, got {} bytes",
            manifest.size_bytes, actual_size
        )));
    }
    let actual_sha256 = sha256_hex(payload_bytes);
    if !actual_sha256.eq_ignore_ascii_case(&manifest.sha256_hex) {
        return Err(AgentError::Crypto(format!(
            "Signed agent update SHA-256 mismatch: expected {}, got {}",
            manifest.sha256_hex, actual_sha256
        )));
    }

    // 3. Stage verified payload in the target directory so renames stay atomic on the same volume.
    if let Some(parent) = target_exe_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    let new_path = sibling_with_suffix(target_exe_path, &format!(".new.{}", nonce));
    let actual_bak_path = sibling_with_suffix(target_exe_path, &format!(".bak.{}", nonce));

    let mut staged = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&new_path)?;
    staged.write_all(payload_bytes)?;
    staged.flush()?;
    drop(staged);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&new_path, std::fs::Permissions::from_mode(0o755));
    }

    // 4. Backup existing binary (if present) and swap `.new.<uuid>` into place with rollback on failure.
    let mut created_backup = false;
    if target_exe_path.exists() {
        if let Err(err) = std::fs::rename(target_exe_path, &actual_bak_path) {
            let _ = std::fs::remove_file(&new_path);
            return Err(AgentError::Io(err));
        }
        created_backup = true;
    }

    if let Err(err) = std::fs::rename(&new_path, target_exe_path) {
        let _ = std::fs::remove_file(&new_path);
        if created_backup {
            let _ = std::fs::rename(&actual_bak_path, target_exe_path);
        }
        return Err(AgentError::Io(err));
    }

    Ok(UpdateApplyResult {
        manifest,
        target_path: target_exe_path.to_path_buf(),
        backup_path: if created_backup {
            Some(actual_bak_path)
        } else {
            None
        },
    })
}

fn sibling_with_suffix(base: &Path, suffix: &str) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tether_core::Ed25519SigningKey;

    fn temp_test_dir(prefix: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "tetherguard-updater-{}-{}",
            prefix,
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn verifies_signature_and_swaps_binary_atomically() {
        let dir = temp_test_dir("valid");
        let exe_path = dir.join("guard-agent.exe");
        std::fs::write(&exe_path, b"OLD-BINARY-V1").expect("write old");

        let signing_key = Ed25519SigningKey::generate().expect("keygen");
        let new_bytes = b"NEW-VERIFIED-BINARY-V2";
        let manifest = AgentUpdateManifest {
            version: "0.2.0".to_string(),
            target: "windows-x64".to_string(),
            os_family: guard_policy::OsFamily::Windows,
            arch: "x86_64".to_string(),
            sha256_hex: sha256_hex(new_bytes),
            size_bytes: new_bytes.len() as u64,
            download_path: "/api/v1/updates/0.2.0/binary".to_string(),
            released_at_epoch: 1_766_500_000,
            expires_at_epoch: None,
            release_notes: "Hardened update".to_string(),
        };
        let signed = SignedAgentUpdate::sign(&manifest, &signing_key).expect("sign");

        let res = verify_and_apply_signed_update(
            &signed,
            new_bytes,
            &signing_key.public_key_bytes(),
            &exe_path,
        )
        .expect("verified swap should succeed");

        assert_eq!(res.manifest.version, "0.2.0");
        assert_eq!(std::fs::read(&exe_path).expect("read new"), new_bytes);
        let bak = res.backup_path.expect("backup created");
        assert_eq!(std::fs::read(&bak).expect("read bak"), b"OLD-BINARY-V1");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_forged_signature_and_corrupted_payload_without_touching_binary() {
        let dir = temp_test_dir("reject");
        let exe_path = dir.join("guard-agent.exe");
        std::fs::write(&exe_path, b"ORIGINAL-INTACT-V1").expect("write original");

        let trusted_key = Ed25519SigningKey::generate().expect("trusted key");
        let rogue_key = Ed25519SigningKey::generate().expect("rogue key");
        let payload = b"MALICIOUS-BINARY";
        let manifest = AgentUpdateManifest {
            version: "0.2.1".to_string(),
            target: "windows-x64".to_string(),
            os_family: guard_policy::OsFamily::Windows,
            arch: "x86_64".to_string(),
            sha256_hex: sha256_hex(payload),
            size_bytes: payload.len() as u64,
            download_path: "/api/v1/updates/0.2.1/binary".to_string(),
            released_at_epoch: 1_766_500_000,
            expires_at_epoch: None,
            release_notes: "Rogue".to_string(),
        };

        // 1. Rogue Ed25519 signature rejected.
        let forged = SignedAgentUpdate::sign(&manifest, &rogue_key).expect("sign rogue");
        let err = verify_and_apply_signed_update(
            &forged,
            payload,
            &trusted_key.public_key_bytes(),
            &exe_path,
        )
        .unwrap_err();
        assert!(err.to_string().contains("verification failed"));
        assert_eq!(
            std::fs::read(&exe_path).expect("still original"),
            b"ORIGINAL-INTACT-V1"
        );

        // 2. Valid signature over manifest but tampered payload bytes rejected.
        let valid_signed = SignedAgentUpdate::sign(&manifest, &trusted_key).expect("sign trusted");
        let corrupted = b"CORRUPTED-BINARY";
        let err2 = verify_and_apply_signed_update(
            &valid_signed,
            corrupted,
            &trusted_key.public_key_bytes(),
            &exe_path,
        )
        .unwrap_err();
        assert!(err2.to_string().contains("SHA-256 mismatch"));
        assert_eq!(
            std::fs::read(&exe_path).expect("still original"),
            b"ORIGINAL-INTACT-V1"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn target_os_check_and_stale_backup_cleanup() {
        let wrong_os = match OsFamily::current() {
            OsFamily::Windows => OsFamily::Linux,
            OsFamily::Linux | OsFamily::MacOs => OsFamily::Windows,
        };
        let manifest = AgentUpdateManifest {
            version: "0.9.0".to_string(),
            target: "wrong-target".to_string(),
            os_family: wrong_os,
            arch: std::env::consts::ARCH.to_string(),
            sha256_hex: "a".repeat(64),
            size_bytes: 16,
            download_path: "/api/v1/updates/0.9.0/binary".to_string(),
            released_at_epoch: 1_766_500_000,
            expires_at_epoch: None,
            release_notes: "Cross-OS".to_string(),
        };
        assert!(verify_update_target_matches_host(&manifest).is_err());

        let mut ok_manifest = manifest;
        ok_manifest.os_family = OsFamily::current();
        assert!(verify_update_target_matches_host(&ok_manifest).is_ok());

        let mut wrong_arch = ok_manifest;
        wrong_arch.arch = if std::env::consts::ARCH == "x86_64" {
            "aarch64".to_string()
        } else {
            "x86_64".to_string()
        };
        assert!(verify_update_target_matches_host(&wrong_arch).is_err());

        let dir = temp_test_dir("cleanup");
        let exe = dir.join("guard-agent.exe");
        let bak = dir.join("guard-agent.exe.bak");
        let bak_ts = dir.join("guard-agent.exe.bak.12345");
        let tmp_new = dir.join("guard-agent.exe.new");
        std::fs::write(&exe, b"live").unwrap();
        std::fs::write(&bak, b"old").unwrap();
        std::fs::write(&bak_ts, b"older").unwrap();
        std::fs::write(&tmp_new, b"partial").unwrap();

        cleanup_stale_update_backups(&exe);
        assert!(exe.exists());
        assert!(!bak.exists());
        assert!(!bak_ts.exists());
        assert!(!tmp_new.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn chunked_update_applies_valid_and_rejects_bad_offset_or_tamper() {
        let dir = temp_test_dir("chunked");
        let data_dir = dir.join("data");
        let exe_path = dir.join("guard-agent.exe");
        std::fs::write(&exe_path, b"OLD-V1").unwrap();

        let signing_key = Ed25519SigningKey::generate().unwrap();
        let pk = signing_key.public_key_bytes();
        let payload = b"CHUNKED-VERIFIED-PAYLOAD-BYTES-V2";
        let manifest = AgentUpdateManifest {
            version: "0.3.0".to_string(),
            target: "host".to_string(),
            os_family: OsFamily::current(),
            arch: std::env::consts::ARCH.to_string(),
            sha256_hex: sha256_hex(payload),
            size_bytes: payload.len() as u64,
            download_path: "/api/v1/updates/0.3.0/binary".to_string(),
            released_at_epoch: 1_766_500_000,
            expires_at_epoch: None,
            release_notes: "Chunked".to_string(),
        };
        let signed = SignedAgentUpdate::sign(&manifest, &signing_key).unwrap();

        // Happy path across two chunks.
        let mut pending = PendingChunkedUpdate::start(&data_dir, signed.clone(), &pk).unwrap();
        let mid = payload.len() / 2;
        pending.write_chunk("0.3.0", 0, &payload[..mid]).unwrap();
        pending
            .write_chunk("0.3.0", mid as u64, &payload[mid..])
            .unwrap();
        let res = pending.finish_and_apply(&pk, &exe_path).unwrap();
        assert_eq!(res.manifest.version, "0.3.0");
        assert_eq!(std::fs::read(&exe_path).unwrap(), payload);
        assert_eq!(std::fs::read(res.backup_path.unwrap()).unwrap(), b"OLD-V1");

        // Bad offset rejected.
        let mut bad_off = PendingChunkedUpdate::start(&data_dir, signed.clone(), &pk).unwrap();
        assert!(bad_off.write_chunk("0.3.0", 5, &payload[..5]).is_err());
        let temp_path = bad_off.temp_path.clone();
        drop(bad_off);
        assert!(!temp_path.exists());

        // Tampered chunk rejected before overwriting binary.
        let mut tampered = PendingChunkedUpdate::start(&data_dir, signed, &pk).unwrap();
        let mut bad_bytes = payload.to_vec();
        bad_bytes[0] ^= 0xFF;
        tampered.write_chunk("0.3.0", 0, &bad_bytes).unwrap();
        assert!(tampered.finish_and_apply(&pk, &exe_path).is_err());
        assert_eq!(std::fs::read(&exe_path).unwrap(), payload);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn semver_downgrade_replay_expiry_and_randomized_backup_paths() {
        use std::cmp::Ordering;
        assert_eq!(compare_semver_versions("1.2.0", "1.1.0"), Ordering::Greater);
        assert_eq!(compare_semver_versions("v1.10.0", "1.2.9"), Ordering::Greater);
        assert_eq!(compare_semver_versions("1.1.0", "1.1.0"), Ordering::Equal);
        assert_eq!(compare_semver_versions("1.0.9", "1.1.0"), Ordering::Less);
        assert_eq!(compare_semver_versions("1.2.0-rc1", "1.2.0"), Ordering::Less);
        assert_eq!(compare_semver_versions("1.2.0", "1.2.0-rc1"), Ordering::Greater);

        let base = AgentUpdateManifest {
            version: "1.2.0".to_string(),
            target: "host".to_string(),
            os_family: OsFamily::current(),
            arch: std::env::consts::ARCH.to_string(),
            sha256_hex: "a".repeat(64),
            size_bytes: 10,
            download_path: "/api/v1/updates/1.2.0/binary".to_string(),
            released_at_epoch: 1_766_500_000,
            expires_at_epoch: Some(1_766_600_000),
            release_notes: String::new(),
        };
        assert!(verify_update_freshness_and_version(&base, "1.1.0", 1_766_550_000).is_ok());
        // Same-version replay rejected
        assert!(verify_update_freshness_and_version(&base, "1.2.0", 1_766_550_000).is_err());
        // Downgrade rejected
        assert!(verify_update_freshness_and_version(&base, "1.3.0", 1_766_550_000).is_err());
        // Expired manifest rejected
        assert!(verify_update_freshness_and_version(&base, "1.1.0", 1_766_600_001).is_err());

        // Randomized backup suffix check
        let dir = temp_test_dir("rand-bak");
        let exe_path = dir.join("guard-agent.exe");
        std::fs::write(&exe_path, b"OLD").unwrap();
        let key = Ed25519SigningKey::generate().unwrap();
        let payload = b"NEW";
        let m = AgentUpdateManifest {
            sha256_hex: sha256_hex(payload),
            size_bytes: payload.len() as u64,
            ..base
        };
        let signed = SignedAgentUpdate::sign(&m, &key).unwrap();
        let res = verify_and_apply_signed_update(&signed, payload, &key.public_key_bytes(), &exe_path).unwrap();
        let bak_name = res.backup_path.unwrap().file_name().unwrap().to_string_lossy().into_owned();
        assert!(bak_name.starts_with("guard-agent.exe.bak.") && bak_name.len() > "guard-agent.exe.bak.".len() + 10);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
