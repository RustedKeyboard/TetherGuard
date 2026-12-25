use crate::error::AgentError;
use guard_policy::{AgentUpdateManifest, SignedAgentUpdate};
use std::path::{Path, PathBuf};
use tether_core::sha256_hex;

/// Result returned after verifying an Ed25519 signed update and swapping the target binary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateApplyResult {
    pub manifest: AgentUpdateManifest,
    pub target_path: PathBuf,
    pub backup_path: Option<PathBuf>,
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
    let new_path = sibling_with_suffix(target_exe_path, ".new");
    let bak_path = sibling_with_suffix(target_exe_path, ".bak");

    std::fs::write(&new_path, payload_bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&new_path, std::fs::Permissions::from_mode(0o755));
    }

    // 4. Backup existing binary (if present) and swap `.new` into place with rollback on failure.
    let mut created_backup = false;
    if target_exe_path.exists() {
        if bak_path.exists() {
            let _ = std::fs::remove_file(&bak_path);
        }
        std::fs::rename(target_exe_path, &bak_path)?;
        created_backup = true;
    }

    if let Err(err) = std::fs::rename(&new_path, target_exe_path) {
        let _ = std::fs::remove_file(&new_path);
        if created_backup {
            let _ = std::fs::rename(&bak_path, target_exe_path);
        }
        return Err(AgentError::Io(err));
    }

    Ok(UpdateApplyResult {
        manifest,
        target_path: target_exe_path.to_path_buf(),
        backup_path: if created_backup { Some(bak_path) } else { None },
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
}
