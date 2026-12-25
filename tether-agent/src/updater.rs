use tether_core::{
    extract_and_verify_config, sha256_hex, StampedClientConfig, FILE_FLAG_CANCEL, FILE_FLAG_DATA,
    FILE_FLAG_EOF,
};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

const MAX_UPDATE_BYTES: u64 = 256 * 1024 * 1024;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub struct PendingUpdate {
    pub update_id: u32,
    pub target_version: String,
    pub expected_size: u64,
    pub expected_sha256: String,
    pub received_bytes: u64,
    pub tmp_path: PathBuf,
    pub file: File,
}

pub struct AgentUpdater {
    active: Option<PendingUpdate>,
}

impl AgentUpdater {
    pub fn new() -> Self {
        Self { active: None }
    }

    pub fn start(
        &mut self,
        update_id: u32,
        target_version: String,
        total_size: u64,
        sha256: String,
    ) -> Result<(), String> {
        self.abort();
        if total_size == 0 || total_size > MAX_UPDATE_BYTES {
            return Err(format!(
                "Update binary size {} bytes is outside allowed range (1..={} bytes)",
                total_size, MAX_UPDATE_BYTES
            ));
        }
        let current = std::env::current_exe()
            .map_err(|e| format!("Failed to determine current executable path: {}", e))?;
        let tmp_path = current.with_extension(format!("update-{}.tmp", update_id));
        let file = File::create(&tmp_path)
            .map_err(|e| format!("Failed to create staging file '{}': {}", tmp_path.display(), e))?;
        self.active = Some(PendingUpdate {
            update_id,
            target_version,
            expected_size: total_size,
            expected_sha256: sha256.trim().to_ascii_lowercase(),
            received_bytes: 0,
            tmp_path,
            file,
        });
        Ok(())
    }

    pub fn abort(&mut self) {
        if let Some(pending) = self.active.take() {
            drop(pending.file);
            let _ = fs::remove_file(&pending.tmp_path);
        }
    }

    /// Returns `Ok(Some((update_id, verified_tmp_path, target_version)))` when EOF arrives and
    /// both SHA-256 and the signed `TTHCFG01` config identity match.
    pub fn handle_chunk(
        &mut self,
        update_id: u32,
        flags: u8,
        data: &[u8],
        current_cfg: &StampedClientConfig,
    ) -> Result<Option<(u32, PathBuf, String)>, String> {
        let matches = self
            .active
            .as_ref()
            .map(|p| p.update_id == update_id)
            .unwrap_or(false);
        if !matches {
            return Ok(None);
        }

        if flags == FILE_FLAG_CANCEL {
            self.abort();
            return Err("Update canceled by server".to_string());
        }

        if flags == FILE_FLAG_DATA {
            let pending = self.active.as_mut().unwrap();
            let next_total = pending.received_bytes.saturating_add(data.len() as u64);
            if next_total > MAX_UPDATE_BYTES || next_total > pending.expected_size {
                self.abort();
                return Err("Update stream exceeded declared binary size".to_string());
            }
            if let Err(e) = pending.file.write_all(data) {
                self.abort();
                return Err(format!("Failed writing update chunk: {}", e));
            }
            pending.received_bytes = next_total;
            return Ok(None);
        }

        if flags == FILE_FLAG_EOF {
            let mut pending = self.active.take().unwrap();
            let _ = pending.file.flush();
            drop(pending.file);

            let bytes = match fs::read(&pending.tmp_path) {
                Ok(b) => b,
                Err(e) => {
                    let _ = fs::remove_file(&pending.tmp_path);
                    return Err(format!("Failed reading staged update binary: {}", e));
                }
            };

            if let Err(e) = verify_staged_update_bytes(
                &bytes,
                pending.expected_size,
                &pending.expected_sha256,
                current_cfg,
            ) {
                let _ = fs::remove_file(&pending.tmp_path);
                return Err(e);
            }

            return Ok(Some((
                pending.update_id,
                pending.tmp_path,
                pending.target_version,
            )));
        }

        Ok(None)
    }
}

impl Drop for AgentUpdater {
    fn drop(&mut self) {
        self.abort();
    }
}

pub fn verify_staged_update_bytes(
    bytes: &[u8],
    expected_size: u64,
    expected_sha256: &str,
    current_cfg: &StampedClientConfig,
) -> Result<StampedClientConfig, String> {
    if bytes.len() as u64 != expected_size {
        return Err(format!(
            "Update size mismatch: expected {} bytes, received {}",
            expected_size,
            bytes.len()
        ));
    }
    let actual_sha = sha256_hex(bytes);
    if !actual_sha.eq_ignore_ascii_case(expected_sha256) {
        return Err(format!(
            "Update SHA-256 mismatch (expected {}, got {})",
            expected_sha256, actual_sha
        ));
    }
    let new_cfg = extract_and_verify_config(bytes)
        .map_err(|e| format!("Update binary signature verification failed: {}", e))?;
    if new_cfg.group_id != current_cfg.group_id {
        return Err("Refusing update: target group_id does not match current agent".to_string());
    }
    if new_cfg.client_key_id != current_cfg.client_key_id {
        return Err("Refusing update: target client_key_id does not match current agent".to_string());
    }
    if new_cfg.ca_cert_pem.trim() != current_cfg.ca_cert_pem.trim() {
        return Err("Refusing update: CA certificate mismatch".to_string());
    }
    Ok(new_cfg)
}

/// Atomically replaces the running executable (and installed persistence copy if different),
/// then spawns the updated binary so the current process can exit cleanly (or skips spawning
/// when `service_worker` is true so Windows SCM restarts the updated service executable).
pub fn apply_and_spawn_update(
    staged_tmp: &Path,
    client_key_id: &str,
    background: bool,
    service_worker: bool,
) -> Result<(), String> {
    #[cfg(not(windows))]
    let _ = service_worker;
    let current = std::env::current_exe()
        .map_err(|e| format!("Failed to resolve current executable: {}", e))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(staged_tmp, fs::Permissions::from_mode(0o755));
    }

    // If persistence installed a separate copy, update it too.
    if let Ok(installed_path) = crate::persistence::install_target_path(client_key_id) {
        let same_as_current = match (fs::canonicalize(&current), fs::canonicalize(&installed_path)) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        };
        if !same_as_current && installed_path.exists() {
            let backup_inst = installed_path.with_extension("old");
            let _ = fs::remove_file(&backup_inst);
            if fs::rename(&installed_path, &backup_inst).is_ok() {
                if fs::copy(staged_tmp, &installed_path).is_err() {
                    let _ = fs::rename(&backup_inst, &installed_path);
                } else {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = fs::set_permissions(
                            &installed_path,
                            fs::Permissions::from_mode(0o755),
                        );
                    }
                    let _ = fs::remove_file(&backup_inst);
                }
            }
        }
    }

    #[cfg(windows)]
    {
        let old_path = current.with_extension("exe.old");
        let _ = fs::remove_file(&old_path);
        fs::rename(&current, &old_path).map_err(|e| {
            format!(
                "Failed to move running exe '{}' aside: {}",
                current.display(),
                e
            )
        })?;
        if let Err(e) = fs::rename(staged_tmp, &current) {
            let _ = fs::rename(&old_path, &current);
            return Err(format!(
                "Failed to move updated binary into place: {}",
                e
            ));
        }

        if service_worker {
            // Do not spawn a standalone child; the caller exits with
            // SERVICE_WORKER_UPDATED_EXIT_CODE so Windows SCM restarts the service
            // cleanly with the newly swapped executable.
            return Ok(());
        }

        let mut cmd = Command::new(&current);
        cmd.arg("--cleanup-old").arg(&old_path);
        if background {
            cmd.arg("--background");
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        cmd.spawn()
            .map_err(|e| format!("Failed to spawn updated client '{}': {}", current.display(), e))?;
        Ok(())
    }

    #[cfg(not(windows))]
    {
        fs::rename(staged_tmp, &current).map_err(|e| {
            format!(
                "Failed to atomically replace '{}': {}",
                current.display(),
                e
            )
        })?;
        let mut cmd = Command::new(&current);
        if background {
            cmd.arg("--background");
        }
        cmd.spawn()
            .map_err(|e| format!("Failed to spawn updated client '{}': {}", current.display(), e))?;
        Ok(())
    }
}

pub fn cleanup_old_binary(old_path: &Path) {
    for _ in 0..10 {
        if !old_path.exists() {
            return;
        }
        if fs::remove_file(old_path).is_ok() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tether_core::DesktopCodec;

    #[test]
    fn rejects_mismatched_sha256_and_size() {
        let dummy_cfg = StampedClientConfig {
            version: 1,
            server_addr: "127.0.0.1:8444".to_string(),
            fallback_server_addr: None,
            server_sni: "grp-test.tether.internal".to_string(),
            group_id: "grp_test".to_string(),
            group_name: "Test".to_string(),
            client_key_id: "key_test".to_string(),
            device_name: "Host".to_string(),
            label: "primary".to_string(),
            desktop_codec: DesktopCodec::Auto,
            auto_persist: false,
            use_hostname: false,
            ca_cert_pem: "CA".to_string(),
            client_cert_pem: "CERT".to_string(),
            client_key_pem: "KEY".to_string(),
        };
        let payload = b"not a valid stamped binary";
        assert!(verify_staged_update_bytes(payload, 999, "abcd", &dummy_cfg).is_err());
        assert!(verify_staged_update_bytes(payload, payload.len() as u64, "0000", &dummy_cfg).is_err());
        let real_sha = sha256_hex(payload);
        assert!(verify_staged_update_bytes(payload, payload.len() as u64, &real_sha, &dummy_cfg).is_err());
    }
}
