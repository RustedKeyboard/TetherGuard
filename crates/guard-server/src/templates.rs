//! Embedded pre-built `guard-agent` client templates for single-binary server stamping.
//!
//! At compile time, `build.rs` gzip-compresses any supplied (or host-built) `guard-agent`
//! templates into `OUT_DIR`. At runtime, `guard-server` inflates the requested target and
//! calls `tether_core::pki::PkiStore::mint_and_stamp_client_ex` to append an Ed25519-signed
//! `TTHCFG01` configuration trailer — producing a ready-to-run single-file client executable.

use crate::error::ServerError;
use flate2::read::GzDecoder;
use serde::Serialize;
use std::io::Read;
use std::path::{Path, PathBuf};
use tether_core::ClientTarget;

const TEMPLATE_WINDOWS_X64_GZ: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/guard-agent-windows-x64.exe.gz"));
const TEMPLATE_WINDOWS_ARM64_GZ: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/guard-agent-windows-arm64.exe.gz"));
const TEMPLATE_LINUX_X64_GZ: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/guard-agent-linux-x64.gz"));
const TEMPLATE_LINUX_ARM64_GZ: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/guard-agent-linux-arm64.gz"));
const TEMPLATE_MACOS_ARM64_GZ: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/guard-agent-macos-arm64.gz"));
const TEMPLATE_MACOS_X64_GZ: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/guard-agent-macos-x64.gz"));

/// Public metadata describing a client target supported by `guard-server` binary stamping.
#[derive(Clone, Debug, Serialize)]
pub struct GuardClientTargetInfo {
    pub id: &'static str,
    pub label: &'static str,
    pub os: &'static str,
    pub arch: &'static str,
    pub filename_ext: &'static str,
    pub template_filename: &'static str,
    pub is_default: bool,
    pub available: bool,
    pub embedded_compressed_bytes: usize,
}

/// Default client target matching the server's compile-time OS and architecture.
pub fn host_default_target_id() -> &'static str {
    if cfg!(all(target_os = "windows", target_arch = "aarch64")) {
        "windows-arm64"
    } else if cfg!(target_os = "windows") {
        "windows-x64"
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        "linux-arm64"
    } else if cfg!(target_os = "linux") {
        "linux-x64"
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        "macos-x64"
    } else if cfg!(target_os = "macos") {
        "macos-arm64"
    } else {
        "windows-x64"
    }
}

fn template_filename_for(target: ClientTarget) -> Option<&'static str> {
    match target {
        ClientTarget::WindowsX64 => Some("guard-agent-windows-x64.exe"),
        ClientTarget::WindowsArm64 => Some("guard-agent-windows-arm64.exe"),
        ClientTarget::LinuxX64 => Some("guard-agent-linux-x64"),
        ClientTarget::LinuxArm64 => Some("guard-agent-linux-arm64"),
        ClientTarget::MacosArm64 => Some("guard-agent-macos-arm64"),
        ClientTarget::MacosX64 => Some("guard-agent-macos-x64"),
        _ => None,
    }
}

fn runtime_override_env(target: ClientTarget) -> Option<&'static str> {
    match target {
        ClientTarget::WindowsX64 => Some("GUARD_AGENT_TEMPLATE_WINDOWS_X64"),
        ClientTarget::WindowsArm64 => Some("GUARD_AGENT_TEMPLATE_WINDOWS_ARM64"),
        ClientTarget::LinuxX64 => Some("GUARD_AGENT_TEMPLATE_LINUX_X64"),
        ClientTarget::LinuxArm64 => Some("GUARD_AGENT_TEMPLATE_LINUX_ARM64"),
        ClientTarget::MacosArm64 => Some("GUARD_AGENT_TEMPLATE_MACOS_ARM64"),
        ClientTarget::MacosX64 => Some("GUARD_AGENT_TEMPLATE_MACOS_X64"),
        _ => None,
    }
}

fn embedded_gz_for(target: ClientTarget) -> Option<&'static [u8]> {
    match target {
        ClientTarget::WindowsX64 => Some(TEMPLATE_WINDOWS_X64_GZ),
        ClientTarget::WindowsArm64 => Some(TEMPLATE_WINDOWS_ARM64_GZ),
        ClientTarget::LinuxX64 => Some(TEMPLATE_LINUX_X64_GZ),
        ClientTarget::LinuxArm64 => Some(TEMPLATE_LINUX_ARM64_GZ),
        ClientTarget::MacosArm64 => Some(TEMPLATE_MACOS_ARM64_GZ),
        ClientTarget::MacosX64 => Some(TEMPLATE_MACOS_X64_GZ),
        _ => None,
    }
}

fn env_override_path(target: ClientTarget) -> Option<PathBuf> {
    runtime_override_env(target)
        .and_then(|k| std::env::var(k).ok())
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_file())
}

fn dropin_template_path(target: ClientTarget, data_dir: Option<&Path>) -> Option<PathBuf> {
    let dir = data_dir?.join("templates");
    let fname = template_filename_for(target)?;
    let raw = dir.join(fname);
    if raw.is_file() {
        return Some(raw);
    }
    let gz = dir.join(format!("{}.gz", fname));
    if gz.is_file() {
        return Some(gz);
    }
    None
}

fn target_availability(target: ClientTarget, data_dir: Option<&Path>) -> (bool, usize) {
    if let Some(p) = env_override_path(target) {
        let len = std::fs::metadata(&p).map(|m| m.len() as usize).unwrap_or(0);
        if len > 0 {
            return (true, len);
        }
    }
    if let Some(p) = dropin_template_path(target, data_dir) {
        let len = std::fs::metadata(&p).map(|m| m.len() as usize).unwrap_or(0);
        if len > 0 {
            return (true, len);
        }
    }
    let emb_len = embedded_gz_for(target).map(|b| b.len()).unwrap_or(0);
    (emb_len > 0, emb_len)
}

/// List all TetherGuard desktop client targets (Windows, Linux, macOS) and whether each template
/// is available for single-binary stamping (checking env overrides, `<data_dir>/templates/`, and
/// embedded compile-time blobs).
pub fn available_targets(data_dir: Option<&Path>) -> Vec<GuardClientTargetInfo> {
    let default_id = host_default_target_id();
    let specs: &[(&'static str, ClientTarget, &'static str, &'static str, &'static str, &'static str)] = &[
        (
            "windows-x64",
            ClientTarget::WindowsX64,
            "Windows x64 (guard-agent.exe)",
            "windows",
            "x86_64",
            ".exe",
        ),
        (
            "windows-arm64",
            ClientTarget::WindowsArm64,
            "Windows ARM64 (guard-agent.exe)",
            "windows",
            "aarch64",
            ".exe",
        ),
        (
            "linux-x64",
            ClientTarget::LinuxX64,
            "Linux x64 (guard-agent)",
            "linux",
            "x86_64",
            "",
        ),
        (
            "linux-arm64",
            ClientTarget::LinuxArm64,
            "Linux ARM64 (guard-agent)",
            "linux",
            "aarch64",
            "",
        ),
        (
            "macos-arm64",
            ClientTarget::MacosArm64,
            "macOS Apple Silicon / ARM64 (guard-agent)",
            "macos",
            "aarch64",
            "",
        ),
        (
            "macos-x64",
            ClientTarget::MacosX64,
            "macOS Intel x64 (guard-agent)",
            "macos",
            "x86_64",
            "",
        ),
    ];

    specs
        .iter()
        .map(|&(id, target, label, os, arch, ext)| {
            let (available, size) = target_availability(target, data_dir);
            GuardClientTargetInfo {
                id,
                label,
                os,
                arch,
                filename_ext: ext,
                template_filename: template_filename_for(target).unwrap_or(id),
                is_default: id == default_id,
                available,
                embedded_compressed_bytes: size,
            }
        })
        .collect()
}

fn normalize_target_id(raw: &str) -> &str {
    match raw.trim() {
        "macos-aarch64" => "macos-arm64",
        "linux-aarch64" => "linux-arm64",
        "linux-x86_64" => "linux-x64",
        "windows-x86_64" => "windows-x64",
        "windows-aarch64" => "windows-arm64",
        "macos-x86_64" => "macos-x64",
        other => other,
    }
}

/// Parse a target identifier (e.g. `"windows-x64"`, `"linux-x64"`, `"macos-arm64"`) and inflate its
/// clean, unstamped `guard-agent` template binary. Priority order:
/// 1. Runtime env override (`GUARD_AGENT_TEMPLATE_*`)
/// 2. Drop-in template under `<data_dir>/templates/<template_filename>[.gz]`
/// 3. Compile-time embedded gzip blob
pub fn load_agent_template(
    target_id: &str,
    data_dir: Option<&Path>,
) -> Result<(ClientTarget, Vec<u8>), ServerError> {
    let normalized = normalize_target_id(target_id);
    let target = ClientTarget::from_id(normalized).ok_or_else(|| {
        ServerError::BadRequest(format!(
            "Unsupported TetherGuard client target '{}' (supported: windows-x64, windows-arm64, linux-x64, linux-arm64, macos-arm64, macos-x64)",
            target_id
        ))
    })?;

    let Some(gz_bytes) = embedded_gz_for(target) else {
        return Err(ServerError::BadRequest(format!(
            "Target '{}' is not a supported TetherGuard client target (supported: windows-x64, windows-arm64, linux-x64, linux-arm64, macos-arm64, macos-x64)",
            target.id()
        )));
    };

    // 1. Runtime override takes precedence when explicitly configured (useful in dev/tests).
    if let Some(env_name) = runtime_override_env(target) {
        if let Ok(path_str) = std::env::var(env_name) {
            let trimmed = path_str.trim();
            if !trimmed.is_empty() {
                let raw = std::fs::read(trimmed).map_err(|e| {
                    ServerError::Internal(format!(
                        "Failed to read runtime template {}='{}': {}",
                        env_name, trimmed, e
                    ))
                })?;
                if trimmed.ends_with(".gz") {
                    return Ok((target, decompress_gz(&raw)?));
                }
                return Ok((target, raw));
            }
        }
    }

    // 2. Drop-in template in `<data_dir>/templates/`.
    if let Some(dropin) = dropin_template_path(target, data_dir) {
        let raw = std::fs::read(&dropin).map_err(|e| {
            ServerError::Internal(format!(
                "Failed to read drop-in template '{}': {}",
                dropin.display(),
                e
            ))
        })?;
        if dropin
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("gz"))
        {
            return Ok((target, decompress_gz(&raw)?));
        }
        if raw.is_empty() {
            return Err(ServerError::BadRequest(format!(
                "Drop-in template '{}' is empty",
                dropin.display()
            )));
        }
        return Ok((target, raw));
    }

    // 3. Embedded compile-time template.
    if gz_bytes.is_empty() {
        return Err(ServerError::BadRequest(format!(
            "Client template for '{}' is not embedded in this guard-server build. Use a multi-OS release build, place '{}' in <data_dir>/templates/, or set {}.",
            target.id(),
            template_filename_for(target).unwrap_or(target.id()),
            runtime_override_env(target).unwrap_or("GUARD_AGENT_TEMPLATE")
        )));
    }

    Ok((target, decompress_gz(gz_bytes)?))
}

fn decompress_gz(gz_bytes: &[u8]) -> Result<Vec<u8>, ServerError> {
    let mut decoder = GzDecoder::new(gz_bytes);
    let mut out = Vec::new();
    decoder
        .read_to_end(&mut out)
        .map_err(|e| ServerError::Internal(format!("Failed to decompress embedded guard-agent template: {}", e)))?;
    if out.is_empty() {
        return Err(ServerError::Internal(
            "Embedded guard-agent template decompressed to 0 bytes".to_string(),
        ));
    }
    Ok(out)
}
