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
    pub available: bool,
    pub embedded_compressed_bytes: usize,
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

fn has_runtime_override(target: ClientTarget) -> bool {
    runtime_override_env(target)
        .and_then(|k| std::env::var(k).ok())
        .map(|v| !v.trim().is_empty() && std::path::Path::new(v.trim()).exists())
        .unwrap_or(false)
}

/// List all TetherGuard desktop client targets (Windows, Linux, macOS) and whether each template
/// is available for single-binary stamping.
pub fn available_targets() -> Vec<GuardClientTargetInfo> {
    vec![
        GuardClientTargetInfo {
            id: "windows-x64",
            label: "Windows x64 (guard-agent.exe)",
            os: "windows",
            arch: "x86_64",
            filename_ext: ".exe",
            available: !TEMPLATE_WINDOWS_X64_GZ.is_empty()
                || has_runtime_override(ClientTarget::WindowsX64),
            embedded_compressed_bytes: TEMPLATE_WINDOWS_X64_GZ.len(),
        },
        GuardClientTargetInfo {
            id: "windows-arm64",
            label: "Windows ARM64 (guard-agent.exe)",
            os: "windows",
            arch: "aarch64",
            filename_ext: ".exe",
            available: !TEMPLATE_WINDOWS_ARM64_GZ.is_empty()
                || has_runtime_override(ClientTarget::WindowsArm64),
            embedded_compressed_bytes: TEMPLATE_WINDOWS_ARM64_GZ.len(),
        },
        GuardClientTargetInfo {
            id: "linux-x64",
            label: "Linux x64 (guard-agent)",
            os: "linux",
            arch: "x86_64",
            filename_ext: "",
            available: !TEMPLATE_LINUX_X64_GZ.is_empty()
                || has_runtime_override(ClientTarget::LinuxX64),
            embedded_compressed_bytes: TEMPLATE_LINUX_X64_GZ.len(),
        },
        GuardClientTargetInfo {
            id: "linux-arm64",
            label: "Linux ARM64 (guard-agent)",
            os: "linux",
            arch: "aarch64",
            filename_ext: "",
            available: !TEMPLATE_LINUX_ARM64_GZ.is_empty()
                || has_runtime_override(ClientTarget::LinuxArm64),
            embedded_compressed_bytes: TEMPLATE_LINUX_ARM64_GZ.len(),
        },
        GuardClientTargetInfo {
            id: "macos-arm64",
            label: "macOS Apple Silicon / ARM64 (guard-agent)",
            os: "macos",
            arch: "aarch64",
            filename_ext: "",
            available: !TEMPLATE_MACOS_ARM64_GZ.is_empty()
                || has_runtime_override(ClientTarget::MacosArm64),
            embedded_compressed_bytes: TEMPLATE_MACOS_ARM64_GZ.len(),
        },
        GuardClientTargetInfo {
            id: "macos-x64",
            label: "macOS Intel x64 (guard-agent)",
            os: "macos",
            arch: "x86_64",
            filename_ext: "",
            available: !TEMPLATE_MACOS_X64_GZ.is_empty()
                || has_runtime_override(ClientTarget::MacosX64),
            embedded_compressed_bytes: TEMPLATE_MACOS_X64_GZ.len(),
        },
    ]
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
/// clean, unstamped `guard-agent` template binary.
pub fn load_agent_template(target_id: &str) -> Result<(ClientTarget, Vec<u8>), ServerError> {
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

    // Runtime override takes precedence when explicitly configured (useful in dev/tests).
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

    if gz_bytes.is_empty() {
        return Err(ServerError::BadRequest(format!(
            "Client template for '{}' is not embedded in this guard-server build. Use a release build with bundled templates or set {}.",
            target.id(),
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
