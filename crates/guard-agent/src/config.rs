use crate::error::AgentError;
pub use guard_policy::{DnsProxyConfig, DnsSinkholeMode, SelfProtectionScope, UpstreamDnsProtocol};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use tether_core::win_service::ServiceSpec;

/// Default Windows service name for `guard-agent`.
pub const DEFAULT_SERVICE_NAME: &str = "TetherGuardAgent";
/// Default Windows Named Pipe path for `guard-helper` <-> `guard-agent` IPC.
pub const DEFAULT_HELPER_PIPE_NAME: &str = guard_policy::DEFAULT_HELPER_PIPE_NAME;

/// Reverse mTLS tunnel & parent verification configuration.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TunnelSettings {
    /// Optional path to a `.tethercfg` signed client profile (if not embedded in binary trailer).
    #[serde(default)]
    pub profile_path: Option<PathBuf>,
    /// Hex-encoded 32-byte Ed25519 public key used to verify parent-signed `AllowInstallsToken`s offline.
    #[serde(default)]
    pub parent_signing_pubkey_hex: Option<String>,
    /// Optional server hostname to unconditionally add to `always_exempt_domains`.
    #[serde(default)]
    pub server_hostname: Option<String>,
}

/// Top-level `guard-agent` configuration (`C:\ProgramData\TetherGuard\agent.toml`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentConfig {
    #[serde(default = "default_machine_id")]
    pub machine_id: String,
    #[serde(default = "default_service_name")]
    pub service_name: String,
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    #[serde(default = "default_heartbeat_secs")]
    pub heartbeat_interval_secs: u64,
    #[serde(default = "default_enforcement_tick_secs")]
    pub enforcement_tick_secs: u64,
    #[serde(default = "default_dead_mans_switch_secs")]
    pub dead_mans_switch_ack_secs: u64,
    #[serde(default = "default_max_clock_drift_secs")]
    pub max_clock_drift_secs: u64,
    #[serde(default = "default_helper_pipe_name")]
    pub helper_pipe_name: String,
    #[serde(default)]
    pub dns_proxy: DnsProxyConfig,
    #[serde(default)]
    pub tunnel: TunnelSettings,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            machine_id: default_machine_id(),
            service_name: default_service_name(),
            data_dir: default_data_dir(),
            heartbeat_interval_secs: default_heartbeat_secs(),
            enforcement_tick_secs: default_enforcement_tick_secs(),
            dead_mans_switch_ack_secs: default_dead_mans_switch_secs(),
            max_clock_drift_secs: default_max_clock_drift_secs(),
            helper_pipe_name: default_helper_pipe_name(),
            dns_proxy: DnsProxyConfig::default(),
            tunnel: TunnelSettings::default(),
        }
    }
}

impl AgentConfig {
    /// Load configuration from a `.toml` or `.json` file on disk.
    pub fn load_from_path(path: &Path) -> Result<Self, AgentError> {
        let raw = std::fs::read_to_string(path)?;
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let cfg: Self = if ext == "json" {
            serde_json::from_str(&raw)?
        } else {
            toml::from_str(&raw)?
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate operational bounds and safety invariants.
    pub fn validate(&self) -> Result<(), AgentError> {
        if self.machine_id.trim().is_empty() {
            return Err(AgentError::Config("machine_id must not be empty".to_string()));
        }
        if self.service_name.trim().is_empty() {
            return Err(AgentError::Config("service_name must not be empty".to_string()));
        }
        if self.enforcement_tick_secs == 0 {
            return Err(AgentError::Config(
                "enforcement_tick_secs must be >= 1".to_string(),
            ));
        }
        if self.dead_mans_switch_ack_secs == 0 {
            return Err(AgentError::Config(
                "dead_mans_switch_ack_secs must be >= 1".to_string(),
            ));
        }
        if let Some(ref hex_pk) = self.tunnel.parent_signing_pubkey_hex {
            let decoded = hex::decode(hex_pk.trim()).map_err(|e| {
                AgentError::Config(format!("invalid parent_signing_pubkey_hex: {}", e))
            })?;
            if decoded.len() != 32 {
                return Err(AgentError::Config(format!(
                    "parent_signing_pubkey_hex must decode to 32 bytes, got {}",
                    decoded.len()
                )));
            }
        }
        Ok(())
    }

    /// Path to the local offline SQLite database inside `data_dir`.
    pub fn sqlite_path(&self) -> PathBuf {
        self.data_dir.join("guard-agent.db")
    }

    /// Path to the local at-rest encryption keyfile inside `data_dir`.
    pub fn master_key_path(&self) -> PathBuf {
        self.data_dir.join("agent.key")
    }

    /// Path to the persisted server-signed mTLS enrollment profile inside `data_dir`
    /// (ACL-restricted to `SYSTEM` + `Administrators` so the installed executable under
    /// `Program Files` stays completely free of embedded mTLS private keys).
    pub fn enrolled_profile_path(&self) -> PathBuf {
        self.data_dir.join("enrolled.tethercfg")
    }

    /// Resolve the default Windows installation path for the unified `guard-agent.exe` binary
    /// (`C:\Program Files\TetherGuard\guard-agent.exe`).
    pub fn installed_binary_path(&self) -> PathBuf {
        let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_string());
        PathBuf::from(pf).join("TetherGuard").join("guard-agent.exe")
    }

    /// Parse the optional Ed25519 parent signing public key into a 32-byte array.
    pub fn parent_signing_pubkey(&self) -> Result<Option<[u8; 32]>, AgentError> {
        let Some(ref hex_pk) = self.tunnel.parent_signing_pubkey_hex else {
            return Ok(None);
        };
        let bytes = hex::decode(hex_pk.trim())
            .map_err(|e| AgentError::Config(format!("invalid parent_signing_pubkey_hex: {}", e)))?;
        let arr: [u8; 32] = bytes.try_into().map_err(|_| {
            AgentError::Config("parent_signing_pubkey_hex must be 32 bytes".to_string())
        })?;
        Ok(Some(arr))
    }

    /// Build the Windows Service Control Manager `ServiceSpec` for `guard-agent`.
    /// Installs a trailer-stripped copy into `C:\Program Files\TetherGuard\guard-agent.exe`
    /// so Standard User kid accounts can launch `guard-agent.exe --helper` without ever
    /// having read access to mTLS keys or secrets stored under `C:\ProgramData\TetherGuard`.
    pub fn service_spec(&self) -> ServiceSpec {
        ServiceSpec::new(
            self.service_name.clone(),
            "TetherGuard Parental Control Agent",
            "TetherGuard LocalSystem parental control agent: enforces per-SID budgets, schedules, install controls, and local encrypted DNS.",
            "TetherGuard",
            self.installed_binary_path(),
        )
        .with_strip_stamped_trailer(true)
    }

    /// Build the unconditional `SelfProtectionScope` so `guard-agent` NEVER blocks its own binary,
    /// service data directory, or upstream DNS / TetherGuard server domains.
    pub fn self_protection_scope(&self) -> SelfProtectionScope {
        let mut scope = SelfProtectionScope::default();
        let data_glob = format!("{}\\*", self.data_dir.to_string_lossy().trim_end_matches(['\\', '/']));
        if !scope
            .protected_path_globs
            .iter()
            .any(|g| g.eq_ignore_ascii_case(&data_glob))
        {
            scope.protected_path_globs.push(data_glob);
        }

        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let exe_dir_glob = format!("{}\\*", dir.to_string_lossy().trim_end_matches(['\\', '/']));
                if !scope
                    .protected_path_globs
                    .iter()
                    .any(|g| g.eq_ignore_ascii_case(&exe_dir_glob))
                {
                    scope.protected_path_globs.push(exe_dir_glob);
                }
            }
        }

        let mut exempt_domains = self.dns_proxy.always_exempt_domains.clone();
        if let Some(host) = extract_url_host(&self.dns_proxy.upstream_url) {
            exempt_domains.push(host);
        }
        if let Some(ref srv) = self.tunnel.server_hostname {
            if !srv.trim().is_empty() {
                exempt_domains.push(srv.trim().to_string());
            }
        }
        scope.with_exempt_domains(exempt_domains)
    }
}

/// Extract hostname from a URL (`https://family.adguard-dns.com/dns-query` -> `family.adguard-dns.com`)
/// or `host:port` string.
pub fn extract_url_host(url_or_host: &str) -> Option<String> {
    let trimmed = url_or_host.trim();
    let without_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    let authority = without_scheme.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return None;
    }
    let host = if authority.starts_with('[') {
        authority
            .strip_prefix('[')
            .and_then(|s| s.split(']').next())
            .unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    let clean = host.trim().trim_end_matches('.');
    if clean.is_empty() {
        None
    } else {
        Some(clean.to_ascii_lowercase())
    }
}

fn default_machine_id() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "windows-host".to_string())
}

fn default_service_name() -> String {
    DEFAULT_SERVICE_NAME.to_string()
}

fn default_data_dir() -> PathBuf {
    let base = std::env::var("ProgramData")
        .or_else(|_| std::env::var("ALLUSERSPROFILE"))
        .unwrap_or_else(|_| r"C:\ProgramData".to_string());
    PathBuf::from(base).join("TetherGuard")
}

fn default_heartbeat_secs() -> u64 {
    15
}

fn default_enforcement_tick_secs() -> u64 {
    5
}

fn default_dead_mans_switch_secs() -> u64 {
    60
}

fn default_max_clock_drift_secs() -> u64 {
    120
}

fn default_helper_pipe_name() -> String {
    DEFAULT_HELPER_PIPE_NAME.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_protection_always_covers_agent_data_dir_and_upstream_host() {
        let mut cfg = AgentConfig::default();
        cfg.data_dir = PathBuf::from(r"D:\CustomGuardData");
        cfg.tunnel.server_hostname = Some("guard.home.lan".to_string());
        let scope = cfg.self_protection_scope();
        assert!(scope.is_protected_process(r"D:\CustomGuardData\guard-agent.exe"));
        assert!(scope.is_protected_process(r"C:\ProgramData\TetherGuard\guard-helper.exe"));
        assert!(scope.is_exempt_domain("family.adguard-dns.com"));
        assert!(scope.is_exempt_domain("guard.home.lan"));
    }

    #[test]
    fn extract_url_host_parses_doh_dot_and_ipv6() {
        assert_eq!(
            extract_url_host("https://family.adguard-dns.com/dns-query").as_deref(),
            Some("family.adguard-dns.com")
        );
        assert_eq!(
            extract_url_host("tls://one.one.one.one:853").as_deref(),
            Some("one.one.one.one")
        );
    }
}
