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
    /// Runtime-registered DNS hostnames extracted from the stamped client profile
    /// (`server_addr` / `fallback_server_addr`). Always exempted from local DNS filtering.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_server_hostnames: Vec<String>,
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
    /// Optional target executable path for atomic self-updates (defaults to `std::env::current_exe()`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_target_exe: Option<PathBuf>,
    /// Automatically spawn and supervise `guard-agent --helper` inside active desktop user sessions.
    #[serde(default = "default_true")]
    pub supervise_helper: bool,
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
            update_target_exe: None,
            supervise_helper: true,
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

    /// Resolve the default OS installation path for the unified `guard-agent` binary.
    pub fn installed_binary_path(&self) -> PathBuf {
        #[cfg(windows)]
        {
            let pf =
                std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_string());
            PathBuf::from(pf).join("TetherGuard").join("guard-agent.exe")
        }
        #[cfg(target_os = "macos")]
        {
            if is_unix_root() {
                PathBuf::from("/Library/Application Support/TetherGuard/guard-agent")
            } else {
                let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
                PathBuf::from(home)
                    .join("Library/Application Support/TetherGuard/guard-agent")
            }
        }
        #[cfg(all(not(windows), not(target_os = "macos")))]
        {
            if is_unix_root() {
                PathBuf::from("/usr/local/bin/guard-agent")
            } else {
                let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
                PathBuf::from(home).join(".local/bin/guard-agent")
            }
        }
    }

    /// Resolve the unprivileged per-user fallback installation path (used on Windows if UAC is declined).
    pub fn user_fallback_binary_path(&self) -> PathBuf {
        #[cfg(windows)]
        {
            let base = std::env::var("LOCALAPPDATA")
                .or_else(|_| std::env::var("APPDATA"))
                .unwrap_or_else(|_| r"C:\ProgramData".to_string());
            PathBuf::from(base)
                .join("TetherGuard")
                .join("guard-agent.exe")
        }
        #[cfg(not(windows))]
        {
            self.installed_binary_path()
        }
    }

    /// Resolve the unprivileged per-user fallback data directory (used on Windows if UAC is declined).
    pub fn user_fallback_data_dir(&self) -> PathBuf {
        #[cfg(windows)]
        {
            let base = std::env::var("LOCALAPPDATA")
                .or_else(|_| std::env::var("APPDATA"))
                .unwrap_or_else(|_| r"C:\ProgramData".to_string());
            PathBuf::from(base).join("TetherGuard").join("data")
        }
        #[cfg(not(windows))]
        {
            self.data_dir.clone()
        }
    }

    /// Resolve the executable path replaced during a verified self-update.
    pub fn resolve_update_target_exe(&self) -> Result<PathBuf, AgentError> {
        match &self.update_target_exe {
            Some(path) => Ok(path.clone()),
            None => std::env::current_exe().map_err(AgentError::Io),
        }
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

    /// Extract and unconditionally register non-IP DNS hostnames from a stamped profile's
    /// primary and optional fallback server addresses so local DNS filtering (including Homework
    /// Mode) can never sinkhole `guard-agent`'s own reconnects.
    pub fn register_stamped_server_addrs(&mut self, primary: &str, fallback: Option<&str>) {
        for candidate in [Some(primary), fallback].into_iter().flatten() {
            if let Some(host) = extract_dns_hostname(candidate) {
                if !self
                    .tunnel
                    .extra_server_hostnames
                    .iter()
                    .any(|h| h.eq_ignore_ascii_case(&host))
                {
                    self.tunnel.extra_server_hostnames.push(host);
                }
            }
        }
    }

    /// Build the unconditional `SelfProtectionScope` so `guard-agent` NEVER blocks its own binary,
    /// service data directory, or upstream DNS / TetherGuard server domains.
    pub fn self_protection_scope(&self) -> SelfProtectionScope {
        let mut scope = SelfProtectionScope::default();

        if let Some(data_glob) = dir_glob_for_path(&self.data_dir) {
            scope.add_protected_path_glob(data_glob);
        }
        if let Ok(canon_data) = std::fs::canonicalize(&self.data_dir) {
            if let Some(data_glob) = dir_glob_for_path(&canon_data) {
                scope.add_protected_path_glob(data_glob);
            }
        }

        let installed = self.installed_binary_path();
        scope.add_protected_exe_path(strip_windows_verbatim_prefix(&installed.to_string_lossy()));
        let user_installed = self.user_fallback_binary_path();
        scope.add_protected_exe_path(strip_windows_verbatim_prefix(
            &user_installed.to_string_lossy(),
        ));
        if cfg!(windows)
            || installed
                .parent()
                .and_then(|p| p.file_name())
                .is_some_and(|n| n.eq_ignore_ascii_case("TetherGuard"))
        {
            if let Some(parent) = installed.parent() {
                if let Some(install_glob) = dir_glob_for_path(parent) {
                    scope.add_protected_path_glob(install_glob);
                }
            }
        }

        if let Ok(exe) = std::env::current_exe() {
            scope.add_protected_exe_path(strip_windows_verbatim_prefix(&exe.to_string_lossy()));
            if let Ok(canon_exe) = std::fs::canonicalize(&exe) {
                scope.add_protected_exe_path(strip_windows_verbatim_prefix(
                    &canon_exe.to_string_lossy(),
                ));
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
        for host in &self.tunnel.extra_server_hostnames {
            if !host.trim().is_empty() {
                exempt_domains.push(host.trim().to_string());
            }
        }
        scope.with_exempt_domains(exempt_domains)
    }
}

fn strip_windows_verbatim_prefix(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case(r"\\?\UNC\") {
        format!(r"\\{}", &trimmed[8..])
    } else if let Some(rest) = trimmed.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        trimmed.to_string()
    }
}

fn dir_glob_for_path(dir: &Path) -> Option<String> {
    if !dir
        .components()
        .any(|c| matches!(c, std::path::Component::Normal(_)))
    {
        return None;
    }
    let clean = strip_windows_verbatim_prefix(&dir.to_string_lossy());
    let trimmed = clean.trim_end_matches(['\\', '/']);
    if trimmed.is_empty() {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let is_win = trimmed.contains('\\')
        || (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':');
    let sep = if is_win { '\\' } else { '/' };
    Some(format!("{}{}*", trimmed, sep))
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

/// Extract a DNS hostname from a URL or `host:port` string, returning `None` for IPv4/IPv6 literals.
pub fn extract_dns_hostname(url_or_host: &str) -> Option<String> {
    let host = extract_url_host(url_or_host)?;
    if host.parse::<std::net::IpAddr>().is_ok() {
        None
    } else {
        Some(host)
    }
}

fn default_machine_id() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| {
            #[cfg(target_os = "macos")]
            {
                "macos-host".to_string()
            }
            #[cfg(target_os = "linux")]
            {
                "linux-host".to_string()
            }
            #[cfg(not(any(target_os = "macos", target_os = "linux")))]
            {
                "windows-host".to_string()
            }
        })
}

fn default_service_name() -> String {
    DEFAULT_SERVICE_NAME.to_string()
}

fn default_true() -> bool {
    true
}

#[cfg(not(windows))]
pub(crate) fn is_unix_root() -> bool {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                if let Some(first) = rest.split_whitespace().next() {
                    return first == "0";
                }
            }
        }
    }
    std::process::Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
        .unwrap_or(false)
}

fn default_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        let base = std::env::var("ProgramData")
            .or_else(|_| std::env::var("ALLUSERSPROFILE"))
            .unwrap_or_else(|_| r"C:\ProgramData".to_string());
        PathBuf::from(base).join("TetherGuard")
    }
    #[cfg(target_os = "macos")]
    {
        if is_unix_root() {
            PathBuf::from("/Library/Application Support/TetherGuard")
        } else {
            let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
            PathBuf::from(home).join("Library/Application Support/TetherGuard")
        }
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        if is_unix_root() {
            PathBuf::from("/var/lib/tetherguard")
        } else {
            let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
            PathBuf::from(home).join(".local/share/tetherguard")
        }
    }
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
        assert!(scope.is_protected_process(&cfg.installed_binary_path().to_string_lossy()));
        assert!(!scope.is_protected_process(r"C:\Users\kid1\Downloads\guard-helper.exe"));
        assert!(!scope.is_protected_process(r"C:\Users\kid1\Desktop\guard-agent.exe"));
        assert!(scope.is_exempt_domain("family.adguard-dns.com"));
        assert!(scope.is_exempt_domain("guard.home.lan"));

        if let Ok(exe) = std::env::current_exe() {
            assert!(
                scope.is_protected_process(&exe.to_string_lossy()),
                "current_exe must be protected"
            );
            if let Some(parent) = exe.parent() {
                let sibling = parent.join("not-tetherguard-sibling.exe");
                assert!(
                    !scope.is_protected_process(&sibling.to_string_lossy()),
                    "sibling binary in current_exe parent must NOT be protected: {}",
                    sibling.display()
                );
            }
        }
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

    #[test]
    fn register_stamped_server_addrs_exempts_dns_hosts_and_skips_ips() {
        let mut cfg = AgentConfig::default();
        cfg.register_stamped_server_addrs("Guard.Example.COM:443", Some("192.168.1.10:9443"));
        cfg.register_stamped_server_addrs("[::1]:9443", Some("backup.family.net:9443"));
        // Deduplication check (case-insensitive).
        cfg.register_stamped_server_addrs("guard.example.com:9443", None);

        assert_eq!(
            cfg.tunnel.extra_server_hostnames,
            vec!["guard.example.com".to_string(), "backup.family.net".to_string()]
        );

        let scope = cfg.self_protection_scope();
        assert!(scope.is_exempt_domain("guard.example.com"));
        assert!(scope.is_exempt_domain("backup.family.net"));

        // Verify Homework Mode allowlist-only DNS still allows stamped server hostnames.
        let mut policy = guard_policy::PolicyDocument::from_json_str(include_str!(
            "../../../config/policy.example.json"
        ))
        .expect("parse example policy");
        policy.profiles[0].homework_mode.enabled_manual = true;
        policy.profiles[0].homework_mode.schedules.clear();
        policy.profiles[0].homework_mode.allowed_domains = vec!["khanacademy.org".to_string()];
        policy.profiles[0].homework_mode.allowed_service_bundles.clear();
        let dt = guard_policy::LocalDateTime {
            date: guard_policy::LocalDate::new(2026, 6, 15).unwrap(),
            time: guard_policy::LocalTime::new(15, 0).unwrap(),
        };
        let decision_srv = guard_policy::evaluate_dns_query(
            &policy,
            &policy.profiles[0],
            &scope,
            dt,
            "guard.example.com",
        );
        assert!(matches!(decision_srv, guard_policy::DnsDecision::Allow { .. }));

        let decision_fb = guard_policy::evaluate_dns_query(
            &policy,
            &policy.profiles[0],
            &scope,
            dt,
            "backup.family.net",
        );
        assert!(matches!(decision_fb, guard_policy::DnsDecision::Allow { .. }));

        let decision_blocked = guard_policy::evaluate_dns_query(
            &policy,
            &policy.profiles[0],
            &scope,
            dt,
            "youtube.com",
        );
        assert!(matches!(decision_blocked, guard_policy::DnsDecision::Block { .. }));

        // Confirm PolicyDocument update does not clear extra_server_hostnames.
        policy.profiles[0]
            .dns
            .custom_block
            .push("guard.example.com".to_string());
        let decision_after = guard_policy::evaluate_dns_query(
            &policy,
            &policy.profiles[0],
            &cfg.self_protection_scope(),
            dt,
            "guard.example.com",
        );
        assert!(matches!(decision_after, guard_policy::DnsDecision::Allow { .. }));
    }
}
