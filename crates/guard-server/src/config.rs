use crate::error::ServerError;
use guard_policy::{DnsProxyConfig, Severity};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const SERVER_CONFIG_SCHEMA_VERSION: u32 = 1;

/// Top-level `guard-server` configuration (`config/config.example.toml`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServerConfig {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub server: HttpServerConfig,
    #[serde(default)]
    pub tunnel: TunnelServerConfig,
    #[serde(default)]
    pub storage: StorageConfig,
    #[serde(default)]
    pub policy: PolicyFilesConfig,
    #[serde(default)]
    pub auth: AuthConfig,
    #[serde(default)]
    pub agent_defaults: AgentDefaultsConfig,
    #[serde(default)]
    pub updates: UpdatesConfig,
    #[serde(default)]
    pub adapters: AdaptersConfig,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            schema_version: SERVER_CONFIG_SCHEMA_VERSION,
            server: HttpServerConfig::default(),
            tunnel: TunnelServerConfig::default(),
            storage: StorageConfig::default(),
            policy: PolicyFilesConfig::default(),
            auth: AuthConfig::default(),
            agent_defaults: AgentDefaultsConfig::default(),
            updates: UpdatesConfig::default(),
            adapters: AdaptersConfig::default(),
        }
    }
}

impl ServerConfig {
    pub fn from_toml_str(raw: &str) -> Result<Self, ServerError> {
        let cfg: Self = toml::from_str(raw)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn load_from_file(path: &Path) -> Result<Self, ServerError> {
        let raw = std::fs::read_to_string(path)?;
        Self::from_toml_str(&raw)
    }

    pub fn validate(&self) -> Result<(), ServerError> {
        if self.schema_version != SERVER_CONFIG_SCHEMA_VERSION {
            return Err(ServerError::Config(format!(
                "Unsupported server config schema_version {} (expected {})",
                self.schema_version, SERVER_CONFIG_SCHEMA_VERSION
            )));
        }
        if self.server.http_bind.trim().is_empty() {
            return Err(ServerError::Config(
                "server.http_bind cannot be empty".to_string(),
            ));
        }
        if self.tunnel.bind_addr.trim().is_empty() {
            return Err(ServerError::Config(
                "tunnel.bind_addr cannot be empty".to_string(),
            ));
        }
        if self.server.tls.cert_path.is_some() != self.server.tls.key_path.is_some() {
            return Err(ServerError::Config(
                "Both server.tls.cert_path and server.tls.key_path must be provided together"
                    .to_string(),
            ));
        }
        if self.server.tls.acme_http_port == 0 {
            return Err(ServerError::Config(
                "server.tls.acme_http_port must be between 1 and 65535".to_string(),
            ));
        }
        if is_dedicated_tunnel_disabled(&self.tunnel.bind_addr) && !self.server.tls.enabled {
            return Err(ServerError::Config(
                "tunnel.bind_addr = 'none' requires HTTPS/TLS enabled for single-port SNI agent multiplexing"
                    .to_string(),
            ));
        }
        if self.auth.pairing_token_ttl_secs < 30 {
            return Err(ServerError::Config(
                "auth.pairing_token_ttl_secs must be >= 30".to_string(),
            ));
        }
        if self.auth.session_ttl_hours == 0 {
            return Err(ServerError::Config(
                "auth.session_ttl_hours must be >= 1".to_string(),
            ));
        }
        if self.auth.login_max_failures == 0 {
            return Err(ServerError::Config(
                "auth.login_max_failures must be >= 1".to_string(),
            ));
        }
        if self.auth.login_window_secs < 10 {
            return Err(ServerError::Config(
                "auth.login_window_secs must be >= 10".to_string(),
            ));
        }
        for p in &self.auth.parents {
            let role = p.role.trim().to_ascii_lowercase();
            if !matches!(role.as_str(), "admin" | "operator" | "viewer") {
                return Err(ServerError::Config(format!(
                    "Invalid role '{}' for parent '{}' (expected 'admin', 'operator', or 'viewer')",
                    p.role, p.id
                )));
            }
        }
        if self.agent_defaults.heartbeat_interval_secs == 0 {
            return Err(ServerError::Config(
                "agent_defaults.heartbeat_interval_secs must be >= 1".to_string(),
            ));
        }
        if self.agent_defaults.offline_alert_grace_secs < self.agent_defaults.heartbeat_interval_secs
        {
            return Err(ServerError::Config(
                "agent_defaults.offline_alert_grace_secs must be >= heartbeat_interval_secs"
                    .to_string(),
            ));
        }
        Ok(())
    }
}

/// Returns `true` when the dedicated mTLS tunnel listener is disabled (`"none"` / `"off"` /
/// `"disabled"`), meaning agents connect solely through single-port SNI multiplexing on the HTTPS
/// listener.
pub fn is_dedicated_tunnel_disabled(bind_addr: &str) -> bool {
    matches!(
        bind_addr.trim().to_ascii_lowercase().as_str(),
        "none" | "off" | "disabled"
    )
}

/// HTTPS & Let's Encrypt (ACME) configuration for the web dashboard and `/api/v1/*` listener.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServerTlsConfig {
    /// Serve HTTPS on `server.http_bind` (default: `true`). Set `false` (or `--no-tls`) for plain HTTP.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Optional custom PEM TLS certificate file (must be paired with `key_path`).
    #[serde(default)]
    pub cert_path: Option<PathBuf>,
    /// Optional custom PEM TLS private key file (must be paired with `cert_path`).
    #[serde(default)]
    pub key_path: Option<PathBuf>,
    /// Enable zero-config automatic Let's Encrypt ACME provisioning & renewal (default: `true`).
    #[serde(default = "default_true")]
    pub auto_acme: bool,
    /// Optional explicit domain or public IP for Let's Encrypt (overrides saved Web UI config).
    #[serde(default)]
    pub acme_domain: Option<String>,
    /// Optional contact email for Let's Encrypt ACME account registration.
    #[serde(default)]
    pub acme_email: Option<String>,
    /// Port for ACME HTTP-01 challenge listener fallback (default: `80`).
    #[serde(default = "default_acme_http_port")]
    pub acme_http_port: u16,
    /// Use Let's Encrypt Staging directory instead of production (for testing without rate limits).
    #[serde(default)]
    pub acme_staging: bool,
    /// Optional plain HTTP port (e.g. `80`) that redirects (301) visitors to HTTPS and serves HTTP-01 challenges.
    #[serde(default)]
    pub http_redirect_port: Option<u16>,
}

impl Default for ServerTlsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            cert_path: None,
            key_path: None,
            auto_acme: true,
            acme_domain: None,
            acme_email: None,
            acme_http_port: default_acme_http_port(),
            acme_staging: false,
            http_redirect_port: None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HttpServerConfig {
    #[serde(default = "default_http_bind")]
    pub http_bind: String,
    #[serde(default = "default_public_url")]
    pub public_url: String,
    #[serde(default)]
    pub trust_proxy_headers: bool,
    #[serde(default = "default_true")]
    pub serve_embedded_ui: bool,
    #[serde(default)]
    pub tls: ServerTlsConfig,
}

impl Default for HttpServerConfig {
    fn default() -> Self {
        Self {
            http_bind: default_http_bind(),
            public_url: default_public_url(),
            trust_proxy_headers: false,
            serve_embedded_ui: true,
            tls: ServerTlsConfig::default(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TunnelServerConfig {
    #[serde(default = "default_tunnel_bind")]
    pub bind_addr: String,
    #[serde(default = "default_ca_cert_path")]
    pub ca_cert_path: PathBuf,
    #[serde(default = "default_server_cert_path")]
    pub server_cert_path: PathBuf,
    #[serde(default = "default_server_key_path")]
    pub server_key_path: PathBuf,
    #[serde(default = "default_signing_key_path")]
    pub signing_key_path: PathBuf,
}

impl Default for TunnelServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: default_tunnel_bind(),
            ca_cert_path: default_ca_cert_path(),
            server_cert_path: default_server_cert_path(),
            server_key_path: default_server_key_path(),
            signing_key_path: default_signing_key_path(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct StorageConfig {
    #[serde(default = "default_sqlite_path")]
    pub sqlite_path: PathBuf,
    #[serde(default = "default_snapshots_dir")]
    pub snapshots_dir: PathBuf,
    #[serde(default = "default_encryption_key_env")]
    pub encryption_key_env: String,
    #[serde(default)]
    pub retention: RetentionConfig,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            sqlite_path: default_sqlite_path(),
            snapshots_dir: default_snapshots_dir(),
            encryption_key_env: default_encryption_key_env(),
            retention: RetentionConfig::default(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RetentionConfig {
    #[serde(default = "default_prune_interval_hours")]
    pub prune_interval_hours: u64,
    #[serde(default = "default_routine_telemetry_days")]
    pub routine_telemetry_days: u64,
    #[serde(default = "default_unpinned_snapshots_days")]
    pub unpinned_snapshots_days: u64,
    #[serde(default = "default_audit_log_days")]
    pub audit_log_days: u64,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            prune_interval_hours: default_prune_interval_hours(),
            routine_telemetry_days: default_routine_telemetry_days(),
            unpinned_snapshots_days: default_unpinned_snapshots_days(),
            audit_log_days: default_audit_log_days(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyFilesConfig {
    #[serde(default = "default_policy_file")]
    pub policy_file: PathBuf,
    #[serde(default = "default_rules_file")]
    pub rules_file: PathBuf,
    #[serde(default = "default_true")]
    pub hot_reload_rules: bool,
}

impl Default for PolicyFilesConfig {
    fn default() -> Self {
        Self {
            policy_file: default_policy_file(),
            rules_file: default_rules_file(),
            hot_reload_rules: true,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthConfig {
    #[serde(default = "default_true")]
    pub require_mfa: bool,
    #[serde(default = "default_pairing_token_ttl_secs")]
    pub pairing_token_ttl_secs: u64,
    #[serde(default = "default_session_ttl_hours")]
    pub session_ttl_hours: u64,
    #[serde(default = "default_login_max_failures")]
    pub login_max_failures: usize,
    #[serde(default = "default_login_window_secs")]
    pub login_window_secs: u64,
    #[serde(default)]
    pub parents: Vec<ParentIdentityConfig>,
    #[serde(default)]
    pub offline_totp: OfflineTotpSettings,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            require_mfa: true,
            pairing_token_ttl_secs: default_pairing_token_ttl_secs(),
            session_ttl_hours: default_session_ttl_hours(),
            login_max_failures: default_login_max_failures(),
            login_window_secs: default_login_window_secs(),
            parents: Vec::new(),
            offline_totp: OfflineTotpSettings::default(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ParentIdentityConfig {
    pub id: String,
    pub display_name: String,
    #[serde(default = "default_parent_role")]
    pub role: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OfflineTotpSettings {
    #[serde(default = "default_offline_totp_env")]
    pub secret_env: String,
    #[serde(default = "default_totp_digits")]
    pub digits: usize,
    #[serde(default = "default_totp_step_secs")]
    pub step_secs: u64,
    #[serde(default = "default_totp_skew")]
    pub allowed_skew_steps: u64,
}

impl Default for OfflineTotpSettings {
    fn default() -> Self {
        Self {
            secret_env: default_offline_totp_env(),
            digits: default_totp_digits(),
            step_secs: default_totp_step_secs(),
            allowed_skew_steps: default_totp_skew(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentDefaultsConfig {
    #[serde(default = "default_heartbeat_secs")]
    pub heartbeat_interval_secs: u64,
    #[serde(default = "default_offline_grace_secs")]
    pub offline_alert_grace_secs: u64,
    #[serde(default = "default_dead_mans_secs")]
    pub dead_mans_switch_ack_secs: u64,
    #[serde(default = "default_clock_drift_secs")]
    pub max_clock_drift_secs: u64,
    #[serde(default)]
    pub dns_proxy: DnsProxyConfig,
}

impl Default for AgentDefaultsConfig {
    fn default() -> Self {
        Self {
            heartbeat_interval_secs: default_heartbeat_secs(),
            offline_alert_grace_secs: default_offline_grace_secs(),
            dead_mans_switch_ack_secs: default_dead_mans_secs(),
            max_clock_drift_secs: default_clock_drift_secs(),
            dns_proxy: DnsProxyConfig::default(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdatesConfig {
    #[serde(default = "default_updates_dir")]
    pub artifacts_dir: PathBuf,
    #[serde(default = "default_true")]
    pub require_ed25519_signature: bool,
}

impl Default for UpdatesConfig {
    fn default() -> Self {
        Self {
            artifacts_dir: default_updates_dir(),
            require_ed25519_signature: true,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdaptersConfig {
    #[serde(default)]
    pub discord: DiscordAdapterConfig,
    #[serde(default)]
    pub home_assistant: HomeAssistantAdapterConfig,
    #[serde(default)]
    pub adguard_home: AdGuardHomeAdapterConfig,
    #[serde(default)]
    pub push: PushAdapterConfig,
    #[serde(default)]
    pub router: RouterAdapterConfig,
    #[serde(default)]
    pub ai_triage: AiTriageAdapterConfig,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscordAdapterConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_discord_webhook_env")]
    pub webhook_url_env: String,
    #[serde(default = "default_min_severity")]
    pub min_severity: Severity,
    #[serde(default = "default_true")]
    pub send_approval_requests: bool,
    #[serde(default = "default_discord_bot_env")]
    pub interactive_bot_token_env: String,
    #[serde(default = "default_discord_pubkey_env")]
    pub interaction_public_key_env: String,
    #[serde(default)]
    pub allowed_user_ids: Vec<String>,
}

impl Default for DiscordAdapterConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            webhook_url_env: default_discord_webhook_env(),
            min_severity: default_min_severity(),
            send_approval_requests: true,
            interactive_bot_token_env: default_discord_bot_env(),
            interaction_public_key_env: default_discord_pubkey_env(),
            allowed_user_ids: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HomeAssistantAdapterConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_mqtt_host")]
    pub mqtt_host: String,
    #[serde(default = "default_mqtt_port")]
    pub mqtt_port: u16,
    #[serde(default)]
    pub mqtt_tls: bool,
    #[serde(default = "default_mqtt_user_env")]
    pub mqtt_username_env: String,
    #[serde(default = "default_mqtt_pass_env")]
    pub mqtt_password_env: String,
    #[serde(default = "default_discovery_prefix")]
    pub discovery_prefix: String,
    #[serde(default = "default_base_topic")]
    pub base_topic: String,
    #[serde(default = "default_mqtt_interval")]
    pub publish_interval_secs: u64,
}

impl Default for HomeAssistantAdapterConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mqtt_host: default_mqtt_host(),
            mqtt_port: default_mqtt_port(),
            mqtt_tls: false,
            mqtt_username_env: default_mqtt_user_env(),
            mqtt_password_env: default_mqtt_pass_env(),
            discovery_prefix: default_discovery_prefix(),
            base_topic: default_base_topic(),
            publish_interval_secs: default_mqtt_interval(),
        }
    }
}

/// Maps a TetherGuard kid profile to one or more non-Windows LAN devices (IPs, MACs, or CIDRs)
/// managed by an optional external AdGuard Home instance.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdGuardClientMapping {
    pub profile_id: String,
    pub client_name: String,
    #[serde(default)]
    pub ids: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdGuardHomeAdapterConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_agh_url")]
    pub base_url: String,
    #[serde(default = "default_agh_user_env")]
    pub username_env: String,
    #[serde(default = "default_agh_pass_env")]
    pub password_env: String,
    #[serde(default = "default_agh_interval")]
    pub sync_interval_secs: u64,
    #[serde(default = "default_true")]
    pub sync_live_schedules: bool,
    #[serde(default)]
    pub client_mappings: Vec<AdGuardClientMapping>,
}

impl Default for AdGuardHomeAdapterConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            base_url: default_agh_url(),
            username_env: default_agh_user_env(),
            password_env: default_agh_pass_env(),
            sync_interval_secs: default_agh_interval(),
            sync_live_schedules: true,
            client_mappings: Vec::new(),
        }
    }
}

/// Maps a TetherGuard kid profile to LAN devices/rules controlled by an optional router adapter.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouterDeviceMapping {
    pub profile_id: String,
    pub label: String,
    #[serde(default)]
    pub mac_addresses: Vec<String>,
    #[serde(default)]
    pub rule_uuid: Option<String>,
    #[serde(default)]
    pub vlan_or_alias: Option<String>,
}

/// Strictly opt-in router/firewall adapter (UniFi, OPNsense, or OpenWrt) for pausing consoles/TVs
/// on curfew, pooled budget exhaustion, or remote lock.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouterAdapterConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_router_provider")]
    pub provider: String,
    #[serde(default = "default_router_url")]
    pub base_url: String,
    #[serde(default = "default_router_site")]
    pub site: String,
    #[serde(default = "default_router_api_key_env")]
    pub api_key_env: String,
    #[serde(default = "default_router_api_secret_env")]
    pub api_secret_env: String,
    #[serde(default = "default_router_interval")]
    pub sync_interval_secs: u64,
    #[serde(default)]
    pub accept_invalid_certs: bool,
    #[serde(default)]
    pub device_mappings: Vec<RouterDeviceMapping>,
}

impl Default for RouterAdapterConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: default_router_provider(),
            base_url: default_router_url(),
            site: default_router_site(),
            api_key_env: default_router_api_key_env(),
            api_secret_env: default_router_api_secret_env(),
            sync_interval_secs: default_router_interval(),
            accept_invalid_certs: false,
            device_mappings: Vec::new(),
        }
    }
}

/// Strictly opt-in local AI alert triage adapter (Ollama HTTP) that produces topic-only summaries
/// for escalated alerts without storing raw transcripts.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AiTriageAdapterConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_ai_provider")]
    pub provider: String,
    #[serde(default = "default_ai_endpoint")]
    pub endpoint: String,
    #[serde(default = "default_ai_model")]
    pub model: String,
    #[serde(default = "default_ai_min_severity")]
    pub min_severity: Severity,
    #[serde(default = "default_ai_timeout_secs")]
    pub timeout_secs: u64,
}

impl Default for AiTriageAdapterConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: default_ai_provider(),
            endpoint: default_ai_endpoint(),
            model: default_ai_model(),
            min_severity: default_ai_min_severity(),
            timeout_secs: default_ai_timeout_secs(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PushAdapterConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_push_provider")]
    pub provider: String,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default = "default_push_token_env")]
    pub auth_token_env: String,
    #[serde(default = "default_min_severity")]
    pub min_severity: Severity,
    #[serde(default)]
    pub allowed_push_hosts: Vec<String>,
}

impl Default for PushAdapterConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: default_push_provider(),
            endpoint: String::new(),
            auth_token_env: default_push_token_env(),
            min_severity: default_min_severity(),
            allowed_push_hosts: Vec::new(),
        }
    }
}

fn default_schema_version() -> u32 {
    SERVER_CONFIG_SCHEMA_VERSION
}
fn default_true() -> bool {
    true
}
fn default_http_bind() -> String {
    "0.0.0.0:443".to_string()
}
fn default_public_url() -> String {
    "https://localhost".to_string()
}
fn default_acme_http_port() -> u16 {
    80
}
fn default_tunnel_bind() -> String {
    "0.0.0.0:9443".to_string()
}
fn default_ca_cert_path() -> PathBuf {
    PathBuf::from("./certs/ca.crt")
}
fn default_server_cert_path() -> PathBuf {
    PathBuf::from("./certs/server.crt")
}
fn default_server_key_path() -> PathBuf {
    PathBuf::from("./certs/server.key")
}
fn default_signing_key_path() -> PathBuf {
    PathBuf::from("./certs/ed25519_signing.key")
}
fn default_sqlite_path() -> PathBuf {
    PathBuf::from("./data/tetherguard.db")
}
fn default_snapshots_dir() -> PathBuf {
    PathBuf::from("./data/snapshots")
}
fn default_encryption_key_env() -> String {
    "TETHERGUARD_MASTER_KEY".to_string()
}
fn default_prune_interval_hours() -> u64 {
    6
}
fn default_routine_telemetry_days() -> u64 {
    30
}
fn default_unpinned_snapshots_days() -> u64 {
    7
}
fn default_audit_log_days() -> u64 {
    365
}
fn default_policy_file() -> PathBuf {
    PathBuf::from("./config/policy.json")
}
fn default_rules_file() -> PathBuf {
    PathBuf::from("./config/rules.toml")
}
fn default_pairing_token_ttl_secs() -> u64 {
    300
}
fn default_session_ttl_hours() -> u64 {
    168
}
fn default_login_max_failures() -> usize {
    5
}
fn default_login_window_secs() -> u64 {
    300
}
fn default_parent_role() -> String {
    "admin".to_string()
}
fn default_offline_totp_env() -> String {
    "TETHERGUARD_OFFLINE_TOTP_SECRET".to_string()
}
fn default_totp_digits() -> usize {
    6
}
fn default_totp_step_secs() -> u64 {
    30
}
fn default_totp_skew() -> u64 {
    1
}
fn default_heartbeat_secs() -> u64 {
    15
}
fn default_offline_grace_secs() -> u64 {
    90
}
fn default_dead_mans_secs() -> u64 {
    60
}
fn default_clock_drift_secs() -> u64 {
    120
}
fn default_updates_dir() -> PathBuf {
    PathBuf::from("./data/updates")
}
fn default_min_severity() -> Severity {
    Severity::Medium
}
fn default_discord_webhook_env() -> String {
    "TETHERGUARD_DISCORD_WEBHOOK".to_string()
}
fn default_discord_bot_env() -> String {
    "TETHERGUARD_DISCORD_BOT_TOKEN".to_string()
}
fn default_discord_pubkey_env() -> String {
    "TETHERGUARD_DISCORD_PUBLIC_KEY".to_string()
}
fn default_mqtt_host() -> String {
    "127.0.0.1".to_string()
}
fn default_mqtt_port() -> u16 {
    1883
}
fn default_mqtt_user_env() -> String {
    "TETHERGUARD_MQTT_USER".to_string()
}
fn default_mqtt_pass_env() -> String {
    "TETHERGUARD_MQTT_PASS".to_string()
}
fn default_discovery_prefix() -> String {
    "homeassistant".to_string()
}
fn default_base_topic() -> String {
    "tetherguard".to_string()
}
fn default_mqtt_interval() -> u64 {
    30
}
fn default_agh_url() -> String {
    "http://127.0.0.1:3000".to_string()
}
fn default_agh_user_env() -> String {
    "TETHERGUARD_AGH_USER".to_string()
}
fn default_agh_pass_env() -> String {
    "TETHERGUARD_AGH_PASS".to_string()
}
fn default_agh_interval() -> u64 {
    120
}
fn default_push_provider() -> String {
    "ntfy".to_string()
}
fn default_push_token_env() -> String {
    "TETHERGUARD_PUSH_TOKEN".to_string()
}
fn default_router_provider() -> String {
    "unifi".to_string()
}
fn default_router_url() -> String {
    "https://192.168.1.1".to_string()
}
fn default_router_site() -> String {
    "default".to_string()
}
fn default_router_api_key_env() -> String {
    "TETHERGUARD_ROUTER_API_KEY".to_string()
}
fn default_router_api_secret_env() -> String {
    "TETHERGUARD_ROUTER_API_SECRET".to_string()
}
fn default_router_interval() -> u64 {
    60
}
fn default_ai_provider() -> String {
    "ollama".to_string()
}
fn default_ai_endpoint() -> String {
    "http://127.0.0.1:11434".to_string()
}
fn default_ai_model() -> String {
    "llama3.2:3b".to_string()
}
fn default_ai_min_severity() -> Severity {
    Severity::High
}
fn default_ai_timeout_secs() -> u64 {
    20
}
