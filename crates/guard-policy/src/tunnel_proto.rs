use crate::error::PolicyError;
use crate::schema::{HardwareControlsConfig, PolicyDocument};
use crate::sid_binding::DiscoveredAccount;
use crate::whitelist::SignedAllowInstallsToken;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;
use tether_core::{verify_ed25519_signature_hex, ClientMessage, Ed25519SigningKey, ServerMessage};

/// Upstream encrypted DNS protocol supported by the embedded `hickory-server` proxy.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamDnsProtocol {
    #[default]
    Doh,
    Dot,
    Udp,
}

/// DNS sinkhole response strategy for blocked domains.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum DnsSinkholeMode {
    /// Return `0.0.0.0` (A) / `::` (AAAA) with a 60-second TTL (standard AdGuard/Pi-hole sinkhole).
    #[default]
    ZeroIp,
    /// Return `NXDOMAIN` (RFC 8020).
    NxDomain,
}

/// Embedded `hickory-server` DNS proxy configuration shared between `guard-server` and `guard-agent`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnsProxyConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_dns_listen_addr")]
    pub listen_addr: String,
    #[serde(default)]
    pub upstream_protocol: UpstreamDnsProtocol,
    #[serde(default = "default_upstream_url")]
    pub upstream_url: String,
    #[serde(default = "default_upstream_bootstrap_ips")]
    pub upstream_bootstrap_ips: Vec<IpAddr>,
    #[serde(default = "default_failsafe_fallback_dns")]
    pub failsafe_fallback_dns: Vec<IpAddr>,
    #[serde(default)]
    pub always_exempt_domains: Vec<String>,
    #[serde(default)]
    pub sinkhole_mode: DnsSinkholeMode,
    /// Whether to reconfigure Windows host network adapters to point to `127.0.0.1` on startup.
    #[serde(default)]
    pub configure_host_adapters: bool,
}

impl Default for DnsProxyConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen_addr: default_dns_listen_addr(),
            upstream_protocol: UpstreamDnsProtocol::Doh,
            upstream_url: default_upstream_url(),
            upstream_bootstrap_ips: default_upstream_bootstrap_ips(),
            failsafe_fallback_dns: default_failsafe_fallback_dns(),
            always_exempt_domains: vec!["family.adguard-dns.com".to_string()],
            sinkhole_mode: DnsSinkholeMode::ZeroIp,
            configure_host_adapters: false,
        }
    }
}

/// Standard OS family classification for agents and updates.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum OsFamily {
    #[default]
    Windows,
    Linux,
    #[serde(alias = "macos")]
    MacOs,
}

impl OsFamily {
    /// Detect the compiled host operating system family.
    pub fn current() -> Self {
        #[cfg(target_os = "linux")]
        {
            OsFamily::Linux
        }
        #[cfg(target_os = "macos")]
        {
            OsFamily::MacOs
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            OsFamily::Windows
        }
    }

    /// Canonical lowercase storage/wire string (`"windows"`, `"linux"`, `"mac_os"`).
    pub fn as_str(&self) -> &'static str {
        match self {
            OsFamily::Windows => "windows",
            OsFamily::Linux => "linux",
            OsFamily::MacOs => "mac_os",
        }
    }

    /// Parse a stored or user-provided OS family name.
    pub fn from_str_lossy(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "windows" | "win" => Some(OsFamily::Windows),
            "linux" => Some(OsFamily::Linux),
            "mac_os" | "macos" | "darwin" | "mac" => Some(OsFamily::MacOs),
            _ => None,
        }
    }
}

/// Parse a TetherGuard release target ID (e.g., `"windows-x64"`, `"linux-arm64"`, `"macos-arm64"`)
/// into its canonical `(canonical_target, OsFamily, rust_arch)` tuple.
pub fn parse_update_target(target: &str) -> Option<(&'static str, OsFamily, &'static str)> {
    match target.trim().to_ascii_lowercase().as_str() {
        "windows-x64" | "windows-x86_64" => Some(("windows-x64", OsFamily::Windows, "x86_64")),
        "windows-arm64" | "windows-aarch64" => {
            Some(("windows-arm64", OsFamily::Windows, "aarch64"))
        }
        "linux-x64" | "linux-x86_64" => Some(("linux-x64", OsFamily::Linux, "x86_64")),
        "linux-arm64" | "linux-aarch64" => Some(("linux-arm64", OsFamily::Linux, "aarch64")),
        "macos-arm64" | "macos-aarch64" => Some(("macos-arm64", OsFamily::MacOs, "aarch64")),
        "macos-x64" | "macos-x86_64" => Some(("macos-x64", OsFamily::MacOs, "x86_64")),
        _ => None,
    }
}

/// Discovered Windows local/domain account reported by `guard-agent` in `AccountInventory`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReportedAccount {
    #[serde(alias = "windows_sid")]
    pub os_user_id: String,
    pub username: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub is_admin: bool,
    #[serde(default)]
    pub group_sids: Vec<String>,
}

impl ReportedAccount {
    pub fn to_discovered_account(&self, machine_id: &str) -> DiscoveredAccount {
        DiscoveredAccount {
            sid: self.os_user_id.clone(),
            username: self.username.clone(),
            machine_id: machine_id.to_string(),
            is_admin: self.is_admin,
            group_sids: self.group_sids.clone(),
        }
    }

    pub fn from_discovered_account(acct: &DiscoveredAccount, display_name: Option<String>) -> Self {
        Self {
            os_user_id: acct.sid.clone(),
            username: acct.username.clone(),
            display_name: display_name.unwrap_or_else(|| acct.username.clone()),
            is_admin: acct.is_admin,
            group_sids: acct.group_sids.clone(),
        }
    }
}

/// Metadata describing an Ed25519-signed `guard-agent` binary update release.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentUpdateManifest {
    pub version: String,
    pub target: String,
    #[serde(default)]
    pub os_family: OsFamily,
    #[serde(default)]
    pub arch: String,
    pub sha256_hex: String,
    pub size_bytes: u64,
    #[serde(default)]
    pub download_path: String,
    pub released_at_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_epoch: Option<u64>,
    #[serde(default)]
    pub release_notes: String,
}

/// Detached Ed25519-signed envelope wrapping an `AgentUpdateManifest`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedAgentUpdate {
    pub manifest_json: String,
    pub signature_hex: String,
}

impl SignedAgentUpdate {
    /// Serialize `manifest` and sign the canonical JSON bytes with `signing_key`.
    pub fn sign(
        manifest: &AgentUpdateManifest,
        signing_key: &Ed25519SigningKey,
    ) -> Result<Self, PolicyError> {
        if manifest.version.trim().is_empty() {
            return Err(PolicyError::Validation {
                field: "update.version".to_string(),
                reason: "must not be empty".to_string(),
            });
        }
        if manifest.sha256_hex.len() != 64
            || !manifest.sha256_hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(PolicyError::Validation {
                field: "update.sha256_hex".to_string(),
                reason: "must be 64 hex characters".to_string(),
            });
        }
        if manifest.size_bytes == 0 {
            return Err(PolicyError::Validation {
                field: "update.size_bytes".to_string(),
                reason: "must be greater than 0".to_string(),
            });
        }
        let manifest_json = serde_json::to_string(manifest)?;
        let signature_hex = signing_key.sign_hex(manifest_json.as_bytes());
        Ok(Self {
            manifest_json,
            signature_hex,
        })
    }

    /// Verify the detached Ed25519 signature over `manifest_json` using `trusted_pubkey` (32 bytes)
    /// and parse the verified `AgentUpdateManifest`.
    pub fn verify(&self, trusted_pubkey: &[u8]) -> Result<AgentUpdateManifest, PolicyError> {
        verify_ed25519_signature_hex(
            trusted_pubkey,
            self.manifest_json.as_bytes(),
            &self.signature_hex,
        )
        .map_err(|e| PolicyError::Validation {
            field: "update.signature_hex".to_string(),
            reason: format!("Ed25519 verification failed: {}", e),
        })?;
        let manifest: AgentUpdateManifest = serde_json::from_str(&self.manifest_json)?;
        if manifest.version.trim().is_empty() || manifest.size_bytes == 0 {
            return Err(PolicyError::Validation {
                field: "update.manifest".to_string(),
                reason: "invalid version or zero size_bytes".to_string(),
            });
        }
        Ok(manifest)
    }
}

/// Outbound telemetry or alert record persisted offline by `guard-agent` until acknowledged by `guard-server`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OutboxEvent {
    pub id: i64,
    pub created_at_epoch: u64,
    pub event_kind: String,
    pub payload_json: serde_json::Value,
}

/// Action requested by `guard-server` when running an agent's embedded OS lockdown script.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LockdownAction {
    Verify,
    Apply,
    Revert,
}

impl LockdownAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            LockdownAction::Verify => "verify",
            LockdownAction::Apply => "apply",
            LockdownAction::Revert => "revert",
        }
    }
}

/// Structured result reported by `guard-agent` after running its embedded OS lockdown script.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LockdownStatusReport {
    pub machine_id: String,
    pub request_id: String,
    pub action: LockdownAction,
    #[serde(default)]
    pub os_family: OsFamily,
    pub ok: bool,
    #[serde(default)]
    pub compliant: Option<bool>,
    pub summary: String,
    #[serde(default)]
    pub output_excerpt: String,
    #[serde(default)]
    pub manual_steps_note: Option<String>,
    #[serde(default)]
    pub kid_accounts: Vec<String>,
    pub executed_at_epoch: u64,
}

/// Typed control commands sent from `guard-server` to `guard-agent` over `tether_core::WireFrame`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum GuardServerCommand {
    PolicyPush {
        revision_id: String,
        policy: PolicyDocument,
        #[serde(default)]
        dns_config: Option<DnsProxyConfig>,
    },
    RulesPush {
        rules_toml: String,
    },
    DnsConfigPush {
        revision_id: String,
        dns_config: DnsProxyConfig,
    },
    AckPolicyRevision {
        revision_id: String,
    },
    PushAllowInstallsToken {
        token: SignedAllowInstallsToken,
    },
    GrantBonusMinutes {
        profile_id: String,
        minutes: u32,
    },
    ToggleHomeworkMode {
        profile_id: String,
        enabled: bool,
    },
    LockSession {
        profile_id: String,
        #[serde(default)]
        reason: String,
    },
    ToggleTrustMode {
        profile_id: String,
        enabled: bool,
    },
    ToggleHolidayMode {
        profile_id: String,
        enabled: bool,
    },
    RequestSnapshot {
        profile_id: String,
        #[serde(default)]
        reason: String,
    },
    UpdateHardwareControls {
        profile_id: String,
        controls: HardwareControlsConfig,
    },
    SetOfflineTotpSecret {
        secret_base32: String,
    },
    SetParentSigningPubkey {
        pubkey_hex: String,
    },
    ServerTimeSync {
        server_utc_epoch: u64,
    },
    AckOutbox {
        up_to_id: i64,
    },
    AgentUpdateAvailable {
        update: SignedAgentUpdate,
        #[serde(default)]
        payload_base64: Option<String>,
    },
    AgentUpdateChunk {
        version: String,
        offset: u64,
        data_base64: String,
        #[serde(default)]
        eof: bool,
    },
    /// Authoritative server-pooled daily budget state & short-lived time lease for a kid profile
    /// across all devices bound to that profile.
    BudgetPoolSync {
        profile_id: String,
        local_date: String,
        pooled_used_seconds: u64,
        banked_minutes: u32,
        chore_bonus_minutes: u32,
        parent_bonus_minutes: u32,
        lease_seconds: u64,
        lease_expires_at_epoch: u64,
        #[serde(default)]
        pooled_app_used_seconds: BTreeMap<String, u64>,
    },
    /// Delivered over mTLS when an agent connects using a reusable fleet enrollment key
    /// (`use_hostname: true`), assigning it a unique per-machine Ed25519 client certificate.
    EnrollIdentity {
        client_key_id: String,
        device_name: String,
        client_cert_pem: String,
        client_key_pem: String,
    },
    /// Sent before closing the tunnel when a fleet enrollment key is expired, revoked,
    /// or has reached its maximum enrollment cap.
    Revoked {
        reason: String,
    },
    /// Execute the agent's embedded OS lockdown script remotely (`Verify`, `Apply`, or `Revert`).
    RunLockdown {
        request_id: String,
        action: LockdownAction,
        #[serde(default)]
        kid_accounts: Vec<String>,
        #[serde(default)]
        exempt_admin_accounts: Vec<String>,
        #[serde(default)]
        allow_lan_dns: bool,
        #[serde(default)]
        block_all_downloads: bool,
        #[serde(default)]
        allowed_extension_ids: Vec<String>,
    },
    /// Passthrough control message for the on-demand remote assistance session (desktop, clipboard,
    /// PTY terminal, and file manager), reusing Tether's `tether_core::ServerMessage`.
    RemoteSession {
        message: ServerMessage,
    },
}

/// Live per-kid session telemetry reported by `guard-agent` inside `GuardAgentEvent::Heartbeat`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct KidLiveStatus {
    pub profile_id: String,
    #[serde(alias = "windows_sid")]
    pub os_user_id: String,
    pub remaining_minutes: u32,
    pub time_bank_minutes: u32,
    pub used_minutes: u32,
    #[serde(default)]
    pub active_app: Option<String>,
    #[serde(default)]
    pub mic_active: bool,
    #[serde(default)]
    pub cam_active: bool,
    #[serde(default)]
    pub is_locked: bool,
    #[serde(default)]
    pub curfew_active: bool,
    #[serde(default)]
    pub homework_mode_active: bool,
}

/// Typed events sent from `guard-agent` back to `guard-server` over `tether_core::WireFrame`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum GuardAgentEvent {
    Hello {
        machine_id: String,
        agent_version: String,
        active_revision_id: Option<String>,
        #[serde(default)]
        hostname: Option<String>,
        #[serde(default)]
        hardware_machine_id: Option<String>,
    },
    AccountInventory {
        machine_id: String,
        #[serde(default)]
        os_family: OsFamily,
        #[serde(default)]
        arch: String,
        accounts: Vec<ReportedAccount>,
    },
    Heartbeat {
        machine_id: String,
        local_utc_epoch: u64,
        #[serde(default)]
        os_family: OsFamily,
        #[serde(default)]
        arch: String,
        active_revision_id: Option<String>,
        #[serde(default)]
        kid_statuses: Vec<KidLiveStatus>,
    },
    OutboxBatch {
        events: Vec<OutboxEvent>,
    },
    CommandAck {
        command: String,
        ok: bool,
        detail: String,
    },
    /// Idempotent screen-time & per-app usage delta uploaded by `guard-agent` for cross-device
    /// pooled daily budget accounting on `guard-server`.
    UsageDeltaReport {
        machine_id: String,
        profile_id: String,
        #[serde(alias = "windows_sid")]
        os_user_id: String,
        local_date: String,
        delta_used_seconds: u64,
        #[serde(default)]
        app_usage_deltas: BTreeMap<String, u64>,
        report_id: String,
    },
    /// Result of executing a remote `GuardServerCommand::RunLockdown` request.
    LockdownResult {
        report: LockdownStatusReport,
    },
    /// Passthrough event from the on-demand remote assistance session (desktop, clipboard,
    /// PTY terminal, and file manager), reusing Tether's `tether_core::ClientMessage`.
    RemoteSession {
        message: ClientMessage,
    },
}

fn default_true() -> bool {
    true
}

fn default_dns_listen_addr() -> String {
    "127.0.0.1:53".to_string()
}

fn default_upstream_url() -> String {
    "https://family.adguard-dns.com/dns-query".to_string()
}

fn default_upstream_bootstrap_ips() -> Vec<IpAddr> {
    vec![
        IpAddr::from([94, 140, 14, 15]),
        IpAddr::from([94, 140, 15, 16]),
    ]
}

fn default_failsafe_fallback_dns() -> Vec<IpAddr> {
    vec![
        IpAddr::from([1, 1, 1, 3]),
        IpAddr::from([1, 0, 0, 3]),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tunnel_wire_messages_round_trip() {
        let cmd = GuardServerCommand::GrantBonusMinutes {
            profile_id: "kid_younger".to_string(),
            minutes: 20,
        };
        let raw = serde_json::to_string(&cmd).expect("serialize cmd");
        let parsed: GuardServerCommand = serde_json::from_str(&raw).expect("deserialize cmd");
        assert!(matches!(
            parsed,
            GuardServerCommand::GrantBonusMinutes { minutes: 20, .. }
        ));

        let ev = GuardAgentEvent::OutboxBatch {
            events: vec![OutboxEvent {
                id: 42,
                created_at_epoch: 1_766_500_000,
                event_kind: "Alert".to_string(),
                payload_json: serde_json::json!({"rule_id": "safety_self_harm"}),
            }],
        };
        let ev_raw = serde_json::to_string(&ev).expect("serialize ev");
        let ev_parsed: GuardAgentEvent = serde_json::from_str(&ev_raw).expect("deserialize ev");
        assert!(matches!(ev_parsed, GuardAgentEvent::OutboxBatch { events } if events.len() == 1));

        let inv = GuardAgentEvent::AccountInventory {
            machine_id: "kids-pc".to_string(),
            os_family: OsFamily::Windows,
            arch: "x86_64".to_string(),
            accounts: vec![ReportedAccount {
                os_user_id: "S-1-5-21-1-2-3-1005".to_string(),
                username: "Maya".to_string(),
                display_name: "Maya".to_string(),
                is_admin: false,
                group_sids: vec!["S-1-5-32-545".to_string()],
            }],
        };
        let inv_raw = serde_json::to_string(&inv).expect("serialize inv");
        let inv_parsed: GuardAgentEvent = serde_json::from_str(&inv_raw).expect("deserialize inv");
        assert!(matches!(inv_parsed, GuardAgentEvent::AccountInventory { accounts, .. } if accounts.len() == 1));

        // Backwards-compatible Heartbeat without kid_statuses deserializes cleanly.
        let legacy_hb: GuardAgentEvent = serde_json::from_str(
            r#"{"type":"heartbeat","machine_id":"pc1","local_utc_epoch":1766500000,"active_revision_id":"rev-1"}"#,
        )
        .expect("legacy heartbeat");
        assert!(matches!(
            legacy_hb,
            GuardAgentEvent::Heartbeat { kid_statuses, .. } if kid_statuses.is_empty()
        ));

        // Heartbeat with live kid telemetry round-trips cleanly.
        let hb = GuardAgentEvent::Heartbeat {
            machine_id: "pc1".to_string(),
            local_utc_epoch: 1_766_500_010,
            os_family: OsFamily::Windows,
            arch: "x86_64".to_string(),
            active_revision_id: Some("rev-2".to_string()),
            kid_statuses: vec![KidLiveStatus {
                profile_id: "kid_younger".to_string(),
                os_user_id: "S-1-5-21-1-2-3-1005".to_string(),
                remaining_minutes: 42,
                time_bank_minutes: 15,
                used_minutes: 18,
                active_app: Some("Minecraft.exe".to_string()),
                mic_active: true,
                cam_active: false,
                is_locked: false,
                curfew_active: false,
                homework_mode_active: false,
            }],
        };
        let hb_raw = serde_json::to_string(&hb).expect("serialize hb");
        let hb_parsed: GuardAgentEvent = serde_json::from_str(&hb_raw).expect("deserialize hb");
        assert!(matches!(
            hb_parsed,
            GuardAgentEvent::Heartbeat { kid_statuses, .. }
                if kid_statuses.len() == 1 && kid_statuses[0].remaining_minutes == 42
        ));
    }

    #[test]
    fn signed_agent_update_verifies_and_rejects_tamper() {
        let key = Ed25519SigningKey::generate().expect("keygen");
        let other = Ed25519SigningKey::generate().expect("other keygen");
        let manifest = AgentUpdateManifest {
            version: "0.2.0".to_string(),
            target: "windows-x64".to_string(),
            os_family: OsFamily::Windows,
            arch: "x86_64".to_string(),
            sha256_hex: "a".repeat(64),
            size_bytes: 123_456,
            download_path: "/api/v1/updates/0.2.0/binary".to_string(),
            released_at_epoch: 1_766_500_000,
            expires_at_epoch: None,
            release_notes: "Security update".to_string(),
        };
        let signed = SignedAgentUpdate::sign(&manifest, &key).expect("sign");
        let verified = signed.verify(&key.public_key_bytes()).expect("verify");
        assert_eq!(verified, manifest);

        // Wrong key must fail.
        assert!(signed.verify(&other.public_key_bytes()).is_err());

        // Tampered manifest JSON must fail.
        let mut tampered = signed.clone();
        tampered.manifest_json = tampered.manifest_json.replace("0.2.0", "9.9.9");
        assert!(tampered.verify(&key.public_key_bytes()).is_err());
    }
}
