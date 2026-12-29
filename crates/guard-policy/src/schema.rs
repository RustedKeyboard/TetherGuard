use crate::error::PolicyError;
use crate::schedule::{LocalDate, LocalTime, RecurrenceRule, Weekday};
use crate::sid_binding::{is_builtin_admin_or_system_sid, normalize_sid};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

/// Supported `policy.json` schema version.
pub const POLICY_SCHEMA_VERSION: u32 = 1;

/// Top-level TetherGuard policy document (`policy.json`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyDocument {
    pub schema_version: u32,
    pub policy_id: String,
    pub updated_at: String,
    pub updated_by: String,
    pub defaults: PolicyDefaults,
    #[serde(default)]
    pub service_bundles: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub profiles: Vec<KidProfile>,
    #[serde(default)]
    pub account_overrides: Vec<AccountOverride>,
}

/// Parent-configured manual disposition for a discovered OS account.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AccountOverrideMode {
    ExemptAdmin,
    Ignored,
}

/// Policy-replicated manual override so `guard-server` and `guard-agent` (online & offline)
/// treat manually exempted admin or ignored accounts identically.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountOverride {
    #[serde(alias = "os_user_id")]
    pub sid: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub machine_id: String,
    pub mode: AccountOverrideMode,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub updated_by: String,
}

/// Action taken when a standard (non-admin) Windows account does not match any bound or auto-match profile.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum UnassignedAccountMode {
    #[default]
    NotifyOnly,
    MonitorOnly,
    Block,
}

/// Global defaults shared across all kid profiles on a host.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyDefaults {
    pub exempt_admin_accounts: bool,
    #[serde(default)]
    pub unassigned_standard_account_mode: UnassignedAccountMode,
    pub idle_threshold_secs: u64,
    pub count_audio_playback_as_active: bool,
    #[serde(default)]
    pub warning_thresholds_mins: Vec<u32>,
    #[serde(default = "default_true")]
    pub first_login_transparency_banner: bool,
    pub dead_mans_switch_ack_secs: u64,
    pub uia_probe: UiaProbeConfig,
    #[serde(default)]
    pub unapproved_browsers_blocked: Vec<String>,
    pub install_blocker: InstallBlockerConfig,
    #[serde(default)]
    pub soft_landing: SoftLandingConfig,
    #[serde(default)]
    pub tamper_detection: TamperDetectionConfig,
    /// Automatically allow path-anchored core Windows/Linux/macOS essential OS processes
    /// (desktop shell, input/IME, session hosts, DriverStore, SystemApps, WebView2, Defender)
    /// during Homework Mode, curfew, and budget checks. Explicit `blocked` rules and
    /// `unapproved_browsers_blocked` still take precedence.
    #[serde(default = "default_true")]
    pub allow_os_essential_processes: bool,
    /// Household-wide always-allowed application path globs or basenames applied across all
    /// kid profiles (including during Homework Mode and budget exhaustion). Explicit `blocked`
    /// rules and `unapproved_browsers_blocked` still take precedence.
    #[serde(default)]
    pub global_allowed_apps: Vec<String>,
}

fn default_heartbeat_gap_alert_secs() -> u64 {
    900
}

fn default_quarantine_extensions() -> Vec<String> {
    vec![
        ".exe".to_string(),
        ".msi".to_string(),
        ".msix".to_string(),
        ".bat".to_string(),
        ".cmd".to_string(),
        ".ps1".to_string(),
        ".vbs".to_string(),
        ".dmg".to_string(),
        ".pkg".to_string(),
        ".appimage".to_string(),
        ".sh".to_string(),
    ]
}

/// VPN/TUN interface, Safe Mode boot, unexplained running-uptime gap, and VM/WSL/Tor tamper detection.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TamperDetectionConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub detect_vpn_interfaces: bool,
    #[serde(default)]
    pub allowed_vpn_interfaces: Vec<String>,
    #[serde(default = "default_true")]
    pub detect_boot_and_sleep_gaps: bool,
    #[serde(default = "default_heartbeat_gap_alert_secs")]
    pub heartbeat_gap_alert_secs: u64,
    #[serde(default = "default_true")]
    pub detect_vm_and_wsl_processes: bool,
    #[serde(default)]
    pub block_unauthorized_vm_wsl: bool,
}

impl Default for TamperDetectionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            detect_vpn_interfaces: true,
            allowed_vpn_interfaces: Vec::new(),
            detect_boot_and_sleep_gaps: true,
            heartbeat_gap_alert_secs: default_heartbeat_gap_alert_secs(),
            detect_vm_and_wsl_processes: true,
            block_unauthorized_vm_wsl: false,
        }
    }
}

fn default_curfew_warning_thresholds() -> Vec<u32> {
    vec![15, 5, 1]
}

fn default_graceful_close_secs() -> u64 {
    15
}

/// Graceful "Soft Landing" enforcement settings (curfew countdown warnings, session lock on
/// daily budget exhaustion instead of hard-killing apps, graceful close window, and snapshot transparency).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SoftLandingConfig {
    #[serde(default = "default_true")]
    pub lock_session_on_budget_exhausted: bool,
    #[serde(default = "default_curfew_warning_thresholds")]
    pub curfew_warning_thresholds_mins: Vec<u32>,
    #[serde(default = "default_graceful_close_secs")]
    pub graceful_close_secs: u64,
    #[serde(default = "default_true")]
    pub notify_on_parent_snapshot: bool,
}

impl Default for SoftLandingConfig {
    fn default() -> Self {
        Self {
            lock_session_on_budget_exhausted: true,
            curfew_warning_thresholds_mins: default_curfew_warning_thresholds(),
            graceful_close_secs: default_graceful_close_secs(),
            notify_on_parent_snapshot: true,
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_deny_path_globs() -> Vec<String> {
    vec![
        "C:\\Users\\*".to_string(),
        "/home/*".to_string(),
        "/Users/*".to_string(),
        "/tmp/*".to_string(),
    ]
}

/// UI Automation text-probe guardrails (runs in user-session `guard-helper`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct UiaProbeConfig {
    pub enabled: bool,
    pub timeout_ms: u64,
    pub poll_interval_secs: u64,
    #[serde(default = "default_true")]
    pub skip_password_fields: bool,
    #[serde(default)]
    pub allowlisted_processes: Vec<String>,
}

/// Anti-side-load install blocker configuration.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct InstallBlockerConfig {
    pub enabled: bool,
    #[serde(default = "default_deny_path_globs")]
    pub deny_path_globs: Vec<String>,
    #[serde(default = "default_true")]
    pub deny_removable_drive_execution: bool,
    #[serde(default)]
    pub global_whitelist: InstallWhitelist,
    /// Watch active non-admin kid Downloads directories for newly downloaded executables/installers
    /// and enqueue single-file SHA-256 parent approval requests.
    #[serde(default = "default_true")]
    pub watch_downloads_quarantine: bool,
    /// Lowercase file extensions (with leading dot) watched by the Downloads quarantine scanner.
    #[serde(default = "default_quarantine_extensions")]
    pub quarantine_extensions: Vec<String>,
}

/// Multi-factor install / execution whitelist (path globs, exact SHA-256 hashes, verified Authenticode publishers).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct InstallWhitelist {
    #[serde(default)]
    pub path_globs: Vec<String>,
    #[serde(default)]
    pub sha256_hashes: Vec<String>,
    #[serde(default)]
    pub authenticode_publishers: Vec<String>,
}

/// Optional per-device (machine) policy overrides applied on top of a `KidProfile`
/// for a specific `machine_id` (case-insensitive). Daily screen-time budget remains pooled
/// across all bound devices at the server ledger level, while per-device budgets, curfews,
/// trust mode, apps, DNS rules, and hardware switches can be tailored per client.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MachinePolicyOverride {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_mode: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weekday_budget_minutes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weekend_budget_minutes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub curfews: Option<CurfewConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homework_mode: Option<HomeworkModeConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_rules: Option<AppRulesConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_blocked_apps: Vec<AppRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_allowed_apps: Vec<AppRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<ProfileDnsConfig>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dns_service_overrides: BTreeMap<String, bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_blocked_domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_allowed_domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware_controls: Option<HardwareControlsConfig>,
}

/// Per-kid parental control profile.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct KidProfile {
    pub profile_id: String,
    pub display_name: String,
    #[serde(default)]
    pub auto_match_usernames: Vec<String>,
    #[serde(default)]
    pub bound_accounts: Vec<BoundAccount>,
    #[serde(default)]
    pub trust_mode: bool,
    #[serde(default)]
    pub holiday_override_active: bool,
    #[serde(default)]
    pub holiday_date_ranges: Vec<HolidayDateRange>,
    pub budgets: BudgetConfig,
    pub curfews: CurfewConfig,
    pub homework_mode: HomeworkModeConfig,
    pub app_rules: AppRulesConfig,
    #[serde(default)]
    pub install_whitelist: InstallWhitelist,
    #[serde(default)]
    pub usb_whitelist: Vec<UsbWhitelistEntry>,
    pub dns: ProfileDnsConfig,
    pub hardware_controls: HardwareControlsConfig,
    #[serde(default)]
    pub chores: Vec<ChoreDefinition>,
    /// Optional per-machine overrides keyed by `machine_id` (matched case-insensitively).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub machine_overrides: BTreeMap<String, MachinePolicyOverride>,
}

impl KidProfile {
    /// Return a cloned profile with any matching `machine_overrides` entry applied
    /// (exact key lookup first, then case-insensitive fallback on `machine_id`).
    pub fn effective_for_machine(&self, machine_id: &str) -> KidProfile {
        let mut eff = self.clone();
        let needle = machine_id.trim();
        if needle.is_empty() || self.machine_overrides.is_empty() {
            return eff;
        }
        let found = self.machine_overrides.get(needle).or_else(|| {
            self.machine_overrides
                .iter()
                .find(|(k, _)| k.trim().eq_ignore_ascii_case(needle))
                .map(|(_, v)| v)
        });
        let Some(ov) = found else {
            return eff;
        };

        if let Some(tm) = ov.trust_mode {
            eff.trust_mode = tm;
        }
        if let Some(wd) = ov.weekday_budget_minutes {
            eff.budgets.weekday_minutes = wd;
        }
        if let Some(we) = ov.weekend_budget_minutes {
            eff.budgets.weekend_minutes = we;
        }
        if let Some(ref curfews) = ov.curfews {
            eff.curfews = curfews.clone();
        }
        if let Some(ref hw) = ov.homework_mode {
            eff.homework_mode = hw.clone();
        }
        if let Some(ref apps) = ov.app_rules {
            eff.app_rules = apps.clone();
        }
        for app in &ov.extra_blocked_apps {
            eff.app_rules.blocked.push(app.clone());
        }
        for app in &ov.extra_allowed_apps {
            eff.app_rules.always_allowed.push(app.clone());
        }
        if let Some(ref dns) = ov.dns {
            eff.dns = dns.clone();
        }
        for (svc, enabled) in &ov.dns_service_overrides {
            eff.dns.enabled_services.insert(svc.clone(), *enabled);
        }
        for dom in &ov.extra_blocked_domains {
            let trimmed = dom.trim();
            if !trimmed.is_empty()
                && !eff
                    .dns
                    .custom_block
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(trimmed))
            {
                eff.dns.custom_block.push(trimmed.to_string());
            }
        }
        for dom in &ov.extra_allowed_domains {
            let trimmed = dom.trim();
            if !trimmed.is_empty()
                && !eff
                    .dns
                    .custom_allow
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(trimmed))
            {
                eff.dns.custom_allow.push(trimmed.to_string());
            }
        }
        if let Some(ref hwc) = ov.hardware_controls {
            eff.hardware_controls = hwc.clone();
        }
        eff
    }
}

/// How a Windows SID was bound to a `KidProfile`.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum BindingSource {
    #[default]
    Manual,
    AutoMatch,
}

/// A discovered OS standard account persistently bound to a kid profile by immutable OS user ID
/// (Windows SID, Linux UID, or macOS UID).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BoundAccount {
    #[serde(alias = "os_user_id")]
    pub sid: String,
    pub username: String,
    #[serde(default)]
    pub machine_id: String,
    #[serde(default)]
    pub bound_at: String,
    #[serde(default)]
    pub source: BindingSource,
}

/// Inclusive holiday date range (`YYYY-MM-DD` to `YYYY-MM-DD`) that activates weekend schedules/budgets.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HolidayDateRange {
    pub label: String,
    pub start_date: String,
    pub end_date: String,
}

/// Daily screen-time budget and rollover time-bank settings.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BudgetConfig {
    pub weekday_minutes: u32,
    pub weekend_minutes: u32,
    pub time_bank: TimeBankConfig,
}

/// Unused screen-time rollover bank settings.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TimeBankConfig {
    pub enabled: bool,
    pub rollover_percent: u8,
    pub max_bank_minutes: u32,
}

/// Allowed operating-hours curfew schedule plus recurring special-night overrides.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CurfewConfig {
    pub weekday: CurfewWindow,
    pub weekend: CurfewWindow,
    #[serde(default)]
    pub recurrence_overrides: Vec<RecurrenceOverride>,
}

/// Allowed hours window (`HH:MM` 24-hour local time).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CurfewWindow {
    pub allow_start: String,
    pub allow_end: String,
}

/// Named recurring curfew & bonus-time override (e.g., `"first_friday"`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecurrenceOverride {
    pub label: String,
    pub rule: String,
    pub allow_start: String,
    pub allow_end: String,
    #[serde(default)]
    pub bonus_minutes: u32,
}

/// Scheduled or manually toggled Homework Mode allowlist.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HomeworkModeConfig {
    #[serde(default)]
    pub enabled_manual: bool,
    #[serde(default)]
    pub schedules: Vec<HomeworkSchedule>,
    #[serde(default)]
    pub allowed_apps: Vec<String>,
    #[serde(default)]
    pub allowed_service_bundles: Vec<String>,
    #[serde(default)]
    pub allowed_domains: Vec<String>,
}

/// Single recurring weekly Homework Mode window.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HomeworkSchedule {
    pub days: Vec<String>,
    pub start: String,
    pub end: String,
}

/// Application rules grouped by enforcement tier.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppRulesConfig {
    #[serde(default)]
    pub always_allowed: Vec<AppRule>,
    #[serde(default)]
    pub budgeted: Vec<BudgetedAppRule>,
    #[serde(default)]
    pub blocked: Vec<AppRule>,
}

/// Simple application matcher rule.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppRule {
    pub name: String,
    pub path_glob: String,
    /// Optional case-insensitive wildcard pattern matched against the process command line
    /// (e.g. `"*minecraft*"` to match `javaw.exe` running Minecraft without blocking other Java apps).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmdline_glob: Option<String>,
    /// Optional path glob matched against the parent process executable path
    /// (e.g. `"*\\steam.exe"` or `"*\\RobloxStudioBeta.exe"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_path_glob: Option<String>,
}

/// Time-budgeted application rule with optional per-app daily cap and allowed time window.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BudgetedAppRule {
    pub name: String,
    pub path_glob: String,
    /// Optional case-insensitive wildcard pattern matched against the process command line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cmdline_glob: Option<String>,
    /// Optional path glob matched against the parent process executable path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_path_glob: Option<String>,
    #[serde(default)]
    pub count_in_background: bool,
    #[serde(default)]
    pub daily_cap_minutes: Option<u32>,
    #[serde(default)]
    pub allowed_window: Option<TimeRange>,
}

/// Simple `HH:MM` start/end time range.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TimeRange {
    pub start: String,
    pub end: String,
}

/// Whitelisted USB storage device.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct UsbWhitelistEntry {
    pub label: String,
    pub hardware_id: String,
    #[serde(default)]
    pub serial_number: Option<String>,
}

/// Per-profile DNS filtering settings.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProfileDnsConfig {
    #[serde(default = "default_true")]
    pub safe_search_enforced: bool,
    #[serde(default)]
    pub enabled_services: BTreeMap<String, bool>,
    #[serde(default)]
    pub custom_allow: Vec<String>,
    #[serde(default)]
    pub custom_block: Vec<String>,
}

/// Per-profile hardware curfew enforcement flags.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HardwareControlsConfig {
    #[serde(default)]
    pub mic_curfew_disable: bool,
    #[serde(default)]
    pub webcam_curfew_disable: bool,
    #[serde(default)]
    pub mic_alert_after_curfew: bool,
    #[serde(default)]
    pub night_audio_mute: bool,
}

/// Chore definition for earning bonus screen-time minutes.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChoreDefinition {
    pub id: String,
    pub label: String,
    pub reward_minutes: u32,
    pub max_per_day: u32,
    #[serde(default)]
    pub auto_approve: bool,
}

impl PolicyDocument {
    /// Parse a JSON policy string and strictly validate all invariants.
    pub fn from_json_str(json: &str) -> Result<Self, PolicyError> {
        let doc: Self = serde_json::from_str(json)?;
        doc.validate()?;
        Ok(doc)
    }

    /// Serialize this policy document to pretty-printed JSON.
    pub fn to_json_pretty(&self) -> Result<String, PolicyError> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// Look up a profile by `profile_id`.
    pub fn profile(&self, profile_id: &str) -> Option<&KidProfile> {
        self.profiles.iter().find(|p| p.profile_id == profile_id)
    }

    /// Look up a mutable profile by `profile_id`.
    pub fn profile_mut(&mut self, profile_id: &str) -> Option<&mut KidProfile> {
        self.profiles.iter_mut().find(|p| p.profile_id == profile_id)
    }

    /// Look up a profile by `profile_id` with any `machine_overrides` for `machine_id` applied.
    pub fn effective_profile_for_machine(
        &self,
        profile_id: &str,
        machine_id: &str,
    ) -> Option<KidProfile> {
        self.profile(profile_id)
            .map(|p| p.effective_for_machine(machine_id))
    }

    /// Validate schema version, Windows admin safety invariants, dates, times, hashes, and references.
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.schema_version != POLICY_SCHEMA_VERSION {
            return Err(PolicyError::UnsupportedSchemaVersion {
                kind: "policy",
                found: self.schema_version,
                expected: POLICY_SCHEMA_VERSION,
            });
        }
        if self.policy_id.trim().is_empty() {
            return Err(PolicyError::Validation {
                field: "policy_id".to_string(),
                reason: "must not be empty".to_string(),
            });
        }
        if !self.defaults.exempt_admin_accounts {
            return Err(PolicyError::AdminExemptionDisabled);
        }
        if self.defaults.dead_mans_switch_ack_secs == 0 {
            return Err(PolicyError::Validation {
                field: "defaults.dead_mans_switch_ack_secs".to_string(),
                reason: "must be greater than 0".to_string(),
            });
        }
        if self.defaults.uia_probe.enabled
            && (self.defaults.uia_probe.timeout_ms == 0
                || self.defaults.uia_probe.poll_interval_secs == 0)
        {
            return Err(PolicyError::Validation {
                field: "defaults.uia_probe".to_string(),
                reason: "timeout_ms and poll_interval_secs must be > 0 when enabled".to_string(),
            });
        }

        validate_install_whitelist(
            "defaults.install_blocker.global_whitelist",
            &self.defaults.install_blocker.global_whitelist,
        )?;

        let mut seen_profile_ids = HashSet::new();
        let mut seen_bound_sids = HashSet::new();

        for (idx, profile) in self.profiles.iter().enumerate() {
            let prefix = format!("profiles[{}]", idx);
            if profile.profile_id.trim().is_empty() {
                return Err(PolicyError::Validation {
                    field: format!("{}.profile_id", prefix),
                    reason: "must not be empty".to_string(),
                });
            }
            if !seen_profile_ids.insert(profile.profile_id.clone()) {
                return Err(PolicyError::Validation {
                    field: format!("{}.profile_id", prefix),
                    reason: format!("duplicate profile_id '{}'", profile.profile_id),
                });
            }

            // Validate bound accounts (no admin/system IDs, no duplicate (machine_id, os_user_id) across profiles).
            for (b_idx, bound) in profile.bound_accounts.iter().enumerate() {
                let norm = normalize_sid(&bound.sid);
                if norm.is_empty() {
                    return Err(PolicyError::Validation {
                        field: format!("{}.bound_accounts[{}].sid", prefix, b_idx),
                        reason: "OS user ID must not be empty".to_string(),
                    });
                }
                if let Some(reason) = is_builtin_admin_or_system_sid(&norm) {
                    return Err(PolicyError::ExemptAccountBindingRefused {
                        sid: bound.sid.clone(),
                        reason: reason.to_string(),
                    });
                }
                let dedup_machine = if norm.starts_with("S-1-") {
                    String::new()
                } else {
                    bound.machine_id.trim().to_ascii_lowercase()
                };
                let dedup_key = (dedup_machine, norm.clone());
                if !seen_bound_sids.insert(dedup_key) {
                    return Err(PolicyError::Validation {
                        field: format!("{}.bound_accounts[{}].sid", prefix, b_idx),
                        reason: format!(
                            "duplicate bound OS user ID '{}' on machine '{}'",
                            norm,
                            bound.machine_id.trim()
                        ),
                    });
                }
            }

            // Validate holiday date ranges.
            for (h_idx, range) in profile.holiday_date_ranges.iter().enumerate() {
                let start = LocalDate::parse(&range.start_date)?;
                let end = LocalDate::parse(&range.end_date)?;
                if start > end {
                    return Err(PolicyError::Validation {
                        field: format!("{}.holiday_date_ranges[{}]", prefix, h_idx),
                        reason: format!(
                            "start_date '{}' is after end_date '{}'",
                            range.start_date, range.end_date
                        ),
                    });
                }
            }

            // Validate time bank.
            if profile.budgets.time_bank.rollover_percent > 100 {
                return Err(PolicyError::Validation {
                    field: format!("{}.budgets.time_bank.rollover_percent", prefix),
                    reason: "must be <= 100".to_string(),
                });
            }

            // Validate curfews & recurrence overrides.
            validate_curfew_window(&format!("{}.curfews.weekday", prefix), &profile.curfews.weekday)?;
            validate_curfew_window(&format!("{}.curfews.weekend", prefix), &profile.curfews.weekend)?;
            for (r_idx, ov) in profile.curfews.recurrence_overrides.iter().enumerate() {
                let _ = RecurrenceRule::parse(&ov.rule)?;
                let start = LocalTime::parse(&ov.allow_start)?;
                let end = LocalTime::parse(&ov.allow_end)?;
                if start == end {
                    return Err(PolicyError::Validation {
                        field: format!("{}.curfews.recurrence_overrides[{}]", prefix, r_idx),
                        reason: "allow_start and allow_end must differ".to_string(),
                    });
                }
            }

            // Validate homework schedules and bundle references.
            for (s_idx, sched) in profile.homework_mode.schedules.iter().enumerate() {
                if sched.days.is_empty() {
                    return Err(PolicyError::Validation {
                        field: format!("{}.homework_mode.schedules[{}].days", prefix, s_idx),
                        reason: "must specify at least one weekday".to_string(),
                    });
                }
                for d in &sched.days {
                    let _ = Weekday::parse(d)?;
                }
                let start = LocalTime::parse(&sched.start)?;
                let end = LocalTime::parse(&sched.end)?;
                if start == end {
                    return Err(PolicyError::Validation {
                        field: format!("{}.homework_mode.schedules[{}]", prefix, s_idx),
                        reason: "start and end must differ".to_string(),
                    });
                }
            }
            for bundle in &profile.homework_mode.allowed_service_bundles {
                if !self.service_bundles.contains_key(bundle) {
                    return Err(PolicyError::Validation {
                        field: format!("{}.homework_mode.allowed_service_bundles", prefix),
                        reason: format!("unknown service bundle '{}'", bundle),
                    });
                }
            }

            // Validate budgeted app allowed_window values.
            for (a_idx, app) in profile.app_rules.budgeted.iter().enumerate() {
                if let Some(win) = &app.allowed_window {
                    let start = LocalTime::parse(&win.start)?;
                    let end = LocalTime::parse(&win.end)?;
                    if start == end {
                        return Err(PolicyError::Validation {
                            field: format!("{}.app_rules.budgeted[{}].allowed_window", prefix, a_idx),
                            reason: "start and end must differ".to_string(),
                        });
                    }
                }
            }

            // Validate profile install whitelist.
            validate_install_whitelist(
                &format!("{}.install_whitelist", prefix),
                &profile.install_whitelist,
            )?;

            // Validate DNS service bundle references.
            for bundle in profile.dns.enabled_services.keys() {
                if !self.service_bundles.contains_key(bundle) {
                    return Err(PolicyError::Validation {
                        field: format!("{}.dns.enabled_services", prefix),
                        reason: format!("unknown service bundle '{}'", bundle),
                    });
                }
            }

            // Validate chores.
            let mut seen_chores = HashSet::new();
            for (c_idx, chore) in profile.chores.iter().enumerate() {
                if chore.id.trim().is_empty() {
                    return Err(PolicyError::Validation {
                        field: format!("{}.chores[{}].id", prefix, c_idx),
                        reason: "must not be empty".to_string(),
                    });
                }
                if !seen_chores.insert(chore.id.clone()) {
                    return Err(PolicyError::Validation {
                        field: format!("{}.chores[{}].id", prefix, c_idx),
                        reason: format!("duplicate chore id '{}'", chore.id),
                    });
                }
                if chore.max_per_day == 0 {
                    return Err(PolicyError::Validation {
                        field: format!("{}.chores[{}].max_per_day", prefix, c_idx),
                        reason: "must be >= 1".to_string(),
                    });
                }
            }

            // Validate per-device machine overrides.
            for (machine_key, ov) in &profile.machine_overrides {
                let ov_prefix = format!("{}.machine_overrides[{}]", prefix, machine_key);
                if machine_key.trim().is_empty() {
                    return Err(PolicyError::Validation {
                        field: ov_prefix,
                        reason: "machine_id key must not be empty".to_string(),
                    });
                }
                if let Some(ref curfews) = ov.curfews {
                    validate_curfew_window(&format!("{}.curfews.weekday", ov_prefix), &curfews.weekday)?;
                    validate_curfew_window(&format!("{}.curfews.weekend", ov_prefix), &curfews.weekend)?;
                    for (r_idx, r) in curfews.recurrence_overrides.iter().enumerate() {
                        let _ = RecurrenceRule::parse(&r.rule)?;
                        let start = LocalTime::parse(&r.allow_start)?;
                        let end = LocalTime::parse(&r.allow_end)?;
                        if start == end {
                            return Err(PolicyError::Validation {
                                field: format!("{}.curfews.recurrence_overrides[{}]", ov_prefix, r_idx),
                                reason: "allow_start and allow_end must differ".to_string(),
                            });
                        }
                    }
                }
                if let Some(ref hw) = ov.homework_mode {
                    for (s_idx, sched) in hw.schedules.iter().enumerate() {
                        if sched.days.is_empty() {
                            return Err(PolicyError::Validation {
                                field: format!("{}.homework_mode.schedules[{}].days", ov_prefix, s_idx),
                                reason: "must specify at least one weekday".to_string(),
                            });
                        }
                        for d in &sched.days {
                            let _ = Weekday::parse(d)?;
                        }
                        let start = LocalTime::parse(&sched.start)?;
                        let end = LocalTime::parse(&sched.end)?;
                        if start == end {
                            return Err(PolicyError::Validation {
                                field: format!("{}.homework_mode.schedules[{}]", ov_prefix, s_idx),
                                reason: "start and end must differ".to_string(),
                            });
                        }
                    }
                    for bundle in &hw.allowed_service_bundles {
                        if !self.service_bundles.contains_key(bundle) {
                            return Err(PolicyError::Validation {
                                field: format!("{}.homework_mode.allowed_service_bundles", ov_prefix),
                                reason: format!("unknown service bundle '{}'", bundle),
                            });
                        }
                    }
                }
                if let Some(ref apps) = ov.app_rules {
                    for (a_idx, app) in apps.budgeted.iter().enumerate() {
                        if let Some(win) = &app.allowed_window {
                            let start = LocalTime::parse(&win.start)?;
                            let end = LocalTime::parse(&win.end)?;
                            if start == end {
                                return Err(PolicyError::Validation {
                                    field: format!("{}.app_rules.budgeted[{}].allowed_window", ov_prefix, a_idx),
                                    reason: "start and end must differ".to_string(),
                                });
                            }
                        }
                    }
                }
                if let Some(ref dns) = ov.dns {
                    for bundle in dns.enabled_services.keys() {
                        if !self.service_bundles.contains_key(bundle) {
                            return Err(PolicyError::Validation {
                                field: format!("{}.dns.enabled_services", ov_prefix),
                                reason: format!("unknown service bundle '{}'", bundle),
                            });
                        }
                    }
                }
                for bundle in ov.dns_service_overrides.keys() {
                    if !self.service_bundles.contains_key(bundle) {
                        return Err(PolicyError::Validation {
                            field: format!("{}.dns_service_overrides", ov_prefix),
                            reason: format!("unknown service bundle '{}'", bundle),
                        });
                    }
                }
            }
        }

        // Validate manual account overrides (non-empty SID, no duplicate (machine_id, sid), no overlap with bound_accounts).
        let mut seen_override_keys = HashSet::new();
        for (o_idx, ov) in self.account_overrides.iter().enumerate() {
            let norm = normalize_sid(&ov.sid);
            if norm.is_empty() {
                return Err(PolicyError::Validation {
                    field: format!("account_overrides[{}].sid", o_idx),
                    reason: "OS user ID must not be empty".to_string(),
                });
            }
            let dedup_machine = if norm.starts_with("S-1-") {
                String::new()
            } else {
                ov.machine_id.trim().to_ascii_lowercase()
            };
            let dedup_key = (dedup_machine, norm.clone());
            if !seen_override_keys.insert(dedup_key.clone()) {
                return Err(PolicyError::Validation {
                    field: format!("account_overrides[{}].sid", o_idx),
                    reason: format!(
                        "duplicate account override for '{}' on machine '{}'",
                        norm,
                        ov.machine_id.trim()
                    ),
                });
            }
            if seen_bound_sids.contains(&dedup_key) {
                return Err(PolicyError::Validation {
                    field: format!("account_overrides[{}].sid", o_idx),
                    reason: format!(
                        "account '{}' on machine '{}' cannot be both bound to a profile and manually overridden",
                        norm,
                        ov.machine_id.trim()
                    ),
                });
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn machine_overrides_merge_case_insensitively_and_validate() {
        let mut doc = PolicyDocument::from_json_str(include_str!(
            "../../../config/policy.example.json"
        ))
        .expect("parse example policy");

        let mut ov = MachinePolicyOverride::default();
        ov.trust_mode = Some(true);
        ov.weekday_budget_minutes = Some(30);
        ov.extra_blocked_apps.push(AppRule {
            name: "Steam".to_string(),
            path_glob: "*\\steam.exe".to_string(),
            cmdline_glob: None,
            parent_path_glob: None,
        });
        ov.extra_blocked_domains.push("reddit.com".to_string());
        ov.dns_service_overrides.insert("youtube".to_string(), false);
        ov.curfews = Some(CurfewConfig {
            weekday: CurfewWindow {
                allow_start: "08:00".to_string(),
                allow_end: "19:00".to_string(),
            },
            weekend: CurfewWindow {
                allow_start: "08:00".to_string(),
                allow_end: "20:00".to_string(),
            },
            recurrence_overrides: Vec::new(),
        });

        doc.profile_mut("kid_younger")
            .unwrap()
            .machine_overrides
            .insert("School-Laptop".to_string(), ov);
        doc.validate().expect("valid override");

        // Case-insensitive match gets override.
        let eff_laptop = doc
            .effective_profile_for_machine("kid_younger", "school-laptop")
            .unwrap();
        assert!(eff_laptop.trust_mode);
        assert_eq!(eff_laptop.budgets.weekday_minutes, 30);
        assert_eq!(eff_laptop.curfews.weekday.allow_end, "19:00");
        assert_eq!(eff_laptop.dns.enabled_services.get("youtube"), Some(&false));
        assert!(eff_laptop.dns.custom_block.iter().any(|d| d == "reddit.com"));
        assert!(eff_laptop.app_rules.blocked.iter().any(|a| a.name == "Steam"));

        // Different machine keeps base profile intact.
        let eff_desktop = doc
            .effective_profile_for_machine("kid_younger", "gaming-desktop")
            .unwrap();
        assert!(!eff_desktop.trust_mode);
        assert_eq!(eff_desktop.budgets.weekday_minutes, 60);
        assert_eq!(eff_desktop.dns.enabled_services.get("youtube"), Some(&true));
        assert!(!eff_desktop.dns.custom_block.iter().any(|d| d == "reddit.com"));

        // Invalid override curfew window rejected by validate().
        doc.profile_mut("kid_younger")
            .unwrap()
            .machine_overrides
            .get_mut("School-Laptop")
            .unwrap()
            .curfews = Some(CurfewConfig {
            weekday: CurfewWindow {
                allow_start: "08:00".to_string(),
                allow_end: "08:00".to_string(),
            },
            weekend: CurfewWindow {
                allow_start: "08:00".to_string(),
                allow_end: "20:00".to_string(),
            },
            recurrence_overrides: Vec::new(),
        });
        assert!(doc.validate().is_err());
    }
}

fn validate_curfew_window(field: &str, win: &CurfewWindow) -> Result<(), PolicyError> {
    let start = LocalTime::parse(&win.allow_start)?;
    let end = LocalTime::parse(&win.allow_end)?;
    if start == end {
        return Err(PolicyError::Validation {
            field: field.to_string(),
            reason: "allow_start and allow_end must differ".to_string(),
        });
    }
    Ok(())
}

fn validate_install_whitelist(field: &str, wl: &InstallWhitelist) -> Result<(), PolicyError> {
    for (idx, hash) in wl.sha256_hashes.iter().enumerate() {
        let trimmed = hash.trim();
        if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(PolicyError::Validation {
                field: format!("{}.sha256_hashes[{}]", field, idx),
                reason: format!(
                    "invalid SHA-256 hex digest '{}' (expected 64 hex chars)",
                    hash
                ),
            });
        }
    }
    Ok(())
}
