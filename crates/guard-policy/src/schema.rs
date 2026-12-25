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
        }

        Ok(())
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
