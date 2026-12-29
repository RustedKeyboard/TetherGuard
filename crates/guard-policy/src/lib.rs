pub mod error;
pub mod ipc;
pub mod presets;
pub mod rules;
pub mod schedule;
pub mod schema;
pub mod sid_binding;
pub mod totp;
pub mod tunnel_proto;
pub mod whitelist;

pub use error::PolicyError;
pub use ipc::{
    AgentToHelper, HelperToAgent, DEFAULT_HELPER_PIPE_NAME, MAX_IPC_LINE_BYTES,
    MAX_SNAPSHOT_BASE64_BYTES,
};
pub use presets::{
    apply_preset_to_profile, build_profile_from_preset, list_age_presets, AgePresetSummary,
};
pub use tunnel_proto::{
    parse_update_target, AgentUpdateManifest, DnsProxyConfig, DnsSinkholeMode, GuardAgentEvent,
    GuardServerCommand, KidLiveStatus, LockdownAction, LockdownStatusReport, OsFamily, OutboxEvent,
    ReportedAccount, SignedAgentUpdate, UpstreamDnsProtocol,
};
pub use rules::{
    normalize_variants, AlertEscalationEngine, AlertRule, EscalationConfig, EvaluatedAlert,
    GlobalAllowlist, NormalizationConfig, NormalizedViews, RuleMatch, RuleScanner, RuleSource,
    RulesDocument, Severity, SeverityScores, RULES_SCHEMA_VERSION,
};
pub use schedule::{
    apply_chore_reward, compute_end_of_day_rollover, evaluate_budget, evaluate_curfew,
    is_holiday, is_homework_mode_active, is_weekend_or_holiday, BudgetEvaluation, BudgetState,
    CurfewEvaluation, CurfewSource, HardwareCurfewActions, LocalDate, LocalDateTime, LocalTime,
    RecurrenceOrdinal, RecurrenceRule, Weekday,
};
pub use schema::{
    AccountOverride, AccountOverrideMode, AppRule, AppRulesConfig, BindingSource, BoundAccount,
    BudgetConfig, BudgetedAppRule, ChoreDefinition, CurfewConfig, CurfewWindow,
    HardwareControlsConfig, HolidayDateRange, HomeworkModeConfig, HomeworkSchedule,
    InstallBlockerConfig, InstallWhitelist, KidProfile, MachinePolicyOverride, PolicyDefaults,
    PolicyDocument, ProfileDnsConfig, RecurrenceOverride, SoftLandingConfig, TamperDetectionConfig,
    TimeBankConfig, TimeRange, UiaProbeConfig, UnassignedAccountMode, UsbWhitelistEntry,
    POLICY_SCHEMA_VERSION,
};
pub use sid_binding::{
    account_override_matches, bind_discovered_account, bound_account_matches,
    find_account_override, is_builtin_admin_or_system_sid, is_default_windows_account_sid_or_name,
    is_default_windows_system_or_builtin_account, is_exempt_admin_or_system, normalize_sid,
    normalize_windows_username, resolve_account, AccountResolution, BindOutcome, DiscoveredAccount,
    ADMIN_GROUP_SID, LOCAL_SERVICE_SID, LOCAL_SYSTEM_SID, NETWORK_SERVICE_SID,
};
pub use totp::{OfflineTotpConfig, OfflineTotpVerifier};
pub use whitelist::{
    app_rule_matches, domain_matches, evaluate_app_launch, evaluate_dns_query, evaluate_install,
    evaluate_usb_device, extract_basename, is_builtin_os_essential_process, path_glob_matches,
    safesearch_cname_target, text_glob_matches, AllowInstallsClaims, AppLaunchContext,
    DnsDecision, InstallCheckContext, PolicyAction, PolicyDecision, SelfProtectionScope,
    SignedAllowInstallsToken, UsbDecision,
};
