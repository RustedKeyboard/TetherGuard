@file:OptIn(ExperimentalSerializationApi::class)

package com.rustedkeyboard.tetherguard.data.api.dto

import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonNames

/**
 * Mirrors `guard_policy::PolicyDocument` returned by `/api/v1/policy` and embedded in `/api/v1/overview`.
 */
@Serializable
data class PolicyDocument(
    @SerialName("schema_version") val schemaVersion: Int,
    @SerialName("policy_id") val policyId: String,
    @SerialName("updated_at") val updatedAt: String,
    @SerialName("updated_by") val updatedBy: String,
    val defaults: PolicyDefaults,
    @SerialName("service_bundles") val serviceBundles: Map<String, List<String>> = emptyMap(),
    val profiles: List<KidProfile> = emptyList(),
)

@Serializable
data class PolicyDefaults(
    @SerialName("exempt_admin_accounts") val exemptAdminAccounts: Boolean,
    @SerialName("unassigned_standard_account_mode")
    val unassignedStandardAccountMode: UnassignedAccountMode = UnassignedAccountMode.NotifyOnly,
    @SerialName("idle_threshold_secs") val idleThresholdSecs: Long,
    @SerialName("count_audio_playback_as_active") val countAudioPlaybackAsActive: Boolean,
    @SerialName("warning_thresholds_mins") val warningThresholdsMins: List<Int> = emptyList(),
    @SerialName("first_login_transparency_banner") val firstLoginTransparencyBanner: Boolean = true,
    @SerialName("dead_mans_switch_ack_secs") val deadMansSwitchAckSecs: Long,
    @SerialName("uia_probe") val uiaProbe: UiaProbeConfig,
    @SerialName("unapproved_browsers_blocked") val unapprovedBrowsersBlocked: List<String> = emptyList(),
    @SerialName("install_blocker") val installBlocker: InstallBlockerConfig,
)

@Serializable
data class UiaProbeConfig(
    val enabled: Boolean,
    @SerialName("timeout_ms") val timeoutMs: Long,
    @SerialName("poll_interval_secs") val pollIntervalSecs: Long,
    @SerialName("skip_password_fields") val skipPasswordFields: Boolean = true,
    @SerialName("allowlisted_processes") val allowlistedProcesses: List<String> = emptyList(),
)

@Serializable
data class InstallBlockerConfig(
    val enabled: Boolean,
    @SerialName("deny_path_globs") val denyPathGlobs: List<String> = emptyList(),
    @SerialName("deny_removable_drive_execution") val denyRemovableDriveExecution: Boolean = true,
    @SerialName("global_whitelist") val globalWhitelist: InstallWhitelist = InstallWhitelist(),
)

@Serializable
data class InstallWhitelist(
    @SerialName("path_globs") val pathGlobs: List<String> = emptyList(),
    @SerialName("sha256_hashes") val sha256Hashes: List<String> = emptyList(),
    @SerialName("authenticode_publishers") val authenticodePublishers: List<String> = emptyList(),
)

/**
 * Mirrors `guard_policy::KidProfile` verbatim.
 */
@Serializable
data class KidProfile(
    @SerialName("profile_id") val profileId: String,
    @SerialName("display_name") val displayName: String,
    @SerialName("auto_match_usernames") val autoMatchUsernames: List<String> = emptyList(),
    @SerialName("bound_accounts") val boundAccounts: List<BoundAccount> = emptyList(),
    @SerialName("trust_mode") val trustMode: Boolean = false,
    @SerialName("holiday_override_active") val holidayOverrideActive: Boolean = false,
    @SerialName("holiday_date_ranges") val holidayDateRanges: List<HolidayDateRange> = emptyList(),
    val budgets: BudgetConfig,
    val curfews: CurfewConfig,
    @SerialName("homework_mode") val homeworkMode: HomeworkModeConfig,
    @SerialName("app_rules") val appRules: AppRulesConfig,
    @SerialName("install_whitelist") val installWhitelist: InstallWhitelist = InstallWhitelist(),
    @SerialName("usb_whitelist") val usbWhitelist: List<UsbWhitelistEntry> = emptyList(),
    val dns: ProfileDnsConfig,
    @SerialName("hardware_controls") val hardwareControls: HardwareControlsConfig,
    val chores: List<ChoreDefinition> = emptyList(),
)

@Serializable
data class BoundAccount(
    @JsonNames("os_user_id") val sid: String,
    val username: String,
    @SerialName("machine_id") val machineId: String = "",
    @SerialName("bound_at") val boundAt: String = "",
    val source: BindingSource = BindingSource.Manual,
)

@Serializable
data class HolidayDateRange(
    val label: String,
    @SerialName("start_date") val startDate: String,
    @SerialName("end_date") val endDate: String,
)

@Serializable
data class BudgetConfig(
    @SerialName("weekday_minutes") val weekdayMinutes: Int,
    @SerialName("weekend_minutes") val weekendMinutes: Int,
    @SerialName("time_bank") val timeBank: TimeBankConfig,
)

@Serializable
data class TimeBankConfig(
    val enabled: Boolean,
    @SerialName("rollover_percent") val rolloverPercent: Int,
    @SerialName("max_bank_minutes") val maxBankMinutes: Int,
)

@Serializable
data class CurfewConfig(
    val weekday: CurfewWindow,
    val weekend: CurfewWindow,
    @SerialName("recurrence_overrides") val recurrenceOverrides: List<RecurrenceOverride> = emptyList(),
)

@Serializable
data class CurfewWindow(
    @SerialName("allow_start") val allowStart: String,
    @SerialName("allow_end") val allowEnd: String,
)

@Serializable
data class RecurrenceOverride(
    val label: String,
    val rule: String,
    @SerialName("allow_start") val allowStart: String,
    @SerialName("allow_end") val allowEnd: String,
    @SerialName("bonus_minutes") val bonusMinutes: Int = 0,
)

@Serializable
data class HomeworkModeConfig(
    @SerialName("enabled_manual") val enabledManual: Boolean = false,
    val schedules: List<HomeworkSchedule> = emptyList(),
    @SerialName("allowed_apps") val allowedApps: List<String> = emptyList(),
    @SerialName("allowed_service_bundles") val allowedServiceBundles: List<String> = emptyList(),
    @SerialName("allowed_domains") val allowedDomains: List<String> = emptyList(),
)

@Serializable
data class HomeworkSchedule(
    val days: List<String>,
    val start: String,
    val end: String,
)

@Serializable
data class AppRulesConfig(
    @SerialName("always_allowed") val alwaysAllowed: List<AppRule> = emptyList(),
    val budgeted: List<BudgetedAppRule> = emptyList(),
    val blocked: List<AppRule> = emptyList(),
)

@Serializable
data class AppRule(
    val name: String,
    @SerialName("path_glob") val pathGlob: String,
)

@Serializable
data class BudgetedAppRule(
    val name: String,
    @SerialName("path_glob") val pathGlob: String,
    @SerialName("count_in_background") val countInBackground: Boolean = false,
    @SerialName("daily_cap_minutes") val dailyCapMinutes: Int? = null,
    @SerialName("allowed_window") val allowedWindow: TimeRange? = null,
)

@Serializable
data class TimeRange(
    val start: String,
    val end: String,
)

@Serializable
data class UsbWhitelistEntry(
    val label: String,
    @SerialName("hardware_id") val hardwareId: String,
    @SerialName("serial_number") val serialNumber: String? = null,
)

@Serializable
data class ProfileDnsConfig(
    @SerialName("safe_search_enforced") val safeSearchEnforced: Boolean = true,
    @SerialName("enabled_services") val enabledServices: Map<String, Boolean> = emptyMap(),
    @SerialName("custom_allow") val customAllow: List<String> = emptyList(),
    @SerialName("custom_block") val customBlock: List<String> = emptyList(),
)

@Serializable
data class HardwareControlsConfig(
    @SerialName("mic_curfew_disable") val micCurfewDisable: Boolean = false,
    @SerialName("webcam_curfew_disable") val webcamCurfewDisable: Boolean = false,
    @SerialName("mic_alert_after_curfew") val micAlertAfterCurfew: Boolean = false,
    @SerialName("night_audio_mute") val nightAudioMute: Boolean = false,
)

@Serializable
data class ChoreDefinition(
    val id: String,
    val label: String,
    @SerialName("reward_minutes") val rewardMinutes: Int,
    @SerialName("max_per_day") val maxPerDay: Int,
)

@Serializable
data class DnsProxyConfig(
    val enabled: Boolean = true,
    @SerialName("listen_addr") val listenAddr: String = "127.0.0.1:53",
    @SerialName("upstream_protocol") val upstreamProtocol: UpstreamDnsProtocol = UpstreamDnsProtocol.Doh,
    @SerialName("upstream_url") val upstreamUrl: String = "https://family.adguard-dns.com/dns-query",
    @SerialName("upstream_bootstrap_ips") val upstreamBootstrapIps: List<String> = emptyList(),
    @SerialName("failsafe_fallback_dns") val failsafeFallbackDns: List<String> = emptyList(),
    @SerialName("always_exempt_domains") val alwaysExemptDomains: List<String> = emptyList(),
    @SerialName("sinkhole_mode") val sinkholeMode: DnsSinkholeMode = DnsSinkholeMode.ZeroIp,
    @SerialName("configure_host_adapters") val configureHostAdapters: Boolean = false,
)

@Serializable
data class AllowInstallsClaims(
    @SerialName("token_id") val tokenId: String,
    @SerialName("profile_id") val profileId: String,
    @SerialName("machine_id") val machineId: String,
    @SerialName("issued_by") val issuedBy: String,
    @SerialName("issued_at_epoch") val issuedAtEpoch: Long,
    @SerialName("expires_at_epoch") val expiresAtEpoch: Long,
    val reason: String,
    @SerialName("allowed_sha256") val allowedSha256: String? = null,
)

@Serializable
data class SignedAllowInstallsToken(
    @SerialName("claims_json") val claimsJson: String,
    @SerialName("signature_hex") val signatureHex: String,
)
