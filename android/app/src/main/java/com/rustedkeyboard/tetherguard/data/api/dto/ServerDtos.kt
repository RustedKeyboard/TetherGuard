@file:OptIn(ExperimentalSerializationApi::class)

package com.rustedkeyboard.tetherguard.data.api.dto

import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonClassDiscriminator
import kotlinx.serialization.json.JsonElement

// ---------------------------------------------------------------------------
// Health & Authentication
// ---------------------------------------------------------------------------

@Serializable
data class HealthResponse(
    val ok: Boolean,
    @SerialName("setup_required") val setupRequired: Boolean,
    val version: String,
)

@Serializable
data class OkResponse(
    val ok: Boolean,
)

/**
 * Mirrors `guard_server::error::ServerError::into_response` JSON payload.
 */
@Serializable
data class ServerErrorResponse(
    val error: String,
    val code: String? = null,
)

@Serializable
data class ParentSummary(
    val id: String,
    @SerialName("display_name") val displayName: String,
    val role: String,
)

@Serializable
data class AuthMeResponse(
    val id: String,
    @SerialName("display_name") val displayName: String,
    val role: String,
    val parents: List<ParentSummary> = emptyList(),
)

@Serializable
data class PairRedeemRequest(
    val token: String,
    @SerialName("device_label") val deviceLabel: String = "Parent Mobile App",
) {
    override fun toString(): String =
        "PairRedeemRequest(token=[REDACTED], deviceLabel=$deviceLabel)"
}

@Serializable
data class PairRedeemResponse(
    val mode: String? = null,
    val parent: ParentSummary,
    val token: String,
    @SerialName("token_sha256") val tokenSha256: String,
    @SerialName("expires_at") val expiresAt: Long,
) {
    override fun toString(): String =
        "PairRedeemResponse(mode=$mode, parent=$parent, token=[REDACTED], " +
            "tokenSha256=${tokenSha256.take(8)}..., expiresAt=$expiresAt)"
}

@Serializable
data class SessionRecordDto(
    @SerialName("token_sha256") val tokenSha256: String,
    @SerialName("parent_id") val parentId: String,
    @SerialName("device_label") val deviceLabel: String,
    @SerialName("created_at") val createdAt: Long,
    @SerialName("expires_at") val expiresAt: Long,
    val revoked: Boolean = false,
)

@Serializable
data class SessionsResponse(
    val sessions: List<SessionRecordDto> = emptyList(),
)

@Serializable
data class RevokeSessionResponse(
    val revoked: Boolean,
    @SerialName("token_sha256") val tokenSha256: String,
)

@Serializable
data class RegisterPushTokenRequest(
    val provider: String = "unifiedpush",
    val endpoint: String,
) {
    override fun toString(): String =
        "RegisterPushTokenRequest(provider=$provider, endpoint=[REDACTED])"
}

@Serializable
data class RegisterPushTokenResponse(
    val registered: Boolean,
    val provider: String,
    val endpoint: String,
) {
    override fun toString(): String =
        "RegisterPushTokenResponse(registered=$registered, provider=$provider, endpoint=[REDACTED])"
}

@Serializable
data class UnregisterPushTokenResponse(
    val unregistered: Boolean,
)

// ---------------------------------------------------------------------------
// Overview, Kids & Connected Agents
// ---------------------------------------------------------------------------

/**
 * Mirrors `guard_server::storage::MachineRecord` returned in `/api/v1/overview` and `/api/v1/machines`.
 */
@Serializable
data class AgentStatus(
    @SerialName("machine_id") val machineId: String,
    @SerialName("group_id") val groupId: String,
    @SerialName("cert_sha256") val certSha256: String,
    @SerialName("agent_version") val agentVersion: String,
    @SerialName("active_revision_id") val activeRevisionId: String? = null,
    @SerialName("last_seen_epoch") val lastSeenEpoch: Long,
    val online: Boolean,
    @SerialName("offline_alerted") val offlineAlerted: Boolean = false,
    @SerialName("os_family") val osFamily: OsFamily? = null,
    val arch: String? = null,
)

@Serializable
data class KidLiveStatusDto(
    val online: Boolean,
    @SerialName("active_pcs") val activePcs: List<String> = emptyList(),
    @SerialName("bound_pcs") val boundPcs: List<String> = emptyList(),
    @SerialName("remaining_minutes") val remainingMinutes: Int? = null,
    @SerialName("time_bank_minutes") val timeBankMinutes: Int? = null,
    @SerialName("used_minutes") val usedMinutes: Int? = null,
    @SerialName("active_app") val activeApp: String? = null,
    @SerialName("mic_active") val micActive: Boolean = false,
    @SerialName("cam_active") val camActive: Boolean = false,
    @SerialName("is_locked") val isLocked: Boolean = false,
    @SerialName("curfew_active") val curfewActive: Boolean = false,
    @SerialName("homework_mode_active") val homeworkModeActive: Boolean = false,
)

@Serializable
data class AdapterStatusDto(
    @SerialName("discord_enabled") val discordEnabled: Boolean = false,
    @SerialName("home_assistant_enabled") val homeAssistantEnabled: Boolean = false,
    @SerialName("adguard_home_enabled") val adguardHomeEnabled: Boolean = false,
    @SerialName("push_enabled") val pushEnabled: Boolean = false,
)

@Serializable
data class OverviewResponse(
    @SerialName("policy_revision_id") val policyRevisionId: String,
    @SerialName("signing_pubkey_hex") val signingPubkeyHex: String,
    val machines: List<AgentStatus> = emptyList(),
    val profiles: List<KidProfile> = emptyList(),
    @SerialName("kid_live_status") val kidLiveStatus: Map<String, KidLiveStatusDto> = emptyMap(),
    @SerialName("recent_alerts_count") val recentAlertsCount: Int = 0,
    @SerialName("unacked_alerts_count") val unackedAlertsCount: Int = 0,
    @SerialName("pending_approvals_count") val pendingApprovalsCount: Int = 0,
    @SerialName("unassigned_accounts_count") val unassignedAccountsCount: Int = 0,
    @SerialName("snapshots_count") val snapshotsCount: Int = 0,
    @SerialName("audit_chain_valid") val auditChainValid: Boolean = true,
    val adapters: AdapterStatusDto = AdapterStatusDto(),
)

@Serializable
data class KidsResponse(
    @SerialName("revision_id") val revisionId: String,
    val profiles: List<KidProfile> = emptyList(),
)

// ---------------------------------------------------------------------------
// Unified Kid Actions (`POST /api/v1/kids/{profile_id}/actions`)
// ---------------------------------------------------------------------------

/**
 * Mirrors `guard_server::actions::KidActionRequest` (`#[serde(tag = "action", rename_all = "snake_case")]`).
 */
@Serializable
@JsonClassDiscriminator("action")
sealed interface ActionRequest {
    @Serializable
    @SerialName("lock")
    data class Lock(
        @SerialName("machine_id") val machineId: String? = null,
        val reason: String? = null,
    ) : ActionRequest

    @Serializable
    @SerialName("grant_bonus")
    data class GrantBonus(
        val minutes: Int,
        @SerialName("machine_id") val machineId: String? = null,
    ) : ActionRequest

    @Serializable
    @SerialName("allow_installs")
    data class AllowInstalls(
        @SerialName("machine_id") val machineId: String,
        @SerialName("duration_minutes") val durationMinutes: Long = 30,
        val reason: String = "Parent-approved software install",
        @SerialName("allowed_sha256") val allowedSha256: String? = null,
    ) : ActionRequest

    @Serializable
    @SerialName("toggle_homework")
    data class ToggleHomework(
        val enabled: Boolean,
        @SerialName("machine_id") val machineId: String? = null,
    ) : ActionRequest

    @Serializable
    @SerialName("toggle_trust_mode")
    data class ToggleTrustMode(
        val enabled: Boolean,
        @SerialName("machine_id") val machineId: String? = null,
    ) : ActionRequest

    @Serializable
    @SerialName("toggle_holiday")
    data class ToggleHoliday(
        val enabled: Boolean,
        @SerialName("machine_id") val machineId: String? = null,
    ) : ActionRequest

    @Serializable
    @SerialName("request_snapshot")
    data class RequestSnapshot(
        @SerialName("machine_id") val machineId: String? = null,
        val reason: String? = null,
    ) : ActionRequest

    @Serializable
    @SerialName("update_hardware_controls")
    data class UpdateHardwareControls(
        val controls: HardwareControlsConfig,
        @SerialName("machine_id") val machineId: String? = null,
    ) : ActionRequest
}

@Serializable
data class ActionResponse(
    val action: String,
    @SerialName("profile_id") val profileId: String,
    @SerialName("delivered_machines") val deliveredMachines: List<String> = emptyList(),
    val minutes: Int? = null,
    val enabled: Boolean? = null,
    @SerialName("revision_id") val revisionId: String? = null,
    val token: SignedAllowInstallsToken? = null,
    val delivered: Boolean? = null,
)

// ---------------------------------------------------------------------------
// Approval Queue (`GET /api/v1/approvals` & `POST /api/v1/approvals/{id}/resolve`)
// ---------------------------------------------------------------------------

@Serializable
data class ApprovalItem(
    val id: Long,
    @SerialName("event_kind") val eventKind: String,
    @SerialName("machine_id") val machineId: String,
    @SerialName("profile_id") val profileId: String? = null,
    val severity: Severity,
    @SerialName("created_at") val createdAt: Long,
    @SerialName("payload_json") val payloadJson: JsonElement,
    @SerialName("requested_minutes") val requestedMinutes: Long? = null,
    @SerialName("chore_id") val choreId: String? = null,
    @SerialName("chore_label") val choreLabel: String? = null,
    @SerialName("reward_minutes") val rewardMinutes: Long? = null,
    @SerialName("exe_path") val exePath: String? = null,
    val sha256: String? = null,
    @SerialName("usb_serial") val usbSerial: String? = null,
    @SerialName("usb_hardware_id") val usbHardwareId: String? = null,
    @SerialName("usb_label") val usbLabel: String? = null,
    val domain: String? = null,
    val reason: String? = null,
)

@Serializable
data class ApprovalsResponse(
    val approvals: List<ApprovalItem> = emptyList(),
)

@Serializable
data class ResolveApprovalRequest(
    val decision: String,
    val minutes: Int? = null,
    @SerialName("duration_minutes") val durationMinutes: Long? = null,
    @SerialName("permanent_whitelist") val permanentWhitelist: Boolean = false,
)

@Serializable
data class ResolveApprovalResponse(
    val resolved: Boolean,
    val id: Long,
    val decision: String,
    @SerialName("event_kind") val eventKind: String,
    val detail: JsonElement? = null,
)

// ---------------------------------------------------------------------------
// Alerts & Snapshots
// ---------------------------------------------------------------------------

/**
 * Mirrors `guard_server::storage::AlertEventRecord`.
 */
@Serializable
data class AlertEvent(
    val id: Long,
    @SerialName("machine_id") val machineId: String,
    @SerialName("profile_id") val profileId: String? = null,
    @SerialName("event_kind") val eventKind: String,
    val severity: Severity,
    @SerialName("rule_id") val ruleId: String? = null,
    @SerialName("alert_id") val alertId: String? = null,
    @SerialName("created_at") val createdAt: Long,
    val acknowledged: Boolean = false,
    @SerialName("acked_by") val ackedBy: String? = null,
    @SerialName("payload_json") val payloadJson: JsonElement,
)

@Serializable
data class AlertsResponse(
    val alerts: List<AlertEvent> = emptyList(),
)

@Serializable
data class AckAlertResponse(
    val ok: Boolean,
    val id: Long,
)

@Serializable
data class SnapshotRecordDto(
    @SerialName("alert_id") val alertId: String,
    @SerialName("machine_id") val machineId: String,
    @SerialName("profile_id") val profileId: String? = null,
    @SerialName("rule_id") val ruleId: String,
    val width: Int,
    val height: Int,
    @SerialName("created_at") val createdAt: Long,
    val pinned: Boolean = false,
    @SerialName("file_name") val fileName: String,
)

@Serializable
data class SnapshotsResponse(
    val snapshots: List<SnapshotRecordDto> = emptyList(),
)

@Serializable
data class PinSnapshotRequest(
    val pinned: Boolean,
)

@Serializable
data class PinSnapshotResponse(
    @SerialName("alert_id") val alertId: String,
    val pinned: Boolean,
)

@Serializable
data class DeleteSnapshotResponse(
    val deleted: Boolean,
    @SerialName("alert_id") val alertId: String,
)

// ---------------------------------------------------------------------------
// Discovered & Unassigned OS Accounts (`GET /api/v1/accounts`)
// ---------------------------------------------------------------------------

/**
 * Mirrors each account entry returned by `GET /api/v1/accounts` (supports `unassigned=true` filter).
 */
@Serializable
data class UnassignedAccount(
    @SerialName("machine_id") val machineId: String,
    @SerialName("os_user_id") val osUserId: String,
    @SerialName("os_family") val osFamily: OsFamily? = null,
    val arch: String? = null,
    val username: String,
    @SerialName("display_name") val displayName: String = "",
    @SerialName("is_admin") val isAdmin: Boolean = false,
    @SerialName("group_sids") val groupSids: List<String> = emptyList(),
    @SerialName("bound_profile_id") val boundProfileId: String? = null,
    val status: String = "unassigned",
    @SerialName("last_seen_epoch") val lastSeenEpoch: Long,
)

@Serializable
data class AccountsResponse(
    val accounts: List<UnassignedAccount> = emptyList(),
)

@Serializable
data class BindAccountRequest(
    @SerialName("machine_id") val machineId: String,
    @SerialName("os_user_id") val osUserId: String,
    @SerialName("profile_id") val profileId: String,
    val username: String? = null,
)

@Serializable
data class BindAccountResponse(
    val bound: Boolean,
    @SerialName("machine_id") val machineId: String,
    @SerialName("os_user_id") val osUserId: String,
    @SerialName("profile_id") val profileId: String,
    @SerialName("revision_id") val revisionId: String,
    @SerialName("pushed_machines") val pushedMachines: List<String> = emptyList(),
)

@Serializable
data class UnbindAccountRequest(
    @SerialName("machine_id") val machineId: String,
    @SerialName("os_user_id") val osUserId: String,
)

@Serializable
data class UnbindAccountResponse(
    val unbound: Boolean,
    @SerialName("machine_id") val machineId: String,
    @SerialName("os_user_id") val osUserId: String,
    @SerialName("previous_profile_id") val previousProfileId: String? = null,
    @SerialName("revision_id") val revisionId: String,
    @SerialName("pushed_machines") val pushedMachines: List<String> = emptyList(),
)

// ---------------------------------------------------------------------------
// Audit Log, Policy, Machines/PKI, Signed Agent Updates & Offline TOTP
// ---------------------------------------------------------------------------

/**
 * Mirrors `guard_server::storage::AuditEntry`.
 */
@Serializable
data class AuditLogEntry(
    val seq: Long,
    @SerialName("ts_epoch") val tsEpoch: Long,
    @SerialName("actor_parent_id") val actorParentId: String,
    @SerialName("actor_name") val actorName: String,
    val action: String,
    val target: String,
    @SerialName("detail_json") val detailJson: JsonElement,
    @SerialName("prev_hash") val prevHash: String,
    @SerialName("entry_hash") val entryHash: String,
)

@Serializable
data class AuditResponse(
    val entries: List<AuditLogEntry> = emptyList(),
    @SerialName("chain_valid") val chainValid: Boolean = true,
)

@Serializable
data class PolicyResponse(
    @SerialName("revision_id") val revisionId: String,
    val policy: PolicyDocument,
    @SerialName("dns_config") val dnsConfig: DnsProxyConfig,
)

@Serializable
data class PutPolicyRequest(
    val policy: PolicyDocument,
    @SerialName("dns_config") val dnsConfig: DnsProxyConfig? = null,
)

@Serializable
data class PutPolicyResponse(
    @SerialName("revision_id") val revisionId: String,
    @SerialName("pushed_machines") val pushedMachines: List<String> = emptyList(),
)

/**
 * Mirrors `tether_core::pki::ClientKeyRecord`.
 */
@Serializable
data class ClientKeyRecordDto(
    val id: String,
    @SerialName("group_id") val groupId: String,
    @SerialName("device_name") val deviceName: String,
    val label: String,
    @SerialName("desktop_codec") val desktopCodec: DesktopCodec = DesktopCodec.Auto,
    @SerialName("auto_persist") val autoPersist: Boolean = false,
    @SerialName("is_enrollment_key") val isEnrollmentKey: Boolean = false,
    @SerialName("enrollment_expires_at") val enrollmentExpiresAt: Long? = null,
    @SerialName("max_enrollments") val maxEnrollments: Int? = null,
    @SerialName("enrolled_count") val enrolledCount: Int = 0,
    @SerialName("enrolled_via_key_id") val enrolledViaKeyId: String? = null,
    @SerialName("machine_id") val machineId: String? = null,
    @SerialName("cert_sha256") val certSha256: String,
    @SerialName("pending_cert_sha256") val pendingCertSha256: String? = null,
    @SerialName("server_addr") val serverAddr: String,
    @SerialName("fallback_server_addr") val fallbackServerAddr: String? = null,
    @SerialName("created_at") val createdAt: Long,
    @SerialName("last_seen_epoch") val lastSeenEpoch: Long? = null,
    @SerialName("last_hostname") val lastHostname: String? = null,
    @SerialName("last_os") val lastOs: String? = null,
    @SerialName("last_peer_addr") val lastPeerAddr: String? = null,
    val revoked: Boolean = false,
)

/**
 * Mirrors `tether_core::pki::KeyGroupPublic`.
 */
@Serializable
data class KeyGroupPublicDto(
    val id: String,
    val name: String,
    val description: String,
    val permissions: List<String> = emptyList(),
    @SerialName("created_at") val createdAt: Long,
    @SerialName("ca_fingerprint_sha256") val caFingerprintSha256: String,
    @SerialName("server_sni") val serverSni: String,
    @SerialName("client_key_count") val clientKeyCount: Int,
    @SerialName("active_key_count") val activeKeyCount: Int,
    @SerialName("online_count") val onlineCount: Int,
)

@Serializable
data class GuardClientTargetInfoDto(
    val id: String,
    val label: String,
    val os: String,
    val arch: String,
    @SerialName("filename_ext") val filenameExt: String,
    val available: Boolean,
    @SerialName("embedded_compressed_bytes") val embeddedCompressedBytes: Int,
)

@Serializable
data class MachinesResponse(
    val machines: List<AgentStatus> = emptyList(),
    @SerialName("online_machine_ids") val onlineMachineIds: List<String> = emptyList(),
    val keys: List<ClientKeyRecordDto> = emptyList(),
    val groups: List<KeyGroupPublicDto> = emptyList(),
    @SerialName("signing_pubkey_hex") val signingPubkeyHex: String,
    @SerialName("available_targets") val availableTargets: List<GuardClientTargetInfoDto> = emptyList(),
)

@Serializable
data class SignedAgentUpdateDto(
    @SerialName("manifest_json") val manifestJson: String,
    @SerialName("signature_hex") val signatureHex: String,
)

@Serializable
data class StoredAgentUpdateDto(
    val version: String,
    val target: String,
    @SerialName("os_family") val osFamily: OsFamily = OsFamily.Windows,
    val arch: String = "",
    @SerialName("sha256_hex") val sha256Hex: String,
    @SerialName("size_bytes") val sizeBytes: Long,
    @SerialName("release_notes") val releaseNotes: String = "",
    @SerialName("released_at_epoch") val releasedAtEpoch: Long,
    val signed: SignedAgentUpdateDto,
    @SerialName("file_name") val fileName: String,
)

@Serializable
data class UpdatesResponse(
    @SerialName("signing_pubkey_hex") val signingPubkeyHex: String,
    val updates: List<StoredAgentUpdateDto> = emptyList(),
)

@Serializable
data class PushUpdateRequest(
    @SerialName("machine_id") val machineId: String? = null,
    val target: String? = null,
    @SerialName("inline_payload") val inlinePayload: Boolean = false,
)

@Serializable
data class PushUpdateResponse(
    val version: String,
    val target: String,
    @SerialName("os_family") val osFamily: OsFamily,
    val arch: String,
    val signed: SignedAgentUpdateDto,
    @SerialName("delivered_machines") val deliveredMachines: List<String> = emptyList(),
)

@Serializable
data class OfflineTotpResponse(
    @SerialName("secret_base32") val secretBase32: String,
    @SerialName("otpauth_uri") val otpauthUri: String,
    @SerialName("qr_svg") val qrSvg: String,
    val digits: Int,
    @SerialName("step_secs") val stepSecs: Long,
) {
    override fun toString(): String =
        "OfflineTotpResponse(secretBase32=[REDACTED], otpauthUri=[REDACTED], " +
            "qrSvg=[REDACTED], digits=$digits, stepSecs=$stepSecs)"
}
