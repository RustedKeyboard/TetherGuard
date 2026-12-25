@file:OptIn(ExperimentalSerializationApi::class)

package com.rustedkeyboard.tetherguard.data.api.dto

import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonClassDiscriminator

/**
 * Mirrors `guard_server::event_bus::ServerEvent` broadcast over `/api/v1/ws` and `/api/v1/events/stream`.
 */
@Serializable
@JsonClassDiscriminator("type")
sealed interface ServerEvent {
    @Serializable
    @SerialName("alert_raised")
    data class AlertRaised(
        val id: Long,
        @SerialName("machine_id") val machineId: String,
        @SerialName("profile_id") val profileId: String? = null,
        @SerialName("event_kind") val eventKind: String,
        val severity: Severity,
        @SerialName("rule_id") val ruleId: String? = null,
        @SerialName("alert_id") val alertId: String? = null,
        val summary: String,
        @SerialName("created_at") val createdAt: Long,
    ) : ServerEvent

    @Serializable
    @SerialName("snapshot_stored")
    data class SnapshotStored(
        @SerialName("alert_id") val alertId: String,
        @SerialName("machine_id") val machineId: String,
        @SerialName("profile_id") val profileId: String? = null,
        @SerialName("rule_id") val ruleId: String,
        val width: Int,
        val height: Int,
        @SerialName("created_at") val createdAt: Long,
    ) : ServerEvent

    @Serializable
    @SerialName("machine_status_changed")
    data class MachineStatusChanged(
        @SerialName("machine_id") val machineId: String,
        val online: Boolean,
        @SerialName("agent_version") val agentVersion: String,
        @SerialName("active_revision_id") val activeRevisionId: String? = null,
        @SerialName("last_seen_epoch") val lastSeenEpoch: Long,
    ) : ServerEvent

    @Serializable
    @SerialName("policy_updated")
    data class PolicyUpdated(
        @SerialName("revision_id") val revisionId: String,
        @SerialName("updated_by") val updatedBy: String,
    ) : ServerEvent

    @Serializable
    @SerialName("rules_updated")
    data class RulesUpdated(
        @SerialName("updated_by") val updatedBy: String,
        @SerialName("rule_count") val ruleCount: Int,
    ) : ServerEvent

    @Serializable
    @SerialName("account_discovered")
    data class AccountDiscovered(
        @SerialName("machine_id") val machineId: String,
        val sid: String,
        val username: String,
        @SerialName("profile_id") val profileId: String? = null,
    ) : ServerEvent

    @Serializable
    @SerialName("audit_entry_added")
    data class AuditEntryAdded(
        val seq: Long,
        @SerialName("actor_name") val actorName: String,
        val action: String,
        val target: String,
        @SerialName("ts_epoch") val tsEpoch: Long,
    ) : ServerEvent

    @Serializable
    @SerialName("kid_telemetry_updated")
    data class KidTelemetryUpdated(
        @SerialName("machine_id") val machineId: String,
        @SerialName("updated_at") val updatedAt: Long,
    ) : ServerEvent

    @Serializable
    @SerialName("approval_resolved")
    data class ApprovalResolved(
        val id: Long,
        val decision: String,
        @SerialName("actor_name") val actorName: String,
    ) : ServerEvent
}
