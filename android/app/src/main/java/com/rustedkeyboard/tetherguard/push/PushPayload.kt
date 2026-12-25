package com.rustedkeyboard.tetherguard.push

import com.rustedkeyboard.tetherguard.data.api.GuardJson
import com.rustedkeyboard.tetherguard.data.api.dto.ServerEvent
import com.rustedkeyboard.tetherguard.data.api.dto.Severity
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.longOrNull
import java.nio.charset.StandardCharsets

data class PushNotificationPayload(
    val eventId: Long,
    val alertId: String?,
    val machineId: String,
    val profileId: String?,
    val eventKind: String,
    val severity: Severity,
    val ruleId: String?,
    val summary: String,
    val createdAt: Long,
) {
    val dedupeKey: String
        get() = if (!alertId.isNullOrBlank()) {
            "$eventId:$alertId"
        } else {
            "$eventId:$eventKind:$machineId:$createdAt"
        }

    val notificationId: Int
        get() = (eventId.hashCode() * 31 + (alertId?.hashCode() ?: eventKind.hashCode())) and 0x7FFFFFFF
}

enum class ShadeQuickAction {
    APPROVE,
    DENY,
    LOCK_PC,
}

/**
 * Pure-Kotlin parser supporting:
 * 1. `guard-server` `tetherguard_push_v1` JSON delivered via UnifiedPush / `ntfy`
 * 2. `ntfy` JSON message wrapper (`{"message": "{...}"}` or plain `title`/`message`)
 * 3. Live `ServerEvent.AlertRaised` frames from the optional Persistent WebSocket Service
 */
object PushPayloadParser {
    fun parseBytes(raw: ByteArray): PushNotificationPayload? {
        if (raw.isEmpty()) return null
        return parseText(String(raw, StandardCharsets.UTF_8))
    }

    fun parseText(raw: String): PushNotificationPayload? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return null

        val element = runCatching { GuardJson.parseToJsonElement(trimmed) }.getOrNull()
        val obj = element as? JsonObject ?: return null

        // 1. Check if this is a ServerEvent.AlertRaised frame (`type == "alert_raised"`).
        val eventType = obj.stringField("type")
        if (eventType == "alert_raised") {
            return runCatching {
                fromServerEvent(GuardJson.decodeFromString<ServerEvent.AlertRaised>(trimmed))
            }.getOrNull()
        }

        // 2. Direct `tetherguard_push_v1` JSON payload.
        if (obj.stringField("schema") == "tetherguard_push_v1" || obj.containsKey("event_kind")) {
            return parseStructuredObject(obj)
        }

        // 3. `ntfy` JSON envelope wrapping either nested JSON or plain notification text.
        val innerMessage = obj.stringField("message")
        if (!innerMessage.isNullOrBlank()) {
            if (innerMessage.trimStart().startsWith("{")) {
                parseText(innerMessage)?.let { return it }
            }
            val title = obj.stringField("title") ?: "TetherGuard Alert"
            val priority = obj.longField("priority") ?: 3L
            val sev = when {
                priority >= 5L -> Severity.Critical
                priority == 4L -> Severity.High
                priority <= 2L -> Severity.Low
                else -> Severity.Medium
            }
            return PushNotificationPayload(
                eventId = obj.longField("time") ?: 0L,
                alertId = obj.stringField("id"),
                machineId = title,
                profileId = null,
                eventKind = "AlertTriggered",
                severity = sev,
                ruleId = null,
                summary = innerMessage,
                createdAt = obj.longField("time") ?: 0L,
            )
        }

        return null
    }

    fun fromServerEvent(event: ServerEvent.AlertRaised): PushNotificationPayload {
        return PushNotificationPayload(
            eventId = event.id,
            alertId = event.alertId,
            machineId = event.machineId,
            profileId = event.profileId,
            eventKind = event.eventKind,
            severity = event.severity,
            ruleId = event.ruleId,
            summary = event.summary,
            createdAt = event.createdAt,
        )
    }

    private fun parseStructuredObject(obj: JsonObject): PushNotificationPayload? {
        val eventKind = obj.stringField("event_kind") ?: return null
        val machineId = obj.stringField("machine_id") ?: "Unknown PC"
        val severity = parseSeverity(obj.stringField("severity"))
        return PushNotificationPayload(
            eventId = obj.longField("id") ?: 0L,
            alertId = obj.stringField("alert_id"),
            machineId = machineId,
            profileId = obj.stringField("profile_id"),
            eventKind = eventKind,
            severity = severity,
            ruleId = obj.stringField("rule_id"),
            summary = obj.stringField("summary") ?: eventKind,
            createdAt = obj.longField("created_at") ?: 0L,
        )
    }

    private fun parseSeverity(raw: String?): Severity = when (raw?.trim()?.lowercase()) {
        "critical" -> Severity.Critical
        "high" -> Severity.High
        "low" -> Severity.Low
        else -> Severity.Medium
    }

    private fun JsonObject.stringField(key: String): String? =
        (this[key] as? JsonPrimitive)?.contentOrNull?.trim()?.takeIf { it.isNotEmpty() }

    private fun JsonObject.longField(key: String): Long? =
        (this[key] as? JsonPrimitive)?.longOrNull
}

/**
 * Channel routing, inline shade action selection, and deep-link tab mapping.
 */
object PushChannelRouter {
    const val CHANNEL_ALERTS_CRITICAL = "alerts_critical"
    const val CHANNEL_ALERTS_STANDARD = "alerts_standard"
    const val CHANNEL_APPROVALS = "approvals"
    const val CHANNEL_WS_SERVICE = "ws_foreground_service"

    val APPROVAL_EVENT_KINDS: Set<String> = setOf(
        "BonusRequested",
        "ChoreSubmitted",
        "InstallBlocked",
        "UsbBlocked",
        "DnsBlocked",
    )

    fun routeChannel(payload: PushNotificationPayload): String {
        return when {
            payload.severity == Severity.Critical ||
                payload.eventKind.equals("KidFlagged", ignoreCase = true) -> CHANNEL_ALERTS_CRITICAL
            payload.eventKind in APPROVAL_EVENT_KINDS -> CHANNEL_APPROVALS
            else -> CHANNEL_ALERTS_STANDARD
        }
    }

    fun quickActionsFor(payload: PushNotificationPayload): List<ShadeQuickAction> {
        return when {
            payload.eventKind in APPROVAL_EVENT_KINDS && payload.eventId > 0L ->
                listOf(ShadeQuickAction.APPROVE, ShadeQuickAction.DENY)
            (payload.severity == Severity.Critical ||
                payload.eventKind.equals("KidFlagged", ignoreCase = true)) &&
                !payload.profileId.isNullOrBlank() ->
                listOf(ShadeQuickAction.LOCK_PC)
            else -> emptyList()
        }
    }

    fun deepLinkTargetTab(payload: PushNotificationPayload): String {
        return if (payload.eventKind in APPROVAL_EVENT_KINDS) "approvals" else "alerts"
    }
}
