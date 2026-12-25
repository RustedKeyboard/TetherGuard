package com.rustedkeyboard.tetherguard.push

import com.rustedkeyboard.tetherguard.data.api.dto.ServerEvent
import com.rustedkeyboard.tetherguard.data.api.dto.Severity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PushPayloadAndRoutingTest {

    @Test
    fun parsesStructuredPayloadNtfyWrapperAndServerEvent() {
        // 1. Direct tetherguard_push_v1 JSON
        val direct = PushPayloadParser.parseText(
            """
            {
              "schema": "tetherguard_push_v1",
              "id": 42,
              "alert_id": "al-42",
              "machine_id": "pc-win",
              "profile_id": "leo",
              "event_kind": "KidFlagged",
              "severity": "Critical",
              "rule_id": "flag",
              "summary": "Flagged suspicious chat",
              "created_at": 1760000000
            }
            """.trimIndent()
        )
        assertNotNull(direct)
        assertEquals(42L, direct!!.eventId)
        assertEquals("al-42", direct.alertId)
        assertEquals("leo", direct.profileId)
        assertEquals(Severity.Critical, direct.severity)
        assertEquals("KidFlagged", direct.eventKind)

        // 2. ntfy envelope wrapping nested tetherguard_push_v1 JSON
        val ntfyWrapped = PushPayloadParser.parseText(
            """
            {
              "id": "ntfy-1",
              "time": 1760000010,
              "message": "{\"schema\":\"tetherguard_push_v1\",\"id\":17,\"machine_id\":\"pc-linux\",\"profile_id\":\"maya\",\"event_kind\":\"BonusRequested\",\"severity\":\"Low\",\"summary\":\"+30m please\",\"created_at\":1760000010}"
            }
            """.trimIndent()
        )
        assertNotNull(ntfyWrapped)
        assertEquals(17L, ntfyWrapped!!.eventId)
        assertEquals("BonusRequested", ntfyWrapped.eventKind)
        assertEquals("pc-linux", ntfyWrapped.machineId)

        // 3. Plain ntfy fallback message
        val ntfyPlain = PushPayloadParser.parseText(
            """{"id":"ntfy-2","time":1760000020,"title":"TetherGuard Critical","priority":5,"message":"Urgent alert"}"""
        )
        assertNotNull(ntfyPlain)
        assertEquals(Severity.Critical, ntfyPlain!!.severity)
        assertEquals("Urgent alert", ntfyPlain.summary)

        // 4. ServerEvent.AlertRaised
        val fromEvent = PushPayloadParser.fromServerEvent(
            ServerEvent.AlertRaised(
                id = 88L,
                machineId = "pc-mac",
                profileId = "sam",
                eventKind = "TamperDetected",
                severity = Severity.High,
                ruleId = "clock",
                alertId = "al-88",
                summary = "Clock rollback detected",
                createdAt = 1760000030L,
            )
        )
        assertEquals(88L, fromEvent.eventId)
        assertEquals("TamperDetected", fromEvent.eventKind)
        assertEquals(Severity.High, fromEvent.severity)

        assertNull(PushPayloadParser.parseText("not-json"))
    }

    @Test
    fun routesChannelsQuickActionsAndDeepLinksBySeverityAndKind() {
        fun make(kind: String, severity: Severity, id: Long = 10L, profileId: String? = "leo") =
            PushNotificationPayload(
                eventId = id,
                alertId = "al-$id",
                machineId = "pc-win",
                profileId = profileId,
                eventKind = kind,
                severity = severity,
                ruleId = null,
                summary = "Test",
                createdAt = 1L,
            )

        // Critical & KidFlagged -> alerts_critical + Lock PC + alerts deep link
        val critical = make("AlertTriggered", Severity.Critical)
        assertEquals(PushChannelRouter.CHANNEL_ALERTS_CRITICAL, PushChannelRouter.routeChannel(critical))
        assertEquals(listOf(ShadeQuickAction.LOCK_PC), PushChannelRouter.quickActionsFor(critical))
        assertEquals("alerts", PushChannelRouter.deepLinkTargetTab(critical))

        val flagged = make("KidFlagged", Severity.High)
        assertEquals(PushChannelRouter.CHANNEL_ALERTS_CRITICAL, PushChannelRouter.routeChannel(flagged))
        assertEquals(listOf(ShadeQuickAction.LOCK_PC), PushChannelRouter.quickActionsFor(flagged))

        // Standard High/Medium/TamperDetected/ClientOffline -> alerts_standard
        val tamper = make("TamperDetected", Severity.High)
        assertEquals(PushChannelRouter.CHANNEL_ALERTS_STANDARD, PushChannelRouter.routeChannel(tamper))
        assertTrue(PushChannelRouter.quickActionsFor(tamper).isEmpty())

        val offline = make("ClientOffline", Severity.High)
        assertEquals(PushChannelRouter.CHANNEL_ALERTS_STANDARD, PushChannelRouter.routeChannel(offline))

        val medium = make("AlertTriggered", Severity.Medium)
        assertEquals(PushChannelRouter.CHANNEL_ALERTS_STANDARD, PushChannelRouter.routeChannel(medium))

        // All 5 approval kinds -> approvals + Approve/Deny + approvals deep link
        for (kind in listOf("BonusRequested", "ChoreSubmitted", "InstallBlocked", "UsbBlocked", "DnsBlocked")) {
            val payload = make(kind, Severity.Low)
            assertEquals(PushChannelRouter.CHANNEL_APPROVALS, PushChannelRouter.routeChannel(payload))
            assertEquals(
                listOf(ShadeQuickAction.APPROVE, ShadeQuickAction.DENY),
                PushChannelRouter.quickActionsFor(payload),
            )
            assertEquals("approvals", PushChannelRouter.deepLinkTargetTab(payload))
        }
    }
}
