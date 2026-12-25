package com.rustedkeyboard.tetherguard.data.api

import com.rustedkeyboard.tetherguard.data.api.dto.AccountsResponse
import com.rustedkeyboard.tetherguard.data.api.dto.ActionRequest
import com.rustedkeyboard.tetherguard.data.api.dto.AlertsResponse
import com.rustedkeyboard.tetherguard.data.api.dto.ApprovalsResponse
import com.rustedkeyboard.tetherguard.data.api.dto.AuditResponse
import com.rustedkeyboard.tetherguard.data.api.dto.HardwareControlsConfig
import com.rustedkeyboard.tetherguard.data.api.dto.MachinesResponse
import com.rustedkeyboard.tetherguard.data.api.dto.OsFamily
import com.rustedkeyboard.tetherguard.data.api.dto.OverviewResponse
import com.rustedkeyboard.tetherguard.data.api.dto.PolicyDocument
import com.rustedkeyboard.tetherguard.data.api.dto.ServerEvent
import com.rustedkeyboard.tetherguard.data.api.dto.Severity
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class GuardDtoSerializationTest {

    @Test
    fun parsesLiveExamplePolicyJsonRoundTrip() {
        val policyFile = locatePolicyExampleFile()
        val rawJson = policyFile.readText(Charsets.UTF_8)

        val parsed = GuardJson.decodeFromString<PolicyDocument>(rawJson)
        assertEquals(1, parsed.schemaVersion)
        assertEquals("home-default-v1", parsed.policyId)
        assertTrue(parsed.defaults.exemptAdminAccounts)
        assertEquals(2, parsed.profiles.size)
        assertEquals("kid_younger", parsed.profiles[0].profileId)
        assertEquals("1000", parsed.profiles[0].boundAccounts.first().sid)
        assertEquals("kid_older", parsed.profiles[1].profileId)
        assertTrue(parsed.profiles[1].trustMode)

        val reEncoded = GuardJson.encodeToString(parsed)
        val reparsed = GuardJson.decodeFromString<PolicyDocument>(reEncoded)
        assertEquals(parsed, reparsed)
    }

    @Test
    fun parsesOverviewWithMultiOsAgentsAndLiveKidStatus() {
        val sampleOverview = """
            {
              "policy_revision_id": "rev-abc123",
              "signing_pubkey_hex": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
              "machines": [
                {
                  "machine_id": "kids-win-pc",
                  "group_id": "grp-1",
                  "cert_sha256": "aaaa",
                  "agent_version": "0.1.0",
                  "active_revision_id": "rev-abc123",
                  "last_seen_epoch": 1770000100,
                  "online": true,
                  "offline_alerted": false,
                  "os_family": "windows",
                  "arch": "x86_64"
                },
                {
                  "machine_id": "kids-linux-pc",
                  "group_id": "grp-1",
                  "cert_sha256": "bbbb",
                  "agent_version": "0.1.0",
                  "active_revision_id": "rev-abc123",
                  "last_seen_epoch": 1770000101,
                  "online": true,
                  "offline_alerted": false,
                  "os_family": "linux",
                  "arch": "x86_64"
                },
                {
                  "machine_id": "kids-macbook",
                  "group_id": "grp-1",
                  "cert_sha256": "cccc",
                  "agent_version": "0.1.0",
                  "active_revision_id": "rev-abc123",
                  "last_seen_epoch": 1770000102,
                  "online": false,
                  "offline_alerted": true,
                  "os_family": "mac_os",
                  "arch": "aarch64"
                },
                {
                  "machine_id": "kids-mac-alias",
                  "group_id": "grp-1",
                  "cert_sha256": "dddd",
                  "agent_version": "0.1.0",
                  "last_seen_epoch": 1770000103,
                  "online": true,
                  "os_family": "macos",
                  "arch": "aarch64"
                }
              ],
              "profiles": [],
              "kid_live_status": {
                "kid_younger": {
                  "online": true,
                  "active_pcs": ["kids-win-pc"],
                  "bound_pcs": ["kids-win-pc", "kids-linux-pc"],
                  "remaining_minutes": 42,
                  "time_bank_minutes": 15,
                  "used_minutes": 18,
                  "active_app": "Minecraft.exe",
                  "mic_active": true,
                  "cam_active": false,
                  "is_locked": false,
                  "curfew_active": false,
                  "homework_mode_active": false
                }
              },
              "recent_alerts_count": 5,
              "unacked_alerts_count": 2,
              "pending_approvals_count": 3,
              "unassigned_accounts_count": 1,
              "snapshots_count": 1,
              "audit_chain_valid": true,
              "adapters": {
                "discord_enabled": false,
                "home_assistant_enabled": true,
                "adguard_home_enabled": false,
                "push_enabled": true
              }
            }
        """.trimIndent()

        val overview = GuardJson.decodeFromString<OverviewResponse>(sampleOverview)
        assertEquals("rev-abc123", overview.policyRevisionId)
        assertEquals(4, overview.machines.size)
        assertEquals(OsFamily.Windows, overview.machines[0].osFamily)
        assertEquals("x86_64", overview.machines[0].arch)
        assertEquals(OsFamily.Linux, overview.machines[1].osFamily)
        assertEquals(OsFamily.MacOs, overview.machines[2].osFamily)
        assertEquals("aarch64", overview.machines[2].arch)
        assertEquals(OsFamily.MacOs, overview.machines[3].osFamily)

        val live = overview.kidLiveStatus["kid_younger"]
        assertNotNull(live)
        assertEquals(42, live!!.remainingMinutes)
        assertEquals("Minecraft.exe", live.activeApp)
        assertTrue(live.micActive)
        assertTrue(overview.adapters.pushEnabled)

        val roundTripped = GuardJson.decodeFromString<OverviewResponse>(GuardJson.encodeToString(overview))
        assertEquals(overview, roundTripped)
    }

    @Test
    fun parsesApprovalsAlertsAuditAndAccountsResponses() {
        val approvalsJson = """
            {
              "approvals": [
                {
                  "id": 10,
                  "event_kind": "BonusRequested",
                  "machine_id": "kids-win-pc",
                  "profile_id": "kid_younger",
                  "severity": "Low",
                  "created_at": 1770000200,
                  "payload_json": {"requested_minutes": 30, "reason": "Finishing school slides"},
                  "requested_minutes": 30,
                  "reason": "Finishing school slides"
                },
                {
                  "id": 11,
                  "event_kind": "InstallBlocked",
                  "machine_id": "kids-win-pc",
                  "profile_id": "kid_younger",
                  "severity": "Medium",
                  "created_at": 1770000205,
                  "payload_json": {"exe_path": "C:\\Users\\kid1\\Downloads\\setup.exe", "sha256": "deadbeef"},
                  "exe_path": "C:\\Users\\kid1\\Downloads\\setup.exe",
                  "sha256": "deadbeef"
                },
                {
                  "id": 12,
                  "event_kind": "UsbBlocked",
                  "machine_id": "kids-linux-pc",
                  "profile_id": "kid_older",
                  "severity": "Medium",
                  "created_at": 1770000210,
                  "payload_json": {"hardware_id": "USBSTOR\\DISK", "serial_number": "SN123", "label": "Flash"},
                  "usb_hardware_id": "USBSTOR\\DISK",
                  "usb_serial": "SN123",
                  "usb_label": "Flash"
                },
                {
                  "id": 13,
                  "event_kind": "DnsBlocked",
                  "machine_id": "kids-macbook",
                  "profile_id": "kid_older",
                  "severity": "Low",
                  "created_at": 1770000215,
                  "payload_json": {"domain": "scratch.mit.edu"},
                  "domain": "scratch.mit.edu"
                }
              ]
            }
        """.trimIndent()
        val approvals = GuardJson.decodeFromString<ApprovalsResponse>(approvalsJson)
        assertEquals(4, approvals.approvals.size)
        assertEquals(30L, approvals.approvals[0].requestedMinutes)
        assertEquals("deadbeef", approvals.approvals[1].sha256)
        assertEquals("SN123", approvals.approvals[2].usbSerial)
        assertEquals("scratch.mit.edu", approvals.approvals[3].domain)

        val alertsJson = """
            {
              "alerts": [
                {
                  "id": 42,
                  "machine_id": "kids-win-pc",
                  "profile_id": "kid_younger",
                  "event_kind": "AlertTriggered",
                  "severity": "Critical",
                  "rule_id": "self_harm_keywords",
                  "alert_id": "snap-42",
                  "created_at": 1770000300,
                  "acknowledged": false,
                  "acked_by": null,
                  "payload_json": {"summary": "Matched rule", "gloss": "Plain-English gloss"}
                }
              ]
            }
        """.trimIndent()
        val alerts = GuardJson.decodeFromString<AlertsResponse>(alertsJson)
        assertEquals(1, alerts.alerts.size)
        assertEquals(Severity.Critical, alerts.alerts[0].severity)
        assertEquals("snap-42", alerts.alerts[0].alertId)
        assertFalse(alerts.alerts[0].acknowledged)

        val auditJson = """
            {
              "entries": [
                {
                  "seq": 1,
                  "ts_epoch": 1770000400,
                  "actor_parent_id": "parent_mom",
                  "actor_name": "Mom",
                  "action": "kid_action_grant_bonus",
                  "target": "kid_younger",
                  "detail_json": {"minutes": 30},
                  "prev_hash": "0000",
                  "entry_hash": "abcd"
                }
              ],
              "chain_valid": true
            }
        """.trimIndent()
        val audit = GuardJson.decodeFromString<AuditResponse>(auditJson)
        assertTrue(audit.chainValid)
        assertEquals("Mom", audit.entries[0].actorName)
        assertEquals("abcd", audit.entries[0].entryHash)

        val accountsJson = """
            {
              "accounts": [
                {
                  "machine_id": "kids-win-pc",
                  "os_user_id": "S-1-5-21-100-200-300-1005",
                  "os_family": "windows",
                  "arch": "x86_64",
                  "username": "kid_guest",
                  "display_name": "Guest Kid",
                  "is_admin": false,
                  "group_sids": ["S-1-5-32-545"],
                  "bound_profile_id": null,
                  "status": "unassigned",
                  "last_seen_epoch": 1770000500
                }
              ]
            }
        """.trimIndent()
        val accounts = GuardJson.decodeFromString<AccountsResponse>(accountsJson)
        assertEquals(1, accounts.accounts.size)
        assertEquals("S-1-5-21-100-200-300-1005", accounts.accounts[0].osUserId)
        assertEquals(OsFamily.Windows, accounts.accounts[0].osFamily)
        assertEquals("unassigned", accounts.accounts[0].status)
    }

    @Test
    fun serializesAllEightPolymorphicActionRequestsWithExactRustTags() {
        val actions: List<Pair<String, ActionRequest>> = listOf(
            "lock" to ActionRequest.Lock(machineId = "pc-1", reason = "Bedtime"),
            "grant_bonus" to ActionRequest.GrantBonus(minutes = 30, machineId = "pc-1"),
            "allow_installs" to ActionRequest.AllowInstalls(machineId = "pc-1", durationMinutes = 45),
            "toggle_homework" to ActionRequest.ToggleHomework(enabled = true),
            "toggle_trust_mode" to ActionRequest.ToggleTrustMode(enabled = false),
            "toggle_holiday" to ActionRequest.ToggleHoliday(enabled = true),
            "request_snapshot" to ActionRequest.RequestSnapshot(reason = "Check-in"),
            "update_hardware_controls" to ActionRequest.UpdateHardwareControls(
                controls = HardwareControlsConfig(
                    micCurfewDisable = true,
                    webcamCurfewDisable = true,
                    micAlertAfterCurfew = true,
                    nightAudioMute = false,
                )
            ),
        )

        for ((expectedTag, action) in actions) {
            val encoded = GuardJson.encodeToString<ActionRequest>(action)
            val obj = GuardJson.parseToJsonElement(encoded).jsonObject
            assertEquals(expectedTag, obj["action"]?.jsonPrimitive?.content)
            val decoded = GuardJson.decodeFromString<ActionRequest>(encoded)
            assertEquals(action, decoded)
        }
    }

    @Test
    fun parsesWebSocketServerEventsPolymorphically() {
        val eventPayloads = listOf(
            """{"type":"alert_raised","id":1,"machine_id":"pc-1","profile_id":"kid_1","event_kind":"AlertTriggered","severity":"High","rule_id":"r1","alert_id":"a1","summary":"test","created_at":100}""",
            """{"type":"snapshot_stored","alert_id":"a1","machine_id":"pc-1","profile_id":"kid_1","rule_id":"r1","width":1280,"height":720,"created_at":101}""",
            """{"type":"machine_status_changed","machine_id":"pc-1","online":true,"agent_version":"0.1.0","active_revision_id":"rev-1","last_seen_epoch":102}""",
            """{"type":"policy_updated","revision_id":"rev-2","updated_by":"Mom"}""",
            """{"type":"rules_updated","updated_by":"Dad","rule_count":14}""",
            """{"type":"account_discovered","machine_id":"pc-1","sid":"1001","username":"kid3","profile_id":null}""",
            """{"type":"audit_entry_added","seq":7,"actor_name":"Mom","action":"lock","target":"kid_1","ts_epoch":103}""",
            """{"type":"kid_telemetry_updated","machine_id":"pc-1","updated_at":104}""",
            """{"type":"approval_resolved","id":10,"decision":"approve","actor_name":"Dad"}""",
        )

        val decoded = eventPayloads.map { GuardJson.decodeFromString<ServerEvent>(it) }
        assertTrue(decoded[0] is ServerEvent.AlertRaised)
        assertEquals(Severity.High, (decoded[0] as ServerEvent.AlertRaised).severity)
        assertTrue(decoded[1] is ServerEvent.SnapshotStored)
        assertTrue(decoded[2] is ServerEvent.MachineStatusChanged)
        assertTrue(decoded[3] is ServerEvent.PolicyUpdated)
        assertTrue(decoded[4] is ServerEvent.RulesUpdated)
        assertTrue(decoded[5] is ServerEvent.AccountDiscovered)
        assertTrue(decoded[6] is ServerEvent.AuditEntryAdded)
        assertTrue(decoded[7] is ServerEvent.KidTelemetryUpdated)
        assertTrue(decoded[8] is ServerEvent.ApprovalResolved)

        for (ev in decoded) {
            val roundTripped = GuardJson.decodeFromString<ServerEvent>(GuardJson.encodeToString(ev))
            assertEquals(ev, roundTripped)
        }
    }

    @Test
    fun parsesMachinesResponseWithTetherCorePkiDtos() {
        val machinesJson = """
            {
              "machines": [],
              "online_machine_ids": ["pc-1"],
              "keys": [
                {
                  "id": "key-1",
                  "group_id": "grp-1",
                  "device_name": "KIDS-PC",
                  "label": "Bedroom Desktop",
                  "desktop_codec": "auto",
                  "auto_persist": true,
                  "is_enrollment_key": false,
                  "enrolled_count": 0,
                  "cert_sha256": "abcd",
                  "server_addr": "192.168.1.10:8444",
                  "created_at": 1770000000,
                  "revoked": false
                }
              ],
              "groups": [
                {
                  "id": "grp-1",
                  "name": "TetherGuard",
                  "description": "Default group",
                  "permissions": ["connect", "heartbeat"],
                  "created_at": 1770000000,
                  "ca_fingerprint_sha256": "1234",
                  "server_sni": "grp-1.tether.internal",
                  "client_key_count": 1,
                  "active_key_count": 1,
                  "online_count": 1
                }
              ],
              "signing_pubkey_hex": "ff00",
              "available_targets": [
                {
                  "id": "windows-x64",
                  "label": "Windows x64 (guard-agent.exe)",
                  "os": "windows",
                  "arch": "x86_64",
                  "filename_ext": ".exe",
                  "available": true,
                  "embedded_compressed_bytes": 1024
                }
              ]
            }
        """.trimIndent()

        val resp = GuardJson.decodeFromString<MachinesResponse>(machinesJson)
        assertEquals(1, resp.keys.size)
        assertEquals("KIDS-PC", resp.keys[0].deviceName)
        assertEquals("grp-1.tether.internal", resp.groups[0].serverSni)
        assertEquals("windows-x64", resp.availableTargets[0].id)
    }

    private fun locatePolicyExampleFile(): File {
        val candidates = listOf(
            File("../config/policy.example.json"),
            File("../../config/policy.example.json"),
            File("config/policy.example.json"),
        )
        return candidates.firstOrNull { it.isFile }
            ?: error("Unable to locate config/policy.example.json from ${File(".").absolutePath}")
    }
}
