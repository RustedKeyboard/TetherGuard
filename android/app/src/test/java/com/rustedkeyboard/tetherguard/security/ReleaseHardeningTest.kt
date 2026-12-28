package com.rustedkeyboard.tetherguard.security

import com.rustedkeyboard.tetherguard.data.api.dto.OfflineTotpResponse
import com.rustedkeyboard.tetherguard.data.api.dto.PairRedeemRequest
import com.rustedkeyboard.tetherguard.data.api.dto.PairRedeemResponse
import com.rustedkeyboard.tetherguard.data.api.dto.ParentSummary
import com.rustedkeyboard.tetherguard.data.api.dto.RegisterPushTokenRequest
import com.rustedkeyboard.tetherguard.data.api.dto.RegisterPushTokenResponse
import com.rustedkeyboard.tetherguard.data.api.dto.SnapshotRecordDto
import com.rustedkeyboard.tetherguard.data.local.StoredCredentials
import com.rustedkeyboard.tetherguard.data.repo.PairingPayload
import com.rustedkeyboard.tetherguard.ui.alerts.SnapshotViewerState
import com.rustedkeyboard.tetherguard.ui.totp.TotpVaultUiState
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class ReleaseHardeningTest {

    private fun resolveAppFile(relativeToApp: String): File {
        val fromAppDir = File(relativeToApp)
        if (fromAppDir.exists()) return fromAppDir
        val fromRepoRoot = File("android/app/$relativeToApp")
        if (fromRepoRoot.exists()) return fromRepoRoot
        throw AssertionError("Could not locate $relativeToApp from working directory ${File(".").absolutePath}")
    }

    @Test
    fun securityWindowPolicyEnforcesFlagSecureOnAllSensitiveStates() {
        assertTrue(SecurityWindowPolicy.shouldApplyFlagSecure(isPaired = false, isUnlocked = true, isTotpScreenVisible = false, isSnapshotViewerOpen = false))
        assertTrue(SecurityWindowPolicy.shouldApplyFlagSecure(isPaired = true, isUnlocked = false, isTotpScreenVisible = false, isSnapshotViewerOpen = false))
        assertTrue(SecurityWindowPolicy.shouldApplyFlagSecure(isPaired = true, isUnlocked = true, isTotpScreenVisible = true, isSnapshotViewerOpen = false))
        assertTrue(SecurityWindowPolicy.shouldApplyFlagSecure(isPaired = true, isUnlocked = true, isTotpScreenVisible = false, isSnapshotViewerOpen = true))
        assertTrue(SecurityWindowPolicy.shouldApplyFlagSecure(isPaired = true, isUnlocked = true, isTotpScreenVisible = true, isSnapshotViewerOpen = true))
        assertFalse(SecurityWindowPolicy.shouldApplyFlagSecure(isPaired = true, isUnlocked = true, isTotpScreenVisible = false, isSnapshotViewerOpen = false))
    }

    @Test
    fun sensitiveDtosAndStatesRedactSecretsInToString() {
        val creds = StoredCredentials(
            bearerToken = "super-secret-bearer-token",
            tokenSha256 = "abcdef0123456789abcdef0123456789",
            pinnedCaCertPem = "-----BEGIN CERTIFICATE-----SECRET-----END CERTIFICATE-----",
            offlineTotpSecretBase32 = "JBSWY3DPEHPK3PXP",
            unifiedPushEndpoint = "https://ntfy.example.com/private-topic-secret",
            unifiedPushToken = "deadbeefcafebabe0123456789abcdef",
        )
        val credsStr = creds.toString()
        assertFalse(credsStr.contains("super-secret-bearer-token"))
        assertFalse(credsStr.contains("SECRET-----END"))
        assertFalse(credsStr.contains("JBSWY3DPEHPK3PXP"))
        assertFalse(credsStr.contains("private-topic-secret"))
        assertFalse(credsStr.contains("deadbeefcafebabe0123456789abcdef"))
        assertTrue(credsStr.contains("[REDACTED]"))

        val pairing = PairingPayload(
            publicUrl = "https://guard.example.com",
            pairingToken = "pair-one-time-secret",
            caCertPem = "-----BEGIN CERTIFICATE-----CA-SECRET-----END CERTIFICATE-----",
            offlineTotpSecretBase32 = "MFRGGZDFMZTWQ2LK",
        )
        val pairingStr = pairing.toString()
        assertFalse(pairingStr.contains("pair-one-time-secret"))
        assertFalse(pairingStr.contains("CA-SECRET"))
        assertFalse(pairingStr.contains("MFRGGZDFMZTWQ2LK"))

        val pairReqStr = PairRedeemRequest(token = "redeem-secret-123").toString()
        assertFalse(pairReqStr.contains("redeem-secret-123"))
        assertTrue(pairReqStr.contains("[REDACTED]"))

        val pairRespStr = PairRedeemResponse(
            mode = "mobile",
            parent = ParentSummary(id = "p1", displayName = "Mom", role = "admin"),
            token = "issued-bearer-secret",
            tokenSha256 = "1234567890abcdef1234567890abcdef",
            expiresAt = 1_900_000_000L,
        ).toString()
        assertFalse(pairRespStr.contains("issued-bearer-secret"))
        assertFalse(pairRespStr.contains("1234567890abcdef1234567890abcdef"))
        assertTrue(pairRespStr.contains("[REDACTED]"))

        val pushReqStr = RegisterPushTokenRequest(endpoint = "https://ntfy.example.com/secret-ep").toString()
        assertFalse(pushReqStr.contains("secret-ep"))
        assertTrue(pushReqStr.contains("[REDACTED]"))

        val pushRespStr = RegisterPushTokenResponse(
            registered = true,
            provider = "unifiedpush",
            endpoint = "https://ntfy.example.com/secret-ep-resp",
        ).toString()
        assertFalse(pushRespStr.contains("secret-ep-resp"))
        assertTrue(pushRespStr.contains("[REDACTED]"))

        val totpRespStr = OfflineTotpResponse(
            secretBase32 = "ONSWG4TFOQQHO33SNRSCC",
            otpauthUri = "otpauth://totp/TetherGuard?secret=ONSWG4TFOQQHO33SNRSCC",
            qrSvg = "<svg>secret-qr-data</svg>",
            digits = 6,
            stepSecs = 30L,
        ).toString()
        assertFalse(totpRespStr.contains("ONSWG4TFOQQHO33SNRSCC"))
        assertFalse(totpRespStr.contains("otpauth://"))
        assertFalse(totpRespStr.contains("secret-qr-data"))

        val totpUiStr = TotpVaultUiState(
            isProvisioned = true,
            isRevealed = true,
            rawCode = "482910",
            formattedCode = "482 910",
        ).toString()
        assertFalse(totpUiStr.contains("482910"))
        assertFalse(totpUiStr.contains("482 910"))
        assertTrue(totpUiStr.contains("[REDACTED]"))

        val viewerStr = SnapshotViewerState(
            snapshot = SnapshotRecordDto(
                alertId = "alert-1",
                machineId = "kid-pc",
                ruleId = "rule-1",
                width = 1280,
                height = 720,
                createdAt = 1_700_000_000L,
                fileName = "alert-1.jpg.enc",
            ),
            imageBytes = byteArrayOf(0x01, 0x02, 0x03, 0x04),
            isLoading = false,
        ).toString()
        assertTrue(viewerStr.contains("[REDACTED:4B]"))
    }

    @Test
    fun manifestAndNetworkSecurityLockDownCleartextAndBackups() {
        val manifest = resolveAppFile("src/main/AndroidManifest.xml").readText()
        assertTrue(manifest.contains("""android:usesCleartextTraffic="false""""))
        assertTrue(manifest.contains("""android:allowBackup="false""""))
        assertTrue(manifest.contains("""android:networkSecurityConfig="@xml/network_security_config""""))
        assertTrue(manifest.contains("""android:dataExtractionRules="@xml/data_extraction_rules""""))
        assertTrue(manifest.contains("""android:fullBackupContent="@xml/backup_rules""""))
        assertTrue(manifest.contains("""android:name=".push.NotificationActionConfirmActivity""""))
        assertTrue(
            Regex("""android:name="\.push\.NotificationActionConfirmActivity"[^>]*android:exported="false"""").containsMatchIn(manifest)
        )

        val nsc = resolveAppFile("src/main/res/xml/network_security_config.xml").readText()
        assertTrue(nsc.contains("""cleartextTrafficPermitted="false""""))
        assertTrue(nsc.contains("""src="system""""))
        assertFalse(nsc.contains("""src="user""""))
        assertFalse(nsc.contains("""cleartextTrafficPermitted="true""""))

        val extractionRules = resolveAppFile("src/main/res/xml/data_extraction_rules.xml").readText()
        assertTrue(extractionRules.contains("<cloud-backup>"))
        assertTrue(extractionRules.contains("<device-transfer>"))
        assertTrue(extractionRules.contains("""<exclude domain="sharedpref" path="." />"""))
        assertTrue(extractionRules.contains("""<exclude domain="database" path="." />"""))

        val backupRules = resolveAppFile("src/main/res/xml/backup_rules.xml").readText()
        assertTrue(backupRules.contains("<full-backup-content>"))
        assertTrue(backupRules.contains("""<exclude domain="sharedpref" path="." />"""))
        assertTrue(backupRules.contains("""<exclude domain="database" path="." />"""))
    }

    @Test
    fun mainSourceContainsZeroDebugLoggingOrHttpBodyLoggers() {
        val srcRoot = resolveAppFile("src/main/java")
        val forbidden = listOf(
            Regex("""\bandroid\.util\.Log\b"""),
            Regex("""\bLog\.(v|d|i|w|e|wtf)\s*\("""),
            Regex("""\bprintln\s*\("""),
            Regex("""\bprintStackTrace\s*\("""),
            Regex("""\bSystem\.(out|err)\b"""),
            Regex("""\bHttpLoggingInterceptor\b"""),
        )
        val violations = mutableListOf<String>()
        srcRoot.walkTopDown()
            .filter { it.isFile && it.extension == "kt" }
            .forEach { file ->
                val text = file.readText()
                forbidden.forEach { regex ->
                    if (regex.containsMatchIn(text)) {
                        violations.add("${file.name}: matched ${regex.pattern}")
                    }
                }
            }
        assertTrue("Forbidden logging found in production source: $violations", violations.isEmpty())
    }

    @Test
    fun proguardRulesPreserveSerializationUnifiedPushWorkersAndGlance() {
        val rules = resolveAppFile("proguard-rules.pro").readText()
        assertTrue(rules.contains("com.rustedkeyboard.tetherguard.data.api.dto.**"))
        assertTrue(rules.contains("com.rustedkeyboard.tetherguard.data.local.StoredCredentials"))
        assertTrue(rules.contains("com.rustedkeyboard.tetherguard.data.api.dto.OsFamilySerializer"))
        assertTrue(rules.contains("com.rustedkeyboard.tetherguard.data.api.dto.ServerEvent"))
        assertTrue(rules.contains("com.rustedkeyboard.tetherguard.data.api.dto.ActionRequest"))
        assertTrue(rules.contains("com.rustedkeyboard.tetherguard.data.api.GuardApiService"))
        assertTrue(rules.contains("com.rustedkeyboard.tetherguard.push.UnifiedPushReceiver"))
        assertTrue(rules.contains("com.rustedkeyboard.tetherguard.push.NotificationActionWorker"))
        assertTrue(rules.contains("com.rustedkeyboard.tetherguard.push.NotificationActionConfirmActivity"))
        assertTrue(rules.contains("com.rustedkeyboard.tetherguard.widget.WidgetActionWorker"))
        assertTrue(rules.contains("com.rustedkeyboard.tetherguard.widget.WidgetRefreshWorker"))
        assertTrue(rules.contains("androidx.glance.appwidget.action.ActionCallback"))
        assertTrue(rules.contains("com.rustedkeyboard.tetherguard.widget.WidgetRefreshCallback"))
        assertTrue(rules.contains("com.rustedkeyboard.tetherguard.widget.WidgetQuickActionCallback"))
        assertTrue(rules.contains("com.rustedkeyboard.tetherguard.data.local.GuardDatabase"))
        assertTrue(rules.contains("-assumenosideeffects class android.util.Log"))
    }
}
