package com.rustedkeyboard.tetherguard.data.repo

import com.google.crypto.tink.Aead
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.aead.AeadConfig
import com.google.crypto.tink.aead.PredefinedAeadParameters
import com.rustedkeyboard.tetherguard.data.api.GuardApiClientFactory
import com.rustedkeyboard.tetherguard.data.api.GuardJson
import com.rustedkeyboard.tetherguard.data.api.dto.AppRulesConfig
import com.rustedkeyboard.tetherguard.data.api.dto.BudgetConfig
import com.rustedkeyboard.tetherguard.data.api.dto.CurfewConfig
import com.rustedkeyboard.tetherguard.data.api.dto.CurfewWindow
import com.rustedkeyboard.tetherguard.data.api.dto.DnsProxyConfig
import com.rustedkeyboard.tetherguard.data.api.dto.HardwareControlsConfig
import com.rustedkeyboard.tetherguard.data.api.dto.HomeworkModeConfig
import com.rustedkeyboard.tetherguard.data.api.dto.InstallBlockerConfig
import com.rustedkeyboard.tetherguard.data.api.dto.KidProfile
import com.rustedkeyboard.tetherguard.data.api.dto.PolicyDefaults
import com.rustedkeyboard.tetherguard.data.api.dto.PolicyDocument
import com.rustedkeyboard.tetherguard.data.api.dto.ProfileDnsConfig
import com.rustedkeyboard.tetherguard.data.api.dto.PutPolicyRequest
import com.rustedkeyboard.tetherguard.data.api.dto.TimeBankConfig
import com.rustedkeyboard.tetherguard.data.api.dto.UiaProbeConfig
import com.rustedkeyboard.tetherguard.data.local.InMemoryKeyValueBacking
import com.rustedkeyboard.tetherguard.data.local.InMemoryPoliciesCacheStore
import com.rustedkeyboard.tetherguard.data.local.SecureStore
import com.rustedkeyboard.tetherguard.data.local.StoredCredentials
import com.rustedkeyboard.tetherguard.data.local.TinkAeadCipher
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import java.net.InetAddress

class PoliciesRepositoryTest {

    companion object {
        @JvmStatic
        @BeforeClass
        fun registerTink() {
            AeadConfig.register()
        }

        private fun createTestSecureStore(creds: StoredCredentials): SecureStore {
            val handle = KeysetHandle.generateNew(PredefinedAeadParameters.AES256_GCM)
            val aead = handle.getPrimitive(RegistryConfiguration.get(), Aead::class.java)
            return SecureStore(
                backing = InMemoryKeyValueBacking(),
                cipher = TinkAeadCipher(aead),
            ).apply { saveCredentials(creds) }
        }

        private fun createLocalTlsBundle(): Pair<HeldCertificate, HandshakeCertificates> {
            val rootCa = HeldCertificate.Builder()
                .certificateAuthority(0)
                .commonName("TetherGuard Policies Test CA")
                .build()
            val localhostIp = InetAddress.getByName("127.0.0.1").hostAddress!!
            val serverCert = HeldCertificate.Builder()
                .commonName("localhost")
                .addSubjectAlternativeName("localhost")
                .addSubjectAlternativeName(localhostIp)
                .signedBy(rootCa)
                .build()
            val handshake = HandshakeCertificates.Builder()
                .heldCertificate(serverCert, rootCa.certificate)
                .build()
            return rootCa to handshake
        }

        fun samplePolicy(): PolicyDocument = PolicyDocument(
            schemaVersion = 1,
            policyId = "home-v1",
            updatedAt = "2026-12-24T12:00:00Z",
            updatedBy = "mom",
            defaults = PolicyDefaults(
                exemptAdminAccounts = true,
                idleThresholdSecs = 180,
                countAudioPlaybackAsActive = true,
                deadMansSwitchAckSecs = 60,
                uiaProbe = UiaProbeConfig(enabled = true, timeoutMs = 250, pollIntervalSecs = 10),
                installBlocker = InstallBlockerConfig(enabled = true),
            ),
            serviceBundles = mapOf(
                "youtube" to listOf("youtube.com", "youtu.be"),
                "roblox" to listOf("roblox.com"),
                "discord" to listOf("discord.com"),
            ),
            profiles = listOf(
                KidProfile(
                    profileId = "kid_1",
                    displayName = "Sam",
                    trustMode = false,
                    holidayOverrideActive = false,
                    budgets = BudgetConfig(
                        weekdayMinutes = 90,
                        weekendMinutes = 180,
                        timeBank = TimeBankConfig(enabled = true, rolloverPercent = 50, maxBankMinutes = 60),
                    ),
                    curfews = CurfewConfig(
                        weekday = CurfewWindow("07:00", "20:30"),
                        weekend = CurfewWindow("08:00", "22:00"),
                    ),
                    homeworkMode = HomeworkModeConfig(),
                    appRules = AppRulesConfig(),
                    dns = ProfileDnsConfig(
                        enabledServices = mapOf(
                            "youtube" to true,
                            "roblox" to true,
                            "discord" to false,
                        ),
                    ),
                    hardwareControls = HardwareControlsConfig(
                        micCurfewDisable = true,
                        webcamCurfewDisable = false,
                        micAlertAfterCurfew = true,
                        nightAudioMute = false,
                    ),
                )
            ),
        )
    }

    @Test
    fun togglesModesAndHardwareControlsWithExactActionWirePayloads() = runTest {
        val (rootCa, handshake) = createLocalTlsBundle()
        val server = MockWebServer().apply { useHttps(handshake.sslSocketFactory(), false) }
        server.start(InetAddress.getByName("127.0.0.1"), 0)

        try {
            repeat(3) { idx ->
                server.enqueue(
                    MockResponse().setResponseCode(200).setBody(
                        """{"action":"ok","profile_id":"kid_1","revision_id":"rev-${idx + 2}","delivered_machines":["pc-win"]}"""
                    )
                )
            }

            val store = createTestSecureStore(
                StoredCredentials(
                    bearerToken = "tok-pol",
                    primaryServerUrl = server.url("/").toString().trimEnd('/'),
                    pinnedCaCertPem = rootCa.certificatePem(),
                )
            )
            val factory = GuardApiClientFactory(store, networkStateProvider = { false })
            val repo = PoliciesRepository(
                apiServiceProvider = { factory.apiService() },
                cacheStore = InMemoryPoliciesCacheStore(),
            )

            assertTrue(repo.toggleTrustMode("kid_1", true).isSuccess)
            val trustReq = server.takeRequest()
            assertEquals("/api/v1/kids/kid_1/actions", trustReq.path)
            val trustJson = GuardJson.parseToJsonElement(trustReq.body.readUtf8()).jsonObject
            assertEquals("toggle_trust_mode", trustJson["action"]?.jsonPrimitive?.content)
            assertEquals("true", trustJson["enabled"]?.jsonPrimitive?.content)

            assertTrue(repo.toggleHolidayOverride("kid_1", true).isSuccess)
            val holidayReq = server.takeRequest()
            val holidayJson = GuardJson.parseToJsonElement(holidayReq.body.readUtf8()).jsonObject
            assertEquals("toggle_holiday", holidayJson["action"]?.jsonPrimitive?.content)
            assertEquals("true", holidayJson["enabled"]?.jsonPrimitive?.content)

            val newHw = HardwareControlsConfig(
                micCurfewDisable = true,
                webcamCurfewDisable = true,
                micAlertAfterCurfew = true,
                nightAudioMute = true,
            )
            assertTrue(repo.updateHardwareControls("kid_1", newHw).isSuccess)
            val hwReq = server.takeRequest()
            val hwJson = GuardJson.parseToJsonElement(hwReq.body.readUtf8()).jsonObject
            assertEquals("update_hardware_controls", hwJson["action"]?.jsonPrimitive?.content)
            assertEquals("true", hwJson["controls"]?.jsonObject?.get("webcam_curfew_disable")?.jsonPrimitive?.content)
            assertEquals("true", hwJson["controls"]?.jsonObject?.get("night_audio_mute")?.jsonPrimitive?.content)
        } finally {
            server.shutdown()
        }
    }

    @Test
    fun updateDnsBundleValidatesDeclaredBundlesAndPreservesUntouchedFields() = runTest {
        val (rootCa, handshake) = createLocalTlsBundle()
        val server = MockWebServer().apply { useHttps(handshake.sslSocketFactory(), false) }
        server.start(InetAddress.getByName("127.0.0.1"), 0)

        try {
            server.enqueue(
                MockResponse().setResponseCode(200).setBody(
                    """{"revision_id":"rev-42","pushed_machines":["pc-win"]}"""
                )
            )
            val store = createTestSecureStore(
                StoredCredentials(
                    bearerToken = "tok-pol",
                    primaryServerUrl = server.url("/").toString().trimEnd('/'),
                    pinnedCaCertPem = rootCa.certificatePem(),
                )
            )
            val factory = GuardApiClientFactory(store, networkStateProvider = { false })
            val cache = InMemoryPoliciesCacheStore()
            val repo = PoliciesRepository(
                apiServiceProvider = { factory.apiService() },
                cacheStore = cache,
                clock = { 1700000000000L },
            )
            val policy = samplePolicy()
            val dnsCfg = DnsProxyConfig(enabled = true)

            // Reject undeclared bundle key BEFORE hitting the network.
            val invalid = repo.updateDnsServiceBundle(policy, dnsCfg, "kid_1", "tiktok_unknown", false)
            assertTrue(invalid.isFailure)
            assertEquals(0, server.requestCount)
            assertTrue(invalid.exceptionOrNull()!!.message!!.contains("tiktok_unknown"))

            // Valid toggle hits PUT /api/v1/policy and preserves untouched profile fields.
            val ok = repo.updateDnsServiceBundle(policy, dnsCfg, "kid_1", "discord", true)
            assertTrue(ok.isSuccess)
            val (updatedPolicy, putResp) = ok.getOrThrow()
            assertEquals("rev-42", putResp.revisionId)
            assertEquals(true, updatedPolicy.profiles.first().dns.enabledServices["discord"])
            assertEquals(true, updatedPolicy.profiles.first().dns.enabledServices["youtube"])

            val req = server.takeRequest()
            assertEquals("PUT", req.method)
            assertEquals("/api/v1/policy", req.path)
            val sent = GuardJson.decodeFromString<PutPolicyRequest>(req.body.readUtf8())
            assertEquals(true, sent.policy.profiles.first().dns.enabledServices["discord"])
            assertEquals(90, sent.policy.profiles.first().budgets.weekdayMinutes)
            assertEquals(true, sent.policy.defaults.exemptAdminAccounts)
            assertEquals("rev-42", cache.load()?.policyResponse?.revisionId)
        } finally {
            server.shutdown()
        }
    }

    @Test
    fun fetchAuditClampsLimitAndPushUpdatePostsExactPayload() = runTest {
        val (rootCa, handshake) = createLocalTlsBundle()
        val server = MockWebServer().apply { useHttps(handshake.sslSocketFactory(), false) }
        server.start(InetAddress.getByName("127.0.0.1"), 0)

        try {
            server.enqueue(
                MockResponse().setResponseCode(200).setBody(
                    """{"entries":[],"chain_valid":true}"""
                )
            )
            server.enqueue(
                MockResponse().setResponseCode(200).setBody(
                    """{"version":"1.2.3","target":"linux-x64","os_family":"linux","arch":"x86_64","signed":{"manifest_json":"{}","signature_hex":"aa"},"delivered_machines":["pc-linux"]}"""
                )
            )
            val store = createTestSecureStore(
                StoredCredentials(
                    bearerToken = "tok-pol",
                    primaryServerUrl = server.url("/").toString().trimEnd('/'),
                    pinnedCaCertPem = rootCa.certificatePem(),
                )
            )
            val factory = GuardApiClientFactory(store, networkStateProvider = { false })
            val repo = PoliciesRepository(
                apiServiceProvider = { factory.apiService() },
                cacheStore = InMemoryPoliciesCacheStore(),
            )

            // Limit > 500 clamped to 500.
            assertTrue(repo.fetchAudit(999).isSuccess)
            val auditReq = server.takeRequest()
            assertEquals("/api/v1/audit?limit=500", auditReq.path)

            // Push signed update.
            val pushRes = repo.pushSignedUpdate("1.2.3", "pc-linux", "linux-x64")
            assertTrue(pushRes.isSuccess)
            assertEquals(listOf("pc-linux"), pushRes.getOrThrow().deliveredMachines)
            val pushReq = server.takeRequest()
            assertEquals("POST", pushReq.method)
            assertEquals("/api/v1/updates/1.2.3/push", pushReq.path)
            val pushJson = GuardJson.parseToJsonElement(pushReq.body.readUtf8()).jsonObject
            assertEquals("pc-linux", pushJson["machine_id"]?.jsonPrimitive?.content)
            assertEquals("linux-x64", pushJson["target"]?.jsonPrimitive?.content)
            assertFalse(pushJson["inline_payload"]?.jsonPrimitive?.content?.toBoolean() ?: true)
        } finally {
            server.shutdown()
        }
    }
}
