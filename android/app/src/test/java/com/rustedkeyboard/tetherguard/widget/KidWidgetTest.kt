package com.rustedkeyboard.tetherguard.widget

import com.google.crypto.tink.Aead
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.aead.AeadConfig
import com.google.crypto.tink.aead.PredefinedAeadParameters
import com.rustedkeyboard.tetherguard.data.api.GuardApiClientFactory
import com.rustedkeyboard.tetherguard.data.api.GuardJson
import com.rustedkeyboard.tetherguard.data.api.dto.ActionRequest
import com.rustedkeyboard.tetherguard.data.api.dto.ActionResponse
import com.rustedkeyboard.tetherguard.data.api.dto.AppRulesConfig
import com.rustedkeyboard.tetherguard.data.api.dto.BudgetConfig
import com.rustedkeyboard.tetherguard.data.api.dto.CurfewConfig
import com.rustedkeyboard.tetherguard.data.api.dto.CurfewWindow
import com.rustedkeyboard.tetherguard.data.api.dto.HardwareControlsConfig
import com.rustedkeyboard.tetherguard.data.api.dto.HomeworkModeConfig
import com.rustedkeyboard.tetherguard.data.api.dto.KidLiveStatusDto
import com.rustedkeyboard.tetherguard.data.api.dto.KidProfile
import com.rustedkeyboard.tetherguard.data.api.dto.OverviewResponse
import com.rustedkeyboard.tetherguard.data.api.dto.ProfileDnsConfig
import com.rustedkeyboard.tetherguard.data.api.dto.TimeBankConfig
import com.rustedkeyboard.tetherguard.data.local.CachedOverviewSnapshot
import com.rustedkeyboard.tetherguard.data.local.InMemoryKeyValueBacking
import com.rustedkeyboard.tetherguard.data.local.SecureStore
import com.rustedkeyboard.tetherguard.data.local.StoredCredentials
import com.rustedkeyboard.tetherguard.data.local.TinkAeadCipher
import com.rustedkeyboard.tetherguard.data.repo.OverviewDataSource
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

class KidWidgetTest {

    companion object {
        @JvmStatic
        @BeforeClass
        fun registerTink() {
            AeadConfig.register()
        }

        private fun createStore(creds: StoredCredentials = StoredCredentials()): SecureStore {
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
                .commonName("TetherGuard Widget Test CA")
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

        private fun kidProfile(id: String, name: String, trust: Boolean = false) = KidProfile(
            profileId = id,
            displayName = name,
            trustMode = trust,
            budgets = BudgetConfig(
                weekdayMinutes = 90,
                weekendMinutes = 180,
                timeBank = TimeBankConfig(true, 50, 60),
            ),
            curfews = CurfewConfig(CurfewWindow("07:00", "20:00"), CurfewWindow("08:00", "22:00")),
            homeworkMode = HomeworkModeConfig(),
            appRules = AppRulesConfig(),
            dns = ProfileDnsConfig(),
            hardwareControls = HardwareControlsConfig(),
        )

        private fun sampleCachedOverview(): CachedOverviewSnapshot {
            return CachedOverviewSnapshot(
                overview = OverviewResponse(
                    policyRevisionId = "rev-1",
                    signingPubkeyHex = "aa",
                    profiles = listOf(
                        kidProfile("sam", "Sam"),
                        kidProfile("maya", "Maya", trust = true),
                        kidProfile("leo", "Leo"),
                    ),
                    kidLiveStatus = mapOf(
                        "sam" to KidLiveStatusDto(
                            online = true,
                            activePcs = listOf("pc-win"),
                            remainingMinutes = 45,
                            homeworkModeActive = true,
                        ),
                        "maya" to KidLiveStatusDto(
                            online = true,
                            activePcs = listOf("pc-mac"),
                            remainingMinutes = 125,
                            isLocked = true,
                        ),
                        "leo" to KidLiveStatusDto(
                            online = false,
                            boundPcs = listOf("pc-linux"),
                            curfewActive = true,
                        ),
                    ),
                ),
                updatedAtMs = 1700000000000L,
            )
        }
    }

    @Test
    fun mapperHandlesUnpairedSelectionFallbackAndStatusFormatting() {
        val unpaired = KidWidgetStateMapper.map(
            isPaired = false,
            snapshot = null,
            selectedProfileIds = emptyList(),
            nowMs = 1700000000000L,
        )
        assertFalse(unpaired.isPaired)
        assertTrue(unpaired.rows.isEmpty())

        val snapshot = sampleCachedOverview()

        // Empty selection shows all kids with accurate labels.
        val all = KidWidgetStateMapper.map(true, snapshot, emptyList(), 1700000000000L)
        assertEquals(3, all.rows.size)
        assertEquals("45m left", all.rows[0].remainingLabel)
        assertTrue(all.rows[0].subtitle.contains("Homework"))
        assertEquals("Locked", all.rows[1].remainingLabel)
        assertEquals("Curfew", all.rows[2].remainingLabel)

        // Selected subset preserves selection order.
        val filtered = KidWidgetStateMapper.map(true, snapshot, listOf("leo", "sam"), 1700000000000L)
        assertEquals(listOf("leo", "sam"), filtered.rows.map { it.profileId })

        // Removed IDs fall back gracefully to all profiles.
        val fallback = KidWidgetStateMapper.map(true, snapshot, listOf("deleted_kid"), 1700000000000L)
        assertEquals(3, fallback.rows.size)

        // Duration formatting >= 60m.
        assertEquals("2h 5m left", KidWidgetStateMapper.formatRemainingLabel(125, true, false, false))
        assertEquals("1h left", KidWidgetStateMapper.formatRemainingLabel(60, true, false, false))

        // Biometric default is true.
        assertTrue(KidWidgetStateMapper.shouldRequireBiometric(StoredCredentials()))
        assertFalse(
            KidWidgetStateMapper.shouldRequireBiometric(
                StoredCredentials(widgetRequireBiometricConfirm = false)
            )
        )
    }

    @Test
    fun widgetActionExecutorPostsLockAndBonusRefreshesCacheAndClassifiesErrors() = runTest {
        val (rootCa, handshake) = createLocalTlsBundle()
        val server = MockWebServer().apply { useHttps(handshake.sslSocketFactory(), false) }
        server.start(InetAddress.getByName("127.0.0.1"), 0)

        try {
            server.enqueue(MockResponse().setResponseCode(200).setBody("""{"action":"lock","profile_id":"sam","delivered_machines":["pc-win"]}"""))
            server.enqueue(MockResponse().setResponseCode(200).setBody("""{"action":"grant_bonus","profile_id":"sam","minutes":30,"delivered_machines":["pc-win"]}"""))
            server.enqueue(MockResponse().setResponseCode(503).setBody("""{"error":"busy"}"""))
            server.enqueue(MockResponse().setResponseCode(401).setBody("""{"error":"expired"}"""))

            val store = createStore(
                StoredCredentials(
                    bearerToken = "tok-widget",
                    primaryServerUrl = "https://127.0.0.1:${server.port}",
                    pinnedCaCertPem = rootCa.certificatePem(),
                )
            )
            val factory = GuardApiClientFactory(store, networkStateProvider = { false })
            var refreshCount = 0
            val fakeOverviewRepo = object : OverviewDataSource {
                override suspend fun loadCached() = null
                override suspend fun saveCache(snapshot: CachedOverviewSnapshot) = Unit
                override suspend fun refreshOverview(): Result<CachedOverviewSnapshot> {
                    refreshCount++
                    return Result.success(sampleCachedOverview())
                }
                override suspend fun sendKidAction(profileId: String, request: ActionRequest): Result<ActionResponse> {
                    error("unused")
                }
            }

            val executor = WidgetActionExecutor(
                apiServiceProvider = { factory.apiService() },
                overviewRepository = fakeOverviewRepo,
                actorNameProvider = { "Mom" },
            )

            // 1. Lock succeeds and refreshes cache.
            val lockRes = executor.execute(WidgetQuickAction.LOCK, "sam", "Sam", runAttemptCount = 0)
            assertEquals(WidgetExecutionOutcome.SUCCESS, lockRes.outcome)
            assertTrue(lockRes.message.contains("Locked Sam"))
            assertEquals(1, refreshCount)
            val lockReq = server.takeRequest()
            assertEquals("/api/v1/kids/sam/actions", lockReq.path)
            assertEquals("lock", GuardJson.parseToJsonElement(lockReq.body.readUtf8()).jsonObject["action"]?.jsonPrimitive?.content)

            // 2. +30m succeeds and refreshes cache.
            val bonusRes = executor.execute(WidgetQuickAction.BONUS_30M, "sam", "Sam", runAttemptCount = 0)
            assertEquals(WidgetExecutionOutcome.SUCCESS, bonusRes.outcome)
            assertTrue(bonusRes.message.contains("+30m"))
            assertEquals(2, refreshCount)
            val bonusReq = server.takeRequest()
            val bonusJson = GuardJson.parseToJsonElement(bonusReq.body.readUtf8()).jsonObject
            assertEquals("grant_bonus", bonusJson["action"]?.jsonPrimitive?.content)
            assertEquals("30", bonusJson["minutes"]?.jsonPrimitive?.content)

            // 3. 503 retries while attempts remain.
            val retryRes = executor.execute(WidgetQuickAction.LOCK, "sam", "Sam", runAttemptCount = 1)
            assertEquals(WidgetExecutionOutcome.RETRY, retryRes.outcome)
            server.takeRequest()

            // 4. 401 is permanent failure.
            val authFail = executor.execute(WidgetQuickAction.LOCK, "sam", "Sam", runAttemptCount = 0)
            assertEquals(WidgetExecutionOutcome.PERMANENT_FAILURE, authFail.outcome)
            server.takeRequest()
        } finally {
            server.shutdown()
        }
    }

    @Test
    fun secureStorePersistsWidgetBiometricAndSelectedProfiles() {
        val backing = InMemoryKeyValueBacking()
        val handle = KeysetHandle.generateNew(PredefinedAeadParameters.AES256_GCM)
        val aead = handle.getPrimitive(RegistryConfiguration.get(), Aead::class.java)
        val cipher = TinkAeadCipher(aead)
        val store = SecureStore(backing, cipher)

        assertTrue(store.credentials.value.widgetRequireBiometricConfirm)
        assertTrue(store.credentials.value.widgetSelectedProfileIds.isEmpty())

        store.updateWidgetRequireBiometricConfirm(false)
        store.updateWidgetSelectedProfileIds(listOf(" sam ", "maya", "sam", ""))

        val reloaded = SecureStore(backing, cipher).loadCredentials()
        assertFalse(reloaded.widgetRequireBiometricConfirm)
        assertEquals(listOf("sam", "maya"), reloaded.widgetSelectedProfileIds)
    }

    @Test
    fun widgetConfigSecurityFailsClosedWithoutDeviceLockAndVerifiesOwnership() {
        val pkg = "com.rustedkeyboard.tetherguard"
        val receiver = TetherGuardWidgetReceiver::class.java.name

        assertTrue(WidgetConfigSecurity.isOwnedWidgetProvider(pkg, receiver, pkg, receiver))
        assertFalse(WidgetConfigSecurity.isOwnedWidgetProvider("com.evil.app", receiver, pkg, receiver))
        assertFalse(WidgetConfigSecurity.isOwnedWidgetProvider(pkg, "com.evil.OtherReceiver", pkg, receiver))
        assertFalse(WidgetConfigSecurity.isOwnedWidgetProvider(null, receiver, pkg, receiver))

        assertEquals(
            WidgetConfigSecurity.AuthDecision.DENY_NOT_PAIRED,
            WidgetConfigSecurity.evaluateAuthDecision(isPaired = false, isAppUnlocked = true, hasDeviceSecurity = true),
        )
        assertEquals(
            WidgetConfigSecurity.AuthDecision.DENY_NO_DEVICE_LOCK,
            WidgetConfigSecurity.evaluateAuthDecision(isPaired = true, isAppUnlocked = true, hasDeviceSecurity = false),
        )
        assertEquals(
            WidgetConfigSecurity.AuthDecision.DENY_NO_DEVICE_LOCK,
            WidgetConfigSecurity.evaluateAuthDecision(isPaired = true, isAppUnlocked = false, hasDeviceSecurity = false),
        )
        assertEquals(
            WidgetConfigSecurity.AuthDecision.REQUIRE_BIOMETRIC,
            WidgetConfigSecurity.evaluateAuthDecision(isPaired = true, isAppUnlocked = false, hasDeviceSecurity = true),
        )
        assertEquals(
            WidgetConfigSecurity.AuthDecision.ALLOW_UNLOCKED,
            WidgetConfigSecurity.evaluateAuthDecision(isPaired = true, isAppUnlocked = true, hasDeviceSecurity = true),
        )
    }
}
