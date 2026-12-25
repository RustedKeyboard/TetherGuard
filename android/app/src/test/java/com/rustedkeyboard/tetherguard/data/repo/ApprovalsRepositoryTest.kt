package com.rustedkeyboard.tetherguard.data.repo

import com.google.crypto.tink.Aead
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.aead.AeadConfig
import com.google.crypto.tink.aead.PredefinedAeadParameters
import com.rustedkeyboard.tetherguard.data.api.GuardApiClientFactory
import com.rustedkeyboard.tetherguard.data.api.GuardJson
import com.rustedkeyboard.tetherguard.data.api.dto.ApprovalItem
import com.rustedkeyboard.tetherguard.data.api.dto.BindAccountRequest
import com.rustedkeyboard.tetherguard.data.api.dto.OsFamily
import com.rustedkeyboard.tetherguard.data.api.dto.ResolveApprovalRequest
import com.rustedkeyboard.tetherguard.data.api.dto.Severity
import com.rustedkeyboard.tetherguard.data.api.dto.UnassignedAccount
import com.rustedkeyboard.tetherguard.data.local.InMemoryApprovalsCacheStore
import com.rustedkeyboard.tetherguard.data.local.InMemoryKeyValueBacking
import com.rustedkeyboard.tetherguard.data.local.SecureStore
import com.rustedkeyboard.tetherguard.data.local.StoredCredentials
import com.rustedkeyboard.tetherguard.data.local.TinkAeadCipher
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonObject
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import java.net.InetAddress

class ApprovalsRepositoryTest {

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
                .commonName("TetherGuard Approvals Test CA")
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

        private fun sampleApproval(
            id: Long,
            kind: String,
            requestedMinutes: Long? = null,
            rewardMinutes: Long? = null,
        ) = ApprovalItem(
            id = id,
            eventKind = kind,
            machineId = "pc-win",
            profileId = "leo",
            severity = Severity.Medium,
            createdAt = 1700000000L,
            payloadJson = JsonObject(emptyMap()),
            requestedMinutes = requestedMinutes,
            rewardMinutes = rewardMinutes,
        )
    }

    @Test
    fun mapperBuildsExpectedResolveAndBindPayloadsAndRefusesAdminAccounts() {
        val bonusDefault = ApprovalRequestMapper.buildApproveRequest(
            sampleApproval(1, "BonusRequested", requestedMinutes = 45)
        )
        assertEquals("approve", bonusDefault.decision)
        assertEquals(45, bonusDefault.minutes)

        val bonusOverride = ApprovalRequestMapper.buildApproveRequest(
            sampleApproval(2, "BonusRequested", requestedMinutes = 45),
            overrideMinutes = 999,
        )
        assertEquals(480, bonusOverride.minutes)

        val choreDefault = ApprovalRequestMapper.buildApproveRequest(
            sampleApproval(3, "ChoreSubmitted", rewardMinutes = 25)
        )
        assertEquals("approve", choreDefault.decision)
        assertEquals(25, choreDefault.minutes)

        val choreOverride = ApprovalRequestMapper.buildApproveRequest(
            sampleApproval(4, "ChoreSubmitted", rewardMinutes = 25),
            overrideMinutes = 15,
        )
        assertEquals(15, choreOverride.minutes)

        val exePerm = ApprovalRequestMapper.buildApproveRequest(
            sampleApproval(5, "InstallBlocked"),
            permanentWhitelist = true,
            durationMinutes = 30L,
        )
        assertEquals("approve", exePerm.decision)
        assertEquals(30L, exePerm.durationMinutes)
        assertTrue(exePerm.permanentWhitelist)

        val exeTemp = ApprovalRequestMapper.buildApproveRequest(
            sampleApproval(6, "InstallBlocked"),
            permanentWhitelist = false,
            durationMinutes = 30L,
        )
        assertFalse(exeTemp.permanentWhitelist)

        val usb = ApprovalRequestMapper.buildApproveRequest(sampleApproval(7, "UsbBlocked"))
        assertEquals("approve", usb.decision)
        assertTrue(usb.permanentWhitelist)

        val dns = ApprovalRequestMapper.buildApproveRequest(sampleApproval(8, "DnsBlocked"))
        assertEquals("approve", dns.decision)
        assertTrue(dns.permanentWhitelist)

        val deny = ApprovalRequestMapper.buildDenyRequest()
        assertEquals("deny", deny.decision)
        assertNull(deny.minutes)

        val standardAccount = UnassignedAccount(
            machineId = "pc-linux",
            osUserId = "1001",
            osFamily = OsFamily.Linux,
            username = "maya",
            displayName = "Maya",
            isAdmin = false,
            lastSeenEpoch = 1700000000L,
        )
        val bindReq = ApprovalRequestMapper.buildBindRequest(standardAccount, "  maya_profile  ")
        assertEquals("pc-linux", bindReq.machineId)
        assertEquals("1001", bindReq.osUserId)
        assertEquals("maya_profile", bindReq.profileId)
        assertEquals("maya", bindReq.username)

        val adminAccount = standardAccount.copy(osUserId = "0", username = "root", isAdmin = true)
        assertThrows(IllegalArgumentException::class.java) {
            ApprovalRequestMapper.buildBindRequest(adminAccount, "maya_profile")
        }
    }

    @Test
    fun refreshAllFetchesEnrichesOsFiltersAdminsAndCaches() = runTest {
        val (rootCa, handshake) = createLocalTlsBundle()
        val server = MockWebServer().apply { useHttps(handshake.sslSocketFactory(), false) }
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                return when (request.path) {
                    "/api/v1/approvals?limit=100" -> MockResponse().setResponseCode(200).setBody(
                        """
                        {
                          "approvals": [
                            {
                              "id": 10,
                              "event_kind": "InstallBlocked",
                              "machine_id": "pc-win",
                              "profile_id": "leo",
                              "severity": "Medium",
                              "created_at": 1700000100,
                              "payload_json": {"exe_path": "C:\\Users\\leo\\Downloads\\setup.exe"},
                              "exe_path": "C:\\Users\\leo\\Downloads\\setup.exe",
                              "sha256": "deadbeef"
                            }
                          ]
                        }
                        """.trimIndent()
                    )
                    "/api/v1/accounts?unassigned=true" -> MockResponse().setResponseCode(200).setBody(
                        """
                        {
                          "accounts": [
                            {
                              "machine_id": "pc-mac",
                              "os_user_id": "502",
                              "os_family": "mac_os",
                              "username": "sam",
                              "display_name": "Sam",
                              "is_admin": false,
                              "last_seen_epoch": 1700000200
                            },
                            {
                              "machine_id": "pc-win",
                              "os_user_id": "S-1-5-21-500",
                              "os_family": "windows",
                              "username": "Administrator",
                              "display_name": "Admin",
                              "is_admin": true,
                              "last_seen_epoch": 1700000200
                            }
                          ]
                        }
                        """.trimIndent()
                    )
                    "/api/v1/kids" -> MockResponse().setResponseCode(200).setBody(
                        """
                        {
                          "revision_id": "rev-1",
                          "profiles": [
                            {
                              "profile_id": "leo",
                              "display_name": "Leo",
                              "budgets": {
                                "weekday_minutes": 120,
                                "weekend_minutes": 240,
                                "time_bank": {"enabled": true, "rollover_percent": 50, "max_bank_minutes": 180}
                              },
                              "curfews": {
                                "weekday": {"allow_start": "07:00", "allow_end": "21:00"},
                                "weekend": {"allow_start": "08:00", "allow_end": "22:00"}
                              },
                              "homework_mode": {},
                              "app_rules": {},
                              "dns": {},
                              "hardware_controls": {}
                            }
                          ]
                        }
                        """.trimIndent()
                    )
                    "/api/v1/machines" -> MockResponse().setResponseCode(200).setBody(
                        """
                        {
                          "machines": [
                            {
                              "machine_id": "pc-win",
                              "group_id": "home",
                              "cert_sha256": "11",
                              "agent_version": "0.4.0",
                              "last_seen_epoch": 1700000100,
                              "online": true,
                              "os_family": "windows",
                              "arch": "x86_64"
                            },
                            {
                              "machine_id": "pc-mac",
                              "group_id": "home",
                              "cert_sha256": "22",
                              "agent_version": "0.4.0",
                              "last_seen_epoch": 1700000100,
                              "online": true,
                              "os_family": "mac_os",
                              "arch": "arm64"
                            }
                          ],
                          "signing_pubkey_hex": "abc"
                        }
                        """.trimIndent()
                    )
                    else -> MockResponse().setResponseCode(404)
                }
            }
        }
        server.start(InetAddress.getByName("127.0.0.1"), 0)

        try {
            val store = createTestSecureStore(
                StoredCredentials(
                    bearerToken = "tok-approvals",
                    primaryServerUrl = server.url("/").toString().trimEnd('/'),
                    pinnedCaCertPem = rootCa.certificatePem(),
                )
            )
            val factory = GuardApiClientFactory(store, networkStateProvider = { false })
            val cache = InMemoryApprovalsCacheStore()
            val repo = ApprovalsRepository(
                apiServiceProvider = { factory.apiService() },
                cacheStore = cache,
                clock = { 1700000999000L },
            )

            val result = repo.refreshAll()
            assertTrue("Expected success, got $result", result.isSuccess)
            val snapshot = result.getOrThrow()

            assertEquals(1, snapshot.approvals.size)
            assertEquals("InstallBlocked", snapshot.approvals.first().eventKind)
            // Admin account must be filtered out defensively.
            assertEquals(1, snapshot.unassignedAccounts.size)
            assertEquals("sam", snapshot.unassignedAccounts.first().username)
            assertEquals(OsFamily.Windows, snapshot.machineOsMap["pc-win"])
            assertEquals(OsFamily.MacOs, snapshot.machineOsMap["pc-mac"])
            assertEquals(1, snapshot.profiles.size)
            assertEquals("Leo", snapshot.profiles.first().displayName)
            assertEquals(snapshot, cache.load())
        } finally {
            server.shutdown()
        }
    }

    @Test
    fun resolveApprovalAndBindAccountSerializeExactPayloadsAndHandleConflict() = runTest {
        val (rootCa, handshake) = createLocalTlsBundle()
        val server = MockWebServer().apply { useHttps(handshake.sslSocketFactory(), false) }
        server.start(InetAddress.getByName("127.0.0.1"), 0)

        try {
            server.enqueue(
                MockResponse()
                    .setResponseCode(200)
                    .setBody("""{"resolved":true,"id":42,"decision":"approve","event_kind":"InstallBlocked"}""")
            )
            server.enqueue(
                MockResponse()
                    .setResponseCode(409)
                    .setBody("""{"error":"Approval item #42 was already resolved","code":"conflict"}""")
            )
            server.enqueue(
                MockResponse()
                    .setResponseCode(200)
                    .setBody(
                        """{"bound":true,"machine_id":"pc-linux","os_user_id":"1001","profile_id":"leo","revision_id":"rev-9","pushed_machines":["pc-linux"]}"""
                    )
            )

            val store = createTestSecureStore(
                StoredCredentials(
                    bearerToken = "tok-actions",
                    primaryServerUrl = server.url("/").toString().trimEnd('/'),
                    pinnedCaCertPem = rootCa.certificatePem(),
                )
            )
            val factory = GuardApiClientFactory(store, networkStateProvider = { false })
            val repo = ApprovalsRepository(
                apiServiceProvider = { factory.apiService() },
                cacheStore = InMemoryApprovalsCacheStore(),
            )

            // 1. Resolve approve InstallBlocked
            val resolveOk = repo.resolveApproval(
                42L,
                ResolveApprovalRequest(
                    decision = "approve",
                    durationMinutes = 30L,
                    permanentWhitelist = true,
                ),
            )
            assertTrue(resolveOk.isSuccess)
            assertEquals("approve", resolveOk.getOrThrow().decision)
            val resolveReq = server.takeRequest()
            assertEquals("POST", resolveReq.method)
            assertEquals("/api/v1/approvals/42/resolve", resolveReq.path)
            assertEquals("Bearer tok-actions", resolveReq.getHeader("Authorization"))
            val decodedResolve = GuardJson.decodeFromString<ResolveApprovalRequest>(resolveReq.body.readUtf8())
            assertEquals("approve", decodedResolve.decision)
            assertEquals(30L, decodedResolve.durationMinutes)
            assertTrue(decodedResolve.permanentWhitelist)

            // 2. 409 Conflict surfaced cleanly
            val conflict = repo.resolveApproval(42L, ResolveApprovalRequest(decision = "deny"))
            assertTrue(conflict.isFailure)
            val ex = conflict.exceptionOrNull() as ApprovalsApiException
            assertEquals(409, ex.httpCode)
            assertTrue(ex.message!!.contains("already resolved"))
            server.takeRequest()

            // 3. Bind account
            val bindOk = repo.bindAccount(
                BindAccountRequest(
                    machineId = "pc-linux",
                    osUserId = "1001",
                    profileId = "leo",
                    username = "leo",
                )
            )
            assertTrue(bindOk.isSuccess)
            assertEquals("rev-9", bindOk.getOrThrow().revisionId)
            val bindReq = server.takeRequest()
            assertEquals("POST", bindReq.method)
            assertEquals("/api/v1/accounts/bind", bindReq.path)
            val decodedBind = GuardJson.decodeFromString<BindAccountRequest>(bindReq.body.readUtf8())
            assertEquals("pc-linux", decodedBind.machineId)
            assertEquals("1001", decodedBind.osUserId)
            assertEquals("leo", decodedBind.profileId)
        } finally {
            server.shutdown()
        }
    }
}
