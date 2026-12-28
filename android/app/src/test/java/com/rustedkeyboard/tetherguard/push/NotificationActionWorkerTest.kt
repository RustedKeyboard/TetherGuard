package com.rustedkeyboard.tetherguard.push

import com.google.crypto.tink.Aead
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.aead.AeadConfig
import com.google.crypto.tink.aead.PredefinedAeadParameters
import com.rustedkeyboard.tetherguard.data.api.GuardApiClientFactory
import com.rustedkeyboard.tetherguard.data.api.GuardJson
import com.rustedkeyboard.tetherguard.data.api.dto.ResolveApprovalRequest
import com.rustedkeyboard.tetherguard.data.local.InMemoryKeyValueBacking
import com.rustedkeyboard.tetherguard.data.local.SecureStore
import com.rustedkeyboard.tetherguard.data.local.StoredCredentials
import com.rustedkeyboard.tetherguard.data.local.TinkAeadCipher
import kotlinx.coroutines.test.runTest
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
import java.net.ServerSocket

class NotificationActionWorkerTest {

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
                .commonName("TetherGuard Push Action Test CA")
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

        private fun unusedLocalPort(): Int =
            ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }
    }

    @Test
    fun executesApproveDenyLockAndClassifiesRetriesAndPermanentFailures() = runTest {
        val (rootCa, handshake) = createLocalTlsBundle()
        val server = MockWebServer().apply { useHttps(handshake.sslSocketFactory(), false) }
        server.start(InetAddress.getByName("127.0.0.1"), 0)

        try {
            val store = createTestSecureStore(
                StoredCredentials(
                    bearerToken = "tok-worker",
                    parentDisplayName = "Dad",
                    primaryServerUrl = "https://127.0.0.1:${server.port}",
                    pinnedCaCertPem = rootCa.certificatePem(),
                )
            )
            val factory = GuardApiClientFactory(store, networkStateProvider = { false })
            val executor = NotificationActionExecutor(
                apiServiceProvider = { factory.apiService() },
                actorNameProvider = { "Dad" },
            )

            // 1. Approve -> "Approved by Dad"
            server.enqueue(
                MockResponse().setResponseCode(200).setBody(
                    """{"resolved":true,"id":12,"decision":"approve","event_kind":"BonusRequested"}"""
                )
            )
            val approveRes = executor.execute(
                action = ShadeQuickAction.APPROVE,
                eventId = 12L,
                profileId = "leo",
                machineId = "pc-win",
                title = "Time Request • leo",
                runAttemptCount = 0,
            )
            assertEquals(ExecutionOutcome.SUCCESS, approveRes.outcome)
            assertEquals("Approved by Dad", approveRes.statusText)
            val approveReq = server.takeRequest()
            assertEquals("/api/v1/approvals/12/resolve", approveReq.path)
            val parsedApprove = GuardJson.decodeFromString<ResolveApprovalRequest>(approveReq.body.readUtf8())
            assertEquals("approve", parsedApprove.decision)
            assertFalse(
                "Shade Approve quick action must default to permanentWhitelist = false",
                parsedApprove.permanentWhitelist,
            )

            // 2. Deny -> "Denied by Dad"
            server.enqueue(
                MockResponse().setResponseCode(200).setBody(
                    """{"resolved":true,"id":13,"decision":"deny","event_kind":"DnsBlocked"}"""
                )
            )
            val denyRes = executor.execute(
                action = ShadeQuickAction.DENY,
                eventId = 13L,
                profileId = "leo",
                machineId = "pc-win",
                title = "Blocked Domain • leo",
                runAttemptCount = 0,
            )
            assertEquals(ExecutionOutcome.SUCCESS, denyRes.outcome)
            assertEquals("Denied by Dad", denyRes.statusText)
            server.takeRequest()

            // 3. Lock PC -> "PC locked by Dad"
            server.enqueue(
                MockResponse().setResponseCode(200).setBody(
                    """{"action":"lock","profile_id":"leo","delivered_machines":["pc-win"]}"""
                )
            )
            val lockRes = executor.execute(
                action = ShadeQuickAction.LOCK_PC,
                eventId = 99L,
                profileId = "leo",
                machineId = "pc-win",
                title = "Critical Alert • leo",
                runAttemptCount = 0,
            )
            assertEquals(ExecutionOutcome.SUCCESS, lockRes.outcome)
            assertEquals("PC locked by Dad", lockRes.statusText)
            val lockReq = server.takeRequest()
            assertEquals("/api/v1/kids/leo/actions", lockReq.path)
            assertTrue(lockReq.body.readUtf8().contains("\"action\":\"lock\""))

            // 4. Transient HTTP 503 & 429 -> RETRY (until max attempts)
            server.enqueue(MockResponse().setResponseCode(503))
            assertEquals(
                ExecutionOutcome.RETRY,
                executor.execute(ShadeQuickAction.APPROVE, 14L, "leo", "pc-win", "Test", runAttemptCount = 0).outcome,
            )
            server.takeRequest()

            server.enqueue(MockResponse().setResponseCode(429))
            assertEquals(
                ExecutionOutcome.RETRY,
                executor.execute(ShadeQuickAction.APPROVE, 14L, "leo", "pc-win", "Test", runAttemptCount = 1).outcome,
            )
            server.takeRequest()

            // 5. Exhausted attempts on HTTP 503 -> PERMANENT_FAILURE
            server.enqueue(MockResponse().setResponseCode(503))
            assertEquals(
                ExecutionOutcome.PERMANENT_FAILURE,
                executor.execute(ShadeQuickAction.APPROVE, 14L, "leo", "pc-win", "Test", runAttemptCount = 4).outcome,
            )
            server.takeRequest()

            // 6. HTTP 409 already resolved -> PERMANENT_FAILURE
            server.enqueue(MockResponse().setResponseCode(409))
            val conflictRes = executor.execute(ShadeQuickAction.APPROVE, 14L, "leo", "pc-win", "Test", runAttemptCount = 0)
            assertEquals(ExecutionOutcome.PERMANENT_FAILURE, conflictRes.outcome)
            assertEquals("Already resolved", conflictRes.statusText)
            server.takeRequest()

            // 7. HTTP 401 -> PERMANENT_FAILURE
            server.enqueue(MockResponse().setResponseCode(401))
            assertEquals(
                ExecutionOutcome.PERMANENT_FAILURE,
                executor.execute(ShadeQuickAction.APPROVE, 14L, "leo", "pc-win", "Test", runAttemptCount = 0).outcome,
            )
            server.takeRequest()
        } finally {
            server.shutdown()
        }

        // 8. Unreachable server (IOException) -> RETRY
        val deadStore = createTestSecureStore(
            StoredCredentials(
                bearerToken = "tok-offline",
                primaryServerUrl = "https://127.0.0.1:${unusedLocalPort()}",
            )
        )
        val deadFactory = GuardApiClientFactory(deadStore, networkStateProvider = { false })
        val deadExecutor = NotificationActionExecutor(
            apiServiceProvider = { deadFactory.apiService() },
            actorNameProvider = { "Dad" },
        )
        assertEquals(
            ExecutionOutcome.RETRY,
            deadExecutor.execute(ShadeQuickAction.DENY, 15L, "leo", "pc-win", "Test", runAttemptCount = 0).outcome,
        )
    }
}
