package com.rustedkeyboard.tetherguard.data.repo

import com.google.crypto.tink.Aead
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.aead.AeadConfig
import com.google.crypto.tink.aead.PredefinedAeadParameters
import com.rustedkeyboard.tetherguard.data.api.GuardApiClientFactory
import com.rustedkeyboard.tetherguard.data.api.GuardJson
import com.rustedkeyboard.tetherguard.data.api.dto.PairRedeemRequest
import com.rustedkeyboard.tetherguard.data.local.InMemoryKeyValueBacking
import com.rustedkeyboard.tetherguard.data.local.SecureStore
import com.rustedkeyboard.tetherguard.data.local.StoredCredentials
import com.rustedkeyboard.tetherguard.data.local.TinkAeadCipher
import com.rustedkeyboard.tetherguard.security.CustomCaTrustHelper
import kotlinx.coroutines.test.runTest
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import java.net.InetAddress
import java.net.ServerSocket

class PairingRepositoryTest {

    companion object {
        @JvmStatic
        @BeforeClass
        fun registerTink() {
            AeadConfig.register()
        }

        private fun createTestSecureStore(initial: StoredCredentials = StoredCredentials()): SecureStore {
            val handle = KeysetHandle.generateNew(PredefinedAeadParameters.AES256_GCM)
            val aead = handle.getPrimitive(RegistryConfiguration.get(), Aead::class.java)
            return SecureStore(
                backing = InMemoryKeyValueBacking(),
                cipher = TinkAeadCipher(aead),
            ).apply {
                if (initial != StoredCredentials()) {
                    saveCredentials(initial)
                }
            }
        }

        private fun createLocalTlsBundle(): Pair<HeldCertificate, HandshakeCertificates> {
            val rootCa = HeldCertificate.Builder()
                .certificateAuthority(0)
                .commonName("TetherGuard Pair Test CA")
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

        private fun allocateUnusedLocalPort(): Int =
            ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }
    }

    @Test
    fun pairsSuccessfullyPersistsCredentialsAndSyncsOfflineTotp() = runTest {
        val (rootCa, handshake) = createLocalTlsBundle()
        val server = MockWebServer().apply { useHttps(handshake.sslSocketFactory(), false) }
        server.start(InetAddress.getByName("127.0.0.1"), 0)
        try {
            server.enqueue(
                MockResponse()
                    .setResponseCode(200)
                    .setBody(
                        """
                        {
                          "mode": "redeemed",
                          "parent": {"id": "parent_mom", "display_name": "Mom", "role": "admin"},
                          "token": "bearer_live_token_abc123",
                          "token_sha256": "1111111111111111111111111111111111111111111111111111111111111111",
                          "expires_at": 1900000000
                        }
                        """.trimIndent()
                    )
            )
            server.enqueue(
                MockResponse()
                    .setResponseCode(200)
                    .setBody(
                        """
                        {
                          "secret_base32": "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
                          "otpauth_uri": "otpauth://totp/TetherGuard-Offline:FamilyOverride?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
                          "qr_svg": "<svg/>",
                          "digits": 6,
                          "step_secs": 30
                        }
                        """.trimIndent()
                    )
            )

            val store = createTestSecureStore()
            val factory = GuardApiClientFactory(store, networkStateProvider = { false })
            val repo = PairingRepository(store, factory, networkStateProvider = { false })

            val payload = PairingPayload(
                publicUrl = "https://127.0.0.1:${server.port}",
                pairingToken = "one_time_qr_token_xyz",
                caCertPem = rootCa.certificatePem(),
                caSha256 = CustomCaTrustHelper.sha256FingerprintHex(rootCa.certificate),
            )

            val result = repo.pair(payload, deviceLabel = "Google Pixel 9")
            assertTrue("Expected PairingResult.Success, got $result", result is PairingResult.Success)
            val success = result as PairingResult.Success
            assertTrue(success.offlineTotpSynced)

            // Verify POST /api/v1/auth/pair request
            val pairReq = server.takeRequest()
            assertEquals("POST", pairReq.method)
            assertEquals("/api/v1/auth/pair", pairReq.path)
            assertNull(pairReq.getHeader("Authorization"))
            val decodedBody = GuardJson.decodeFromString<PairRedeemRequest>(pairReq.body.readUtf8())
            assertEquals("one_time_qr_token_xyz", decodedBody.token)
            assertEquals("Google Pixel 9", decodedBody.deviceLabel)

            // Verify opportunistic GET /api/v1/offline-totp used freshly minted token
            val totpReq = server.takeRequest()
            assertEquals("GET", totpReq.method)
            assertEquals("/api/v1/offline-totp", totpReq.path)
            assertEquals("Bearer bearer_live_token_abc123", totpReq.getHeader("Authorization"))

            // Verify SecureStore persisted everything
            val saved = store.loadCredentials()
            assertTrue(saved.isPaired)
            assertEquals("parent_mom", saved.parentId)
            assertEquals("Mom", saved.parentDisplayName)
            assertEquals("bearer_live_token_abc123", saved.bearerToken)
            assertEquals("1111111111111111111111111111111111111111111111111111111111111111", saved.tokenSha256)
            assertEquals("Google Pixel 9", saved.deviceLabel)
            assertEquals("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", saved.offlineTotpSecretBase32)
        } finally {
            server.shutdown()
        }
    }

    @Test
    fun returnsExpiredOrInvalidTokenOn401WithoutMutatingSecureStore() = runTest {
        val (rootCa, handshake) = createLocalTlsBundle()
        val server = MockWebServer().apply { useHttps(handshake.sslSocketFactory(), false) }
        server.start(InetAddress.getByName("127.0.0.1"), 0)
        try {
            server.enqueue(
                MockResponse()
                    .setResponseCode(401)
                    .setBody(
                        """{"error":"Unauthorized: Invalid, expired, or already-used pairing token","code":"unauthorized"}"""
                    )
            )
            val store = createTestSecureStore()
            val factory = GuardApiClientFactory(store, networkStateProvider = { false })
            val repo = PairingRepository(store, factory, networkStateProvider = { false })

            val payload = PairingPayload(
                publicUrl = "https://127.0.0.1:${server.port}",
                pairingToken = "expired_token",
                caCertPem = rootCa.certificatePem(),
            )

            val result = repo.pair(payload, deviceLabel = "Pixel 9")
            assertTrue("Expected Failure, got $result", result is PairingResult.Failure)
            val err = (result as PairingResult.Failure).error
            assertTrue("Expected ExpiredOrInvalidToken, got $err", err is PairingError.ExpiredOrInvalidToken)
            assertFalse(store.isPaired())
            assertNull(store.bearerToken())
        } finally {
            server.shutdown()
        }
    }

    @Test
    fun returnsTlsMismatchOnUntrustedCaAndFingerprintMismatchWithoutMutatingStore() = runTest {
        val (trustedCa, _) = createLocalTlsBundle()
        val (serverCa, serverHandshake) = createLocalTlsBundle()
        val server = MockWebServer().apply { useHttps(serverHandshake.sslSocketFactory(), false) }
        server.start(InetAddress.getByName("127.0.0.1"), 0)
        try {
            val store = createTestSecureStore()
            val factory = GuardApiClientFactory(store, networkStateProvider = { false })
            val repo = PairingRepository(store, factory, networkStateProvider = { false })

            // Case 1: Wrong CA cert
            val wrongCaResult = repo.pair(
                PairingPayload(
                    publicUrl = "https://127.0.0.1:${server.port}",
                    pairingToken = "tok-1",
                    caCertPem = trustedCa.certificatePem(),
                ),
                deviceLabel = "Pixel 9",
            )
            assertTrue(wrongCaResult is PairingResult.Failure)
            assertTrue((wrongCaResult as PairingResult.Failure).error is PairingError.TlsMismatch)
            assertFalse(store.isPaired())

            // Case 2: Right CA cert, wrong SHA-256 fingerprint pin
            val wrongPinResult = repo.pair(
                PairingPayload(
                    publicUrl = "https://127.0.0.1:${server.port}",
                    pairingToken = "tok-2",
                    caCertPem = serverCa.certificatePem(),
                    caSha256 = "f".repeat(64),
                ),
                deviceLabel = "Pixel 9",
            )
            assertTrue(wrongPinResult is PairingResult.Failure)
            assertTrue((wrongPinResult as PairingResult.Failure).error is PairingError.TlsMismatch)
            assertFalse(store.isPaired())
        } finally {
            server.shutdown()
        }
    }

    @Test
    fun failsOverFromUnreachableLanToWanDuringPairing() = runTest {
        val (lanCa, _) = createLocalTlsBundle()
        val (wanCa, wanHandshake) = createLocalTlsBundle()
        val wanServer = MockWebServer().apply { useHttps(wanHandshake.sslSocketFactory(), false) }
        wanServer.start(InetAddress.getByName("127.0.0.1"), 0)
        val deadLanPort = allocateUnusedLocalPort()
        try {
            wanServer.enqueue(
                MockResponse()
                    .setResponseCode(200)
                    .setBody(
                        """
                        {
                          "mode": "redeemed",
                          "parent": {"id": "parent_dad", "display_name": "Dad", "role": "admin"},
                          "token": "wan_session_token",
                          "token_sha256": "2222222222222222222222222222222222222222222222222222222222222222",
                          "expires_at": 1900000000
                        }
                        """.trimIndent()
                    )
            )
            wanServer.enqueue(MockResponse().setResponseCode(404)) // TOTP optional

            val wanTrustManager = CustomCaTrustHelper.buildTlsMaterials(
                pinnedCaCertPem = wanCa.certificatePem(),
            ).trustManager
            val store = createTestSecureStore()
            val factory = GuardApiClientFactory(
                secureStore = store,
                networkStateProvider = { true },
                wanTrustManagerOverride = wanTrustManager,
            )
            val repo = PairingRepository(
                secureStore = store,
                apiClientFactory = factory,
                networkStateProvider = { true },
                lanConnectTimeoutMs = 400,
                wanTrustManagerOverride = wanTrustManager,
            )

            val payload = PairingPayload(
                publicUrl = "https://127.0.0.1:${wanServer.port}",
                lanUrl = "https://127.0.0.1:$deadLanPort",
                pairingToken = "lan_failover_tok",
                caCertPem = lanCa.certificatePem(),
            )

            val result = repo.pair(payload, deviceLabel = "Samsung S24")
            assertTrue("Expected success via WAN failover, got $result", result is PairingResult.Success)
            assertEquals("wan_session_token", store.bearerToken())
            assertEquals("https://127.0.0.1:$deadLanPort", store.loadCredentials().lanServerUrl)
        } finally {
            wanServer.shutdown()
        }
    }

    @Test
    fun unpairRevokesRemoteSessionAndClearsSecureStore() = runTest {
        val (rootCa, handshake) = createLocalTlsBundle()
        val server = MockWebServer().apply { useHttps(handshake.sslSocketFactory(), false) }
        server.start(InetAddress.getByName("127.0.0.1"), 0)
        try {
            val hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            server.enqueue(
                MockResponse()
                    .setResponseCode(200)
                    .setBody("""{"revoked":true,"token_sha256":"$hash"}""")
            )
            val store = createTestSecureStore(
                StoredCredentials(
                    bearerToken = "active_bearer_token",
                    tokenSha256 = hash,
                    parentId = "parent_mom",
                    parentDisplayName = "Mom",
                    primaryServerUrl = "https://127.0.0.1:${server.port}",
                    pinnedCaCertPem = rootCa.certificatePem(),
                    offlineTotpSecretBase32 = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
                )
            )
            val factory = GuardApiClientFactory(store, networkStateProvider = { false })
            val repo = PairingRepository(store, factory, networkStateProvider = { false })

            val result = repo.unpairAndRevoke()
            assertEquals(UnpairResult.RevokedRemotelyAndCleared, result)

            val revokeReq = server.takeRequest()
            assertEquals("POST", revokeReq.method)
            assertEquals("/api/v1/auth/sessions/$hash/revoke", revokeReq.path)
            assertEquals("Bearer active_bearer_token", revokeReq.getHeader("Authorization"))

            assertFalse(store.isPaired())
            assertNull(store.bearerToken())
            assertEquals(StoredCredentials(), store.loadCredentials())
        } finally {
            server.shutdown()
        }
    }

    @Test
    fun unpairFallsBackToLogoutOn404AndStillClearsLocallyWhenOffline() = runTest {
        val (rootCa, handshake) = createLocalTlsBundle()
        val server = MockWebServer().apply { useHttps(handshake.sslSocketFactory(), false) }
        server.start(InetAddress.getByName("127.0.0.1"), 0)
        try {
            val hash = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            server.enqueue(MockResponse().setResponseCode(404).setBody("""{"error":"Not found","code":"not_found"}"""))
            server.enqueue(MockResponse().setResponseCode(200).setBody("""{"ok":true}"""))

            val store = createTestSecureStore(
                StoredCredentials(
                    bearerToken = "tok_for_fallback",
                    tokenSha256 = hash,
                    primaryServerUrl = "https://127.0.0.1:${server.port}",
                    pinnedCaCertPem = rootCa.certificatePem(),
                )
            )
            val factory = GuardApiClientFactory(store, networkStateProvider = { false })
            val repo = PairingRepository(store, factory, networkStateProvider = { false })

            val fallbackResult = repo.unpairAndRevoke()
            assertEquals(UnpairResult.RevokedRemotelyAndCleared, fallbackResult)
            assertEquals("/api/v1/auth/sessions/$hash/revoke", server.takeRequest().path)
            assertEquals("/api/v1/auth/logout", server.takeRequest().path)
            assertFalse(store.isPaired())
        } finally {
            server.shutdown()
        }

        // Now verify offline server still wipes local SecureStore cleanly.
        val deadPort = allocateUnusedLocalPort()
        val offlineStore = createTestSecureStore(
            StoredCredentials(
                bearerToken = "stale_token",
                tokenSha256 = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                primaryServerUrl = "https://127.0.0.1:$deadPort",
            )
        )
        val offlineFactory = GuardApiClientFactory(offlineStore, networkStateProvider = { false })
        val offlineRepo = PairingRepository(offlineStore, offlineFactory, networkStateProvider = { false })

        val offlineResult = offlineRepo.unpairAndRevoke()
        assertTrue(offlineResult is UnpairResult.ClearedLocallyRemoteFailed)
        assertFalse(offlineStore.isPaired())
        assertNull(offlineStore.bearerToken())
    }
}
