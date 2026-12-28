package com.rustedkeyboard.tetherguard.data.api

import com.google.crypto.tink.Aead
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.aead.AeadConfig
import com.google.crypto.tink.aead.PredefinedAeadParameters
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
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import javax.net.ssl.SSLHandshakeException

class FailoverAndTlsClientTest {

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
                .commonName("TetherGuard Test Root CA")
                .build()
            val localhostIp = InetAddress.getByName("127.0.0.1").hostAddress!!
            val serverCert = HeldCertificate.Builder()
                .commonName("localhost")
                .addSubjectAlternativeName("localhost")
                .addSubjectAlternativeName(localhostIp)
                .signedBy(rootCa)
                .build()
            val serverHandshake = HandshakeCertificates.Builder()
                .heldCertificate(serverCert, rootCa.certificate)
                .build()
            return rootCa to serverHandshake
        }

        private fun allocateUnusedLocalPort(): Int {
            return ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }
        }
    }

    @Test
    fun wifiPrefersHealthyLanAndInjectsBearerToken() = runTest {
        val (lanCa, lanHandshake) = createLocalTlsBundle()
        val (wanCa, wanHandshake) = createLocalTlsBundle()
        val lanServer = MockWebServer().apply { useHttps(lanHandshake.sslSocketFactory(), false) }
        val wanServer = MockWebServer().apply { useHttps(wanHandshake.sslSocketFactory(), false) }
        lanServer.start(InetAddress.getByName("127.0.0.1"), 0)
        wanServer.start(InetAddress.getByName("127.0.0.1"), 0)
        try {
            lanServer.enqueue(
                MockResponse()
                    .setResponseCode(200)
                    .setBody("""{"id":"parent_mom","display_name":"Mom","role":"admin","parents":[]}""")
            )
            val store = createTestSecureStore(
                StoredCredentials(
                    bearerToken = "super-secret-bearer",
                    primaryServerUrl = "https://127.0.0.1:${wanServer.port}",
                    lanServerUrl = "https://127.0.0.1:${lanServer.port}",
                    pinnedCaCertPem = lanCa.certificatePem(),
                    pinnedCaSha256 = CustomCaTrustHelper.sha256FingerprintHex(lanCa.certificate),
                )
            )
            val factory = GuardApiClientFactory(
                secureStore = store,
                networkStateProvider = { true }, // On Wi-Fi
                wanTrustManagerOverride = CustomCaTrustHelper.buildTlsMaterials(
                    pinnedCaCertPem = wanCa.certificatePem(),
                ).trustManager,
            )

            val me = factory.apiService().authMe()
            assertEquals("parent_mom", me.id)
            assertEquals(EndpointRoute.LAN, factory.activeRoute.value)
            assertEquals(1, lanServer.requestCount)
            assertEquals(0, wanServer.requestCount)

            val recorded = lanServer.takeRequest()
            assertEquals("Bearer super-secret-bearer", recorded.getHeader("Authorization"))
            assertEquals("/api/v1/auth/me", recorded.path)
        } finally {
            lanServer.shutdown()
            wanServer.shutdown()
        }
    }

    @Test
    fun wifiFailsOverToWanOnUnreachableLanAndRespectsCooldown() = runTest {
        val (lanCa, lanHandshake) = createLocalTlsBundle()
        val (wanCa, wanHandshake) = createLocalTlsBundle()
        val wanServer = MockWebServer().apply { useHttps(wanHandshake.sslSocketFactory(), false) }
        wanServer.start(InetAddress.getByName("127.0.0.1"), 0)
        val deadLanPort = allocateUnusedLocalPort()
        try {
            val meJson = """{"id":"parent_dad","display_name":"Dad","role":"admin","parents":[]}"""
            wanServer.enqueue(MockResponse().setResponseCode(200).setBody(meJson))
            wanServer.enqueue(MockResponse().setResponseCode(200).setBody(meJson))

            var fakeNowMs = 100_000L
            val store = createTestSecureStore(
                StoredCredentials(
                    bearerToken = "dad-token-123",
                    primaryServerUrl = "https://127.0.0.1:${wanServer.port}/prefix",
                    lanServerUrl = "https://127.0.0.1:$deadLanPort",
                    pinnedCaCertPem = lanCa.certificatePem(),
                )
            )
            val factory = GuardApiClientFactory(
                secureStore = store,
                networkStateProvider = { true }, // On Wi-Fi
                clock = { fakeNowMs },
                lanConnectTimeoutMs = 500,
                lanCooldownMs = 30_000L,
                wanTrustManagerOverride = CustomCaTrustHelper.buildTlsMaterials(
                    pinnedCaCertPem = wanCa.certificatePem(),
                ).trustManager,
            )

            // 1st request: tries unreachable LAN -> fails over transparently to WAN.
            val first = factory.apiService().authMe()
            assertEquals("parent_dad", first.id)
            assertEquals(EndpointRoute.WAN, factory.activeRoute.value)
            val req1 = wanServer.takeRequest()
            assertEquals("/prefix/api/v1/auth/me", req1.path)
            assertEquals("Bearer dad-token-123", req1.getHeader("Authorization"))

            // 2nd request within cooldown: goes directly to WAN without retrying LAN.
            fakeNowMs += 5_000L
            val second = factory.apiService().authMe()
            assertEquals("parent_dad", second.id)
            assertEquals(2, wanServer.requestCount)

            // Bring a real LAN server up on a new port, advance past cooldown, and verify LAN recovery.
            val liveLan = MockWebServer().apply { useHttps(lanHandshake.sslSocketFactory(), false) }
            liveLan.start(InetAddress.getByName("127.0.0.1"), 0)
            try {
                liveLan.enqueue(MockResponse().setResponseCode(200).setBody(meJson))
                store.updateServerUrls(
                    primaryServerUrl = "https://127.0.0.1:${wanServer.port}/prefix",
                    lanServerUrl = "https://127.0.0.1:${liveLan.port}",
                )
                fakeNowMs += 31_000L

                val third = factory.apiService().authMe()
                assertEquals("parent_dad", third.id)
                assertEquals(EndpointRoute.LAN, factory.activeRoute.value)
                assertEquals(1, liveLan.requestCount)
                assertEquals(2, wanServer.requestCount)
            } finally {
                liveLan.shutdown()
            }
        } finally {
            wanServer.shutdown()
        }
    }

    @Test
    fun cellularSkipsLanAndPublicEndpointsDoNotSendBearerToken() = runTest {
        val (lanCa, lanHandshake) = createLocalTlsBundle()
        val (wanCa, wanHandshake) = createLocalTlsBundle()
        val lanServer = MockWebServer().apply { useHttps(lanHandshake.sslSocketFactory(), false) }
        val wanServer = MockWebServer().apply { useHttps(wanHandshake.sslSocketFactory(), false) }
        lanServer.start(InetAddress.getByName("127.0.0.1"), 0)
        wanServer.start(InetAddress.getByName("127.0.0.1"), 0)
        try {
            wanServer.enqueue(
                MockResponse()
                    .setResponseCode(200)
                    .setBody("""{"ok":true,"setup_required":false,"version":"0.1.0"}""")
            )
            wanServer.enqueue(
                MockResponse()
                    .setResponseCode(200)
                    .setBody(
                        """{"mode":"redeemed","parent":{"id":"p1","display_name":"Mom","role":"admin"},"token":"new-tok","token_sha256":"abc","expires_at":9999}"""
                    )
            )
            val store = createTestSecureStore(
                StoredCredentials(
                    bearerToken = "existing-secret-token",
                    primaryServerUrl = "https://127.0.0.1:${wanServer.port}",
                    lanServerUrl = "https://127.0.0.1:${lanServer.port}",
                    pinnedCaCertPem = lanCa.certificatePem(),
                )
            )
            val factory = GuardApiClientFactory(
                secureStore = store,
                networkStateProvider = { false }, // Cellular (not Wi-Fi)
                wanTrustManagerOverride = CustomCaTrustHelper.buildTlsMaterials(
                    pinnedCaCertPem = wanCa.certificatePem(),
                ).trustManager,
            )

            val health = factory.apiService().health()
            assertTrue(health.ok)
            assertEquals(0, lanServer.requestCount)
            assertEquals(EndpointRoute.WAN, factory.activeRoute.value)
            assertNull(wanServer.takeRequest().getHeader("Authorization"))

            val paired = factory.apiService().redeemPairing(PairRedeemRequest(token = "one-time"))
            assertEquals("new-tok", paired.token)
            assertNull(wanServer.takeRequest().getHeader("Authorization"))
        } finally {
            lanServer.shutdown()
            wanServer.shutdown()
        }
    }

    @Test
    fun separatesLanPinnedTrustFromWanSystemTrustWithZeroFallback() = runTest {
        val (lanCa, lanHandshake) = createLocalTlsBundle()
        val (wanCa, wanHandshake) = createLocalTlsBundle()
        val lanWithWrongWanCert = MockWebServer().apply { useHttps(wanHandshake.sslSocketFactory(), false) }
        val wanWithPrivateLanCert = MockWebServer().apply { useHttps(lanHandshake.sslSocketFactory(), false) }
        lanWithWrongWanCert.start(InetAddress.getByName("127.0.0.1"), 0)
        wanWithPrivateLanCert.start(InetAddress.getByName("127.0.0.1"), 0)
        try {
            val wanTrustManager = CustomCaTrustHelper.buildTlsMaterials(
                pinnedCaCertPem = wanCa.certificatePem(),
            ).trustManager

            // 1. Pinned LAN endpoint MUST reject a cert signed only by the WAN CA (no fallback!).
            val lanStore = createTestSecureStore(
                StoredCredentials(
                    primaryServerUrl = "https://127.0.0.1:${wanWithPrivateLanCert.port}",
                    lanServerUrl = "https://127.0.0.1:${lanWithWrongWanCert.port}",
                    pinnedCaCertPem = lanCa.certificatePem(),
                )
            )
            val factory = GuardApiClientFactory(
                secureStore = lanStore,
                networkStateProvider = { true }, // Wi-Fi tries LAN first, then falls over to WAN
                wanTrustManagerOverride = wanTrustManager,
            )
            // Both LAN (presented WAN cert) and WAN (presented LAN cert) MUST fail TLS verification.
            val bothRejectedErr = runCatching { factory.apiService().health() }.exceptionOrNull()
            assertTrue(
                "Expected SSLHandshakeException when LAN gets WAN cert and WAN gets LAN cert, got $bothRejectedErr",
                bothRejectedErr is SSLHandshakeException,
            )

            // 2. Cellular routes directly to WAN; WAN MUST reject a private LAN CA cert.
            val wanOnlyFactory = GuardApiClientFactory(
                secureStore = lanStore,
                networkStateProvider = { false }, // Cellular -> WAN directly
                wanTrustManagerOverride = wanTrustManager,
            )
            val wanErr = runCatching { wanOnlyFactory.apiService().health() }.exceptionOrNull()
            assertTrue(
                "Expected SSLHandshakeException when WAN presents private LAN CA, got $wanErr",
                wanErr is SSLHandshakeException,
            )
        } finally {
            lanWithWrongWanCert.shutdown()
            wanWithPrivateLanCert.shutdown()
        }
    }

    @Test
    fun rejectsUntrustedCaAndCleartextHttpUrls() = runTest {
        val (trustedCa, _) = createLocalTlsBundle()
        val (_, untrustedServerHandshake) = createLocalTlsBundle()
        val untrustedServer =
            MockWebServer().apply { useHttps(untrustedServerHandshake.sslSocketFactory(), false) }
        untrustedServer.start(InetAddress.getByName("127.0.0.1"), 0)
        try {
            val storeWithDifferentCa = createTestSecureStore(
                StoredCredentials(
                    primaryServerUrl = "https://127.0.0.1:${untrustedServer.port}",
                    pinnedCaCertPem = trustedCa.certificatePem(),
                )
            )
            val factory = GuardApiClientFactory(
                secureStore = storeWithDifferentCa,
                networkStateProvider = { false },
            )
            val tlsError = runCatching { factory.apiService().health() }.exceptionOrNull()
            assertTrue(
                "Expected SSLHandshakeException for untrusted CA, got $tlsError",
                tlsError is SSLHandshakeException,
            )

            // Verify cleartext http:// URLs are blocked when requireHttps=true (production default).
            storeWithDifferentCa.updateServerUrls(
                primaryServerUrl = "http://192.168.1.50:8443",
                lanServerUrl = null,
            )
            val cleartextError = runCatching { factory.apiService().health() }.exceptionOrNull()
            assertTrue(
                "Expected IOException blocking cleartext HTTP, got $cleartextError",
                cleartextError is IOException && cleartextError.message?.contains("Cleartext") == true,
            )
        } finally {
            untrustedServer.shutdown()
        }
    }

    @Test
    fun rejectsMismatchedSha256PinEvenWhenCaCertMatches() = runTest {
        val (rootCa, serverHandshake) = createLocalTlsBundle()
        val server = MockWebServer().apply { useHttps(serverHandshake.sslSocketFactory(), false) }
        server.start(InetAddress.getByName("127.0.0.1"), 0)
        try {
            val store = createTestSecureStore(
                StoredCredentials(
                    primaryServerUrl = "https://127.0.0.1:${server.port}",
                    pinnedCaCertPem = rootCa.certificatePem(),
                    pinnedCaSha256 = "0".repeat(64), // Wrong SHA-256 fingerprint
                )
            )
            val factory = GuardApiClientFactory(
                secureStore = store,
                networkStateProvider = { false },
            )
            val err = runCatching { factory.apiService().health() }.exceptionOrNull()
            assertTrue("Expected SSLHandshakeException on pin mismatch, got $err", err is SSLHandshakeException)
        } finally {
            server.shutdown()
        }
    }
}
