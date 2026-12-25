package com.rustedkeyboard.tetherguard.data.repo

import com.google.crypto.tink.Aead
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.aead.AeadConfig
import com.google.crypto.tink.aead.PredefinedAeadParameters
import com.rustedkeyboard.tetherguard.data.api.GuardApiClientFactory
import com.rustedkeyboard.tetherguard.data.api.GuardJson
import com.rustedkeyboard.tetherguard.data.api.dto.PinSnapshotRequest
import com.rustedkeyboard.tetherguard.data.local.InMemoryAlertsCacheStore
import com.rustedkeyboard.tetherguard.data.local.InMemoryKeyValueBacking
import com.rustedkeyboard.tetherguard.data.local.SecureStore
import com.rustedkeyboard.tetherguard.data.local.StoredCredentials
import com.rustedkeyboard.tetherguard.data.local.TinkAeadCipher
import kotlinx.coroutines.test.runTest
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate
import okio.Buffer
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import java.net.InetAddress

class AlertsRepositoryTest {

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
                .commonName("TetherGuard Alerts Test CA")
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
    }

    @Test
    fun refreshesAlertsSnapshotsHandlesPinDeleteConflictLoadsJpegBytesAndSyncsTotp() = runTest {
        val (rootCa, handshake) = createLocalTlsBundle()
        val fakeJpeg = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0xFF.toByte(), 0xE0.toByte(), 0x11, 0x22, 0xFF.toByte(), 0xD9.toByte())
        var capturedPinBody: String? = null
        var capturedAuthOnImage: String? = null

        val server = MockWebServer().apply { useHttps(handshake.sslSocketFactory(), false) }
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                return when (request.path) {
                    "/api/v1/alerts?limit=200" -> MockResponse().setResponseCode(200).setBody(
                        """
                        {
                          "alerts": [
                            {
                              "id": 7,
                              "machine_id": "pc-win",
                              "profile_id": "leo",
                              "event_kind": "AlertTriggered",
                              "severity": "Critical",
                              "rule_id": "self_harm",
                              "alert_id": "al-7",
                              "created_at": 1700000100,
                              "acknowledged": false,
                              "payload_json": {
                                "source": "window_title",
                                "matched_term": "unalive",
                                "gloss": "Slang for self-harm/suicide",
                                "escalated": true,
                                "base_severity": "High",
                                "effective_severity": "Critical",
                                "window_score": 12
                              }
                            }
                          ]
                        }
                        """.trimIndent()
                    )
                    "/api/v1/snapshots" -> MockResponse().setResponseCode(200).setBody(
                        """
                        {
                          "snapshots": [
                            {
                              "alert_id": "al-7",
                              "machine_id": "pc-win",
                              "profile_id": "leo",
                              "rule_id": "self_harm",
                              "width": 1280,
                              "height": 720,
                              "created_at": 1700000100,
                              "pinned": false,
                              "file_name": "al-7.enc"
                            }
                          ]
                        }
                        """.trimIndent()
                    )
                    "/api/v1/kids" -> MockResponse().setResponseCode(200).setBody(
                        """{"revision_id":"rev-1","profiles":[]}"""
                    )
                    "/api/v1/alerts/7/ack" -> MockResponse().setResponseCode(200).setBody(
                        """{"ok":true,"id":7}"""
                    )
                    "/api/v1/snapshots/al-7/pin" -> {
                        capturedPinBody = request.body.readUtf8()
                        MockResponse().setResponseCode(200).setBody("""{"alert_id":"al-7","pinned":true}""")
                    }
                    "/api/v1/snapshots/al-7" -> MockResponse().setResponseCode(409).setBody(
                        """{"error":"Snapshot 'al-7' is pinned; unpin it before dismissing","code":"conflict"}"""
                    )
                    "/api/v1/snapshots/al-7/image" -> {
                        capturedAuthOnImage = request.getHeader("Authorization")
                        MockResponse()
                            .setResponseCode(200)
                            .setHeader("Content-Type", "image/jpeg")
                            .setBody(Buffer().write(fakeJpeg))
                    }
                    "/api/v1/offline-totp" -> MockResponse().setResponseCode(200).setBody(
                        """
                        {
                          "secret_base32": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
                          "otpauth_uri": "otpauth://totp/TetherGuard-Offline:FamilyOverride?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
                          "qr_svg": "<svg/>",
                          "digits": 6,
                          "step_secs": 30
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
                    bearerToken = "tok-alerts-secret",
                    primaryServerUrl = server.url("/").toString().trimEnd('/'),
                    pinnedCaCertPem = rootCa.certificatePem(),
                )
            )
            val factory = GuardApiClientFactory(store, networkStateProvider = { false })
            val cache = InMemoryAlertsCacheStore()
            val repo = AlertsRepository(
                apiServiceProvider = { factory.apiService() },
                cacheStore = cache,
                secureStore = store,
                clock = { 1700000999000L },
            )

            // 1. Refresh all metadata & cache
            val refreshed = repo.refreshAll().getOrThrow()
            assertEquals(1, refreshed.alerts.size)
            assertEquals(1, refreshed.snapshots.size)
            assertEquals(refreshed, cache.load())

            // 2. Acknowledge alert
            assertTrue(repo.ackAlert(7L).getOrThrow().ok)

            // 3. Pin snapshot
            assertTrue(repo.pinSnapshot("al-7", true).getOrThrow().pinned)
            val parsedPin = GuardJson.decodeFromString<PinSnapshotRequest>(capturedPinBody!!)
            assertTrue(parsedPin.pinned)

            // 4. Delete pinned snapshot -> 409 Conflict
            val delFail = repo.deleteSnapshot("al-7")
            assertTrue(delFail.isFailure)
            val ex = delFail.exceptionOrNull() as AlertsApiException
            assertEquals(409, ex.httpCode)
            assertTrue(ex.message!!.contains("pinned"))

            // 5. Load JPEG bytes in memory with Bearer auth
            val imgBytes = repo.loadSnapshotImageBytes("al-7").getOrThrow()
            assertEquals("Bearer tok-alerts-secret", capturedAuthOnImage)
            assertArrayEquals(fakeJpeg, imgBytes)

            // 6. Sync offline TOTP secret into SecureStore
            val totp = repo.syncOfflineTotpSecret().getOrThrow()
            assertEquals("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", totp.secretBase32)
            assertEquals("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", store.loadCredentials().offlineTotpSecretBase32)
        } finally {
            server.shutdown()
        }
    }
}
