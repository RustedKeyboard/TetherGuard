package com.rustedkeyboard.tetherguard.data.api

import com.google.crypto.tink.Aead
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.aead.AeadConfig
import com.google.crypto.tink.aead.PredefinedAeadParameters
import com.rustedkeyboard.tetherguard.data.api.dto.ServerEvent
import com.rustedkeyboard.tetherguard.data.api.dto.Severity
import com.rustedkeyboard.tetherguard.data.local.InMemoryKeyValueBacking
import com.rustedkeyboard.tetherguard.data.local.SecureStore
import com.rustedkeyboard.tetherguard.data.local.StoredCredentials
import com.rustedkeyboard.tetherguard.data.local.TinkAeadCipher
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import java.net.InetAddress

class GuardWebSocketManagerTest {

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
                .commonName("TetherGuard WS Test CA")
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
    }

    @Test
    fun exponentialBackoffCapsAt30Seconds() {
        val expected = listOf(1_000L, 2_000L, 4_000L, 8_000L, 16_000L, 30_000L, 30_000L)
        val actual = (1..7).map { attempt ->
            GuardWebSocketManager.computeBackoffMs(attempt)
        }
        assertEquals(expected, actual)
    }

    @Test
    fun connectsWithBearerAuthDecodesServerEventsAndIgnoresMalformedFrames() = runBlocking {
        val (rootCa, handshake) = createLocalTlsBundle()
        val server = MockWebServer().apply { useHttps(handshake.sslSocketFactory(), false) }
        server.start(InetAddress.getByName("127.0.0.1"), 0)

        val serverSocketReady = CompletableDeferred<WebSocket>()
        server.enqueue(
            MockResponse().withWebSocketUpgrade(
                object : WebSocketListener() {
                    override fun onOpen(webSocket: WebSocket, response: Response) {
                        serverSocketReady.complete(webSocket)
                    }

                    override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                        webSocket.close(code, reason)
                    }
                }
            )
        )

        val store = createTestSecureStore(
            StoredCredentials(
                bearerToken = "ws-bearer-secret-42",
                primaryServerUrl = server.url("/").toString().trimEnd('/'),
                pinnedCaCertPem = rootCa.certificatePem(),
            )
        )
        val factory = GuardApiClientFactory(
            secureStore = store,
            networkStateProvider = { false },
        )
        val manager = GuardWebSocketManager(
            wsClientProvider = { factory.webSocketClient() },
            isPairedProvider = { store.isPaired() },
            initialBackoffMs = 50L,
            maxBackoffMs = 200L,
        )

        try {
            val receivedEvents = mutableListOf<ServerEvent>()
            val collectorJob = launch {
                manager.events.take(4).toList(receivedEvents)
            }

            manager.start()

            withTimeout(5_000L) {
                manager.connectionState.first { it is WebSocketConnectionState.Connected }
            }
            val upgradeReq = server.takeRequest()
            assertEquals("/api/v1/ws", upgradeReq.path)
            assertEquals("Bearer ws-bearer-secret-42", upgradeReq.getHeader("Authorization"))

            val serverWs = withTimeout(5_000L) { serverSocketReady.await() }

            // Emit a malformed frame first to confirm the socket ignores it safely.
            serverWs.send("{not-valid-json")
            serverWs.send("""{"type":"unknown_future_event","foo":"bar"}""")

            // Now emit valid ServerEvent frames matching guard-server's wire format.
            serverWs.send(
                """{"type":"machine_status_changed","machine_id":"desk-win","online":true,"agent_version":"0.4.0","active_revision_id":"rev-1","last_seen_epoch":1700000100}"""
            )
            serverWs.send(
                """{"type":"alert_raised","id":7,"machine_id":"desk-linux","profile_id":"leo","event_kind":"TamperDetected","severity":"Critical","rule_id":"clock","alert_id":"al-7","summary":"Clock rollback","created_at":1700000101}"""
            )
            serverWs.send(
                """{"type":"audit_entry_added","seq":12,"actor_name":"Mom","action":"kid_action_grant_bonus","target":"leo","ts_epoch":1700000102}"""
            )
            serverWs.send(
                """{"type":"kid_telemetry_updated","machine_id":"desk-win","updated_at":1700000103}"""
            )

            withTimeout(5_000L) { collectorJob.join() }

            assertEquals(WebSocketConnectionState.Connected, manager.connectionState.value)
            assertEquals(4, receivedEvents.size)

            val machineEv = receivedEvents[0] as ServerEvent.MachineStatusChanged
            assertEquals("desk-win", machineEv.machineId)
            assertTrue(machineEv.online)
            assertEquals("0.4.0", machineEv.agentVersion)

            val alertEv = receivedEvents[1] as ServerEvent.AlertRaised
            assertEquals("desk-linux", alertEv.machineId)
            assertEquals("TamperDetected", alertEv.eventKind)
            assertEquals(Severity.Critical, alertEv.severity)

            val auditEv = receivedEvents[2] as ServerEvent.AuditEntryAdded
            assertEquals("Mom", auditEv.actorName)
            assertEquals("kid_action_grant_bonus", auditEv.action)
            assertEquals("leo", auditEv.target)

            val telemetryEv = receivedEvents[3] as ServerEvent.KidTelemetryUpdated
            assertEquals("desk-win", telemetryEv.machineId)
            assertEquals(1700000103L, telemetryEv.updatedAt)
        } finally {
            manager.stop()
            if (serverSocketReady.isCompleted) {
                serverSocketReady.await().close(1000, "Test complete")
            }
            server.shutdown()
        }
    }

    @Test
    fun reconnectsAfterUnexpectedServerCloseAndDeliversNextEvent() = runBlocking {
        val (rootCa, handshake) = createLocalTlsBundle()
        val server = MockWebServer().apply { useHttps(handshake.sslSocketFactory(), false) }
        server.start(InetAddress.getByName("127.0.0.1"), 0)

        val firstSocketReady = CompletableDeferred<WebSocket>()
        val secondSocketReady = CompletableDeferred<WebSocket>()

        server.enqueue(
            MockResponse().withWebSocketUpgrade(
                object : WebSocketListener() {
                    override fun onOpen(webSocket: WebSocket, response: Response) {
                        firstSocketReady.complete(webSocket)
                    }

                    override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                        webSocket.close(code, reason)
                    }
                }
            )
        )
        server.enqueue(
            MockResponse().withWebSocketUpgrade(
                object : WebSocketListener() {
                    override fun onOpen(webSocket: WebSocket, response: Response) {
                        secondSocketReady.complete(webSocket)
                    }

                    override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                        webSocket.close(code, reason)
                    }
                }
            )
        )

        val store = createTestSecureStore(
            StoredCredentials(
                bearerToken = "ws-reconnect-tok",
                primaryServerUrl = server.url("/").toString().trimEnd('/'),
                pinnedCaCertPem = rootCa.certificatePem(),
            )
        )
        val factory = GuardApiClientFactory(
            secureStore = store,
            networkStateProvider = { false },
        )
        val manager = GuardWebSocketManager(
            wsClientProvider = { factory.webSocketClient() },
            isPairedProvider = { store.isPaired() },
            initialBackoffMs = 50L,
            maxBackoffMs = 200L,
        )

        try {
            val eventDeferred = CompletableDeferred<ServerEvent>()
            val collectorJob = launch {
                eventDeferred.complete(manager.events.first())
            }

            manager.start()
            val firstWs = withTimeout(5_000L) { firstSocketReady.await() }
            withTimeout(5_000L) {
                manager.connectionState.first { it is WebSocketConnectionState.Connected }
            }

            // Force server-side closure to trigger automatic exponential-backoff reconnect.
            firstWs.close(1011, "Server restart")

            val secondWs = withTimeout(5_000L) { secondSocketReady.await() }
            withTimeout(5_000L) {
                manager.connectionState.first { it is WebSocketConnectionState.Connected }
            }
            secondWs.send(
                """{"type":"kid_telemetry_updated","machine_id":"macbook-kid","updated_at":1700000999}"""
            )

            val delivered = withTimeout(5_000L) { eventDeferred.await() }
            collectorJob.join()
            assertTrue(delivered is ServerEvent.KidTelemetryUpdated)
            assertEquals("macbook-kid", (delivered as ServerEvent.KidTelemetryUpdated).machineId)
            assertEquals(2, server.requestCount)
        } finally {
            manager.stop()
            if (secondSocketReady.isCompleted) {
                secondSocketReady.await().close(1000, "Test complete")
            }
            server.shutdown()
        }
    }

    @Test
    fun haltsWithAuthRejectedOnHttp401WithoutRetrying() = runBlocking {
        val (rootCa, handshake) = createLocalTlsBundle()
        val server = MockWebServer().apply { useHttps(handshake.sslSocketFactory(), false) }
        server.start(InetAddress.getByName("127.0.0.1"), 0)

        server.enqueue(
            MockResponse()
                .setResponseCode(401)
                .setBody("""{"error":"Session revoked","code":"unauthorized"}""")
        )
        // Second response should never be consumed if retries stop on 401.
        server.enqueue(MockResponse().setResponseCode(401))

        val store = createTestSecureStore(
            StoredCredentials(
                bearerToken = "revoked-token",
                primaryServerUrl = server.url("/").toString().trimEnd('/'),
                pinnedCaCertPem = rootCa.certificatePem(),
            )
        )
        val factory = GuardApiClientFactory(
            secureStore = store,
            networkStateProvider = { false },
        )
        val manager = GuardWebSocketManager(
            wsClientProvider = { factory.webSocketClient() },
            isPairedProvider = { store.isPaired() },
            initialBackoffMs = 50L,
            maxBackoffMs = 100L,
        )

        try {
            manager.start()
            withTimeout(5_000L) {
                manager.connectionState.first { it is WebSocketConnectionState.AuthRejected }
            }
            // Wait well past initialBackoffMs to prove no retry fires.
            kotlinx.coroutines.delay(250L)
            assertEquals(WebSocketConnectionState.AuthRejected, manager.connectionState.value)
            assertEquals(1, server.requestCount)
        } finally {
            manager.stop()
            server.shutdown()
        }
    }
}
