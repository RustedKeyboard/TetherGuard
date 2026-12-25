package com.rustedkeyboard.tetherguard.data.api

import com.rustedkeyboard.tetherguard.data.api.dto.ServerEvent
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

sealed interface WebSocketConnectionState {
    data object Disconnected : WebSocketConnectionState
    data object Connecting : WebSocketConnectionState
    data object Connected : WebSocketConnectionState
    data class Reconnecting(
        val attempt: Int,
        val delayMs: Long,
    ) : WebSocketConnectionState
    data object AuthRejected : WebSocketConnectionState
}

/**
 * Abstraction for live `guard-server` `/api/v1/ws` event subscription so ViewModels and
 * repositories can be tested cleanly without opening real sockets.
 */
interface GuardEventStream {
    val connectionState: StateFlow<WebSocketConnectionState>
    val events: SharedFlow<ServerEvent>
    fun start()
    fun stop()
    fun reconnectNow()
}

/**
 * Resilient OkHttp WebSocket manager subscribing to `guard-server`'s `/api/v1/ws` event bus.
 *
 * Uses [GuardApiClientFactory.webSocketClient] so every WebSocket upgrade inherits Bearer auth
 * injection, LAN/WAN failover, custom CA pinning, and 25-second ping keepalives. Automatically
 * reconnects with capped exponential backoff on disconnects, and halts cleanly on HTTP 401.
 */
class GuardWebSocketManager(
    private val wsClientProvider: () -> OkHttpClient,
    private val isPairedProvider: () -> Boolean,
    private val wsUrl: String = DEFAULT_WS_URL,
    private val initialBackoffMs: Long = DEFAULT_INITIAL_BACKOFF_MS,
    private val maxBackoffMs: Long = DEFAULT_MAX_BACKOFF_MS,
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.IO),
) : GuardEventStream {

    private val lock = Any()
    private val running = AtomicBoolean(false)
    private val reconnectAttempt = AtomicInteger(0)

    private var activeSocket: WebSocket? = null
    private var reconnectJob: Job? = null

    private val _connectionState =
        MutableStateFlow<WebSocketConnectionState>(WebSocketConnectionState.Disconnected)
    override val connectionState: StateFlow<WebSocketConnectionState> = _connectionState.asStateFlow()

    private val _events = MutableSharedFlow<ServerEvent>(
        replay = 0,
        extraBufferCapacity = 64,
    )
    override val events: SharedFlow<ServerEvent> = _events.asSharedFlow()

    override fun start() {
        if (!isPairedProvider()) {
            stop()
            return
        }
        if (running.compareAndSet(false, true)) {
            reconnectAttempt.set(0)
            openSocket()
        } else if (_connectionState.value is WebSocketConnectionState.Disconnected) {
            reconnectAttempt.set(0)
            openSocket()
        }
    }

    override fun stop() {
        running.set(false)
        synchronized(lock) {
            reconnectJob?.cancel()
            reconnectJob = null
            activeSocket?.close(NORMAL_CLOSURE_CODE, "Client paused")
            activeSocket = null
        }
        reconnectAttempt.set(0)
        _connectionState.value = WebSocketConnectionState.Disconnected
    }

    override fun reconnectNow() {
        if (!isPairedProvider()) {
            stop()
            return
        }
        running.set(true)
        synchronized(lock) {
            reconnectJob?.cancel()
            reconnectJob = null
            activeSocket?.cancel()
            activeSocket = null
        }
        reconnectAttempt.set(0)
        openSocket()
    }

    private fun openSocket() {
        if (!running.get() || !isPairedProvider()) return
        val client = try {
            wsClientProvider()
        } catch (_: Exception) {
            scheduleReconnect(httpStatus = null)
            return
        }

        _connectionState.value = WebSocketConnectionState.Connecting
        val request = Request.Builder()
            .url(wsUrl)
            .build()

        val listener = object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                synchronized(lock) {
                    if (activeSocket !== webSocket) return
                }
                reconnectAttempt.set(0)
                _connectionState.value = WebSocketConnectionState.Connected
            }

            override fun onMessage(webSocket: WebSocket, text: String) {
                synchronized(lock) {
                    if (activeSocket !== webSocket) return
                }
                val parsed = runCatching {
                    GuardJson.decodeFromString<ServerEvent>(text)
                }.getOrNull() ?: return
                _events.tryEmit(parsed)
            }

            override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                webSocket.close(NORMAL_CLOSURE_CODE, null)
            }

            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                val wasActive = synchronized(lock) {
                    if (activeSocket === webSocket) {
                        activeSocket = null
                        true
                    } else {
                        false
                    }
                }
                if (!wasActive) return
                if (running.get()) {
                    scheduleReconnect(httpStatus = null)
                } else {
                    _connectionState.value = WebSocketConnectionState.Disconnected
                }
            }

            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                val wasActive = synchronized(lock) {
                    if (activeSocket === webSocket) {
                        activeSocket = null
                        true
                    } else {
                        false
                    }
                }
                if (!wasActive) return
                if (!running.get()) {
                    _connectionState.value = WebSocketConnectionState.Disconnected
                    return
                }
                scheduleReconnect(httpStatus = response?.code)
            }
        }

        synchronized(lock) {
            activeSocket?.cancel()
            activeSocket = client.newWebSocket(request, listener)
        }
    }

    private fun scheduleReconnect(httpStatus: Int?) {
        if (!running.get() || !isPairedProvider()) {
            _connectionState.value = WebSocketConnectionState.Disconnected
            return
        }
        if (httpStatus == 401 || httpStatus == 403) {
            running.set(false)
            _connectionState.value = WebSocketConnectionState.AuthRejected
            return
        }
        val attempt = reconnectAttempt.incrementAndGet()
        val delayMs = computeBackoffMs(
            attempt = attempt,
            initialBackoffMs = initialBackoffMs,
            maxBackoffMs = maxBackoffMs,
        )
        _connectionState.value = WebSocketConnectionState.Reconnecting(
            attempt = attempt,
            delayMs = delayMs,
        )
        synchronized(lock) {
            reconnectJob?.cancel()
            reconnectJob = scope.launch {
                delay(delayMs)
                if (running.get() && isPairedProvider()) {
                    openSocket()
                }
            }
        }
    }

    companion object {
        const val DEFAULT_WS_URL = "${FailoverInterceptor.PLACEHOLDER_BASE_URL}api/v1/ws"
        const val DEFAULT_INITIAL_BACKOFF_MS = 1_000L
        const val DEFAULT_MAX_BACKOFF_MS = 30_000L
        private const val NORMAL_CLOSURE_CODE = 1000

        /**
         * Deterministic capped exponential backoff:
         * attempt 1 -> 1s, 2 -> 2s, 3 -> 4s, 4 -> 8s, 5 -> 16s, 6+ -> 30s.
         */
        fun computeBackoffMs(
            attempt: Int,
            initialBackoffMs: Long = DEFAULT_INITIAL_BACKOFF_MS,
            maxBackoffMs: Long = DEFAULT_MAX_BACKOFF_MS,
        ): Long {
            val safeAttempt = attempt.coerceAtLeast(1)
            val shift = (safeAttempt - 1).coerceAtMost(10)
            val multiplier = 1L shl shift
            val raw = initialBackoffMs.coerceAtLeast(1L) * multiplier
            return raw.coerceAtMost(maxBackoffMs.coerceAtLeast(initialBackoffMs))
        }
    }
}
