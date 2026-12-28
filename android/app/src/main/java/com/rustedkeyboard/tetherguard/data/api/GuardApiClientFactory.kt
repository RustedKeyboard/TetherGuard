package com.rustedkeyboard.tetherguard.data.api

import com.rustedkeyboard.tetherguard.data.local.SecureStore
import com.rustedkeyboard.tetherguard.security.CustomCaTrustHelper
import kotlinx.coroutines.flow.StateFlow
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import retrofit2.Retrofit
import retrofit2.converter.kotlinx.serialization.asConverterFactory
import java.util.concurrent.TimeUnit
import javax.net.ssl.X509TrustManager

/**
 * Builds and manages the shared OkHttp + Retrofit client bound to [SecureStore],
 * automatically applying Bearer auth injection, LAN/WAN failover, and optional custom CA pinning.
 */
class GuardApiClientFactory(
    private val secureStore: SecureStore,
    networkStateProvider: NetworkStateProvider,
    clock: Clock = Clock { System.currentTimeMillis() },
    lanConnectTimeoutMs: Int = FailoverInterceptor.DEFAULT_LAN_CONNECT_TIMEOUT_MS,
    lanCooldownMs: Long = FailoverInterceptor.DEFAULT_LAN_COOLDOWN_MS,
    requireHttps: Boolean = true,
    internal val wanTrustManagerOverride: X509TrustManager? = null,
) {
    private val lock = Any()
    private val authInterceptor = AuthHeaderInterceptor { secureStore.bearerToken() }
    val failoverInterceptor = FailoverInterceptor(
        endpointsProvider = {
            val creds = secureStore.credentials.value
            ServerEndpoints(
                primaryUrl = creds.primaryServerUrl,
                lanUrl = creds.lanServerUrl,
            )
        },
        networkStateProvider = networkStateProvider,
        clock = clock,
        lanConnectTimeoutMs = lanConnectTimeoutMs,
        lanCooldownMs = lanCooldownMs,
        requireHttps = requireHttps,
    )

    val activeRoute: StateFlow<EndpointRoute> = failoverInterceptor.activeRoute

    private data class TlsCacheKey(
        val primaryServerUrl: String?,
        val lanServerUrl: String?,
        val pinnedCaCertPem: String?,
        val pinnedCaSha256: String?,
    )

    private var cachedTlsSignature: TlsCacheKey? = null
    private var cachedClient: OkHttpClient? = null
    private var cachedWsClient: OkHttpClient? = null
    private var cachedService: GuardApiService? = null

    fun okHttpClient(): OkHttpClient = synchronized(lock) {
        ensureFreshClientLocked()
        cachedClient!!
    }

    /**
     * OkHttp client tuned for long-lived WebSocket subscriptions (`/api/v1/ws`):
     * disables read timeout and enables 25s ping keepalives answered by `guard-server`.
     */
    fun webSocketClient(): OkHttpClient = synchronized(lock) {
        ensureFreshClientLocked()
        cachedWsClient!!
    }

    fun apiService(): GuardApiService = synchronized(lock) {
        ensureFreshClientLocked()
        cachedService!!
    }

    private fun ensureFreshClientLocked() {
        val creds = secureStore.credentials.value
        val signature = TlsCacheKey(
            primaryServerUrl = creds.primaryServerUrl,
            lanServerUrl = creds.lanServerUrl,
            pinnedCaCertPem = creds.pinnedCaCertPem,
            pinnedCaSha256 = creds.pinnedCaSha256,
        )
        if (cachedClient != null && cachedTlsSignature == signature) {
            return
        }
        val tls = CustomCaTrustHelper.buildEndpointScopedTlsMaterials(
            primaryUrl = creds.primaryServerUrl,
            lanUrl = creds.lanServerUrl,
            pinnedCaCertPem = creds.pinnedCaCertPem,
            pinnedCaSha256 = creds.pinnedCaSha256,
            wanTrustManagerOverride = wanTrustManagerOverride,
        )
        val client = OkHttpClient.Builder()
            .sslSocketFactory(tls.sslSocketFactory, tls.trustManager)
            .addInterceptor(authInterceptor)
            .addInterceptor(failoverInterceptor)
            .connectTimeout(10, TimeUnit.SECONDS)
            .readTimeout(20, TimeUnit.SECONDS)
            .writeTimeout(20, TimeUnit.SECONDS)
            .build()

        val wsClient = client.newBuilder()
            .readTimeout(0, TimeUnit.MILLISECONDS)
            .pingInterval(WS_PING_INTERVAL_SECS, TimeUnit.SECONDS)
            .build()

        val retrofit = Retrofit.Builder()
            .baseUrl(FailoverInterceptor.PLACEHOLDER_BASE_URL)
            .client(client)
            .addConverterFactory(GuardJson.asConverterFactory(JSON_MEDIA_TYPE))
            .build()

        cachedTlsSignature = signature
        cachedClient = client
        cachedWsClient = wsClient
        cachedService = retrofit.create(GuardApiService::class.java)
    }

    companion object {
        private const val WS_PING_INTERVAL_SECS = 25L
        private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()
    }
}
