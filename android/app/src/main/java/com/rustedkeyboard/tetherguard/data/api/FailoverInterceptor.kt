package com.rustedkeyboard.tetherguard.data.api

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.Interceptor
import okhttp3.Request
import okhttp3.Response
import java.io.IOException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

enum class EndpointRoute {
    LAN,
    WAN,
    UNCONFIGURED,
}

data class ServerEndpoints(
    val primaryUrl: String?,
    val lanUrl: String?,
)

fun interface NetworkStateProvider {
    fun isOnWifi(): Boolean
}

class AndroidNetworkStateProvider(context: Context) : NetworkStateProvider {
    private val connectivityManager =
        context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager

    override fun isOnWifi(): Boolean {
        val activeNetwork = connectivityManager.activeNetwork ?: return false
        val capabilities = connectivityManager.getNetworkCapabilities(activeNetwork) ?: return false
        return capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
    }
}

fun interface Clock {
    fun nowMillis(): Long
}

/**
 * Dynamically rewrites Retrofit placeholder URLs (`https://tetherguard.invalid/...`) to the active
 * `guard-server` endpoint with automatic LAN-first / WAN-fallback routing:
 *
 * - On Wi-Fi with a configured `lanUrl` outside cooldown: tries `lanUrl` first with a short connect
 *   timeout (`lanConnectTimeoutMs`). Any HTTP response confirms reachability on LAN.
 * - On a network/connection [IOException] against LAN: enters cooldown (`lanCooldownMs`) and
 *   transparently retries the request against `primaryUrl` (WAN / Cloudflare Tunnel).
 * - Off Wi-Fi, without a LAN URL, or during cooldown: routes directly to `primaryUrl`.
 */
class FailoverInterceptor(
    private val endpointsProvider: () -> ServerEndpoints,
    private val networkStateProvider: NetworkStateProvider,
    private val clock: Clock = Clock { System.currentTimeMillis() },
    private val lanConnectTimeoutMs: Int = DEFAULT_LAN_CONNECT_TIMEOUT_MS,
    private val lanCooldownMs: Long = DEFAULT_LAN_COOLDOWN_MS,
    private val requireHttps: Boolean = true,
) : Interceptor {
    private val lanCooldownUntilMs = AtomicLong(0L)
    private val _activeRoute = MutableStateFlow(EndpointRoute.UNCONFIGURED)
    val activeRoute: StateFlow<EndpointRoute> = _activeRoute.asStateFlow()

    fun resetLanCooldown() {
        lanCooldownUntilMs.set(0L)
    }

    override fun intercept(chain: Interceptor.Chain): Response {
        val original = chain.request()
        val endpoints = endpointsProvider()
        val primary = parseAndValidateBaseUrl(endpoints.primaryUrl, label = "primary")
        val lan = parseAndValidateBaseUrl(endpoints.lanUrl, label = "LAN")

        if (primary == null && lan == null) {
            _activeRoute.value = EndpointRoute.UNCONFIGURED
            throw IOException("No TetherGuard server URL is configured")
        }

        val now = clock.nowMillis()
        val shouldTryLanFirst = networkStateProvider.isOnWifi() &&
            lan != null &&
            now >= lanCooldownUntilMs.get()

        if (shouldTryLanFirst) {
            val lanRequest = rewriteRequest(original, lan!!)
            val lanChain = chain.withConnectTimeout(lanConnectTimeoutMs, TimeUnit.MILLISECONDS)
            try {
                val response = lanChain.proceed(lanRequest)
                lanCooldownUntilMs.set(0L)
                _activeRoute.value = EndpointRoute.LAN
                return response
            } catch (lanFailure: IOException) {
                lanCooldownUntilMs.set(clock.nowMillis() + lanCooldownMs)
                if (primary != null) {
                    val wanRequest = rewriteRequest(original, primary)
                    _activeRoute.value = EndpointRoute.WAN
                    return chain.proceed(wanRequest)
                }
                throw lanFailure
            }
        }

        val target = primary ?: lan!!
        _activeRoute.value = if (primary != null) EndpointRoute.WAN else EndpointRoute.LAN
        return chain.proceed(rewriteRequest(original, target))
    }

    private fun parseAndValidateBaseUrl(raw: String?, label: String): HttpUrl? {
        val trimmed = raw?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        val parsed = trimmed.toHttpUrlOrNull()
            ?: throw IOException("Invalid $label server URL")
        if (requireHttps && !parsed.isHttps) {
            throw IOException("Cleartext HTTP is not permitted for $label server URL; use HTTPS")
        }
        return parsed
    }

    companion object {
        const val PLACEHOLDER_BASE_URL = "https://tetherguard.invalid/"
        const val DEFAULT_LAN_CONNECT_TIMEOUT_MS = 2_000
        const val DEFAULT_LAN_COOLDOWN_MS = 30_000L

        internal fun rewriteRequest(original: Request, targetBase: HttpUrl): Request {
            val rewrittenUrl = rewriteUrl(original.url, targetBase)
            return original.newBuilder()
                .url(rewrittenUrl)
                .build()
        }

        internal fun rewriteUrl(original: HttpUrl, targetBase: HttpUrl): HttpUrl {
            val baseSegments = targetBase.encodedPathSegments.filter { it.isNotEmpty() }
            val reqSegments = original.encodedPathSegments.filter { it.isNotEmpty() }

            val builder = targetBase.newBuilder()
                .encodedPath("/")
            for (segment in baseSegments) {
                builder.addEncodedPathSegment(segment)
            }
            for (segment in reqSegments) {
                builder.addEncodedPathSegment(segment)
            }
            builder.encodedQuery(original.encodedQuery)
            builder.encodedFragment(original.encodedFragment)
            return builder.build()
        }
    }
}
