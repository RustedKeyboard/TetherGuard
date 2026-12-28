package com.rustedkeyboard.tetherguard.data.repo

import android.os.Build
import com.rustedkeyboard.tetherguard.data.api.AuthHeaderInterceptor
import com.rustedkeyboard.tetherguard.data.api.FailoverInterceptor
import com.rustedkeyboard.tetherguard.data.api.GuardApiClientFactory
import com.rustedkeyboard.tetherguard.data.api.GuardApiService
import com.rustedkeyboard.tetherguard.data.api.GuardJson
import com.rustedkeyboard.tetherguard.data.api.NetworkStateProvider
import com.rustedkeyboard.tetherguard.data.api.ServerEndpoints
import com.rustedkeyboard.tetherguard.data.api.dto.PairRedeemRequest
import com.rustedkeyboard.tetherguard.data.api.dto.ServerErrorResponse
import com.rustedkeyboard.tetherguard.data.local.SecureStore
import com.rustedkeyboard.tetherguard.data.local.SecureStoreException
import com.rustedkeyboard.tetherguard.data.local.StoredCredentials
import com.rustedkeyboard.tetherguard.security.CustomCaTrustHelper
import kotlinx.coroutines.CancellationException
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import retrofit2.HttpException
import retrofit2.Retrofit
import retrofit2.converter.kotlinx.serialization.asConverterFactory
import java.io.IOException
import java.security.cert.CertPathValidatorException
import java.security.cert.CertificateException
import java.util.concurrent.TimeUnit
import javax.net.ssl.X509TrustManager
import javax.net.ssl.SSLException

sealed interface PairingError {
    val userMessage: String

    data class InvalidInput(override val userMessage: String) : PairingError
    data class ExpiredOrInvalidToken(override val userMessage: String) : PairingError
    data class TlsMismatch(override val userMessage: String) : PairingError
    data class NetworkError(override val userMessage: String) : PairingError
    data class ServerError(
        val httpCode: Int,
        val serverCode: String?,
        override val userMessage: String,
    ) : PairingError
    data class StorageError(override val userMessage: String) : PairingError
}

sealed interface PairingResult {
    data class Success(
        val credentials: StoredCredentials,
        val offlineTotpSynced: Boolean,
    ) : PairingResult

    data class Failure(val error: PairingError) : PairingResult
}

sealed interface UnpairResult {
    data object RevokedRemotelyAndCleared : UnpairResult
    data class ClearedLocallyRemoteFailed(val reason: String) : UnpairResult
}

/**
 * Coordinates the `/api/v1/auth/pair` device-pairing handshake and one-tap server-side
 * session revocation + local Keystore cleanup.
 */
class PairingRepository(
    private val secureStore: SecureStore,
    private val apiClientFactory: GuardApiClientFactory,
    private val networkStateProvider: NetworkStateProvider,
    private val lanConnectTimeoutMs: Int = FailoverInterceptor.DEFAULT_LAN_CONNECT_TIMEOUT_MS,
    private val requireHttps: Boolean = true,
    private val onLocalDataCleared: suspend () -> Unit = {},
    private val wanTrustManagerOverride: X509TrustManager? = null,
) {
    suspend fun pairFromRawPayload(
        rawPayload: String,
        deviceLabel: String = defaultDeviceLabel(),
    ): PairingResult {
        val payload = try {
            PairingPayloadParser.parse(rawPayload, requireHttps = requireHttps)
        } catch (e: PairingPayloadException) {
            return PairingResult.Failure(PairingError.InvalidInput(e.message ?: "Invalid pairing QR payload"))
        }
        return pair(payload, deviceLabel)
    }

    suspend fun pair(
        payload: PairingPayload,
        deviceLabel: String = defaultDeviceLabel(),
    ): PairingResult {
        val cleanLabel = deviceLabel.trim().ifEmpty { DEFAULT_DEVICE_LABEL }
        val tls = try {
            CustomCaTrustHelper.buildEndpointScopedTlsMaterials(
                primaryUrl = payload.publicUrl,
                lanUrl = payload.lanUrl,
                pinnedCaCertPem = payload.caCertPem,
                pinnedCaSha256 = payload.caSha256,
                wanTrustManagerOverride = wanTrustManagerOverride,
            )
        } catch (e: Exception) {
            return PairingResult.Failure(
                PairingError.InvalidInput(e.message ?: "Invalid CA certificate or SHA-256 fingerprint")
            )
        }

        val failover = FailoverInterceptor(
            endpointsProvider = {
                ServerEndpoints(
                    primaryUrl = payload.publicUrl,
                    lanUrl = payload.lanUrl,
                )
            },
            networkStateProvider = networkStateProvider,
            lanConnectTimeoutMs = lanConnectTimeoutMs,
            requireHttps = requireHttps,
        )

        var pendingBearerToken: String? = null
        val ephemeralClient = OkHttpClient.Builder()
            .sslSocketFactory(tls.sslSocketFactory, tls.trustManager)
            .addInterceptor(AuthHeaderInterceptor { pendingBearerToken })
            .addInterceptor(failover)
            .connectTimeout(10, TimeUnit.SECONDS)
            .readTimeout(20, TimeUnit.SECONDS)
            .writeTimeout(20, TimeUnit.SECONDS)
            .build()

        val ephemeralService = Retrofit.Builder()
            .baseUrl(FailoverInterceptor.PLACEHOLDER_BASE_URL)
            .client(ephemeralClient)
            .addConverterFactory(GuardJson.asConverterFactory(JSON_MEDIA_TYPE))
            .build()
            .create(GuardApiService::class.java)

        val redeemed = try {
            ephemeralService.redeemPairing(
                PairRedeemRequest(
                    token = payload.pairingToken,
                    deviceLabel = cleanLabel,
                )
            )
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            return PairingResult.Failure(classifyPairingException(e))
        }

        // Best-effort offline TOTP sync if the QR payload did not embed an otpauth:// URI.
        var totpSecret = payload.offlineTotpSecretBase32
        var totpDigits = payload.offlineTotpDigits
        var totpStepSecs = payload.offlineTotpStepSecs
        var totpSynced = totpSecret != null

        if (totpSecret == null) {
            pendingBearerToken = redeemed.token
            val fetched = runCatching { ephemeralService.getOfflineTotp() }.getOrNull()
            if (fetched != null && fetched.secretBase32.isNotBlank()) {
                totpSecret = fetched.secretBase32.trim()
                totpDigits = fetched.digits
                totpStepSecs = fetched.stepSecs
                totpSynced = true
            }
        }

        val saved = try {
            secureStore.savePairingSession(
                parentId = redeemed.parent.id,
                parentDisplayName = redeemed.parent.displayName,
                parentRole = redeemed.parent.role,
                bearerToken = redeemed.token,
                tokenSha256 = redeemed.tokenSha256,
                tokenExpiresAt = redeemed.expiresAt,
                deviceLabel = cleanLabel,
                primaryServerUrl = payload.publicUrl,
                lanServerUrl = payload.lanUrl,
                pinnedCaCertPem = payload.caCertPem,
                pinnedCaSha256 = payload.caSha256,
                offlineTotpSecretBase32 = totpSecret,
                offlineTotpDigits = totpDigits,
                offlineTotpStepSecs = totpStepSecs,
            )
        } catch (e: SecureStoreException) {
            return PairingResult.Failure(
                PairingError.StorageError("Failed to save encrypted device credentials locally")
            )
        } finally {
            pendingBearerToken = null
        }

        apiClientFactory.failoverInterceptor.resetLanCooldown()
        return PairingResult.Success(
            credentials = saved,
            offlineTotpSynced = totpSynced,
        )
    }

    /**
     * Revokes the active session on `guard-server` and unconditionally wipes local credentials
     * from [SecureStore] (even if the server is offline or the token was already revoked).
     */
    suspend fun unpairAndRevoke(): UnpairResult {
        val current = secureStore.credentials.value
        if (!current.isPaired) {
            secureStore.clearAll()
            apiClientFactory.failoverInterceptor.resetLanCooldown()
            return UnpairResult.RevokedRemotelyAndCleared
        }

        return try {
            val service = apiClientFactory.apiService()
            val tokenHash = current.tokenSha256?.trim()?.takeIf { it.isNotEmpty() }
            if (tokenHash != null) {
                try {
                    service.revokeSession(tokenHash)
                    UnpairResult.RevokedRemotelyAndCleared
                } catch (e: HttpException) {
                    when (e.code()) {
                        401 -> UnpairResult.RevokedRemotelyAndCleared // Already revoked/expired on server
                        404 -> {
                            // Fall back to /api/v1/auth/logout if session hash wasn't matched.
                            service.logout()
                            UnpairResult.RevokedRemotelyAndCleared
                        }
                        else -> UnpairResult.ClearedLocallyRemoteFailed(
                            "Server returned HTTP ${e.code()} while revoking session; local credentials were wiped."
                        )
                    }
                }
            } else {
                service.logout()
                UnpairResult.RevokedRemotelyAndCleared
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: HttpException) {
            if (e.code() == 401) {
                UnpairResult.RevokedRemotelyAndCleared
            } else {
                UnpairResult.ClearedLocallyRemoteFailed(
                    "Server returned HTTP ${e.code()} while revoking session; local credentials were wiped."
                )
            }
        } catch (e: Exception) {
            val detail = if (isTlsError(e)) {
                "TLS verification failed while contacting server; local credentials were wiped."
            } else {
                "Server unreachable while revoking session; local credentials were wiped. Revoke the session in the Web UI if needed."
            }
            UnpairResult.ClearedLocallyRemoteFailed(detail)
        } finally {
            secureStore.clearAll()
            apiClientFactory.failoverInterceptor.resetLanCooldown()
            runCatching { onLocalDataCleared() }
        }
    }

    private fun classifyPairingException(error: Throwable): PairingError {
        if (error is HttpException) {
            val parsed = parseServerErrorBody(error)
            val serverMessage = parsed?.error?.takeIf { it.isNotBlank() }
                ?: "Server rejected pairing request (HTTP ${error.code()})"
            return if (error.code() == 401) {
                PairingError.ExpiredOrInvalidToken(
                    "Pairing code is invalid, expired, or already used. Generate a fresh QR code in TetherGuard and try again."
                )
            } else {
                PairingError.ServerError(
                    httpCode = error.code(),
                    serverCode = parsed?.code,
                    userMessage = serverMessage,
                )
            }
        }
        if (isTlsError(error)) {
            return PairingError.TlsMismatch(
                "TLS certificate verification failed. Confirm the server's HTTPS certificate or pinned CA certificate/SHA-256 fingerprint."
            )
        }
        if (error is IOException) {
            return PairingError.NetworkError(
                error.message?.takeIf { it.isNotBlank() }
                    ?: "Could not reach TetherGuard server. Check the URL and your network connection."
            )
        }
        return PairingError.NetworkError(
            error.message?.takeIf { it.isNotBlank() } ?: "Unexpected error during device pairing."
        )
    }

    private fun parseServerErrorBody(httpException: HttpException): ServerErrorResponse? {
        val raw = runCatching { httpException.response()?.errorBody()?.string() }.getOrNull()
            ?: return null
        return runCatching { GuardJson.decodeFromString<ServerErrorResponse>(raw) }.getOrNull()
    }

    private fun isTlsError(error: Throwable): Boolean {
        var current: Throwable? = error
        var depth = 0
        while (current != null && depth < 12) {
            if (current is SSLException ||
                current is CertificateException ||
                current is CertPathValidatorException
            ) {
                return true
            }
            current = current.cause
            depth++
        }
        return false
    }

    companion object {
        private const val DEFAULT_DEVICE_LABEL = "Parent Android Device"
        private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()

        fun defaultDeviceLabel(): String {
            val manufacturer = runCatching { Build.MANUFACTURER?.trim().orEmpty() }.getOrDefault("")
            val model = runCatching { Build.MODEL?.trim().orEmpty() }.getOrDefault("")
            if (manufacturer.isEmpty() && model.isEmpty()) return DEFAULT_DEVICE_LABEL
            val combined = if (model.startsWith(manufacturer, ignoreCase = true)) {
                model
            } else {
                "$manufacturer $model".trim()
            }
            return combined.replaceFirstChar { it.uppercase() }.ifBlank { DEFAULT_DEVICE_LABEL }
        }
    }
}
