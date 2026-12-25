package com.rustedkeyboard.tetherguard.data.repo

import com.rustedkeyboard.tetherguard.data.api.Clock
import com.rustedkeyboard.tetherguard.data.api.GuardApiService
import com.rustedkeyboard.tetherguard.data.api.GuardJson
import com.rustedkeyboard.tetherguard.data.api.dto.AckAlertResponse
import com.rustedkeyboard.tetherguard.data.api.dto.DeleteSnapshotResponse
import com.rustedkeyboard.tetherguard.data.api.dto.OfflineTotpResponse
import com.rustedkeyboard.tetherguard.data.api.dto.PinSnapshotRequest
import com.rustedkeyboard.tetherguard.data.api.dto.PinSnapshotResponse
import com.rustedkeyboard.tetherguard.data.api.dto.ServerErrorResponse
import com.rustedkeyboard.tetherguard.data.local.AlertsCacheStore
import com.rustedkeyboard.tetherguard.data.local.CachedAlertsSnapshot
import com.rustedkeyboard.tetherguard.data.local.SecureStore
import kotlinx.coroutines.CancellationException
import retrofit2.HttpException
import java.io.IOException

class AlertsApiException(
    message: String,
    val httpCode: Int? = null,
    cause: Throwable? = null,
) : Exception(message, cause)

interface AlertsDataSource {
    suspend fun loadCached(): CachedAlertsSnapshot?
    suspend fun saveCache(snapshot: CachedAlertsSnapshot)
    suspend fun refreshAll(): Result<CachedAlertsSnapshot>
    suspend fun ackAlert(id: Long): Result<AckAlertResponse>
    suspend fun pinSnapshot(alertId: String, pinned: Boolean): Result<PinSnapshotResponse>
    suspend fun deleteSnapshot(alertId: String): Result<DeleteSnapshotResponse>
    suspend fun loadSnapshotImageBytes(alertId: String): Result<ByteArray>
    suspend fun syncOfflineTotpSecret(): Result<OfflineTotpResponse>
}

/**
 * Coordinates Safety Alerts, snapshot metadata/pinning/deletion, authenticated in-memory
 * snapshot JPEG retrieval (never written to disk or MediaStore), and optional offline TOTP sync.
 */
class AlertsRepository(
    private val apiServiceProvider: () -> GuardApiService,
    private val cacheStore: AlertsCacheStore,
    private val secureStore: SecureStore,
    private val clock: Clock = Clock { System.currentTimeMillis() },
) : AlertsDataSource {

    override suspend fun loadCached(): CachedAlertsSnapshot? = cacheStore.load()

    override suspend fun saveCache(snapshot: CachedAlertsSnapshot) {
        cacheStore.save(snapshot)
    }

    override suspend fun refreshAll(): Result<CachedAlertsSnapshot> {
        val service = apiServiceProvider()
        val alerts = try {
            service.getAlerts(limit = 200).alerts
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            return Result.failure(classifyError(e))
        }

        val previous = cacheStore.load()
        val snapshots = runCatching { service.getSnapshots().snapshots }
            .getOrElse { previous?.snapshots.orEmpty() }
        val profiles = runCatching { service.getKids().profiles }
            .getOrElse { previous?.profiles.orEmpty() }

        val snapshot = CachedAlertsSnapshot(
            alerts = alerts,
            snapshots = snapshots,
            profiles = profiles,
            updatedAtMs = clock.nowMillis(),
        )
        cacheStore.save(snapshot)
        return Result.success(snapshot)
    }

    override suspend fun ackAlert(id: Long): Result<AckAlertResponse> {
        return try {
            Result.success(apiServiceProvider().ackAlert(id = id))
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Result.failure(classifyError(e))
        }
    }

    override suspend fun pinSnapshot(
        alertId: String,
        pinned: Boolean,
    ): Result<PinSnapshotResponse> {
        return try {
            Result.success(
                apiServiceProvider().pinSnapshot(
                    alertId = alertId,
                    request = PinSnapshotRequest(pinned = pinned),
                )
            )
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Result.failure(classifyError(e))
        }
    }

    override suspend fun deleteSnapshot(alertId: String): Result<DeleteSnapshotResponse> {
        return try {
            Result.success(apiServiceProvider().deleteSnapshot(alertId = alertId))
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Result.failure(classifyError(e))
        }
    }

    override suspend fun loadSnapshotImageBytes(alertId: String): Result<ByteArray> {
        return try {
            val response = apiServiceProvider().getSnapshotImage(alertId = alertId)
            if (!response.isSuccessful) {
                val rawErr = runCatching { response.errorBody()?.string() }.getOrNull()
                return Result.failure(
                    AlertsApiException(
                        message = parseErrorMessage(response.code(), rawErr),
                        httpCode = response.code(),
                    )
                )
            }
            val bytes = response.body()?.bytes()
            if (bytes == null || bytes.isEmpty()) {
                return Result.failure(
                    AlertsApiException("Snapshot image response was empty.")
                )
            }
            Result.success(bytes)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Result.failure(classifyError(e))
        }
    }

    override suspend fun syncOfflineTotpSecret(): Result<OfflineTotpResponse> {
        return try {
            val totp = apiServiceProvider().getOfflineTotp()
            if (totp.secretBase32.isBlank()) {
                return Result.failure(
                    AlertsApiException("Server returned an empty offline TOTP secret.")
                )
            }
            secureStore.saveOfflineTotp(
                secretBase32 = totp.secretBase32.trim(),
                digits = totp.digits,
                stepSecs = totp.stepSecs,
            )
            Result.success(totp)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Result.failure(classifyError(e))
        }
    }

    private fun classifyError(error: Throwable): AlertsApiException {
        return when (error) {
            is HttpException -> {
                val body = runCatching { error.response()?.errorBody()?.string() }.getOrNull()
                AlertsApiException(
                    message = parseErrorMessage(error.code(), body),
                    httpCode = error.code(),
                    cause = error,
                )
            }
            is IOException -> AlertsApiException(
                message = error.message?.takeIf { it.isNotBlank() }
                    ?: "Network unavailable. Showing cached alerts.",
                cause = error,
            )
            else -> AlertsApiException(
                message = error.message?.takeIf { it.isNotBlank() } ?: "Unexpected error.",
                cause = error,
            )
        }
    }

    private fun parseErrorMessage(httpCode: Int, rawBody: String?): String {
        val parsed = rawBody?.let {
            runCatching { GuardJson.decodeFromString<ServerErrorResponse>(it) }.getOrNull()
        }
        return parsed?.error?.takeIf { it.isNotBlank() }
            ?: when (httpCode) {
                401 -> "Session expired or revoked. Please re-pair this device."
                403 -> "Action forbidden by server."
                404 -> "Alert or snapshot was not found on server."
                409 -> "Snapshot is pinned; unpin it before deleting."
                else -> "Server request failed (HTTP $httpCode)."
            }
    }
}
