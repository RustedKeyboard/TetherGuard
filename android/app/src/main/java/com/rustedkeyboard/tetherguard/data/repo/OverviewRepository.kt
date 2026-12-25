package com.rustedkeyboard.tetherguard.data.repo

import com.rustedkeyboard.tetherguard.data.api.Clock
import com.rustedkeyboard.tetherguard.data.api.GuardApiService
import com.rustedkeyboard.tetherguard.data.api.GuardJson
import com.rustedkeyboard.tetherguard.data.api.dto.ActionRequest
import com.rustedkeyboard.tetherguard.data.api.dto.ActionResponse
import com.rustedkeyboard.tetherguard.data.api.dto.AllowInstallsClaims
import com.rustedkeyboard.tetherguard.data.api.dto.ServerErrorResponse
import com.rustedkeyboard.tetherguard.data.local.CachedOverviewSnapshot
import com.rustedkeyboard.tetherguard.data.local.OverviewCacheStore
import kotlinx.coroutines.CancellationException
import retrofit2.HttpException
import java.io.IOException

interface OverviewDataSource {
    suspend fun loadCached(): CachedOverviewSnapshot?
    suspend fun saveCache(snapshot: CachedOverviewSnapshot)
    suspend fun refreshOverview(): Result<CachedOverviewSnapshot>
    suspend fun sendKidAction(profileId: String, request: ActionRequest): Result<ActionResponse>
}

class OverviewApiException(
    message: String,
    val httpCode: Int? = null,
    cause: Throwable? = null,
) : Exception(message, cause)

/**
 * Single source of truth for the Overview dashboard: loads Room-cached snapshots immediately,
 * refreshes `/api/v1/overview` + unacknowledged `TamperDetected` alert flags from `/api/v1/alerts`,
 * and executes unified kid actions via `POST /api/v1/kids/{profile_id}/actions`.
 */
class OverviewRepository(
    private val apiServiceProvider: () -> GuardApiService,
    private val cacheStore: OverviewCacheStore,
    private val clock: Clock = Clock { System.currentTimeMillis() },
    private val onSnapshotUpdated: () -> Unit = {},
) : OverviewDataSource {

    override suspend fun loadCached(): CachedOverviewSnapshot? = cacheStore.load()

    override suspend fun saveCache(snapshot: CachedOverviewSnapshot) {
        cacheStore.save(snapshot)
        onSnapshotUpdated()
    }

    override suspend fun refreshOverview(): Result<CachedOverviewSnapshot> {
        val service = apiServiceProvider()
        val overview = try {
            service.getOverview()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            return Result.failure(classifyError(e))
        }

        val previous = cacheStore.load()
        val nowMs = clock.nowMillis()
        val nowSecs = nowMs / 1_000L

        // Fetch recent alerts (best-effort) to populate per-machine unacknowledged Tamper indicators.
        val tamperMachines = runCatching {
            service.getAlerts(limit = 50).alerts
                .asSequence()
                .filter { !it.acknowledged && it.eventKind.equals(TAMPER_EVENT_KIND, ignoreCase = true) }
                .map { it.machineId }
                .toSet()
        }.getOrElse { previous?.tamperMachineIds ?: emptySet() }

        // Preserve any still-active Install Mode countdown expiries across refreshes.
        val activeInstallExpiries = previous?.installModeExpiriesEpoch
            ?.filterValues { expiresAt -> expiresAt > nowSecs }
            ?: emptyMap()

        val snapshot = CachedOverviewSnapshot(
            overview = overview,
            tamperMachineIds = tamperMachines,
            installModeExpiriesEpoch = activeInstallExpiries,
            updatedAtMs = nowMs,
        )
        cacheStore.save(snapshot)
        onSnapshotUpdated()
        return Result.success(snapshot)
    }

    override suspend fun sendKidAction(
        profileId: String,
        request: ActionRequest,
    ): Result<ActionResponse> {
        return try {
            val response = apiServiceProvider().postKidAction(
                profileId = profileId,
                request = request,
            )
            Result.success(response)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Result.failure(classifyError(e))
        }
    }

    private fun classifyError(error: Throwable): OverviewApiException {
        return when (error) {
            is HttpException -> {
                val body = runCatching { error.response()?.errorBody()?.string() }.getOrNull()
                val parsed = body?.let {
                    runCatching { GuardJson.decodeFromString<ServerErrorResponse>(it) }.getOrNull()
                }
                val msg = parsed?.error?.takeIf { it.isNotBlank() }
                    ?: when (error.code()) {
                        401 -> "Session expired or revoked. Please re-pair this device."
                        403 -> "Action forbidden by server."
                        404 -> "Target kid profile or PC not found on server."
                        else -> "Server request failed (HTTP ${error.code()})."
                    }
                OverviewApiException(message = msg, httpCode = error.code(), cause = error)
            }
            is IOException -> OverviewApiException(
                message = error.message?.takeIf { it.isNotBlank() }
                    ?: "Network unavailable. Showing cached status.",
                cause = error,
            )
            else -> OverviewApiException(
                message = error.message?.takeIf { it.isNotBlank() } ?: "Unexpected error.",
                cause = error,
            )
        }
    }

    companion object {
        const val TAMPER_EVENT_KIND = "TamperDetected"

        fun extractInstallExpiryEpoch(response: ActionResponse): Long? {
            val claimsJson = response.token?.claimsJson ?: return null
            return runCatching {
                GuardJson.decodeFromString<AllowInstallsClaims>(claimsJson).expiresAtEpoch
            }.getOrNull()
        }
    }
}
