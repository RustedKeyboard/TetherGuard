package com.rustedkeyboard.tetherguard.data.repo

import com.rustedkeyboard.tetherguard.data.api.Clock
import com.rustedkeyboard.tetherguard.data.api.GuardApiService
import com.rustedkeyboard.tetherguard.data.api.GuardJson
import com.rustedkeyboard.tetherguard.data.api.dto.ApprovalItem
import com.rustedkeyboard.tetherguard.data.api.dto.BindAccountRequest
import com.rustedkeyboard.tetherguard.data.api.dto.BindAccountResponse
import com.rustedkeyboard.tetherguard.data.api.dto.ResolveApprovalRequest
import com.rustedkeyboard.tetherguard.data.api.dto.ResolveApprovalResponse
import com.rustedkeyboard.tetherguard.data.api.dto.ServerErrorResponse
import com.rustedkeyboard.tetherguard.data.api.dto.UnassignedAccount
import com.rustedkeyboard.tetherguard.data.local.ApprovalsCacheStore
import com.rustedkeyboard.tetherguard.data.local.CachedApprovalsSnapshot
import kotlinx.coroutines.CancellationException
import retrofit2.HttpException
import java.io.IOException

class ApprovalsApiException(
    message: String,
    val httpCode: Int? = null,
    cause: Throwable? = null,
) : Exception(message, cause)

interface ApprovalsDataSource {
    suspend fun loadCached(): CachedApprovalsSnapshot?
    suspend fun saveCache(snapshot: CachedApprovalsSnapshot)
    suspend fun refreshAll(): Result<CachedApprovalsSnapshot>
    suspend fun resolveApproval(id: Long, request: ResolveApprovalRequest): Result<ResolveApprovalResponse>
    suspend fun bindAccount(request: BindAccountRequest): Result<BindAccountResponse>
}

/**
 * Pure request mappers matching live `guard-server` `/api/v1/approvals/{id}/resolve` and
 * `/api/v1/accounts/bind` contracts.
 */
object ApprovalRequestMapper {
    fun buildApproveRequest(
        item: ApprovalItem,
        overrideMinutes: Int? = null,
        permanentWhitelist: Boolean = true,
        durationMinutes: Long = 30L,
    ): ResolveApprovalRequest {
        return when (item.eventKind) {
            "BonusRequested" -> ResolveApprovalRequest(
                decision = "approve",
                minutes = (overrideMinutes ?: item.requestedMinutes?.toInt() ?: 30).coerceIn(1, 480),
            )
            "ChoreSubmitted" -> ResolveApprovalRequest(
                decision = "approve",
                minutes = (overrideMinutes ?: item.rewardMinutes?.toInt() ?: 20).coerceIn(1, 480),
            )
            "InstallBlocked" -> ResolveApprovalRequest(
                decision = "approve",
                durationMinutes = durationMinutes.coerceIn(1L, 1440L),
                permanentWhitelist = permanentWhitelist,
            )
            "UsbBlocked" -> ResolveApprovalRequest(
                decision = "approve",
                permanentWhitelist = true,
            )
            "DnsBlocked" -> ResolveApprovalRequest(
                decision = "approve",
                permanentWhitelist = true,
            )
            else -> ResolveApprovalRequest(decision = "approve")
        }
    }

    fun buildDenyRequest(): ResolveApprovalRequest = ResolveApprovalRequest(decision = "deny")

    fun buildBindRequest(
        account: UnassignedAccount,
        profileId: String,
    ): BindAccountRequest {
        require(!account.isAdmin) { "Administrator OS accounts cannot be bound to a kid profile" }
        val cleanProfile = profileId.trim()
        require(cleanProfile.isNotEmpty()) { "Kid profile is required" }
        return BindAccountRequest(
            machineId = account.machineId,
            osUserId = account.osUserId,
            profileId = cleanProfile,
            username = account.username.takeIf { it.isNotBlank() },
        )
    }
}

/**
 * Single source of truth for the Approvals queue and Unassigned `os_user_id` account binding.
 */
class ApprovalsRepository(
    private val apiServiceProvider: () -> GuardApiService,
    private val cacheStore: ApprovalsCacheStore,
    private val clock: Clock = Clock { System.currentTimeMillis() },
) : ApprovalsDataSource {

    override suspend fun loadCached(): CachedApprovalsSnapshot? = cacheStore.load()

    override suspend fun saveCache(snapshot: CachedApprovalsSnapshot) {
        cacheStore.save(snapshot)
    }

    override suspend fun refreshAll(): Result<CachedApprovalsSnapshot> {
        val service = apiServiceProvider()
        val approvals = try {
            service.getApprovals(limit = 100).approvals
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            return Result.failure(classifyError(e))
        }

        val previous = cacheStore.load()
        val accounts = try {
            service.getAccounts(unassigned = true).accounts
                .filter { !it.isAdmin && it.boundProfileId.isNullOrBlank() }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            return Result.failure(classifyError(e))
        }

        val profiles = runCatching { service.getKids().profiles }
            .getOrElse { previous?.profiles.orEmpty() }

        val machineOsMap = runCatching {
            service.getMachines().machines
                .mapNotNull { m -> m.osFamily?.let { os -> m.machineId to os } }
                .toMap()
        }.getOrElse { previous?.machineOsMap.orEmpty() }

        val snapshot = CachedApprovalsSnapshot(
            approvals = approvals,
            unassignedAccounts = accounts,
            profiles = profiles,
            machineOsMap = machineOsMap,
            updatedAtMs = clock.nowMillis(),
        )
        cacheStore.save(snapshot)
        return Result.success(snapshot)
    }

    override suspend fun resolveApproval(
        id: Long,
        request: ResolveApprovalRequest,
    ): Result<ResolveApprovalResponse> {
        return try {
            val response = apiServiceProvider().resolveApproval(id = id, request = request)
            Result.success(response)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Result.failure(classifyError(e))
        }
    }

    override suspend fun bindAccount(
        request: BindAccountRequest,
    ): Result<BindAccountResponse> {
        return try {
            val response = apiServiceProvider().bindAccount(request = request)
            Result.success(response)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Result.failure(classifyError(e))
        }
    }

    private fun classifyError(error: Throwable): ApprovalsApiException {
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
                        404 -> "Request or account was not found on server."
                        409 -> "This request was already resolved."
                        else -> "Server request failed (HTTP ${error.code()})."
                    }
                ApprovalsApiException(message = msg, httpCode = error.code(), cause = error)
            }
            is IOException -> ApprovalsApiException(
                message = error.message?.takeIf { it.isNotBlank() }
                    ?: "Network unavailable. Showing cached queue.",
                cause = error,
            )
            else -> ApprovalsApiException(
                message = error.message?.takeIf { it.isNotBlank() } ?: "Unexpected error.",
                cause = error,
            )
        }
    }
}
