package com.rustedkeyboard.tetherguard.data.repo

import com.rustedkeyboard.tetherguard.data.api.Clock
import com.rustedkeyboard.tetherguard.data.api.GuardApiService
import com.rustedkeyboard.tetherguard.data.api.GuardJson
import com.rustedkeyboard.tetherguard.data.api.dto.ActionRequest
import com.rustedkeyboard.tetherguard.data.api.dto.ActionResponse
import com.rustedkeyboard.tetherguard.data.api.dto.AuditResponse
import com.rustedkeyboard.tetherguard.data.api.dto.DnsProxyConfig
import com.rustedkeyboard.tetherguard.data.api.dto.HardwareControlsConfig
import com.rustedkeyboard.tetherguard.data.api.dto.PolicyDocument
import com.rustedkeyboard.tetherguard.data.api.dto.PolicyResponse
import com.rustedkeyboard.tetherguard.data.api.dto.PushUpdateRequest
import com.rustedkeyboard.tetherguard.data.api.dto.PushUpdateResponse
import com.rustedkeyboard.tetherguard.data.api.dto.PutPolicyRequest
import com.rustedkeyboard.tetherguard.data.api.dto.PutPolicyResponse
import com.rustedkeyboard.tetherguard.data.api.dto.ServerErrorResponse
import com.rustedkeyboard.tetherguard.data.local.CachedPoliciesSnapshot
import com.rustedkeyboard.tetherguard.data.local.PoliciesCacheStore
import kotlinx.coroutines.CancellationException
import retrofit2.HttpException
import java.io.IOException

class PoliciesApiException(
    message: String,
    val httpCode: Int? = null,
    cause: Throwable? = null,
) : Exception(message, cause)

interface PoliciesDataSource {
    suspend fun loadCached(): CachedPoliciesSnapshot?
    suspend fun saveCache(snapshot: CachedPoliciesSnapshot)
    suspend fun refreshAll(auditLimit: Int = PoliciesRepository.DEFAULT_AUDIT_LIMIT): Result<CachedPoliciesSnapshot>
    suspend fun fetchAudit(limit: Int): Result<AuditResponse>
    suspend fun toggleTrustMode(profileId: String, enabled: Boolean): Result<ActionResponse>
    suspend fun toggleHolidayOverride(profileId: String, enabled: Boolean): Result<ActionResponse>
    suspend fun updateHardwareControls(
        profileId: String,
        controls: HardwareControlsConfig,
    ): Result<ActionResponse>
    suspend fun updateDnsServiceBundle(
        currentPolicy: PolicyDocument,
        currentDnsConfig: DnsProxyConfig?,
        profileId: String,
        bundleKey: String,
        enabled: Boolean,
    ): Result<Pair<PolicyDocument, PutPolicyResponse>>
    suspend fun pushSignedUpdate(
        version: String,
        machineId: String,
        target: String,
    ): Result<PushUpdateResponse>
}

/**
 * Single source of truth for Policies & Quick Overrides, Multi-Parent Audit Log,
 * and Connected Agents / Ed25519 Signed Update distribution.
 */
class PoliciesRepository(
    private val apiServiceProvider: () -> GuardApiService,
    private val cacheStore: PoliciesCacheStore,
    private val clock: Clock = Clock { System.currentTimeMillis() },
) : PoliciesDataSource {

    override suspend fun loadCached(): CachedPoliciesSnapshot? = cacheStore.load()

    override suspend fun saveCache(snapshot: CachedPoliciesSnapshot) {
        cacheStore.save(snapshot)
    }

    override suspend fun refreshAll(auditLimit: Int): Result<CachedPoliciesSnapshot> {
        val service = apiServiceProvider()
        val clampedLimit = auditLimit.coerceIn(1, MAX_AUDIT_LIMIT)
        val previous = cacheStore.load()

        var firstError: Throwable? = null

        val policyResult = runCatchingApi { service.getPolicy() }
        policyResult.exceptionOrNull()?.let { if (firstError == null) firstError = it }

        val auditResult = runCatchingApi { service.getAudit(limit = clampedLimit) }
        auditResult.exceptionOrNull()?.let { if (firstError == null) firstError = it }

        val machinesResult = runCatchingApi { service.getMachines() }
        machinesResult.exceptionOrNull()?.let { if (firstError == null) firstError = it }

        val updatesResult = runCatchingApi { service.getUpdates() }
        updatesResult.exceptionOrNull()?.let { if (firstError == null) firstError = it }

        val policyOk = policyResult.isSuccess
        val auditOk = auditResult.isSuccess
        if (!policyOk && !auditOk && machinesResult.isFailure && updatesResult.isFailure) {
            return Result.failure(firstError ?: PoliciesApiException("Unable to refresh policies."))
        }
        if (!policyOk && !auditOk) {
            return Result.failure(firstError ?: PoliciesApiException("Unable to load policy or audit log."))
        }

        val snapshot = CachedPoliciesSnapshot(
            policyResponse = policyResult.getOrNull() ?: previous?.policyResponse,
            auditResponse = auditResult.getOrNull() ?: previous?.auditResponse,
            machinesResponse = machinesResult.getOrNull() ?: previous?.machinesResponse,
            updatesResponse = updatesResult.getOrNull() ?: previous?.updatesResponse,
            updatedAtMs = clock.nowMillis(),
        )
        cacheStore.save(snapshot)
        return Result.success(snapshot)
    }

    override suspend fun fetchAudit(limit: Int): Result<AuditResponse> {
        val clamped = limit.coerceIn(1, MAX_AUDIT_LIMIT)
        val result = runCatchingApi { apiServiceProvider().getAudit(limit = clamped) }
        result.onSuccess { audit ->
            val prev = cacheStore.load()
            cacheStore.save(
                (prev ?: CachedPoliciesSnapshot()).copy(
                    auditResponse = audit,
                    updatedAtMs = clock.nowMillis(),
                )
            )
        }
        return result
    }

    override suspend fun toggleTrustMode(profileId: String, enabled: Boolean): Result<ActionResponse> {
        return runCatchingApi {
            apiServiceProvider().postKidAction(
                profileId = profileId,
                request = ActionRequest.ToggleTrustMode(enabled = enabled),
            )
        }
    }

    override suspend fun toggleHolidayOverride(
        profileId: String,
        enabled: Boolean,
    ): Result<ActionResponse> {
        return runCatchingApi {
            apiServiceProvider().postKidAction(
                profileId = profileId,
                request = ActionRequest.ToggleHoliday(enabled = enabled),
            )
        }
    }

    override suspend fun updateHardwareControls(
        profileId: String,
        controls: HardwareControlsConfig,
    ): Result<ActionResponse> {
        return runCatchingApi {
            apiServiceProvider().postKidAction(
                profileId = profileId,
                request = ActionRequest.UpdateHardwareControls(controls = controls),
            )
        }
    }

    override suspend fun updateDnsServiceBundle(
        currentPolicy: PolicyDocument,
        currentDnsConfig: DnsProxyConfig?,
        profileId: String,
        bundleKey: String,
        enabled: Boolean,
    ): Result<Pair<PolicyDocument, PutPolicyResponse>> {
        // Guard against PolicyDocument::validate() rejecting undeclared bundle keys.
        if (!currentPolicy.serviceBundles.containsKey(bundleKey)) {
            return Result.failure(
                PoliciesApiException("Unknown DNS service bundle '$bundleKey'")
            )
        }
        if (currentPolicy.profiles.none { it.profileId == profileId }) {
            return Result.failure(
                PoliciesApiException("Kid profile '$profileId' not found in policy.")
            )
        }

        val updatedProfiles = currentPolicy.profiles.map { profile ->
            if (profile.profileId == profileId) {
                profile.copy(
                    dns = profile.dns.copy(
                        enabledServices = profile.dns.enabledServices + (bundleKey to enabled),
                    ),
                )
            } else {
                profile
            }
        }
        val updatedPolicy = currentPolicy.copy(profiles = updatedProfiles)
        val responseResult = runCatchingApi {
            apiServiceProvider().putPolicy(
                PutPolicyRequest(
                    policy = updatedPolicy,
                    dnsConfig = currentDnsConfig,
                )
            )
        }
        return responseResult.map { putResponse ->
            val prev = cacheStore.load()
            val updatedDns = currentDnsConfig ?: prev?.policyResponse?.dnsConfig
            if (updatedDns != null) {
                cacheStore.save(
                    (prev ?: CachedPoliciesSnapshot()).copy(
                        policyResponse = PolicyResponse(
                            revisionId = putResponse.revisionId,
                            policy = updatedPolicy,
                            dnsConfig = updatedDns,
                        ),
                        updatedAtMs = clock.nowMillis(),
                    )
                )
            }
            updatedPolicy to putResponse
        }
    }

    override suspend fun pushSignedUpdate(
        version: String,
        machineId: String,
        target: String,
    ): Result<PushUpdateResponse> {
        return runCatchingApi {
            apiServiceProvider().pushUpdate(
                version = version,
                request = PushUpdateRequest(
                    machineId = machineId,
                    target = target,
                    inlinePayload = false,
                ),
            )
        }
    }

    private suspend inline fun <T> runCatchingApi(block: () -> T): Result<T> {
        return try {
            Result.success(block())
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Result.failure(classifyError(e))
        }
    }

    private fun classifyError(error: Throwable): PoliciesApiException {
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
                        404 -> "Policy, profile, or agent resource not found."
                        else -> "Server request failed (HTTP ${error.code()})."
                    }
                PoliciesApiException(message = msg, httpCode = error.code(), cause = error)
            }
            is IOException -> PoliciesApiException(
                message = error.message?.takeIf { it.isNotBlank() }
                    ?: "Network unavailable. Showing cached data.",
                cause = error,
            )
            else -> PoliciesApiException(
                message = error.message?.takeIf { it.isNotBlank() } ?: "Unexpected error.",
                cause = error,
            )
        }
    }

    companion object {
        const val DEFAULT_AUDIT_LIMIT = 50
        const val AUDIT_PAGE_STEP = 50
        const val MAX_AUDIT_LIMIT = 500
    }
}
