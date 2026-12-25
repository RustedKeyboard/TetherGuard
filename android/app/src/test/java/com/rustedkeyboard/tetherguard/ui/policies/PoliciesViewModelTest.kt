package com.rustedkeyboard.tetherguard.ui.policies

import com.rustedkeyboard.tetherguard.data.api.GuardEventStream
import com.rustedkeyboard.tetherguard.data.api.WebSocketConnectionState
import com.rustedkeyboard.tetherguard.data.api.dto.ActionResponse
import com.rustedkeyboard.tetherguard.data.api.dto.AgentStatus
import com.rustedkeyboard.tetherguard.data.api.dto.AuditLogEntry
import com.rustedkeyboard.tetherguard.data.api.dto.AuditResponse
import com.rustedkeyboard.tetherguard.data.api.dto.DnsProxyConfig
import com.rustedkeyboard.tetherguard.data.api.dto.HardwareControlsConfig
import com.rustedkeyboard.tetherguard.data.api.dto.MachinesResponse
import com.rustedkeyboard.tetherguard.data.api.dto.OsFamily
import com.rustedkeyboard.tetherguard.data.api.dto.PolicyDocument
import com.rustedkeyboard.tetherguard.data.api.dto.PolicyResponse
import com.rustedkeyboard.tetherguard.data.api.dto.PushUpdateResponse
import com.rustedkeyboard.tetherguard.data.api.dto.PutPolicyResponse
import com.rustedkeyboard.tetherguard.data.api.dto.ServerEvent
import com.rustedkeyboard.tetherguard.data.api.dto.SignedAgentUpdateDto
import com.rustedkeyboard.tetherguard.data.api.dto.StoredAgentUpdateDto
import com.rustedkeyboard.tetherguard.data.api.dto.UpdatesResponse
import com.rustedkeyboard.tetherguard.data.local.CachedPoliciesSnapshot
import com.rustedkeyboard.tetherguard.data.local.InMemoryPoliciesCacheStore
import com.rustedkeyboard.tetherguard.data.repo.PoliciesApiException
import com.rustedkeyboard.tetherguard.data.repo.PoliciesDataSource
import com.rustedkeyboard.tetherguard.data.repo.PoliciesRepositoryTest
import com.rustedkeyboard.tetherguard.ui.overview.MainDispatcherRule
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.JsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

private class FakePoliciesEventStream : GuardEventStream {
    private val _connectionState =
        MutableStateFlow<WebSocketConnectionState>(WebSocketConnectionState.Connected)
    override val connectionState: StateFlow<WebSocketConnectionState> = _connectionState.asStateFlow()
    private val _events = MutableSharedFlow<ServerEvent>(extraBufferCapacity = 32)
    override val events: SharedFlow<ServerEvent> = _events.asSharedFlow()
    override fun start() = Unit
    override fun stop() = Unit
    override fun reconnectNow() = Unit
    fun emit(event: ServerEvent) {
        _events.tryEmit(event)
    }
}

private class FakePoliciesDataSource : PoliciesDataSource {
    val cache = InMemoryPoliciesCacheStore()
    var refreshHandler: suspend (Int) -> Result<CachedPoliciesSnapshot> = {
        Result.failure(PoliciesApiException("unconfigured"))
    }
    var fetchAuditHandler: suspend (Int) -> Result<AuditResponse> = {
        Result.failure(PoliciesApiException("unconfigured"))
    }
    var trustHandler: suspend (String, Boolean) -> Result<ActionResponse> = { pid, en ->
        Result.success(ActionResponse("toggle_trust_mode", pid, enabled = en, revisionId = "rev-trust"))
    }
    var holidayHandler: suspend (String, Boolean) -> Result<ActionResponse> = { pid, en ->
        Result.success(ActionResponse("toggle_holiday", pid, enabled = en, revisionId = "rev-hol"))
    }
    var hardwareHandler: suspend (String, HardwareControlsConfig) -> Result<ActionResponse> = { pid, _ ->
        Result.success(ActionResponse("update_hardware_controls", pid, revisionId = "rev-hw"))
    }
    var dnsHandler: suspend (PolicyDocument, DnsProxyConfig?, String, String, Boolean) -> Result<Pair<PolicyDocument, PutPolicyResponse>> =
        { policy, _, pid, key, en ->
            val updated = policy.copy(
                profiles = policy.profiles.map { p ->
                    if (p.profileId == pid) {
                        p.copy(dns = p.dns.copy(enabledServices = p.dns.enabledServices + (key to en)))
                    } else p
                }
            )
            Result.success(updated to PutPolicyResponse("rev-dns", listOf("pc-win")))
        }
    var pushUpdateHandler: suspend (String, String, String) -> Result<PushUpdateResponse> =
        { version, machineId, target ->
            Result.success(
                PushUpdateResponse(
                    version = version,
                    target = target,
                    osFamily = OsFamily.Linux,
                    arch = "x64",
                    signed = SignedAgentUpdateDto("{}", "sig"),
                    deliveredMachines = listOf(machineId),
                )
            )
        }
    var refreshCalls = 0
    val auditLimitsRequested = mutableListOf<Int>()

    override suspend fun loadCached(): CachedPoliciesSnapshot? = cache.load()
    override suspend fun saveCache(snapshot: CachedPoliciesSnapshot) = cache.save(snapshot)
    override suspend fun refreshAll(auditLimit: Int): Result<CachedPoliciesSnapshot> {
        refreshCalls++
        return refreshHandler(auditLimit)
    }
    override suspend fun fetchAudit(limit: Int): Result<AuditResponse> {
        auditLimitsRequested.add(limit)
        return fetchAuditHandler(limit)
    }
    override suspend fun toggleTrustMode(profileId: String, enabled: Boolean) = trustHandler(profileId, enabled)
    override suspend fun toggleHolidayOverride(profileId: String, enabled: Boolean) = holidayHandler(profileId, enabled)
    override suspend fun updateHardwareControls(profileId: String, controls: HardwareControlsConfig) =
        hardwareHandler(profileId, controls)
    override suspend fun updateDnsServiceBundle(
        currentPolicy: PolicyDocument,
        currentDnsConfig: DnsProxyConfig?,
        profileId: String,
        bundleKey: String,
        enabled: Boolean,
    ) = dnsHandler(currentPolicy, currentDnsConfig, profileId, bundleKey, enabled)
    override suspend fun pushSignedUpdate(version: String, machineId: String, target: String) =
        pushUpdateHandler(version, machineId, target)
}

@OptIn(ExperimentalCoroutinesApi::class)
class PoliciesViewModelTest {

    @get:Rule
    val mainDispatcherRule = MainDispatcherRule()

    private fun sampleSnapshot(auditCount: Int = 50): CachedPoliciesSnapshot {
        val entries = (auditCount downTo 1).map { i ->
            val parent = if (i % 2 == 0) "dad" to "Dad" else "mom" to "Mom"
            val action = when (i % 4) {
                0 -> "kid_action_grant_bonus"
                1 -> "approve_blocked_usb"
                2 -> "update_policy"
                else -> "push_agent_update"
            }
            AuditLogEntry(
                seq = i.toLong(),
                tsEpoch = 1700000000L + i,
                actorParentId = parent.first,
                actorName = parent.second,
                action = action,
                target = if (i % 2 == 0) "kid_1" else "pc-linux",
                detailJson = JsonObject(emptyMap()),
                prevHash = "prev",
                entryHash = "hash-$i",
            )
        }
        return CachedPoliciesSnapshot(
            policyResponse = PolicyResponse("rev-1", PoliciesRepositoryTest.samplePolicy(), DnsProxyConfig()),
            auditResponse = AuditResponse(entries = entries, chainValid = true),
            machinesResponse = MachinesResponse(
                machines = listOf(
                    AgentStatus("pc-win", "g1", "c1", "1.0.0", "rev-1", 1700000100L, true, osFamily = OsFamily.Windows, arch = "x86_64"),
                    AgentStatus("pc-linux", "g1", "c2", "1.0.0", "rev-1", 1700000100L, true, osFamily = OsFamily.Linux, arch = "amd64"),
                    AgentStatus("pc-mac", "g1", "c3", "1.0.0", "rev-1", 1700000100L, false, osFamily = OsFamily.MacOs, arch = "aarch64"),
                ),
                onlineMachineIds = listOf("pc-win", "pc-linux"),
                signingPubkeyHex = "abcdef0123456789deadbeef",
            ),
            updatesResponse = UpdatesResponse(
                signingPubkeyHex = "abcdef0123456789deadbeef",
                updates = listOf(
                    StoredAgentUpdateDto("1.1.0", "windows-x64", OsFamily.Windows, "x64", "h1", 100L, "Win fix", 100L, SignedAgentUpdateDto("{}", "s1"), "win.exe"),
                    StoredAgentUpdateDto("1.2.0", "linux-x64", OsFamily.Linux, "x64", "h2", 100L, "Lin fix", 200L, SignedAgentUpdateDto("{}", "s2"), "lin"),
                    StoredAgentUpdateDto("1.2.0", "macos-arm64", OsFamily.MacOs, "arm64", "h3", 100L, "Mac fix", 300L, SignedAgentUpdateDto("{}", "s3"), "mac"),
                    StoredAgentUpdateDto("1.2.0", "macos-x64", OsFamily.MacOs, "x64", "h4", 100L, "Intel fix", 350L, SignedAgentUpdateDto("{}", "s4"), "mac-x64"),
                ),
            ),
            updatedAtMs = 1700000500000L,
        )
    }

    @Test
    fun optimisticTogglesCommitAndRollbackOnHttpFailure() = runTest {
        val repo = FakePoliciesDataSource()
        val stream = FakePoliciesEventStream()
        repo.refreshHandler = { Result.success(sampleSnapshot(auditCount = 5)) }
        val vm = PoliciesViewModel(repo, stream, wsRefreshDebounceMs = 100L)
        runCurrent()

        assertEquals(false, vm.uiState.value.selectedProfile?.trustMode)
        assertEquals(false, vm.uiState.value.selectedProfile?.holidayOverrideActive)
        assertEquals(false, vm.uiState.value.selectedProfile?.hardwareControls?.webcamCurfewDisable)

        // Trust mode succeeds -> stays true.
        vm.toggleTrustMode("kid_1", true)
        runCurrent()
        assertEquals(true, vm.uiState.value.selectedProfile?.trustMode)

        // Holiday override fails -> rolls back to false.
        repo.holidayHandler = { _, _ -> Result.failure(PoliciesApiException("Server offline", httpCode = 503)) }
        vm.toggleHolidayOverride("kid_1", true)
        runCurrent()
        assertEquals(false, vm.uiState.value.selectedProfile?.holidayOverrideActive)
        assertTrue(vm.uiState.value.snackbarMessage!!.contains("Server offline"))

        // Hardware control fails -> rolls back webcamCurfewDisable to false.
        repo.hardwareHandler = { _, _ -> Result.failure(PoliciesApiException("Forbidden", httpCode = 403)) }
        vm.toggleWebcamCurfewDisable("kid_1", true)
        runCurrent()
        assertEquals(false, vm.uiState.value.selectedProfile?.hardwareControls?.webcamCurfewDisable)

        // DNS bundle fails -> rolls back discord to false.
        repo.dnsHandler = { _, _, _, _, _ -> Result.failure(PoliciesApiException("Validation failed", httpCode = 400)) }
        vm.toggleDnsServiceBundle("kid_1", "discord", true)
        runCurrent()
        assertEquals(false, vm.uiState.value.selectedProfile?.dns?.enabledServices?.get("discord"))
    }

    @Test
    fun auditFiltersPaginationAndDebouncedWebSocketRefresh() = runTest {
        val repo = FakePoliciesDataSource()
        val stream = FakePoliciesEventStream()
        repo.refreshHandler = { Result.success(sampleSnapshot(auditCount = 50)) }
        repo.fetchAuditHandler = { limit ->
            val count = if (limit >= 100) 72 else 50
            Result.success(sampleSnapshot(auditCount = count).auditResponse!!)
        }
        val vm = PoliciesViewModel(repo, stream, wsRefreshDebounceMs = 200L)
        runCurrent()

        assertTrue(vm.uiState.value.hasMoreAudit)
        assertEquals(50, vm.uiState.value.allAuditEntries.size)

        // Parent filter.
        vm.selectParentFilter("mom")
        assertTrue(vm.uiState.value.filteredAuditEntries.all { it.actorParentId == "mom" })

        // Category filter.
        vm.selectParentFilter(null)
        vm.selectAuditCategory(AuditCategoryFilter.APPROVALS)
        assertTrue(vm.uiState.value.filteredAuditEntries.isNotEmpty())
        assertTrue(vm.uiState.value.filteredAuditEntries.all { classifyAuditAction(it.action) == AuditCategoryFilter.APPROVALS })

        // Search filter.
        vm.selectAuditCategory(AuditCategoryFilter.ALL)
        vm.updateAuditSearchQuery("bonus")
        assertTrue(vm.uiState.value.filteredAuditEntries.all { it.action.contains("bonus") })
        vm.updateAuditSearchQuery("")

        // Pagination expands 50 -> 100 and turns off hasMoreAudit once fewer than limit return.
        vm.loadMoreAudit()
        runCurrent()
        assertEquals(listOf(100), repo.auditLimitsRequested)
        assertEquals(72, vm.uiState.value.allAuditEntries.size)
        assertFalse(vm.uiState.value.hasMoreAudit)

        // Debounced WS event triggers a single refresh.
        val beforeCalls = repo.refreshCalls
        stream.emit(ServerEvent.AuditEntryAdded(99L, "Mom", "update_policy", "rev-2", 1700001000L))
        stream.emit(ServerEvent.PolicyUpdated("rev-2", "Mom"))
        advanceTimeBy(199L)
        assertEquals(beforeCalls, repo.refreshCalls)
        advanceTimeBy(2L)
        runCurrent()
        assertEquals(beforeCalls + 1, repo.refreshCalls)
    }

    @Test
    fun compatibleUpdatesMatchNormalizedOsAndArchAndPushReportsDelivery() = runTest {
        val snap = sampleSnapshot(auditCount = 2)
        val machines = snap.machinesResponse!!.machines
        val updates = snap.updatesResponse!!.updates

        val winUpdates = compatibleUpdatesFor(machines[0], updates)
        assertEquals(listOf("windows-x64"), winUpdates.map { it.target })

        val linUpdates = compatibleUpdatesFor(machines[1], updates)
        assertEquals(listOf("linux-x64"), linUpdates.map { it.target })

        // arm64 Mac must NOT match macos-x64 update.
        val macUpdates = compatibleUpdatesFor(machines[2], updates)
        assertEquals(listOf("macos-arm64"), macUpdates.map { it.target })

        val repo = FakePoliciesDataSource()
        val stream = FakePoliciesEventStream()
        repo.refreshHandler = { Result.success(snap) }
        repo.fetchAuditHandler = { Result.success(snap.auditResponse!!) }
        val vm = PoliciesViewModel(repo, stream)
        runCurrent()

        vm.pushUpdateToMachine("pc-linux", linUpdates.first())
        runCurrent()
        assertTrue(vm.uiState.value.snackbarMessage!!.contains("v1.2.0"))
        assertTrue(vm.uiState.value.snackbarMessage!!.contains("pc-linux"))
    }
}
