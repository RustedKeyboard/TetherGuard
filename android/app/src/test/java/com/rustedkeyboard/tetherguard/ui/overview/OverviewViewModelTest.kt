package com.rustedkeyboard.tetherguard.ui.overview

import com.rustedkeyboard.tetherguard.data.api.EndpointRoute
import com.rustedkeyboard.tetherguard.data.api.GuardEventStream
import com.rustedkeyboard.tetherguard.data.api.GuardJson
import com.rustedkeyboard.tetherguard.data.api.WebSocketConnectionState
import com.rustedkeyboard.tetherguard.data.api.dto.ActionRequest
import com.rustedkeyboard.tetherguard.data.api.dto.ActionResponse
import com.rustedkeyboard.tetherguard.data.api.dto.AgentStatus
import com.rustedkeyboard.tetherguard.data.api.dto.AllowInstallsClaims
import com.rustedkeyboard.tetherguard.data.api.dto.AppRulesConfig
import com.rustedkeyboard.tetherguard.data.api.dto.BoundAccount
import com.rustedkeyboard.tetherguard.data.api.dto.BudgetConfig
import com.rustedkeyboard.tetherguard.data.api.dto.CurfewConfig
import com.rustedkeyboard.tetherguard.data.api.dto.CurfewWindow
import com.rustedkeyboard.tetherguard.data.api.dto.HardwareControlsConfig
import com.rustedkeyboard.tetherguard.data.api.dto.HomeworkModeConfig
import com.rustedkeyboard.tetherguard.data.api.dto.KidLiveStatusDto
import com.rustedkeyboard.tetherguard.data.api.dto.KidProfile
import com.rustedkeyboard.tetherguard.data.api.dto.OsFamily
import com.rustedkeyboard.tetherguard.data.api.dto.OverviewResponse
import com.rustedkeyboard.tetherguard.data.api.dto.ProfileDnsConfig
import com.rustedkeyboard.tetherguard.data.api.dto.ServerEvent
import com.rustedkeyboard.tetherguard.data.api.dto.Severity
import com.rustedkeyboard.tetherguard.data.api.dto.SignedAllowInstallsToken
import com.rustedkeyboard.tetherguard.data.api.dto.TimeBankConfig
import com.rustedkeyboard.tetherguard.data.local.CachedOverviewSnapshot
import com.rustedkeyboard.tetherguard.data.local.InMemoryOverviewCacheStore
import com.rustedkeyboard.tetherguard.data.repo.OverviewApiException
import com.rustedkeyboard.tetherguard.data.repo.OverviewDataSource
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestDispatcher
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import kotlinx.serialization.encodeToString
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TestWatcher
import org.junit.runner.Description
import java.time.Instant
import java.time.ZoneOffset

@OptIn(ExperimentalCoroutinesApi::class)
class MainDispatcherRule(
    val dispatcher: TestDispatcher = StandardTestDispatcher(),
) : TestWatcher() {
    override fun starting(description: Description) {
        Dispatchers.setMain(dispatcher)
    }

    override fun finished(description: Description) {
        Dispatchers.resetMain()
    }
}

private class FakeEventStream : GuardEventStream {
    private val _connectionState =
        MutableStateFlow<WebSocketConnectionState>(WebSocketConnectionState.Connected)
    override val connectionState: StateFlow<WebSocketConnectionState> =
        _connectionState.asStateFlow()

    private val _events = MutableSharedFlow<ServerEvent>(extraBufferCapacity = 64)
    override val events: SharedFlow<ServerEvent> = _events.asSharedFlow()

    var reconnectCount = 0

    override fun start() {
        _connectionState.value = WebSocketConnectionState.Connected
    }

    override fun stop() {
        _connectionState.value = WebSocketConnectionState.Disconnected
    }

    override fun reconnectNow() {
        reconnectCount++
        _connectionState.value = WebSocketConnectionState.Connected
    }

    fun emit(event: ServerEvent) {
        _events.tryEmit(event)
    }
}

private class FakeOverviewDataSource(
    initialCache: CachedOverviewSnapshot? = null,
) : OverviewDataSource {
    val cache = InMemoryOverviewCacheStore(initialCache)
    var refreshHandler: suspend () -> Result<CachedOverviewSnapshot> = {
        Result.failure(OverviewApiException("No refresh response configured"))
    }
    var actionHandler: suspend (String, ActionRequest) -> Result<ActionResponse> = { _, _ ->
        Result.failure(OverviewApiException("No action response configured"))
    }
    var refreshCalls = 0
    val recordedActions = mutableListOf<Pair<String, ActionRequest>>()

    override suspend fun loadCached(): CachedOverviewSnapshot? = cache.load()

    override suspend fun saveCache(snapshot: CachedOverviewSnapshot) {
        cache.save(snapshot)
    }

    override suspend fun refreshOverview(): Result<CachedOverviewSnapshot> {
        refreshCalls++
        val result = refreshHandler()
        result.onSuccess { cache.save(it) }
        return result
    }

    override suspend fun sendKidAction(
        profileId: String,
        request: ActionRequest,
    ): Result<ActionResponse> {
        recordedActions.add(profileId to request)
        return actionHandler(profileId, request)
    }
}

@OptIn(ExperimentalCoroutinesApi::class)
class OverviewViewModelTest {

    @get:Rule
    val mainDispatcherRule = MainDispatcherRule()

    // Wednesday 2026-01-07T18:00:00Z (weekday for deterministic budget math)
    private val weekdayBaseMs = Instant.parse("2026-01-07T18:00:00Z").toEpochMilli()

    private fun sampleOverview(): OverviewResponse {
        val leo = KidProfile(
            profileId = "leo",
            displayName = "Leo",
            boundAccounts = listOf(
                BoundAccount(sid = "S-1-5-21-1001", username = "leo", machineId = "pc-win"),
                BoundAccount(sid = "1000", username = "leo", machineId = "pc-linux"),
                BoundAccount(sid = "501", username = "leo", machineId = "pc-mac"),
            ),
            trustMode = true,
            holidayOverrideActive = false,
            budgets = BudgetConfig(
                weekdayMinutes = 120,
                weekendMinutes = 240,
                timeBank = TimeBankConfig(
                    enabled = true,
                    rolloverPercent = 50,
                    maxBankMinutes = 180,
                ),
            ),
            curfews = CurfewConfig(
                weekday = CurfewWindow("07:00", "21:00"),
                weekend = CurfewWindow("08:00", "22:30"),
            ),
            homeworkMode = HomeworkModeConfig(enabledManual = false),
            appRules = AppRulesConfig(),
            dns = ProfileDnsConfig(),
            hardwareControls = HardwareControlsConfig(),
        )
        return OverviewResponse(
            policyRevisionId = "rev-1",
            signingPubkeyHex = "abcd",
            machines = listOf(
                AgentStatus(
                    machineId = "pc-win",
                    groupId = "home",
                    certSha256 = "11",
                    agentVersion = "0.4.0",
                    lastSeenEpoch = 1700000000L,
                    online = true,
                    osFamily = OsFamily.Windows,
                    arch = "x86_64",
                ),
                AgentStatus(
                    machineId = "pc-linux",
                    groupId = "home",
                    certSha256 = "22",
                    agentVersion = "0.4.0",
                    lastSeenEpoch = 1700000000L,
                    online = true,
                    osFamily = OsFamily.Linux,
                    arch = "x86_64",
                ),
                AgentStatus(
                    machineId = "pc-mac",
                    groupId = "home",
                    certSha256 = "33",
                    agentVersion = "0.4.0",
                    lastSeenEpoch = 1699999000L,
                    online = false,
                    osFamily = OsFamily.MacOs,
                    arch = "arm64",
                ),
            ),
            profiles = listOf(leo),
            kidLiveStatus = mapOf(
                "leo" to KidLiveStatusDto(
                    online = true,
                    activePcs = listOf("pc-win"),
                    boundPcs = listOf("pc-win", "pc-linux", "pc-mac"),
                    remainingMinutes = 60,
                    timeBankMinutes = 45,
                    usedMinutes = 60,
                    activeApp = "minecraft.exe",
                    micActive = true,
                    camActive = false,
                    isLocked = false,
                    curfewActive = false,
                    homeworkModeActive = false,
                )
            ),
            unackedAlertsCount = 1,
            pendingApprovalsCount = 2,
            unassignedAccountsCount = 1,
        )
    }

    private fun createVm(
        dataSource: FakeOverviewDataSource,
        eventStream: FakeEventStream = FakeEventStream(),
        clockMs: () -> Long = { weekdayBaseMs },
        debounceMs: Long = 50L,
    ): OverviewViewModel {
        val confirmFlow = MutableStateFlow(true)
        return OverviewViewModel(
            repository = dataSource,
            eventStream = eventStream,
            activeRouteFlow = MutableStateFlow(EndpointRoute.LAN),
            confirmBeforeLockFlow = confirmFlow,
            onUpdateConfirmBeforeLock = { confirmFlow.value = it },
            wallClock = clockMs,
            zoneId = ZoneOffset.UTC,
            wsRefreshDebounceMs = debounceMs,
        )
    }

    @Test
    fun rendersCachedSnapshotImmediatelyThenReplacesWithFreshData() = runTest {
        val cachedOverview = sampleOverview().copy(unackedAlertsCount = 1)
        val freshOverview = sampleOverview().copy(unackedAlertsCount = 4)
        val gate = CompletableDeferred<Result<CachedOverviewSnapshot>>()
        val ds = FakeOverviewDataSource(
            initialCache = CachedOverviewSnapshot(
                overview = cachedOverview,
                updatedAtMs = weekdayBaseMs - 60_000L,
            )
        ).apply {
            refreshHandler = { gate.await() }
        }

        val vm = createVm(ds)
        runCurrent()

        // Cached data renders immediately while network refresh is still in flight.
        val cachedState = vm.uiState.value
        assertFalse(cachedState.isLoading)
        assertTrue(cachedState.isShowingCachedData)
        assertEquals(1, cachedState.unackedAlertsCount)
        assertEquals(1, cachedState.kids.size)

        val leo = cachedState.kids.first()
        assertEquals("Leo", leo.displayName)
        assertEquals(60, leo.remainingMinutes)
        assertEquals(120, leo.dailyBudgetMinutes)
        assertEquals(0.5f, leo.budgetProgress!!, 0.001f)
        assertEquals(45, leo.timeBankMinutes)
        assertTrue(leo.micActive)
        assertTrue(leo.trustMode)

        // Verify multi-OS badge labels.
        val osLabels = leo.pcs.associate { it.machineId to OverviewViewModel.formatOsLabel(it.osFamily) }
        assertEquals("Windows", osLabels["pc-win"])
        assertEquals("Linux", osLabels["pc-linux"])
        assertEquals("macOS", osLabels["pc-mac"])

        // Complete fresh network refresh.
        gate.complete(
            Result.success(
                CachedOverviewSnapshot(
                    overview = freshOverview,
                    updatedAtMs = weekdayBaseMs,
                )
            )
        )
        runCurrent()

        val freshState = vm.uiState.value
        assertFalse(freshState.isShowingCachedData)
        assertEquals(4, freshState.unackedAlertsCount)
        assertNull(freshState.errorBanner)
    }

    @Test
    fun patchesMachineStatusTamperAlertsAndAuditBannerFromWebSocket() = runTest {
        val ds = FakeOverviewDataSource().apply {
            refreshHandler = {
                Result.success(
                    CachedOverviewSnapshot(
                        overview = sampleOverview(),
                        updatedAtMs = weekdayBaseMs,
                    )
                )
            }
        }
        val stream = FakeEventStream()
        val vm = createVm(ds, stream)
        runCurrent()
        assertEquals(1, ds.refreshCalls)

        // 1. MachineStatusChanged flips pc-win offline immediately and persists to cache.
        stream.emit(
            ServerEvent.MachineStatusChanged(
                machineId = "pc-win",
                online = false,
                agentVersion = "0.4.1",
                activeRevisionId = "rev-2",
                lastSeenEpoch = 1700000500L,
            )
        )
        runCurrent()
        val winPcAfterOffline = vm.uiState.value.kids.first().pcs.first { it.machineId == "pc-win" }
        assertFalse(winPcAfterOffline.online)
        assertFalse(winPcAfterOffline.isActiveSession)
        assertFalse(ds.cache.load()!!.overview.machines.first { it.machineId == "pc-win" }.online)

        // 2. AlertRaised(TamperDetected) marks pc-linux with tamperDetected=true and bumps counters.
        stream.emit(
            ServerEvent.AlertRaised(
                id = 99L,
                machineId = "pc-linux",
                profileId = "leo",
                eventKind = "TamperDetected",
                severity = Severity.Critical,
                summary = "Clock drift detected",
                createdAt = 1700000600L,
            )
        )
        runCurrent()
        val linuxPc = vm.uiState.value.kids.first().pcs.first { it.machineId == "pc-linux" }
        assertTrue(linuxPc.tamperDetected)
        assertEquals(2, vm.uiState.value.unackedAlertsCount)
        assertTrue(ds.cache.load()!!.tamperMachineIds.contains("pc-linux"))

        // 3. AuditEntryAdded displays multi-parent banner and triggers debounced refresh.
        stream.emit(
            ServerEvent.AuditEntryAdded(
                seq = 50L,
                actorName = "Dad",
                action = "kid_action_grant_bonus",
                target = "leo",
                tsEpoch = 1700000700L,
            )
        )
        runCurrent()
        assertEquals("Dad: grant bonus (leo)", vm.uiState.value.recentAuditBanner)
        advanceTimeBy(100L)
        runCurrent()
        assertEquals(2, ds.refreshCalls)
    }

    @Test
    fun optimisticLockBonusAndHomeworkRollBackOnFailure() = runTest {
        val lockGate = CompletableDeferred<Result<ActionResponse>>()
        val bonusGate = CompletableDeferred<Result<ActionResponse>>()
        val hwGate = CompletableDeferred<Result<ActionResponse>>()

        val ds = FakeOverviewDataSource().apply {
            refreshHandler = {
                Result.success(CachedOverviewSnapshot(sampleOverview(), updatedAtMs = weekdayBaseMs))
            }
            actionHandler = { _, req ->
                when (req) {
                    is ActionRequest.Lock -> lockGate.await()
                    is ActionRequest.GrantBonus -> bonusGate.await()
                    is ActionRequest.ToggleHomework -> hwGate.await()
                    else -> Result.failure(OverviewApiException("Unexpected action"))
                }
            }
        }
        val vm = createVm(ds)
        runCurrent()

        // Invalid bonus bounds rejected locally without network call.
        vm.grantBonus("leo", 0)
        vm.grantBonus("leo", 500)
        assertTrue(ds.recordedActions.isEmpty())

        // Lock Now: optimistic true -> rollback to false on HTTP 500.
        vm.lockKid("leo")
        assertTrue(vm.uiState.value.kids.first().isLocked)
        lockGate.complete(Result.failure(OverviewApiException("Server error", httpCode = 500)))
        runCurrent()
        assertFalse(vm.uiState.value.kids.first().isLocked)
        assertEquals("Server error", vm.uiState.value.snackbarMessage)

        // +30m Bonus: optimistic 90m -> rollback to 60m on failure.
        vm.grantBonus("leo", 30)
        assertEquals(90, vm.uiState.value.kids.first().remainingMinutes)
        bonusGate.complete(Result.failure(OverviewApiException("Network offline")))
        runCurrent()
        assertEquals(60, vm.uiState.value.kids.first().remainingMinutes)
        assertEquals("Network offline", vm.uiState.value.snackbarMessage)

        // Homework Mode: optimistic true -> rollback to false on failure.
        vm.toggleHomework("leo", true)
        assertTrue(vm.uiState.value.kids.first().homeworkModeActive)
        hwGate.complete(Result.failure(OverviewApiException("Policy conflict", httpCode = 409)))
        runCurrent()
        assertFalse(vm.uiState.value.kids.first().homeworkModeActive)
        assertEquals("Policy conflict", vm.uiState.value.snackbarMessage)
    }

    @Test
    fun allowInstallsReconcilesServerExpiryTicksDownAndFormatsCountdown() = runTest {
        assertEquals("29:59", OverviewViewModel.formatCountdown(1799L))
        assertEquals("00:05", OverviewViewModel.formatCountdown(5L))
        assertEquals("1:00:00", OverviewViewModel.formatCountdown(3600L))
        assertEquals("00:00", OverviewViewModel.formatCountdown(-10L))

        var fakeNowMs = weekdayBaseMs
        val baseSecs = fakeNowMs / 1_000L
        val installGate = CompletableDeferred<Result<ActionResponse>>()

        val ds = FakeOverviewDataSource().apply {
            refreshHandler = {
                Result.success(CachedOverviewSnapshot(sampleOverview(), updatedAtMs = fakeNowMs))
            }
            actionHandler = { _, req ->
                when (req) {
                    is ActionRequest.AllowInstalls -> installGate.await()
                    is ActionRequest.RequestSnapshot -> Result.success(
                        ActionResponse(
                            action = "request_snapshot",
                            profileId = "leo",
                            deliveredMachines = listOf("pc-win"),
                        )
                    )
                    else -> Result.failure(OverviewApiException("Unexpected"))
                }
            }
        }
        val vm = createVm(ds, clockMs = { fakeNowMs })
        runCurrent()

        // Start Allow Installs (30m) optimistically (1800s).
        vm.allowInstalls(profileId = "leo", machineId = "pc-win", durationMinutes = 30L)
        assertEquals(1800L, vm.uiState.value.kids.first().installModeRemainingSecs)

        // Server returns authoritative token expiring in exactly 5 seconds (for quick expiry test).
        val claims = AllowInstallsClaims(
            tokenId = "tok-1",
            profileId = "leo",
            machineId = "pc-win",
            issuedBy = "Mom",
            issuedAtEpoch = baseSecs,
            expiresAtEpoch = baseSecs + 5L,
            reason = "Approved installer",
        )
        val claimsJson = GuardJson.encodeToString(claims)
        installGate.complete(
            Result.success(
                ActionResponse(
                    action = "allow_installs",
                    profileId = "leo",
                    token = SignedAllowInstallsToken(claimsJson = claimsJson, signatureHex = "deadbeef"),
                    delivered = true,
                )
            )
        )
        runCurrent()
        assertEquals(5L, vm.uiState.value.kids.first().installModeRemainingSecs)

        // Advance 2 seconds -> countdown decrements to 3s.
        fakeNowMs += 2_000L
        advanceTimeBy(2_000L)
        runCurrent()
        assertEquals(3L, vm.uiState.value.kids.first().installModeRemainingSecs)

        // Advance 4 more seconds past expiry -> countdown clears cleanly to null.
        fakeNowMs += 4_000L
        advanceTimeBy(4_000L)
        runCurrent()
        assertNull(vm.uiState.value.kids.first().installModeRemainingSecs)

        // Verify Allow Installs rolls back cleanly on failure.
        val failInstallGate = CompletableDeferred<Result<ActionResponse>>()
        ds.actionHandler = { _, req ->
            when (req) {
                is ActionRequest.AllowInstalls -> failInstallGate.await()
                else -> Result.failure(OverviewApiException("Unexpected"))
            }
        }
        vm.allowInstalls(profileId = "leo", machineId = "pc-win", durationMinutes = 30L)
        assertEquals(1800L, vm.uiState.value.kids.first().installModeRemainingSecs)
        failInstallGate.complete(Result.failure(OverviewApiException("Agent offline", httpCode = 503)))
        runCurrent()
        assertNull(vm.uiState.value.kids.first().installModeRemainingSecs)
        assertEquals("Agent offline", vm.uiState.value.snackbarMessage)

        // Verify RequestSnapshot reports delivery confirmation.
        ds.actionHandler = { _, req ->
            when (req) {
                is ActionRequest.RequestSnapshot -> Result.success(
                    ActionResponse(
                        action = "request_snapshot",
                        profileId = "leo",
                        deliveredMachines = listOf("pc-win"),
                    )
                )
                else -> Result.failure(OverviewApiException("Unexpected"))
            }
        }
        vm.requestSnapshot("leo")
        runCurrent()
        assertNotNull(vm.uiState.value.snackbarMessage)
        assertTrue(vm.uiState.value.snackbarMessage!!.contains("Snapshot requested"))
    }
}
