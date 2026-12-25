package com.rustedkeyboard.tetherguard.ui.approvals

import com.rustedkeyboard.tetherguard.data.api.GuardEventStream
import com.rustedkeyboard.tetherguard.data.api.WebSocketConnectionState
import com.rustedkeyboard.tetherguard.data.api.dto.AppRulesConfig
import com.rustedkeyboard.tetherguard.data.api.dto.ApprovalItem
import com.rustedkeyboard.tetherguard.data.api.dto.BindAccountRequest
import com.rustedkeyboard.tetherguard.data.api.dto.BindAccountResponse
import com.rustedkeyboard.tetherguard.data.api.dto.BudgetConfig
import com.rustedkeyboard.tetherguard.data.api.dto.CurfewConfig
import com.rustedkeyboard.tetherguard.data.api.dto.CurfewWindow
import com.rustedkeyboard.tetherguard.data.api.dto.HardwareControlsConfig
import com.rustedkeyboard.tetherguard.data.api.dto.HomeworkModeConfig
import com.rustedkeyboard.tetherguard.data.api.dto.KidProfile
import com.rustedkeyboard.tetherguard.data.api.dto.OsFamily
import com.rustedkeyboard.tetherguard.data.api.dto.ProfileDnsConfig
import com.rustedkeyboard.tetherguard.data.api.dto.ResolveApprovalRequest
import com.rustedkeyboard.tetherguard.data.api.dto.ResolveApprovalResponse
import com.rustedkeyboard.tetherguard.data.api.dto.ServerEvent
import com.rustedkeyboard.tetherguard.data.api.dto.Severity
import com.rustedkeyboard.tetherguard.data.api.dto.TimeBankConfig
import com.rustedkeyboard.tetherguard.data.api.dto.UnassignedAccount
import com.rustedkeyboard.tetherguard.data.local.CachedApprovalsSnapshot
import com.rustedkeyboard.tetherguard.data.local.InMemoryApprovalsCacheStore
import com.rustedkeyboard.tetherguard.data.repo.ApprovalsApiException
import com.rustedkeyboard.tetherguard.data.repo.ApprovalsDataSource
import com.rustedkeyboard.tetherguard.ui.overview.MainDispatcherRule
import kotlinx.coroutines.CompletableDeferred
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
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

private class FakeApprovalsEventStream : GuardEventStream {
    private val _connectionState =
        MutableStateFlow<WebSocketConnectionState>(WebSocketConnectionState.Connected)
    override val connectionState: StateFlow<WebSocketConnectionState> =
        _connectionState.asStateFlow()

    private val _events = MutableSharedFlow<ServerEvent>(extraBufferCapacity = 64)
    override val events: SharedFlow<ServerEvent> = _events.asSharedFlow()

    override fun start() {
        _connectionState.value = WebSocketConnectionState.Connected
    }

    override fun stop() {
        _connectionState.value = WebSocketConnectionState.Disconnected
    }

    override fun reconnectNow() {
        _connectionState.value = WebSocketConnectionState.Connected
    }

    fun emit(event: ServerEvent) {
        _events.tryEmit(event)
    }
}

private class FakeApprovalsDataSource(
    initialCache: CachedApprovalsSnapshot? = null,
) : ApprovalsDataSource {
    val cache = InMemoryApprovalsCacheStore(initialCache)
    var refreshCalls = 0
    val resolvedRequests = mutableListOf<Pair<Long, ResolveApprovalRequest>>()
    val boundRequests = mutableListOf<BindAccountRequest>()

    var refreshHandler: suspend () -> Result<CachedApprovalsSnapshot> = {
        Result.failure(ApprovalsApiException("No refresh response configured"))
    }
    var resolveHandler: suspend (Long, ResolveApprovalRequest) -> Result<ResolveApprovalResponse> = { id, req ->
        Result.success(
            ResolveApprovalResponse(
                resolved = true,
                id = id,
                decision = req.decision,
                eventKind = "BonusRequested",
            )
        )
    }
    var bindHandler: suspend (BindAccountRequest) -> Result<BindAccountResponse> = { req ->
        Result.success(
            BindAccountResponse(
                bound = true,
                machineId = req.machineId,
                osUserId = req.osUserId,
                profileId = req.profileId,
                revisionId = "rev-2",
                pushedMachines = listOf(req.machineId),
            )
        )
    }

    override suspend fun loadCached(): CachedApprovalsSnapshot? = cache.load()

    override suspend fun saveCache(snapshot: CachedApprovalsSnapshot) {
        cache.save(snapshot)
    }

    override suspend fun refreshAll(): Result<CachedApprovalsSnapshot> {
        refreshCalls++
        return refreshHandler().also { res -> res.onSuccess { cache.save(it) } }
    }

    override suspend fun resolveApproval(
        id: Long,
        request: ResolveApprovalRequest,
    ): Result<ResolveApprovalResponse> {
        resolvedRequests.add(id to request)
        return resolveHandler(id, request)
    }

    override suspend fun bindAccount(request: BindAccountRequest): Result<BindAccountResponse> {
        boundRequests.add(request)
        return bindHandler(request)
    }
}

@OptIn(ExperimentalCoroutinesApi::class)
class ApprovalsViewModelTest {

    @get:Rule
    val mainDispatcherRule = MainDispatcherRule()

    private fun leoProfile() = KidProfile(
        profileId = "leo",
        displayName = "Leo",
        budgets = BudgetConfig(
            weekdayMinutes = 120,
            weekendMinutes = 240,
            timeBank = TimeBankConfig(enabled = true, rolloverPercent = 50, maxBankMinutes = 180),
        ),
        curfews = CurfewConfig(
            weekday = CurfewWindow("07:00", "21:00"),
            weekend = CurfewWindow("08:00", "22:00"),
        ),
        homeworkMode = HomeworkModeConfig(),
        appRules = AppRulesConfig(),
        dns = ProfileDnsConfig(),
        hardwareControls = HardwareControlsConfig(),
    )

    private fun sampleSnapshot(): CachedApprovalsSnapshot {
        val approvals = listOf(
            ApprovalItem(
                id = 1L,
                eventKind = "BonusRequested",
                machineId = "pc-win",
                profileId = "leo",
                severity = Severity.Low,
                createdAt = 1700000100L,
                payloadJson = JsonObject(emptyMap()),
                requestedMinutes = 30L,
                reason = "Finishing Minecraft build",
            ),
            ApprovalItem(
                id = 2L,
                eventKind = "ChoreSubmitted",
                machineId = "pc-win",
                profileId = "leo",
                severity = Severity.Low,
                createdAt = 1700000110L,
                payloadJson = JsonObject(emptyMap()),
                choreId = "dishes",
                choreLabel = "Empty dishwasher",
                rewardMinutes = 20L,
            ),
            ApprovalItem(
                id = 3L,
                eventKind = "InstallBlocked",
                machineId = "pc-win",
                profileId = "leo",
                severity = Severity.Medium,
                createdAt = 1700000120L,
                payloadJson = JsonObject(emptyMap()),
                exePath = "C:\\Users\\leo\\Downloads\\blender-installer.exe",
                sha256 = "abcdef123456",
            ),
            ApprovalItem(
                id = 4L,
                eventKind = "UsbBlocked",
                machineId = "pc-linux",
                profileId = "leo",
                severity = Severity.Medium,
                createdAt = 1700000130L,
                payloadJson = JsonObject(emptyMap()),
                usbLabel = "SanDisk Ultra",
                usbHardwareId = "USB\\VID_0781&PID_5581",
                usbSerial = "SN-998877",
            ),
            ApprovalItem(
                id = 5L,
                eventKind = "DnsBlocked",
                machineId = "pc-mac",
                profileId = "leo",
                severity = Severity.Medium,
                createdAt = 1700000140L,
                payloadJson = buildJsonObject {
                    put("active_app", JsonPrimitive("Safari"))
                },
                domain = "scratch.mit.edu",
                reason = "Blocked during Homework Mode",
            ),
        )
        val unassigned = listOf(
            UnassignedAccount(
                machineId = "pc-linux",
                osUserId = "1001",
                osFamily = OsFamily.Linux,
                username = "sam",
                displayName = "Sam",
                isAdmin = false,
                lastSeenEpoch = 1700000200L,
            )
        )
        return CachedApprovalsSnapshot(
            approvals = approvals,
            unassignedAccounts = unassigned,
            profiles = listOf(leoProfile()),
            machineOsMap = mapOf(
                "pc-win" to OsFamily.Windows,
                "pc-linux" to OsFamily.Linux,
                "pc-mac" to OsFamily.MacOs,
            ),
            updatedAtMs = 1700000300000L,
        )
    }

    @Test
    fun rendersCacheImmediatelyFiltersCategoriesAndExtractsMetadata() = runTest {
        assertEquals("installer.exe", ApprovalsViewModel.extractFilename("C:\\Users\\leo\\Downloads\\installer.exe"))
        assertEquals("tool.AppImage", ApprovalsViewModel.extractFilename("/home/leo/Downloads/tool.AppImage"))
        assertNull(ApprovalsViewModel.extractFilename("   "))
        assertEquals(
            "Safari",
            ApprovalsViewModel.extractActiveApp(buildJsonObject { put("active_app", JsonPrimitive("Safari")) }),
        )

        val refreshGate = CompletableDeferred<Result<CachedApprovalsSnapshot>>()
        val ds = FakeApprovalsDataSource(initialCache = sampleSnapshot()).apply {
            refreshHandler = { refreshGate.await() }
        }
        val vm = ApprovalsViewModel(
            repository = ds,
            eventStream = FakeApprovalsEventStream(),
            wsRefreshDebounceMs = 50L,
        )
        runCurrent()

        val cached = vm.uiState.value
        assertFalse(cached.isLoading)
        assertTrue(cached.hasLoadedOnce)
        assertTrue(cached.isShowingCachedData)
        assertEquals(5, cached.approvals.size)
        assertEquals(1, cached.unassignedAccounts.size)
        assertEquals(6, cached.totalBadgeCount)

        // Category filtering + OS/filename/active_app metadata
        vm.selectFilter(ApprovalCategoryFilter.APPS)
        assertEquals(1, vm.uiState.value.filteredApprovals.size)
        val exeCard = vm.uiState.value.filteredApprovals.first()
        assertEquals("blender-installer.exe", exeCard.executableFilename)
        assertEquals(OsFamily.Windows, exeCard.osFamily)

        vm.selectFilter(ApprovalCategoryFilter.DOMAINS)
        val dnsCard = vm.uiState.value.filteredApprovals.first()
        assertEquals("Safari", dnsCard.activeApp)
        assertEquals(OsFamily.MacOs, dnsCard.osFamily)

        vm.selectFilter(ApprovalCategoryFilter.USB)
        assertEquals(OsFamily.Linux, vm.uiState.value.filteredApprovals.first().osFamily)

        vm.selectFilter(ApprovalCategoryFilter.TIME)
        assertEquals(1L, vm.uiState.value.filteredApprovals.first().item.id)

        vm.selectFilter(ApprovalCategoryFilter.CHORES)
        assertEquals(2L, vm.uiState.value.filteredApprovals.first().item.id)

        // Complete fresh refresh
        refreshGate.complete(Result.success(sampleSnapshot()))
        runCurrent()
        assertFalse(vm.uiState.value.isShowingCachedData)
        assertNull(vm.uiState.value.errorBanner)
    }

    @Test
    fun optimisticApproveDenyAndBindRollBackOnFailureAndRefuseAdmin() = runTest {
        val approveGate = CompletableDeferred<Result<ResolveApprovalResponse>>()
        val denyGate = CompletableDeferred<Result<ResolveApprovalResponse>>()
        val bindGate = CompletableDeferred<Result<BindAccountResponse>>()

        val ds = FakeApprovalsDataSource().apply {
            refreshHandler = { Result.success(sampleSnapshot()) }
            resolveHandler = { id, _ ->
                if (id == 3L) approveGate.await() else denyGate.await()
            }
            bindHandler = { bindGate.await() }
        }
        val vm = ApprovalsViewModel(
            repository = ds,
            eventStream = FakeApprovalsEventStream(),
            wsRefreshDebounceMs = 50L,
        )
        runCurrent()
        assertEquals(6, vm.uiState.value.totalBadgeCount)

        // 1. Admin account binding rejected client-side without hitting repository
        vm.bindAccount(
            UnassignedAccount(
                machineId = "pc-linux",
                osUserId = "0",
                username = "root",
                isAdmin = true,
                lastSeenEpoch = 1L,
            ),
            "leo",
        )
        assertTrue(ds.boundRequests.isEmpty())
        assertTrue(vm.uiState.value.snackbarMessage!!.contains("administrator"))

        // 2. Approve InstallBlocked (permanent hash whitelist) -> optimistic removal -> rollback on 500
        vm.approveItem(itemId = 3L, permanentWhitelist = true)
        assertEquals(4, vm.uiState.value.approvals.size)
        assertEquals(5, vm.uiState.value.totalBadgeCount)
        approveGate.complete(Result.failure(ApprovalsApiException("Server error", httpCode = 500)))
        runCurrent()
        assertEquals(5, vm.uiState.value.approvals.size)
        assertEquals(6, vm.uiState.value.totalBadgeCount)
        assertEquals("Server error", vm.uiState.value.snackbarMessage)

        // 3. Deny UsbBlocked -> optimistic removal -> rollback on offline
        vm.denyItem(itemId = 4L)
        assertEquals(4, vm.uiState.value.approvals.size)
        denyGate.complete(Result.failure(ApprovalsApiException("Network offline")))
        runCurrent()
        assertEquals(5, vm.uiState.value.approvals.size)
        assertEquals("Network offline", vm.uiState.value.snackbarMessage)

        // 4. Bind unassigned standard account -> optimistic removal -> rollback on 400
        val sam = vm.uiState.value.unassignedAccounts.first().account
        vm.bindAccount(sam, "leo")
        assertEquals(0, vm.uiState.value.unassignedAccounts.size)
        assertEquals(5, vm.uiState.value.totalBadgeCount)
        bindGate.complete(Result.failure(ApprovalsApiException("Bind rejected", httpCode = 400)))
        runCurrent()
        assertEquals(1, vm.uiState.value.unassignedAccounts.size)
        assertEquals(6, vm.uiState.value.totalBadgeCount)
        assertEquals("Bind rejected", vm.uiState.value.snackbarMessage)
    }

    @Test
    fun updatesQueueAndBadgeLiveFromWebSocketEvents() = runTest {
        val ds = FakeApprovalsDataSource().apply {
            refreshHandler = { Result.success(sampleSnapshot()) }
        }
        val stream = FakeApprovalsEventStream()
        val vm = ApprovalsViewModel(
            repository = ds,
            eventStream = stream,
            wsRefreshDebounceMs = 50L,
        )
        runCurrent()
        assertEquals(1, ds.refreshCalls)
        assertEquals(6, vm.uiState.value.totalBadgeCount)

        // ApprovalResolved removes item #1 immediately without waiting for refresh
        stream.emit(ServerEvent.ApprovalResolved(id = 1L, decision = "approve", actorName = "Mom"))
        runCurrent()
        assertEquals(4, vm.uiState.value.approvals.size)
        assertEquals(5, vm.uiState.value.totalBadgeCount)
        assertTrue(vm.uiState.value.snackbarMessage!!.contains("Mom approved request #1"))

        // AlertRaised(InstallBlocked) triggers debounced refresh
        stream.emit(
            ServerEvent.AlertRaised(
                id = 99L,
                machineId = "pc-win",
                profileId = "leo",
                eventKind = "InstallBlocked",
                severity = Severity.Medium,
                summary = "Blocked exe",
                createdAt = 1700000900L,
            )
        )
        advanceTimeBy(100L)
        runCurrent()
        assertEquals(2, ds.refreshCalls)

        // AccountDiscovered triggers debounced refresh
        stream.emit(
            ServerEvent.AccountDiscovered(
                machineId = "pc-mac",
                sid = "503",
                username = "alex",
            )
        )
        advanceTimeBy(100L)
        runCurrent()
        assertEquals(3, ds.refreshCalls)
    }
}
