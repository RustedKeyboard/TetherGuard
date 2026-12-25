package com.rustedkeyboard.tetherguard.ui.alerts

import com.rustedkeyboard.tetherguard.data.api.GuardEventStream
import com.rustedkeyboard.tetherguard.data.api.WebSocketConnectionState
import com.rustedkeyboard.tetherguard.data.api.dto.AckAlertResponse
import com.rustedkeyboard.tetherguard.data.api.dto.AlertEvent
import com.rustedkeyboard.tetherguard.data.api.dto.AppRulesConfig
import com.rustedkeyboard.tetherguard.data.api.dto.BudgetConfig
import com.rustedkeyboard.tetherguard.data.api.dto.CurfewConfig
import com.rustedkeyboard.tetherguard.data.api.dto.CurfewWindow
import com.rustedkeyboard.tetherguard.data.api.dto.DeleteSnapshotResponse
import com.rustedkeyboard.tetherguard.data.api.dto.HardwareControlsConfig
import com.rustedkeyboard.tetherguard.data.api.dto.HomeworkModeConfig
import com.rustedkeyboard.tetherguard.data.api.dto.KidProfile
import com.rustedkeyboard.tetherguard.data.api.dto.OfflineTotpResponse
import com.rustedkeyboard.tetherguard.data.api.dto.PinSnapshotResponse
import com.rustedkeyboard.tetherguard.data.api.dto.ProfileDnsConfig
import com.rustedkeyboard.tetherguard.data.api.dto.ServerEvent
import com.rustedkeyboard.tetherguard.data.api.dto.Severity
import com.rustedkeyboard.tetherguard.data.api.dto.SnapshotRecordDto
import com.rustedkeyboard.tetherguard.data.api.dto.TimeBankConfig
import com.rustedkeyboard.tetherguard.data.local.CachedAlertsSnapshot
import com.rustedkeyboard.tetherguard.data.local.InMemoryAlertsCacheStore
import com.rustedkeyboard.tetherguard.data.repo.AlertsApiException
import com.rustedkeyboard.tetherguard.data.repo.AlertsDataSource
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
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

private class FakeAlertsEventStream : GuardEventStream {
    private val _connectionState =
        MutableStateFlow<WebSocketConnectionState>(WebSocketConnectionState.Connected)
    override val connectionState: StateFlow<WebSocketConnectionState> = _connectionState.asStateFlow()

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

private class FakeAlertsDataSource(
    initialCache: CachedAlertsSnapshot? = null,
) : AlertsDataSource {
    val cache = InMemoryAlertsCacheStore(initialCache)
    var refreshCalls = 0
    var refreshHandler: suspend () -> Result<CachedAlertsSnapshot> = {
        Result.failure(AlertsApiException("No refresh configured"))
    }
    var ackHandler: suspend (Long) -> Result<AckAlertResponse> = { id ->
        Result.success(AckAlertResponse(ok = true, id = id))
    }
    var pinHandler: suspend (String, Boolean) -> Result<PinSnapshotResponse> = { id, pinned ->
        Result.success(PinSnapshotResponse(alertId = id, pinned = pinned))
    }
    var deleteHandler: suspend (String) -> Result<DeleteSnapshotResponse> = { id ->
        Result.success(DeleteSnapshotResponse(deleted = true, alertId = id))
    }
    var imageHandler: suspend (String) -> Result<ByteArray> = {
        Result.success(byteArrayOf(1, 2, 3, 4))
    }

    override suspend fun loadCached(): CachedAlertsSnapshot? = cache.load()
    override suspend fun saveCache(snapshot: CachedAlertsSnapshot) = cache.save(snapshot)
    override suspend fun refreshAll(): Result<CachedAlertsSnapshot> {
        refreshCalls++
        return refreshHandler().also { res -> res.onSuccess { cache.save(it) } }
    }
    override suspend fun ackAlert(id: Long) = ackHandler(id)
    override suspend fun pinSnapshot(alertId: String, pinned: Boolean) = pinHandler(alertId, pinned)
    override suspend fun deleteSnapshot(alertId: String) = deleteHandler(alertId)
    override suspend fun loadSnapshotImageBytes(alertId: String) = imageHandler(alertId)
    override suspend fun syncOfflineTotpSecret(): Result<OfflineTotpResponse> =
        Result.failure(AlertsApiException("Not used"))
}

@OptIn(ExperimentalCoroutinesApi::class)
class AlertsViewModelTest {

    @get:Rule
    val mainDispatcherRule = MainDispatcherRule()

    private fun leoProfile() = KidProfile(
        profileId = "leo",
        displayName = "Leo",
        budgets = BudgetConfig(120, 240, TimeBankConfig(true, 50, 180)),
        curfews = CurfewConfig(CurfewWindow("07:00", "21:00"), CurfewWindow("08:00", "22:00")),
        homeworkMode = HomeworkModeConfig(),
        appRules = AppRulesConfig(),
        dns = ProfileDnsConfig(),
        hardwareControls = HardwareControlsConfig(),
    )

    private fun sampleSnapshot(): CachedAlertsSnapshot {
        val alerts = listOf(
            AlertEvent(
                id = 1L,
                machineId = "pc-win",
                profileId = "leo",
                eventKind = "AlertTriggered",
                severity = Severity.Critical,
                ruleId = "safety_rule",
                alertId = "al-1",
                createdAt = 1700000100L,
                acknowledged = false,
                payloadJson = buildJsonObject {
                    put("source", JsonPrimitive("window_title"))
                    put("matched_term", JsonPrimitive("badterm"))
                    put("gloss", JsonPrimitive("Plain-English slang gloss"))
                    put("escalated", JsonPrimitive(true))
                    put("base_severity", JsonPrimitive("Medium"))
                    put("effective_severity", JsonPrimitive("Critical"))
                    put("window_score", JsonPrimitive(9))
                    put("late_night_mic_bonus_score", JsonPrimitive(3))
                },
            ),
            AlertEvent(
                id = 2L,
                machineId = "pc-linux",
                profileId = "leo",
                eventKind = "DnsBlocked",
                severity = Severity.High,
                createdAt = 1700000110L,
                acknowledged = false,
                payloadJson = buildJsonObject {
                    put("source", JsonPrimitive("dns"))
                    put("domain", JsonPrimitive("example-blocked.com"))
                },
            ),
            AlertEvent(
                id = 3L,
                machineId = "pc-mac",
                profileId = "leo",
                eventKind = "KidFlagged",
                severity = Severity.Medium,
                createdAt = 1700000120L,
                acknowledged = true,
                ackedBy = "Mom",
                payloadJson = buildJsonObject {
                    put("summary", JsonPrimitive("Weird DM pop-up"))
                },
            ),
            AlertEvent(
                id = 4L,
                machineId = "pc-win",
                profileId = "leo",
                eventKind = "AlertTriggered",
                severity = Severity.Low,
                ruleId = "mic_after_curfew",
                createdAt = 1700000130L,
                acknowledged = false,
                payloadJson = buildJsonObject {
                    put("summary", JsonPrimitive("Mic active at 23:15"))
                },
            ),
        )
        val snapshots = listOf(
            SnapshotRecordDto(
                alertId = "al-1",
                machineId = "pc-win",
                profileId = "leo",
                ruleId = "safety_rule",
                width = 1280,
                height = 720,
                createdAt = 1700000100L,
                pinned = false,
                fileName = "al-1.enc",
            )
        )
        return CachedAlertsSnapshot(
            alerts = alerts,
            snapshots = snapshots,
            profiles = listOf(leoProfile()),
            updatedAtMs = 1700000200000L,
        )
    }

    @Test
    fun parsesSourcesGlossEscalationAndFiltersBySeverityAndUnacked() = runTest {
        val ds = FakeAlertsDataSource().apply {
            refreshHandler = { Result.success(sampleSnapshot()) }
        }
        val vm = AlertsViewModel(ds, FakeAlertsEventStream(), wsRefreshDebounceMs = 50L)
        runCurrent()

        val state = vm.uiState.value
        assertEquals(4, state.alerts.size)
        assertEquals(3, state.unackedAlertsCount)

        val criticalCard = state.alerts.first { it.alert.id == 1L }
        assertEquals("window_title", criticalCard.sourceBadge)
        assertEquals("Plain-English slang gloss", criticalCard.gloss)
        assertEquals(9, criticalCard.windowScore)
        assertTrue(criticalCard.escalationSummary!!.contains("Medium -> Critical"))
        assertTrue(criticalCard.escalationSummary!!.contains("+3 late-night mic"))
        assertNotNull(criticalCard.snapshot)

        assertEquals("dns", state.alerts.first { it.alert.id == 2L }.sourceBadge)
        assertEquals("kid_flagged", state.alerts.first { it.alert.id == 3L }.sourceBadge)
        assertEquals("mic_after_curfew", state.alerts.first { it.alert.id == 4L }.sourceBadge)

        vm.selectSeverity(SeverityFilter.CRITICAL)
        assertEquals(1, vm.uiState.value.filteredAlerts.size)
        assertEquals(1L, vm.uiState.value.filteredAlerts.first().alert.id)

        vm.selectSeverity(SeverityFilter.MEDIUM)
        assertEquals(1, vm.uiState.value.filteredAlerts.size)
        vm.toggleUnackedOnly()
        assertEquals(0, vm.uiState.value.filteredAlerts.size) // #3 is already acked

        // Source helper coverage for process + uia
        val procAlert = state.alerts.first().alert.copy(
            payloadJson = buildJsonObject { put("source", JsonPrimitive("process")) }
        )
        val uiaAlert = state.alerts.first().alert.copy(
            payloadJson = buildJsonObject { put("source", JsonPrimitive("uia")) }
        )
        assertEquals("process", AlertsViewModel.extractSourceBadge(procAlert))
        assertEquals("uia", AlertsViewModel.extractSourceBadge(uiaAlert))
    }

    @Test
    fun pinAckRollbackAndInMemorySnapshotViewerWipesBytesOnClose() = runTest {
        val ackGate = CompletableDeferred<Result<AckAlertResponse>>()
        val pinGate = CompletableDeferred<Result<PinSnapshotResponse>>()
        val loadedBytes = byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0x01, 0x02, 0xFF.toByte(), 0xD9.toByte())

        val ds = FakeAlertsDataSource().apply {
            refreshHandler = { Result.success(sampleSnapshot()) }
            ackHandler = { ackGate.await() }
            pinHandler = { _, _ -> pinGate.await() }
            imageHandler = { Result.success(loadedBytes) }
        }
        val stream = FakeAlertsEventStream()
        val vm = AlertsViewModel(ds, stream, wsRefreshDebounceMs = 50L)
        runCurrent()

        // 1. Optimistic Ack -> rollback on failure
        vm.acknowledgeAlert(1L)
        assertTrue(vm.uiState.value.alerts.first { it.alert.id == 1L }.alert.acknowledged)
        assertEquals(2, vm.uiState.value.unackedAlertsCount)
        ackGate.complete(Result.failure(AlertsApiException("Server offline")))
        runCurrent()
        assertFalse(vm.uiState.value.alerts.first { it.alert.id == 1L }.alert.acknowledged)
        assertEquals(3, vm.uiState.value.unackedAlertsCount)

        // 2. Optimistic Pin -> rollback on failure
        vm.togglePinSnapshot("al-1", pinned = true)
        assertTrue(vm.uiState.value.snapshots.first().pinned)
        pinGate.complete(Result.failure(AlertsApiException("Pin failed")))
        runCurrent()
        assertFalse(vm.uiState.value.snapshots.first().pinned)

        // 3. Successful Pin blocks delete locally
        ds.pinHandler = { id, p -> Result.success(PinSnapshotResponse(id, p)) }
        vm.togglePinSnapshot("al-1", pinned = true)
        runCurrent()
        assertTrue(vm.uiState.value.snapshots.first().pinned)
        vm.deleteSnapshot("al-1")
        assertEquals(1, vm.uiState.value.snapshots.size)
        assertTrue(vm.uiState.value.snackbarMessage!!.contains("Unpin"))

        // 4. Snapshot Viewer loads bytes in memory and zeroes them on close
        vm.openSnapshotViewer(vm.uiState.value.snapshots.first())
        runCurrent()
        assertTrue(vm.uiState.value.isSnapshotViewerOpen)
        assertArrayEquals(
            byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0x01, 0x02, 0xFF.toByte(), 0xD9.toByte()),
            vm.uiState.value.viewerState!!.imageBytes,
        )
        vm.closeSnapshotViewer()
        assertFalse(vm.uiState.value.isSnapshotViewerOpen)
        assertNull(vm.uiState.value.viewerState)
        assertTrue(loadedBytes.all { it == 0.toByte() })

        // 5. WebSocket AlertRaised triggers debounced refresh
        assertEquals(1, ds.refreshCalls)
        stream.emit(
            ServerEvent.SnapshotStored(
                alertId = "al-2",
                machineId = "pc-win",
                ruleId = "test",
                width = 800,
                height = 600,
                createdAt = 1700000900L,
            )
        )
        advanceTimeBy(100L)
        runCurrent()
        assertEquals(2, ds.refreshCalls)
    }
}
