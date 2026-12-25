package com.rustedkeyboard.tetherguard.ui.overview

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.rustedkeyboard.tetherguard.data.api.Clock
import com.rustedkeyboard.tetherguard.data.api.EndpointRoute
import com.rustedkeyboard.tetherguard.data.api.GuardEventStream
import com.rustedkeyboard.tetherguard.data.api.WebSocketConnectionState
import com.rustedkeyboard.tetherguard.data.api.dto.ActionRequest
import com.rustedkeyboard.tetherguard.data.api.dto.AgentStatus
import com.rustedkeyboard.tetherguard.data.api.dto.KidLiveStatusDto
import com.rustedkeyboard.tetherguard.data.api.dto.KidProfile
import com.rustedkeyboard.tetherguard.data.api.dto.OsFamily
import com.rustedkeyboard.tetherguard.data.api.dto.OverviewResponse
import com.rustedkeyboard.tetherguard.data.api.dto.ServerEvent
import com.rustedkeyboard.tetherguard.data.local.CachedOverviewSnapshot
import com.rustedkeyboard.tetherguard.data.local.SecureStore
import com.rustedkeyboard.tetherguard.data.repo.OverviewDataSource
import com.rustedkeyboard.tetherguard.data.repo.OverviewRepository
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.time.DayOfWeek
import java.time.Instant
import java.time.ZoneId
import kotlin.math.max

data class KidPcBadge(
    val machineId: String,
    val osFamily: OsFamily?,
    val arch: String?,
    val online: Boolean,
    val offlineAlerted: Boolean,
    val tamperDetected: Boolean,
    val isActiveSession: Boolean,
)

data class KidCardUiModel(
    val profileId: String,
    val displayName: String,
    val online: Boolean,
    val pcs: List<KidPcBadge>,
    val remainingMinutes: Int?,
    val usedMinutes: Int?,
    val dailyBudgetMinutes: Int,
    val budgetProgress: Float?,
    val timeBankMinutes: Int?,
    val timeBankEnabled: Boolean,
    val activeApp: String?,
    val micActive: Boolean,
    val camActive: Boolean,
    val isLocked: Boolean,
    val curfewActive: Boolean,
    val homeworkModeActive: Boolean,
    val trustMode: Boolean,
    val holidayOverrideActive: Boolean,
    val installModeRemainingSecs: Long?,
    val pendingActionLabel: String? = null,
) {
    /**
     * Candidate target machine IDs for `AllowInstalls` (active sessions first, then bound PCs).
     */
    val installTargetMachineIds: List<String>
        get() {
            val active = pcs.filter { it.isActiveSession }.map { it.machineId }
            return active.ifEmpty { pcs.map { it.machineId } }
        }
}

data class OverviewUiState(
    val isLoading: Boolean = true,
    val isRefreshing: Boolean = false,
    val isShowingCachedData: Boolean = false,
    val lastUpdatedAtMs: Long? = null,
    val connectionState: WebSocketConnectionState = WebSocketConnectionState.Disconnected,
    val activeRoute: EndpointRoute = EndpointRoute.UNCONFIGURED,
    val kids: List<KidCardUiModel> = emptyList(),
    val totalMachinesCount: Int = 0,
    val onlineMachinesCount: Int = 0,
    val unackedAlertsCount: Int = 0,
    val pendingApprovalsCount: Int = 0,
    val unassignedAccountsCount: Int = 0,
    val confirmBeforeLock: Boolean = true,
    val recentAuditBanner: String? = null,
    val snackbarMessage: String? = null,
    val errorBanner: String? = null,
)

class OverviewViewModel(
    private val repository: OverviewDataSource,
    private val eventStream: GuardEventStream,
    private val activeRouteFlow: StateFlow<EndpointRoute>,
    private val confirmBeforeLockFlow: Flow<Boolean>,
    private val onUpdateConfirmBeforeLock: (Boolean) -> Unit,
    initialConfirmBeforeLock: Boolean = true,
    private val wallClock: Clock = Clock { System.currentTimeMillis() },
    private val zoneId: ZoneId = ZoneId.systemDefault(),
    private val wsRefreshDebounceMs: Long = DEFAULT_WS_REFRESH_DEBOUNCE_MS,
) : ViewModel() {

    private var currentOverview: OverviewResponse? = null
    private var tamperMachineIds: Set<String> = emptySet()
    private var installModeExpiriesEpoch: Map<String, Long> = emptyMap()
    private var pendingActionsByProfile: Map<String, String> = emptyMap()
    private var lastUpdatedAtMs: Long? = null
    private var showingCachedData: Boolean = false

    private var countdownTickerJob: Job? = null
    private var debouncedRefreshJob: Job? = null

    private val _uiState = MutableStateFlow(
        OverviewUiState(
            connectionState = eventStream.connectionState.value,
            activeRoute = activeRouteFlow.value,
            confirmBeforeLock = initialConfirmBeforeLock,
        )
    )
    val uiState: StateFlow<OverviewUiState> = _uiState.asStateFlow()

    init {
        observeStreams()
        loadInitialData()
    }

    private fun observeStreams() {
        viewModelScope.launch {
            eventStream.connectionState.collectLatest { wsState ->
                _uiState.update { it.copy(connectionState = wsState) }
            }
        }
        viewModelScope.launch {
            activeRouteFlow.collectLatest { route ->
                _uiState.update { it.copy(activeRoute = route) }
            }
        }
        viewModelScope.launch {
            confirmBeforeLockFlow.collectLatest { confirm ->
                _uiState.update { it.copy(confirmBeforeLock = confirm) }
            }
        }
        viewModelScope.launch {
            eventStream.events.collect { event ->
                handleServerEvent(event)
            }
        }
    }

    private fun loadInitialData() {
        viewModelScope.launch {
            val cached = repository.loadCached()
            if (cached != null) {
                applySnapshot(cached, isCached = true)
                _uiState.update { it.copy(isLoading = false) }
            }
            refresh(isUserPull = false)
        }
    }

    fun refresh(isUserPull: Boolean = true) {
        viewModelScope.launch {
            if (isUserPull) {
                _uiState.update { it.copy(isRefreshing = true, errorBanner = null) }
                if (eventStream.connectionState.value !is WebSocketConnectionState.Connected) {
                    eventStream.reconnectNow()
                }
            } else if (currentOverview == null) {
                _uiState.update { it.copy(isLoading = true) }
            }

            val result = repository.refreshOverview()
            result.onSuccess { snapshot ->
                applySnapshot(snapshot, isCached = false)
                _uiState.update {
                    it.copy(
                        isLoading = false,
                        isRefreshing = false,
                        errorBanner = null,
                    )
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(
                        isLoading = false,
                        isRefreshing = false,
                        errorBanner = err.message ?: "Unable to refresh dashboard.",
                    )
                }
            }
        }
    }

    fun setConfirmBeforeLock(confirm: Boolean) {
        onUpdateConfirmBeforeLock(confirm)
    }

    fun dismissSnackbar() {
        _uiState.update { it.copy(snackbarMessage = null) }
    }

    fun dismissAuditBanner() {
        _uiState.update { it.copy(recentAuditBanner = null) }
    }

    fun lockKid(profileId: String, reason: String? = null) {
        val prevOverview = currentOverview ?: return
        val kidName = profileDisplayName(prevOverview, profileId)
        val prevStatus = prevOverview.kidLiveStatus[profileId] ?: KidLiveStatusDto(online = false)

        // Optimistic patch: mark locked immediately.
        val optimisticOverview = patchKidLiveStatus(prevOverview, profileId) {
            it.copy(isLocked = true)
        }
        currentOverview = optimisticOverview
        pendingActionsByProfile = pendingActionsByProfile + (profileId to "Locking...")
        rebuildState()

        viewModelScope.launch {
            val result = repository.sendKidAction(
                profileId = profileId,
                request = ActionRequest.Lock(reason = reason),
            )
            pendingActionsByProfile = pendingActionsByProfile - profileId
            result.onSuccess { resp ->
                persistCurrentSnapshot()
                val delivered = resp.deliveredMachines.size
                val msg = if (delivered > 0) {
                    "Locked $kidName on $delivered PC${if (delivered == 1) "" else "s"}."
                } else {
                    "Lock queued for $kidName (no PC currently online)."
                }
                rebuildState(snackbarMessage = msg)
            }.onFailure { err ->
                // Roll back optimistic lock status strictly to pre-action snapshot.
                currentOverview = patchKidLiveStatus(currentOverview ?: prevOverview, profileId) {
                    it.copy(isLocked = prevStatus.isLocked)
                }
                rebuildState(snackbarMessage = err.message ?: "Failed to lock $kidName.")
            }
        }
    }

    fun grantBonus(profileId: String, minutes: Int) {
        if (minutes !in 1..480) {
            _uiState.update { it.copy(snackbarMessage = "Bonus minutes must be between 1 and 480.") }
            return
        }
        val prevOverview = currentOverview ?: return
        val kidName = profileDisplayName(prevOverview, profileId)
        val prevStatus = prevOverview.kidLiveStatus[profileId] ?: KidLiveStatusDto(online = false)

        // Optimistic patch: increment remainingMinutes & clear remote lock (matches guard-server actions.rs).
        currentOverview = patchKidLiveStatus(prevOverview, profileId) { status ->
            status.copy(
                remainingMinutes = status.remainingMinutes?.let { it + minutes },
                isLocked = false,
            )
        }
        pendingActionsByProfile = pendingActionsByProfile + (profileId to "+${minutes}m...")
        rebuildState()

        viewModelScope.launch {
            val result = repository.sendKidAction(
                profileId = profileId,
                request = ActionRequest.GrantBonus(minutes = minutes),
            )
            pendingActionsByProfile = pendingActionsByProfile - profileId
            result.onSuccess { resp ->
                persistCurrentSnapshot()
                val delivered = resp.deliveredMachines.size
                val suffix = if (delivered > 0) " ($delivered PC${if (delivered == 1) "" else "s"})" else ""
                rebuildState(snackbarMessage = "Granted +${minutes}m bonus to $kidName$suffix.")
            }.onFailure { err ->
                currentOverview = patchKidLiveStatus(currentOverview ?: prevOverview, profileId) {
                    it.copy(
                        remainingMinutes = prevStatus.remainingMinutes,
                        isLocked = prevStatus.isLocked,
                    )
                }
                rebuildState(snackbarMessage = err.message ?: "Failed to grant bonus to $kidName.")
            }
        }
    }

    fun allowInstalls(
        profileId: String,
        machineId: String,
        durationMinutes: Long = DEFAULT_INSTALL_DURATION_MINUTES,
    ) {
        val cleanMachine = machineId.trim()
        if (cleanMachine.isEmpty()) {
            _uiState.update { it.copy(snackbarMessage = "No target PC bound to this profile for Install Mode.") }
            return
        }
        val prevOverview = currentOverview ?: return
        val kidName = profileDisplayName(prevOverview, profileId)
        val prevExpiry = installModeExpiriesEpoch[profileId]

        // Optimistic patch: start live countdown immediately.
        val optimisticExpiry = (wallClock.nowMillis() / 1_000L) + (durationMinutes.coerceIn(1L, 1440L) * 60L)
        installModeExpiriesEpoch = installModeExpiriesEpoch + (profileId to optimisticExpiry)
        pendingActionsByProfile = pendingActionsByProfile + (profileId to "Enabling installs...")
        ensureCountdownTicker()
        rebuildState()

        viewModelScope.launch {
            val result = repository.sendKidAction(
                profileId = profileId,
                request = ActionRequest.AllowInstalls(
                    machineId = cleanMachine,
                    durationMinutes = durationMinutes.coerceIn(1L, 1440L),
                ),
            )
            pendingActionsByProfile = pendingActionsByProfile - profileId
            result.onSuccess { resp ->
                val authoritativeExpiry =
                    OverviewRepository.extractInstallExpiryEpoch(resp) ?: optimisticExpiry
                installModeExpiriesEpoch = installModeExpiriesEpoch + (profileId to authoritativeExpiry)
                ensureCountdownTicker()
                persistCurrentSnapshot()
                rebuildState(
                    snackbarMessage = "Allow Installs (${durationMinutes}m) active for $kidName on $cleanMachine."
                )
            }.onFailure { err ->
                installModeExpiriesEpoch = if (prevExpiry != null) {
                    installModeExpiriesEpoch + (profileId to prevExpiry)
                } else {
                    installModeExpiriesEpoch - profileId
                }
                ensureCountdownTicker()
                rebuildState(snackbarMessage = err.message ?: "Failed to allow installs for $kidName.")
            }
        }
    }

    fun toggleHomework(profileId: String, enabled: Boolean) {
        val prevOverview = currentOverview ?: return
        val kidName = profileDisplayName(prevOverview, profileId)
        val prevProfile = prevOverview.profiles.firstOrNull { it.profileId == profileId }
        val prevManual = prevProfile?.homeworkMode?.enabledManual ?: false
        val prevActive = prevOverview.kidLiveStatus[profileId]?.homeworkModeActive ?: prevManual

        // Optimistic patch: update both profile flag and live status immediately.
        currentOverview = patchHomework(prevOverview, profileId, manual = enabled, active = enabled)
        pendingActionsByProfile = pendingActionsByProfile + (profileId to "Updating Homework...")
        rebuildState()

        viewModelScope.launch {
            val result = repository.sendKidAction(
                profileId = profileId,
                request = ActionRequest.ToggleHomework(enabled = enabled),
            )
            pendingActionsByProfile = pendingActionsByProfile - profileId
            result.onSuccess { resp ->
                val newRev = resp.revisionId
                if (newRev != null) {
                    currentOverview = currentOverview?.copy(policyRevisionId = newRev)
                }
                persistCurrentSnapshot()
                val label = if (enabled) "enabled" else "disabled"
                rebuildState(snackbarMessage = "Homework Mode $label for $kidName.")
            }.onFailure { err ->
                currentOverview = patchHomework(
                    currentOverview ?: prevOverview,
                    profileId,
                    manual = prevManual,
                    active = prevActive,
                )
                rebuildState(snackbarMessage = err.message ?: "Failed to update Homework Mode for $kidName.")
            }
        }
    }

    fun requestSnapshot(profileId: String, reason: String? = null) {
        val prevOverview = currentOverview ?: return
        val kidName = profileDisplayName(prevOverview, profileId)

        pendingActionsByProfile = pendingActionsByProfile + (profileId to "Requesting snapshot...")
        rebuildState()

        viewModelScope.launch {
            val result = repository.sendKidAction(
                profileId = profileId,
                request = ActionRequest.RequestSnapshot(reason = reason),
            )
            pendingActionsByProfile = pendingActionsByProfile - profileId
            result.onSuccess { resp ->
                val delivered = resp.deliveredMachines.size
                val msg = if (delivered > 0) {
                    "Snapshot requested from $kidName ($delivered PC${if (delivered == 1) "" else "s"})."
                } else {
                    "Snapshot request sent for $kidName (no PC currently online)."
                }
                rebuildState(snackbarMessage = msg)
            }.onFailure { err ->
                rebuildState(snackbarMessage = err.message ?: "Failed to request snapshot for $kidName.")
            }
        }
    }

    private fun handleServerEvent(event: ServerEvent) {
        when (event) {
            is ServerEvent.MachineStatusChanged -> {
                val ov = currentOverview ?: run {
                    scheduleDebouncedRefresh()
                    return
                }
                val updatedMachines = ov.machines.toMutableList()
                val existingIdx = updatedMachines.indexOfFirst { it.machineId == event.machineId }
                if (existingIdx >= 0) {
                    val existing = updatedMachines[existingIdx]
                    updatedMachines[existingIdx] = existing.copy(
                        online = event.online,
                        agentVersion = event.agentVersion,
                        activeRevisionId = event.activeRevisionId ?: existing.activeRevisionId,
                        lastSeenEpoch = event.lastSeenEpoch,
                        offlineAlerted = if (event.online) false else existing.offlineAlerted,
                    )
                } else {
                    updatedMachines.add(
                        AgentStatus(
                            machineId = event.machineId,
                            groupId = "",
                            certSha256 = "",
                            agentVersion = event.agentVersion,
                            activeRevisionId = event.activeRevisionId,
                            lastSeenEpoch = event.lastSeenEpoch,
                            online = event.online,
                        )
                    )
                }
                val updatedLive = ov.kidLiveStatus.mapValues { (_, st) ->
                    if (!event.online && event.machineId in st.activePcs) {
                        val remainingActive = st.activePcs.filterNot { it == event.machineId }
                        st.copy(
                            activePcs = remainingActive,
                            online = remainingActive.isNotEmpty(),
                        )
                    } else {
                        st
                    }
                }
                currentOverview = ov.copy(
                    machines = updatedMachines,
                    kidLiveStatus = updatedLive,
                )
                showingCachedData = false
                lastUpdatedAtMs = wallClock.nowMillis()
                rebuildState()
                viewModelScope.launch { persistCurrentSnapshot() }
            }

            is ServerEvent.AlertRaised -> {
                if (event.eventKind.equals(OverviewRepository.TAMPER_EVENT_KIND, ignoreCase = true)) {
                    tamperMachineIds = tamperMachineIds + event.machineId
                }
                val ov = currentOverview
                if (ov != null) {
                    val isApproval = event.eventKind in APPROVAL_EVENT_KINDS
                    currentOverview = ov.copy(
                        recentAlertsCount = ov.recentAlertsCount + 1,
                        unackedAlertsCount = ov.unackedAlertsCount + 1,
                        pendingApprovalsCount = ov.pendingApprovalsCount + if (isApproval) 1 else 0,
                    )
                    showingCachedData = false
                    lastUpdatedAtMs = wallClock.nowMillis()
                    rebuildState()
                    viewModelScope.launch { persistCurrentSnapshot() }
                } else {
                    scheduleDebouncedRefresh()
                }
            }

            is ServerEvent.AuditEntryAdded -> {
                val summary = formatAuditBanner(event)
                _uiState.update { it.copy(recentAuditBanner = summary) }
                if (event.action.startsWith("kid_action_") ||
                    event.action.contains("policy") ||
                    event.action.contains("bonus") ||
                    event.action.contains("homework")
                ) {
                    scheduleDebouncedRefresh()
                }
            }

            is ServerEvent.KidTelemetryUpdated,
            is ServerEvent.PolicyUpdated,
            is ServerEvent.ApprovalResolved,
            is ServerEvent.AccountDiscovered,
            -> {
                scheduleDebouncedRefresh()
            }

            is ServerEvent.SnapshotStored -> {
                val ov = currentOverview
                if (ov != null) {
                    currentOverview = ov.copy(snapshotsCount = ov.snapshotsCount + 1)
                    rebuildState()
                }
            }

            is ServerEvent.RulesUpdated -> Unit
        }
    }

    private fun scheduleDebouncedRefresh() {
        debouncedRefreshJob?.cancel()
        debouncedRefreshJob = viewModelScope.launch {
            if (wsRefreshDebounceMs > 0L) {
                delay(wsRefreshDebounceMs)
            }
            refresh(isUserPull = false)
        }
    }

    private fun applySnapshot(snapshot: CachedOverviewSnapshot, isCached: Boolean) {
        currentOverview = snapshot.overview
        tamperMachineIds = snapshot.tamperMachineIds
        val nowSecs = wallClock.nowMillis() / 1_000L
        val mergedExpiries = (installModeExpiriesEpoch + snapshot.installModeExpiriesEpoch)
            .filterValues { it > nowSecs }
        installModeExpiriesEpoch = mergedExpiries
        lastUpdatedAtMs = snapshot.updatedAtMs
        showingCachedData = isCached
        ensureCountdownTicker()
        rebuildState()
    }

    private suspend fun persistCurrentSnapshot() {
        val ov = currentOverview ?: return
        val nowMs = wallClock.nowMillis()
        lastUpdatedAtMs = nowMs
        repository.saveCache(
            CachedOverviewSnapshot(
                overview = ov,
                tamperMachineIds = tamperMachineIds,
                installModeExpiriesEpoch = installModeExpiriesEpoch,
                updatedAtMs = nowMs,
            )
        )
    }

    private fun ensureCountdownTicker() {
        val nowSecs = wallClock.nowMillis() / 1_000L
        val hasActive = installModeExpiriesEpoch.values.any { it > nowSecs }
        if (!hasActive) {
            countdownTickerJob?.cancel()
            countdownTickerJob = null
            return
        }
        if (countdownTickerJob?.isActive == true) return
        countdownTickerJob = viewModelScope.launch {
            while (true) {
                delay(1_000L)
                val currentSecs = wallClock.nowMillis() / 1_000L
                val activeOnly = installModeExpiriesEpoch.filterValues { it > currentSecs }
                val pruned = activeOnly.size != installModeExpiriesEpoch.size
                if (pruned) {
                    installModeExpiriesEpoch = activeOnly
                }
                rebuildState()
                if (activeOnly.isEmpty()) {
                    if (pruned) {
                        persistCurrentSnapshot()
                    }
                    break
                }
            }
            countdownTickerJob = null
        }
    }

    private fun rebuildState(snackbarMessage: String? = null) {
        val ov = currentOverview
        val nowMs = wallClock.nowMillis()
        val nowSecs = nowMs / 1_000L
        val isWeekend = isWeekendNow(nowMs)

        val machinesById = ov?.machines?.associateBy { it.machineId }.orEmpty()
        val kidCards = ov?.profiles?.map { profile ->
            val live = ov.kidLiveStatus[profile.profileId]
            buildKidCard(
                profile = profile,
                live = live,
                machinesById = machinesById,
                tamperIds = tamperMachineIds,
                installExpiryEpoch = installModeExpiriesEpoch[profile.profileId],
                pendingAction = pendingActionsByProfile[profile.profileId],
                nowSecs = nowSecs,
                isWeekend = isWeekend,
            )
        }.orEmpty()

        val onlineCount = ov?.machines?.count { it.online } ?: 0

        _uiState.update { prev ->
            prev.copy(
                isShowingCachedData = showingCachedData,
                lastUpdatedAtMs = lastUpdatedAtMs,
                kids = kidCards,
                totalMachinesCount = ov?.machines?.size ?: 0,
                onlineMachinesCount = onlineCount,
                unackedAlertsCount = ov?.unackedAlertsCount ?: 0,
                pendingApprovalsCount = ov?.pendingApprovalsCount ?: 0,
                unassignedAccountsCount = ov?.unassignedAccountsCount ?: 0,
                snackbarMessage = snackbarMessage ?: prev.snackbarMessage,
            )
        }
    }

    private fun buildKidCard(
        profile: KidProfile,
        live: KidLiveStatusDto?,
        machinesById: Map<String, AgentStatus>,
        tamperIds: Set<String>,
        installExpiryEpoch: Long?,
        pendingAction: String?,
        nowSecs: Long,
        isWeekend: Boolean,
    ): KidCardUiModel {
        val activeSet = live?.activePcs?.toSet().orEmpty()
        val allPcIds = linkedSetOf<String>().apply {
            addAll(live?.activePcs.orEmpty())
            addAll(live?.boundPcs.orEmpty())
            profile.boundAccounts.map { it.machineId }.filter { it.isNotBlank() }.forEach(::add)
        }
        val pcBadges = allPcIds.map { machineId ->
            val status = machinesById[machineId]
            KidPcBadge(
                machineId = machineId,
                osFamily = status?.osFamily,
                arch = status?.arch,
                online = status?.online ?: (machineId in activeSet),
                offlineAlerted = status?.offlineAlerted ?: false,
                tamperDetected = machineId in tamperIds,
                isActiveSession = machineId in activeSet,
            )
        }.sortedWith(compareByDescending<KidPcBadge> { it.isActiveSession }.thenByDescending { it.online }.thenBy { it.machineId })

        val dailyBaseMinutes = if (isWeekend || profile.holidayOverrideActive) {
            profile.budgets.weekendMinutes
        } else {
            profile.budgets.weekdayMinutes
        }.coerceAtLeast(1)

        val remaining = live?.remainingMinutes
        val used = live?.usedMinutes
        val effectiveTotal = when {
            remaining != null && used != null -> max(remaining + used, dailyBaseMinutes)
            remaining != null -> max(remaining, dailyBaseMinutes)
            else -> dailyBaseMinutes
        }
        val progress = remaining?.let { (it.toFloat() / effectiveTotal.toFloat()).coerceIn(0f, 1f) }

        val installRemaining = installExpiryEpoch?.let { (it - nowSecs).takeIf { rem -> rem > 0L } }

        return KidCardUiModel(
            profileId = profile.profileId,
            displayName = profile.displayName,
            online = live?.online ?: pcBadges.any { it.isActiveSession },
            pcs = pcBadges,
            remainingMinutes = remaining,
            usedMinutes = used,
            dailyBudgetMinutes = effectiveTotal,
            budgetProgress = progress,
            timeBankMinutes = live?.timeBankMinutes,
            timeBankEnabled = profile.budgets.timeBank.enabled,
            activeApp = live?.activeApp?.takeIf { it.isNotBlank() },
            micActive = live?.micActive ?: false,
            camActive = live?.camActive ?: false,
            isLocked = live?.isLocked ?: false,
            curfewActive = live?.curfewActive ?: false,
            homeworkModeActive = live?.homeworkModeActive ?: profile.homeworkMode.enabledManual,
            trustMode = profile.trustMode,
            holidayOverrideActive = profile.holidayOverrideActive,
            installModeRemainingSecs = installRemaining,
            pendingActionLabel = pendingAction,
        )
    }

    private fun isWeekendNow(nowMs: Long): Boolean {
        val day = Instant.ofEpochMilli(nowMs).atZone(zoneId).dayOfWeek
        return day == DayOfWeek.SATURDAY || day == DayOfWeek.SUNDAY
    }

    private fun profileDisplayName(overview: OverviewResponse, profileId: String): String {
        return overview.profiles.firstOrNull { it.profileId == profileId }?.displayName ?: profileId
    }

    private fun patchKidLiveStatus(
        overview: OverviewResponse,
        profileId: String,
        transform: (KidLiveStatusDto) -> KidLiveStatusDto,
    ): OverviewResponse {
        val current = overview.kidLiveStatus[profileId] ?: KidLiveStatusDto(online = false)
        val nextMap = overview.kidLiveStatus.toMutableMap()
        nextMap[profileId] = transform(current)
        return overview.copy(kidLiveStatus = nextMap)
    }

    private fun patchHomework(
        overview: OverviewResponse,
        profileId: String,
        manual: Boolean,
        active: Boolean,
    ): OverviewResponse {
        val nextProfiles = overview.profiles.map { prof ->
            if (prof.profileId == profileId) {
                prof.copy(homeworkMode = prof.homeworkMode.copy(enabledManual = manual))
            } else {
                prof
            }
        }
        return patchKidLiveStatus(overview.copy(profiles = nextProfiles), profileId) {
            it.copy(homeworkModeActive = active)
        }
    }

    override fun onCleared() {
        super.onCleared()
        countdownTickerJob?.cancel()
        debouncedRefreshJob?.cancel()
    }

    companion object {
        const val DEFAULT_INSTALL_DURATION_MINUTES = 30L
        const val DEFAULT_WS_REFRESH_DEBOUNCE_MS = 350L

        private val APPROVAL_EVENT_KINDS = setOf(
            "BonusRequested",
            "ChoreSubmitted",
            "InstallBlocked",
            "UsbBlocked",
            "DnsBlocked",
        )

        fun formatCountdown(remainingSecs: Long): String {
            val safe = remainingSecs.coerceAtLeast(0L)
            val hours = safe / 3600L
            val minutes = (safe % 3600L) / 60L
            val seconds = safe % 60L
            return if (hours > 0L) {
                "%d:%02d:%02d".format(hours, minutes, seconds)
            } else {
                "%02d:%02d".format(minutes, seconds)
            }
        }

        fun formatOsLabel(osFamily: OsFamily?): String = when (osFamily) {
            OsFamily.Windows -> "Windows"
            OsFamily.Linux -> "Linux"
            OsFamily.MacOs -> "macOS"
            null -> "PC"
        }

        fun formatAuditBanner(event: ServerEvent.AuditEntryAdded): String {
            val readableAction = event.action
                .removePrefix("kid_action_")
                .replace('_', ' ')
            return "${event.actorName}: $readableAction (${event.target})"
        }
    }

    class Factory(
        private val repository: OverviewDataSource,
        private val eventStream: GuardEventStream,
        private val activeRouteFlow: StateFlow<EndpointRoute>,
        private val secureStore: SecureStore,
    ) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            return OverviewViewModel(
                repository = repository,
                eventStream = eventStream,
                activeRouteFlow = activeRouteFlow,
                confirmBeforeLockFlow = secureStore.credentials.map { it.confirmBeforeLock },
                initialConfirmBeforeLock = secureStore.credentials.value.confirmBeforeLock,
                onUpdateConfirmBeforeLock = { confirm ->
                    secureStore.updateConfirmBeforeLock(confirm)
                },
            ) as T
        }
    }
}
