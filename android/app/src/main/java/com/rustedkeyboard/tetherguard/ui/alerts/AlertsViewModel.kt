package com.rustedkeyboard.tetherguard.ui.alerts

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.rustedkeyboard.tetherguard.data.api.Clock
import com.rustedkeyboard.tetherguard.data.api.GuardEventStream
import com.rustedkeyboard.tetherguard.data.api.dto.AlertEvent
import com.rustedkeyboard.tetherguard.data.api.dto.KidProfile
import com.rustedkeyboard.tetherguard.data.api.dto.ServerEvent
import com.rustedkeyboard.tetherguard.data.api.dto.Severity
import com.rustedkeyboard.tetherguard.data.api.dto.SnapshotRecordDto
import com.rustedkeyboard.tetherguard.data.local.CachedAlertsSnapshot
import com.rustedkeyboard.tetherguard.data.repo.AlertsDataSource
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull

enum class SeverityFilter(
    val label: String,
    val severity: Severity?,
) {
    ALL("All", null),
    CRITICAL("Critical", Severity.Critical),
    HIGH("High", Severity.High),
    MEDIUM("Medium", Severity.Medium),
    LOW("Low", Severity.Low),
}

data class AlertCardUiModel(
    val alert: AlertEvent,
    val kidDisplayName: String,
    val sourceBadge: String,
    val matchedSnippet: String,
    val gloss: String?,
    val escalationSummary: String?,
    val windowScore: Int?,
    val snapshot: SnapshotRecordDto?,
    val isBusy: Boolean = false,
)

data class SnapshotViewerState(
    val snapshot: SnapshotRecordDto,
    val imageBytes: ByteArray? = null,
    val isLoading: Boolean = true,
    val errorMessage: String? = null,
    val isMutating: Boolean = false,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is SnapshotViewerState) return false
        return snapshot == other.snapshot &&
            imageBytes.contentEquals(other.imageBytes) &&
            isLoading == other.isLoading &&
            errorMessage == other.errorMessage &&
            isMutating == other.isMutating
    }

    override fun hashCode(): Int {
        var result = snapshot.hashCode()
        result = 31 * result + (imageBytes?.contentHashCode() ?: 0)
        result = 31 * result + isLoading.hashCode()
        result = 31 * result + (errorMessage?.hashCode() ?: 0)
        result = 31 * result + isMutating.hashCode()
        return result
    }

    override fun toString(): String =
        "SnapshotViewerState(snapshot=$snapshot, " +
            "imageBytes=${imageBytes?.let { "[REDACTED:${it.size}B]" } ?: "null"}, " +
            "isLoading=$isLoading, errorMessage=$errorMessage, isMutating=$isMutating)"
}

data class AlertsUiState(
    val isLoading: Boolean = true,
    val isRefreshing: Boolean = false,
    val isShowingCachedData: Boolean = false,
    val hasLoadedOnce: Boolean = false,
    val selectedSeverity: SeverityFilter = SeverityFilter.ALL,
    val unackedOnly: Boolean = false,
    val alerts: List<AlertCardUiModel> = emptyList(),
    val snapshots: List<SnapshotRecordDto> = emptyList(),
    val unackedAlertsCount: Int = 0,
    val viewerState: SnapshotViewerState? = null,
    val snackbarMessage: String? = null,
    val errorBanner: String? = null,
) {
    val isSnapshotViewerOpen: Boolean
        get() = viewerState != null

    val filteredAlerts: List<AlertCardUiModel>
        get() = alerts.filter { card ->
            val sevOk = selectedSeverity.severity == null || card.alert.severity == selectedSeverity.severity
            val ackOk = !unackedOnly || !card.alert.acknowledged
            sevOk && ackOk
        }

    val severityCounts: Map<SeverityFilter, Int>
        get() = SeverityFilter.entries.associateWith { filter ->
            val base = if (unackedOnly) alerts.filter { !it.alert.acknowledged } else alerts
            filter.severity?.let { sev -> base.count { it.alert.severity == sev } } ?: base.size
        }
}

class AlertsViewModel(
    private val repository: AlertsDataSource,
    private val eventStream: GuardEventStream,
    private val wallClock: Clock = Clock { System.currentTimeMillis() },
    private val wsRefreshDebounceMs: Long = DEFAULT_WS_REFRESH_DEBOUNCE_MS,
) : ViewModel() {

    private var rawAlerts: List<AlertEvent> = emptyList()
    private var rawSnapshots: List<SnapshotRecordDto> = emptyList()
    private var profiles: List<KidProfile> = emptyList()
    private var busyAlertIds: Set<Long> = emptySet()
    private var busySnapshotIds: Set<String> = emptySet()
    private var showingCachedData: Boolean = false
    private var hasLoadedOnce: Boolean = false
    private var selectedSeverity: SeverityFilter = SeverityFilter.ALL
    private var unackedOnly: Boolean = false
    private var viewerState: SnapshotViewerState? = null

    private var debouncedRefreshJob: Job? = null
    private var snapshotLoadJob: Job? = null

    private val _uiState = MutableStateFlow(AlertsUiState())
    val uiState: StateFlow<AlertsUiState> = _uiState.asStateFlow()

    init {
        observeEvents()
        loadInitialData()
    }

    private fun observeEvents() {
        viewModelScope.launch {
            eventStream.events.collect { event ->
                when (event) {
                    is ServerEvent.AlertRaised,
                    is ServerEvent.SnapshotStored,
                    is ServerEvent.ApprovalResolved,
                    -> scheduleDebouncedRefresh()
                    else -> Unit
                }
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
            } else if (!hasLoadedOnce) {
                _uiState.update { it.copy(isLoading = true) }
            }

            repository.refreshAll()
                .onSuccess { snapshot ->
                    applySnapshot(snapshot, isCached = false)
                    _uiState.update {
                        it.copy(
                            isLoading = false,
                            isRefreshing = false,
                            errorBanner = null,
                        )
                    }
                }
                .onFailure { err ->
                    _uiState.update {
                        it.copy(
                            isLoading = false,
                            isRefreshing = false,
                            errorBanner = err.message ?: "Unable to refresh safety alerts.",
                        )
                    }
                }
        }
    }

    fun selectSeverity(filter: SeverityFilter) {
        selectedSeverity = filter
        rebuildState()
    }

    fun toggleUnackedOnly() {
        unackedOnly = !unackedOnly
        rebuildState()
    }

    fun dismissSnackbar() {
        _uiState.update { it.copy(snackbarMessage = null) }
    }

    fun acknowledgeAlert(alertId: Long) {
        val idx = rawAlerts.indexOfFirst { it.id == alertId }
        if (idx < 0) return
        val prev = rawAlerts[idx]
        if (prev.acknowledged) return

        // Optimistically mark acknowledged.
        rawAlerts = rawAlerts.map { if (it.id == alertId) it.copy(acknowledged = true, ackedBy = "you") else it }
        busyAlertIds = busyAlertIds + alertId
        rebuildState()

        viewModelScope.launch {
            val result = repository.ackAlert(alertId)
            busyAlertIds = busyAlertIds - alertId
            result.onSuccess {
                persistCurrentSnapshot()
                rebuildState(snackbarMessage = "Alert #$alertId dismissed.")
            }.onFailure { err ->
                rawAlerts = rawAlerts.map { if (it.id == alertId) prev else it }
                rebuildState(snackbarMessage = err.message ?: "Failed to dismiss alert #$alertId.")
            }
        }
    }

    fun togglePinSnapshot(alertId: String, pinned: Boolean) {
        val idx = rawSnapshots.indexOfFirst { it.alertId == alertId }
        if (idx < 0) return
        val prevSnap = rawSnapshots[idx]
        val updatedSnap = prevSnap.copy(pinned = pinned)

        rawSnapshots = rawSnapshots.map { if (it.alertId == alertId) updatedSnap else it }
        busySnapshotIds = busySnapshotIds + alertId
        viewerState = viewerState?.let { vs ->
            if (vs.snapshot.alertId == alertId) vs.copy(snapshot = updatedSnap, isMutating = true) else vs
        }
        rebuildState()

        viewModelScope.launch {
            val result = repository.pinSnapshot(alertId, pinned)
            busySnapshotIds = busySnapshotIds - alertId
            result.onSuccess {
                viewerState = viewerState?.let { vs ->
                    if (vs.snapshot.alertId == alertId) vs.copy(isMutating = false) else vs
                }
                persistCurrentSnapshot()
                val msg = if (pinned) {
                    "Snapshot pinned (exempt from 7-day auto-prune)."
                } else {
                    "Snapshot unpinned."
                }
                rebuildState(snackbarMessage = msg)
            }.onFailure { err ->
                rawSnapshots = rawSnapshots.map { if (it.alertId == alertId) prevSnap else it }
                viewerState = viewerState?.let { vs ->
                    if (vs.snapshot.alertId == alertId) vs.copy(snapshot = prevSnap, isMutating = false) else vs
                }
                rebuildState(snackbarMessage = err.message ?: "Failed to update snapshot pin state.")
            }
        }
    }

    fun deleteSnapshot(alertId: String) {
        val idx = rawSnapshots.indexOfFirst { it.alertId == alertId }
        if (idx < 0) return
        val prevSnap = rawSnapshots[idx]
        if (prevSnap.pinned) {
            _uiState.update {
                it.copy(snackbarMessage = "Unpin this snapshot before deleting it.")
            }
            return
        }

        rawSnapshots = rawSnapshots.filterNot { it.alertId == alertId }
        busySnapshotIds = busySnapshotIds + alertId
        viewerState = viewerState?.let { vs ->
            if (vs.snapshot.alertId == alertId) vs.copy(isMutating = true) else vs
        }
        rebuildState()

        viewModelScope.launch {
            val result = repository.deleteSnapshot(alertId)
            busySnapshotIds = busySnapshotIds - alertId
            result.onSuccess {
                if (viewerState?.snapshot?.alertId == alertId) {
                    wipeAndCloseViewer()
                }
                persistCurrentSnapshot()
                rebuildState(snackbarMessage = "Snapshot deleted.")
            }.onFailure { err ->
                if (rawSnapshots.none { it.alertId == alertId }) {
                    val mutable = rawSnapshots.toMutableList()
                    mutable.add(idx.coerceIn(0, mutable.size), prevSnap)
                    rawSnapshots = mutable
                }
                viewerState = viewerState?.let { vs ->
                    if (vs.snapshot.alertId == alertId) vs.copy(isMutating = false) else vs
                }
                rebuildState(snackbarMessage = err.message ?: "Failed to delete snapshot.")
            }
        }
    }

    fun openSnapshotViewer(snapshot: SnapshotRecordDto) {
        snapshotLoadJob?.cancel()
        wipeViewerBytesOnly()
        viewerState = SnapshotViewerState(
            snapshot = snapshot,
            imageBytes = null,
            isLoading = true,
            errorMessage = null,
        )
        rebuildState()

        snapshotLoadJob = viewModelScope.launch {
            val result = repository.loadSnapshotImageBytes(snapshot.alertId)
            val current = viewerState ?: return@launch
            if (current.snapshot.alertId != snapshot.alertId) {
                result.getOrNull()?.fill(0)
                return@launch
            }
            result.onSuccess { bytes ->
                viewerState = current.copy(
                    imageBytes = bytes,
                    isLoading = false,
                    errorMessage = null,
                )
            }.onFailure { err ->
                viewerState = current.copy(
                    imageBytes = null,
                    isLoading = false,
                    errorMessage = err.message ?: "Failed to decrypt snapshot image.",
                )
            }
            rebuildState()
        }
    }

    fun closeSnapshotViewer() {
        snapshotLoadJob?.cancel()
        wipeAndCloseViewer()
        rebuildState()
    }

    private fun wipeViewerBytesOnly() {
        viewerState?.imageBytes?.fill(0)
    }

    private fun wipeAndCloseViewer() {
        wipeViewerBytesOnly()
        viewerState = null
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

    private fun applySnapshot(snapshot: CachedAlertsSnapshot, isCached: Boolean) {
        rawAlerts = snapshot.alerts
        rawSnapshots = snapshot.snapshots
        profiles = snapshot.profiles
        showingCachedData = isCached
        hasLoadedOnce = true
        viewerState = viewerState?.let { vs ->
            val updatedMeta = rawSnapshots.firstOrNull { it.alertId == vs.snapshot.alertId }
            if (updatedMeta != null) vs.copy(snapshot = updatedMeta) else vs
        }
        rebuildState()
    }

    private suspend fun persistCurrentSnapshot() {
        repository.saveCache(
            CachedAlertsSnapshot(
                alerts = rawAlerts,
                snapshots = rawSnapshots,
                profiles = profiles,
                updatedAtMs = wallClock.nowMillis(),
            )
        )
    }

    private fun rebuildState(snackbarMessage: String? = null) {
        val profilesById = profiles.associateBy { it.profileId }
        val snapsByAlertId = rawSnapshots.associateBy { it.alertId }

        val cardModels = rawAlerts.map { alert ->
            val kidName = alert.profileId?.let { pid -> profilesById[pid]?.displayName ?: pid } ?: "System"
            val (escSummary, score) = extractEscalation(alert)
            val snap = alert.alertId?.let { snapsByAlertId[it] }
            AlertCardUiModel(
                alert = alert,
                kidDisplayName = kidName,
                sourceBadge = extractSourceBadge(alert),
                matchedSnippet = extractMatchedSnippet(alert),
                gloss = extractGloss(alert.payloadJson),
                escalationSummary = escSummary,
                windowScore = score,
                snapshot = snap,
                isBusy = alert.id in busyAlertIds || (snap != null && snap.alertId in busySnapshotIds),
            )
        }

        val unackedCount = rawAlerts.count { !it.acknowledged }

        _uiState.update { prev ->
            prev.copy(
                isShowingCachedData = showingCachedData,
                hasLoadedOnce = hasLoadedOnce,
                selectedSeverity = selectedSeverity,
                unackedOnly = unackedOnly,
                alerts = cardModels,
                snapshots = rawSnapshots,
                unackedAlertsCount = unackedCount,
                viewerState = viewerState,
                snackbarMessage = snackbarMessage ?: prev.snackbarMessage,
            )
        }
    }

    override fun onCleared() {
        super.onCleared()
        debouncedRefreshJob?.cancel()
        snapshotLoadJob?.cancel()
        wipeAndCloseViewer()
    }

    companion object {
        const val DEFAULT_WS_REFRESH_DEBOUNCE_MS = 350L

        fun extractSourceBadge(alert: AlertEvent): String {
            val obj = alert.payloadJson as? JsonObject
            val rawSource = obj?.stringField("source")?.lowercase()
            if (!rawSource.isNullOrBlank()) {
                return when (rawSource) {
                    "window_title", "window" -> "window_title"
                    "dns", "domain" -> "dns"
                    "process", "exe" -> "process"
                    "uia", "accessibility" -> "uia"
                    "mic_after_curfew", "mic", "microphone" -> "mic_after_curfew"
                    "kid_flagged", "flag" -> "kid_flagged"
                    else -> rawSource
                }
            }
            return when {
                alert.eventKind.equals("KidFlagged", ignoreCase = true) -> "kid_flagged"
                alert.ruleId?.contains("mic", ignoreCase = true) == true -> "mic_after_curfew"
                alert.eventKind.equals("DnsBlocked", ignoreCase = true) -> "dns"
                alert.eventKind.equals("InstallBlocked", ignoreCase = true) -> "process"
                else -> alert.eventKind.lowercase()
            }
        }

        fun extractMatchedSnippet(alert: AlertEvent): String {
            val obj = alert.payloadJson as? JsonObject ?: return alert.eventKind
            obj.stringField("matched_snippet")?.let { return it }
            obj.stringField("matched_term")?.let { term ->
                val cat = obj.stringField("category")
                return if (!cat.isNullOrBlank()) "Matched \"$term\" ($cat)" else "Matched \"$term\""
            }
            obj.stringField("summary")?.let { return it }
            obj.stringField("reason")?.let { return it }
            obj.stringField("message")?.let { return it }
            obj.stringField("domain")?.let { return "Domain: $it" }
            obj.stringField("exe_path")?.let { return "Executable: $it" }
            val contextVal = obj["context"]
            if (contextVal is JsonPrimitive && !contextVal.contentOrNull.isNullOrBlank()) {
                return contextVal.contentOrNull!!
            }
            if (contextVal is JsonObject) {
                contextVal.stringField("window_title")?.let { return it }
                contextVal.stringField("domain")?.let { return "Domain: $it" }
                contextVal.stringField("note")?.let { return it }
            }
            return alert.eventKind
        }

        fun extractGloss(payloadJson: JsonElement): String? {
            val obj = payloadJson as? JsonObject ?: return null
            return obj.stringField("gloss")
        }

        fun extractEscalation(alert: AlertEvent): Pair<String?, Int?> {
            val obj = alert.payloadJson as? JsonObject ?: return null to null
            val escalated = (obj["escalated"] as? JsonPrimitive)?.booleanOrNull ?: false
            val windowScore = (obj["window_score"] as? JsonPrimitive)?.intOrNull
            val micBonus = (obj["late_night_mic_bonus_score"] as? JsonPrimitive)?.intOrNull ?: 0
            if (!escalated && windowScore == null && micBonus == 0) {
                return null to null
            }
            val baseSev = obj.stringField("base_severity") ?: Severity.Low.name
            val effSev = obj.stringField("effective_severity") ?: alert.severity.name
            val parts = mutableListOf<String>()
            if (escalated) {
                parts.add("Escalated: $baseSev -> $effSev")
            } else {
                parts.add("Severity: $effSev")
            }
            val scoreParts = mutableListOf<String>()
            if (windowScore != null) scoreParts.add("score: $windowScore")
            if (micBonus > 0) scoreParts.add("+$micBonus late-night mic")
            if (scoreParts.isNotEmpty()) {
                parts.add("(${scoreParts.joinToString(", ")})")
            }
            return parts.joinToString(" ") to windowScore
        }

        private fun JsonObject.stringField(key: String): String? {
            return (this[key] as? JsonPrimitive)?.contentOrNull?.trim()?.takeIf { it.isNotEmpty() }
        }
    }

    class Factory(
        private val repository: AlertsDataSource,
        private val eventStream: GuardEventStream,
    ) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            return AlertsViewModel(
                repository = repository,
                eventStream = eventStream,
            ) as T
        }
    }
}
