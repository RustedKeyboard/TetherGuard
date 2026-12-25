package com.rustedkeyboard.tetherguard.ui.approvals

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.rustedkeyboard.tetherguard.data.api.Clock
import com.rustedkeyboard.tetherguard.data.api.GuardEventStream
import com.rustedkeyboard.tetherguard.data.api.dto.ApprovalItem
import com.rustedkeyboard.tetherguard.data.api.dto.KidProfile
import com.rustedkeyboard.tetherguard.data.api.dto.OsFamily
import com.rustedkeyboard.tetherguard.data.api.dto.ServerEvent
import com.rustedkeyboard.tetherguard.data.api.dto.UnassignedAccount
import com.rustedkeyboard.tetherguard.data.local.CachedApprovalsSnapshot
import com.rustedkeyboard.tetherguard.data.repo.ApprovalRequestMapper
import com.rustedkeyboard.tetherguard.data.repo.ApprovalsDataSource
import com.rustedkeyboard.tetherguard.ui.overview.OverviewViewModel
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
import kotlinx.serialization.json.contentOrNull

enum class ApprovalCategoryFilter(
    val label: String,
    val eventKind: String?,
) {
    ALL("All", null),
    TIME("Time", "BonusRequested"),
    CHORES("Chores", "ChoreSubmitted"),
    APPS("Apps", "InstallBlocked"),
    USB("USB", "UsbBlocked"),
    DOMAINS("Domains", "DnsBlocked"),
}

data class ApprovalCardUiModel(
    val item: ApprovalItem,
    val kidDisplayName: String,
    val osFamily: OsFamily?,
    val executableFilename: String?,
    val activeApp: String?,
    val isBusy: Boolean = false,
)

data class UnassignedAccountUiModel(
    val account: UnassignedAccount,
    val osLabel: String,
    val isBinding: Boolean = false,
)

data class ApprovalsUiState(
    val isLoading: Boolean = true,
    val isRefreshing: Boolean = false,
    val isShowingCachedData: Boolean = false,
    val hasLoadedOnce: Boolean = false,
    val selectedFilter: ApprovalCategoryFilter = ApprovalCategoryFilter.ALL,
    val approvals: List<ApprovalCardUiModel> = emptyList(),
    val unassignedAccounts: List<UnassignedAccountUiModel> = emptyList(),
    val profiles: List<KidProfile> = emptyList(),
    val snackbarMessage: String? = null,
    val errorBanner: String? = null,
) {
    val filteredApprovals: List<ApprovalCardUiModel>
        get() = selectedFilter.eventKind?.let { kind ->
            approvals.filter { it.item.eventKind == kind }
        } ?: approvals

    val categoryCounts: Map<ApprovalCategoryFilter, Int>
        get() = ApprovalCategoryFilter.entries.associateWith { filter ->
            filter.eventKind?.let { kind ->
                approvals.count { it.item.eventKind == kind }
            } ?: approvals.size
        }

    val totalBadgeCount: Int
        get() = approvals.size + unassignedAccounts.size
}

class ApprovalsViewModel(
    private val repository: ApprovalsDataSource,
    private val eventStream: GuardEventStream,
    private val wallClock: Clock = Clock { System.currentTimeMillis() },
    private val wsRefreshDebounceMs: Long = DEFAULT_WS_REFRESH_DEBOUNCE_MS,
) : ViewModel() {

    private var rawApprovals: List<ApprovalItem> = emptyList()
    private var rawAccounts: List<UnassignedAccount> = emptyList()
    private var profiles: List<KidProfile> = emptyList()
    private var machineOsMap: Map<String, OsFamily> = emptyMap()
    private var busyApprovalIds: Set<Long> = emptySet()
    private var bindingAccountKeys: Set<String> = emptySet()
    private var showingCachedData: Boolean = false
    private var hasLoadedOnce: Boolean = false
    private var selectedFilter: ApprovalCategoryFilter = ApprovalCategoryFilter.ALL

    private var debouncedRefreshJob: Job? = null

    private val _uiState = MutableStateFlow(ApprovalsUiState())
    val uiState: StateFlow<ApprovalsUiState> = _uiState.asStateFlow()

    init {
        observeEvents()
        loadInitialData()
    }

    private fun observeEvents() {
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
                            errorBanner = err.message ?: "Unable to refresh approvals.",
                        )
                    }
                }
        }
    }

    fun selectFilter(filter: ApprovalCategoryFilter) {
        selectedFilter = filter
        rebuildState()
    }

    fun dismissSnackbar() {
        _uiState.update { it.copy(snackbarMessage = null) }
    }

    fun approveItem(
        itemId: Long,
        overrideMinutes: Int? = null,
        permanentWhitelist: Boolean = true,
        durationMinutes: Long = 30L,
    ) {
        val prevIndex = rawApprovals.indexOfFirst { it.id == itemId }
        if (prevIndex < 0) return
        val item = rawApprovals[prevIndex]
        val request = ApprovalRequestMapper.buildApproveRequest(
            item = item,
            overrideMinutes = overrideMinutes,
            permanentWhitelist = permanentWhitelist,
            durationMinutes = durationMinutes,
        )

        // Optimistically remove item immediately.
        rawApprovals = rawApprovals.filterNot { it.id == itemId }
        busyApprovalIds = busyApprovalIds + itemId
        rebuildState()

        viewModelScope.launch {
            val result = repository.resolveApproval(itemId, request)
            busyApprovalIds = busyApprovalIds - itemId
            result.onSuccess {
                persistCurrentSnapshot()
                rebuildState(snackbarMessage = approvalSuccessMessage(item, permanentWhitelist))
            }.onFailure { err ->
                restoreApproval(item, prevIndex)
                rebuildState(snackbarMessage = err.message ?: "Failed to approve request.")
            }
        }
    }

    fun denyItem(itemId: Long) {
        val prevIndex = rawApprovals.indexOfFirst { it.id == itemId }
        if (prevIndex < 0) return
        val item = rawApprovals[prevIndex]

        rawApprovals = rawApprovals.filterNot { it.id == itemId }
        busyApprovalIds = busyApprovalIds + itemId
        rebuildState()

        viewModelScope.launch {
            val result = repository.resolveApproval(itemId, ApprovalRequestMapper.buildDenyRequest())
            busyApprovalIds = busyApprovalIds - itemId
            result.onSuccess {
                persistCurrentSnapshot()
                rebuildState(snackbarMessage = "Denied ${kindLabel(item.eventKind).lowercase()} request.")
            }.onFailure { err ->
                restoreApproval(item, prevIndex)
                rebuildState(snackbarMessage = err.message ?: "Failed to deny request.")
            }
        }
    }

    fun bindAccount(account: UnassignedAccount, profileId: String) {
        if (account.isAdmin) {
            _uiState.update {
                it.copy(snackbarMessage = "Refused to bind administrator OS account '${account.username}'.")
            }
            return
        }
        val cleanProfile = profileId.trim()
        if (cleanProfile.isEmpty()) {
            _uiState.update { it.copy(snackbarMessage = "Select a kid profile before binding.") }
            return
        }
        val key = accountKey(account)
        val prevIndex = rawAccounts.indexOfFirst { accountKey(it) == key }
        if (prevIndex < 0) return

        val request = try {
            ApprovalRequestMapper.buildBindRequest(account, cleanProfile)
        } catch (e: IllegalArgumentException) {
            _uiState.update { it.copy(snackbarMessage = e.message ?: "Invalid account binding.") }
            return
        }

        val profileName = profiles.firstOrNull { it.profileId == cleanProfile }?.displayName ?: cleanProfile

        // Optimistically remove account from unassigned queue.
        rawAccounts = rawAccounts.filterNot { accountKey(it) == key }
        bindingAccountKeys = bindingAccountKeys + key
        rebuildState()

        viewModelScope.launch {
            val result = repository.bindAccount(request)
            bindingAccountKeys = bindingAccountKeys - key
            result.onSuccess {
                persistCurrentSnapshot()
                rebuildState(
                    snackbarMessage = "Bound ${account.username} on ${account.machineId} to $profileName."
                )
            }.onFailure { err ->
                restoreAccount(account, prevIndex)
                rebuildState(snackbarMessage = err.message ?: "Failed to bind account.")
            }
        }
    }

    private fun handleServerEvent(event: ServerEvent) {
        when (event) {
            is ServerEvent.ApprovalResolved -> {
                val existed = rawApprovals.any { it.id == event.id }
                if (existed) {
                    rawApprovals = rawApprovals.filterNot { it.id == event.id }
                    val verb = if (event.decision.equals("approve", ignoreCase = true)) "approved" else "denied"
                    rebuildState(snackbarMessage = "${event.actorName} $verb request #${event.id}.")
                    viewModelScope.launch { persistCurrentSnapshot() }
                }
            }
            is ServerEvent.AlertRaised -> {
                if (event.eventKind in QUEUE_EVENT_KINDS) {
                    scheduleDebouncedRefresh()
                }
            }
            is ServerEvent.AccountDiscovered,
            is ServerEvent.PolicyUpdated,
            -> {
                scheduleDebouncedRefresh()
            }
            else -> Unit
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

    private fun applySnapshot(snapshot: CachedApprovalsSnapshot, isCached: Boolean) {
        rawApprovals = snapshot.approvals
        rawAccounts = snapshot.unassignedAccounts.filter { !it.isAdmin && it.boundProfileId.isNullOrBlank() }
        profiles = snapshot.profiles
        machineOsMap = snapshot.machineOsMap
        showingCachedData = isCached
        hasLoadedOnce = true
        rebuildState()
    }

    private suspend fun persistCurrentSnapshot() {
        repository.saveCache(
            CachedApprovalsSnapshot(
                approvals = rawApprovals,
                unassignedAccounts = rawAccounts,
                profiles = profiles,
                machineOsMap = machineOsMap,
                updatedAtMs = wallClock.nowMillis(),
            )
        )
    }

    private fun restoreApproval(item: ApprovalItem, index: Int) {
        if (rawApprovals.any { it.id == item.id }) return
        val mutable = rawApprovals.toMutableList()
        val insertAt = index.coerceIn(0, mutable.size)
        mutable.add(insertAt, item)
        rawApprovals = mutable
    }

    private fun restoreAccount(account: UnassignedAccount, index: Int) {
        val key = accountKey(account)
        if (rawAccounts.any { accountKey(it) == key }) return
        val mutable = rawAccounts.toMutableList()
        val insertAt = index.coerceIn(0, mutable.size)
        mutable.add(insertAt, account)
        rawAccounts = mutable
    }

    private fun rebuildState(snackbarMessage: String? = null) {
        val profilesById = profiles.associateBy { it.profileId }
        val cardModels = rawApprovals.map { item ->
            val kidName = item.profileId?.let { pid -> profilesById[pid]?.displayName ?: pid } ?: "Unassigned"
            val osFamily = machineOsMap[item.machineId] ?: extractOsFamilyFromPayload(item.payloadJson)
            ApprovalCardUiModel(
                item = item,
                kidDisplayName = kidName,
                osFamily = osFamily,
                executableFilename = extractFilename(item.exePath),
                activeApp = extractActiveApp(item.payloadJson),
                isBusy = item.id in busyApprovalIds,
            )
        }
        val accountModels = rawAccounts.map { acct ->
            val osFamily = acct.osFamily ?: machineOsMap[acct.machineId]
            UnassignedAccountUiModel(
                account = acct,
                osLabel = OverviewViewModel.formatOsLabel(osFamily),
                isBinding = accountKey(acct) in bindingAccountKeys,
            )
        }

        _uiState.update { prev ->
            prev.copy(
                isShowingCachedData = showingCachedData,
                hasLoadedOnce = hasLoadedOnce,
                selectedFilter = selectedFilter,
                approvals = cardModels,
                unassignedAccounts = accountModels,
                profiles = profiles,
                snackbarMessage = snackbarMessage ?: prev.snackbarMessage,
            )
        }
    }

    override fun onCleared() {
        super.onCleared()
        debouncedRefreshJob?.cancel()
    }

    companion object {
        const val DEFAULT_WS_REFRESH_DEBOUNCE_MS = 350L

        private val QUEUE_EVENT_KINDS = setOf(
            "BonusRequested",
            "ChoreSubmitted",
            "InstallBlocked",
            "UsbBlocked",
            "DnsBlocked",
            "UnassignedAccountDetected",
        )

        fun accountKey(account: UnassignedAccount): String =
            "${account.machineId}::${account.osUserId}"

        fun kindLabel(eventKind: String): String = when (eventKind) {
            "BonusRequested" -> "Time Extension"
            "ChoreSubmitted" -> "Chore Claim"
            "InstallBlocked" -> "Blocked Executable"
            "UsbBlocked" -> "Blocked USB Drive"
            "DnsBlocked" -> "Blocked Domain"
            else -> eventKind
        }

        private fun approvalSuccessMessage(item: ApprovalItem, permanentWhitelist: Boolean): String =
            when (item.eventKind) {
                "BonusRequested" -> "Approved extra screen time request."
                "ChoreSubmitted" -> "Approved chore claim and credited Time Bank."
                "InstallBlocked" -> if (permanentWhitelist) {
                    "Whitelisted executable hash & granted 30m install window."
                } else {
                    "Granted temporary 30m install window."
                }
                "UsbBlocked" -> "Approved and whitelisted USB drive."
                "DnsBlocked" -> "Approved and allowed domain."
                else -> "Approved request."
            }

        fun extractFilename(exePath: String?): String? {
            val cleaned = exePath?.trim()?.takeIf { it.isNotEmpty() } ?: return null
            return cleaned.split('/', '\\').lastOrNull { it.isNotBlank() } ?: cleaned
        }

        fun extractActiveApp(payloadJson: JsonElement): String? {
            val obj = payloadJson as? JsonObject ?: return null
            for (key in listOf("active_app", "process_name", "app_name")) {
                val value = (obj[key] as? JsonPrimitive)?.contentOrNull?.trim()
                if (!value.isNullOrEmpty()) return value
            }
            return null
        }

        fun extractOsFamilyFromPayload(payloadJson: JsonElement): OsFamily? {
            val obj = payloadJson as? JsonObject ?: return null
            val raw = (obj["os_family"] as? JsonPrimitive)?.contentOrNull ?: return null
            return runCatching { OsFamily.fromWireLossy(raw) }.getOrNull()
        }
    }

    class Factory(
        private val repository: ApprovalsDataSource,
        private val eventStream: GuardEventStream,
    ) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            return ApprovalsViewModel(
                repository = repository,
                eventStream = eventStream,
            ) as T
        }
    }
}
