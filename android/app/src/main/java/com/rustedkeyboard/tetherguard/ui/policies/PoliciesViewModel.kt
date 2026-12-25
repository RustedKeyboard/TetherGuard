package com.rustedkeyboard.tetherguard.ui.policies

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.rustedkeyboard.tetherguard.data.api.GuardEventStream
import com.rustedkeyboard.tetherguard.data.api.dto.AgentStatus
import com.rustedkeyboard.tetherguard.data.api.dto.AuditLogEntry
import com.rustedkeyboard.tetherguard.data.api.dto.DnsProxyConfig
import com.rustedkeyboard.tetherguard.data.api.dto.HardwareControlsConfig
import com.rustedkeyboard.tetherguard.data.api.dto.KidProfile
import com.rustedkeyboard.tetherguard.data.api.dto.PolicyDocument
import com.rustedkeyboard.tetherguard.data.api.dto.PolicyResponse
import com.rustedkeyboard.tetherguard.data.api.dto.ServerEvent
import com.rustedkeyboard.tetherguard.data.api.dto.StoredAgentUpdateDto
import com.rustedkeyboard.tetherguard.data.local.CachedPoliciesSnapshot
import com.rustedkeyboard.tetherguard.data.repo.PoliciesDataSource
import com.rustedkeyboard.tetherguard.data.repo.PoliciesRepository
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

enum class PoliciesSection(val label: String) {
    CONTROLS("Controls"),
    AUDIT("Audit Log"),
    AGENTS("Agents"),
}

enum class AuditCategoryFilter(val label: String) {
    ALL("All"),
    TIME_AND_MODES("Time & Modes"),
    APPROVALS("Approvals"),
    POLICIES("Policies"),
    AGENTS_AND_SECURITY("Agents & Security"),
}

private val PRIORITY_DNS_BUNDLES = listOf("youtube", "roblox", "discord", "minecraft")

fun orderedDnsBundleKeys(policy: PolicyDocument): List<String> {
    val declared = policy.serviceBundles.keys
    val prioritized = PRIORITY_DNS_BUNDLES.filter { it in declared }
    val remaining = declared.filterNot { it in PRIORITY_DNS_BUNDLES }.sorted()
    return prioritized + remaining
}

fun formatDnsBundleLabel(key: String): String {
    return when (key.lowercase()) {
        "youtube" -> "YouTube"
        "roblox" -> "Roblox"
        "discord" -> "Discord"
        "minecraft" -> "Minecraft"
        "microsoft_365" -> "Microsoft 365"
        "school_portals" -> "School Portals"
        "wikipedia" -> "Wikipedia"
        else -> key.replace('_', ' ').split(' ').joinToString(" ") { part ->
            part.replaceFirstChar { ch -> if (ch.isLowerCase()) ch.titlecase() else ch.toString() }
        }
    }
}

fun classifyAuditAction(action: String): AuditCategoryFilter {
    val a = action.lowercase()
    return when {
        a.contains("approve") || a.contains("deny") || a.contains("chore") ||
            a.contains("usb") || a.contains("domain") -> AuditCategoryFilter.APPROVALS
        a.contains("bonus") || (!a.contains("blocked") && a.contains("lock")) ||
            a.contains("homework") || a.contains("trust") || a.contains("holiday") ||
            a.contains("hardware") || a.contains("install") || a.contains("snapshot") -> AuditCategoryFilter.TIME_AND_MODES
        a.contains("policy") || a.contains("rules") || a.contains("bind") ||
            a.contains("unbind") || a.contains("backup") -> AuditCategoryFilter.POLICIES
        a.contains("update") || a.contains("enroll") || a.contains("revoke") ||
            a.contains("client") || a.contains("totp") || a.contains("pair") ||
            a.contains("login") || a.contains("logout") || a.contains("parent") ||
            a.contains("push_token") -> AuditCategoryFilter.AGENTS_AND_SECURITY
        else -> AuditCategoryFilter.POLICIES
    }
}

fun formatAuditSummary(entry: AuditLogEntry): String {
    return when (entry.action.lowercase()) {
        "kid_action_lock" -> "Locked PC"
        "kid_action_clear_remote_lock" -> "Cleared remote lock"
        "kid_action_grant_bonus", "grant_bonus_minutes" -> "Granted bonus time"
        "kid_action_allow_installs", "issue_allow_installs_token" -> "Allowed software installs"
        "kid_action_disable_install_mode" -> "Disabled install mode"
        "kid_action_toggle_homework", "toggle_homework_mode" -> "Toggled Homework Mode"
        "kid_action_toggle_trust_mode" -> "Toggled Trust Mode"
        "kid_action_toggle_holiday" -> "Toggled Holiday Override"
        "kid_action_request_snapshot" -> "Requested snapshot"
        "kid_action_update_hardware_controls" -> "Updated mic/webcam controls"
        "approve_bonus_request" -> "Approved time request"
        "approve_chore_claim" -> "Approved chore claim"
        "approve_blocked_executable" -> "Whitelisted blocked app"
        "approve_blocked_usb" -> "Whitelisted USB drive"
        "approve_blocked_domain" -> "Allowed blocked domain"
        "deny_approval_request" -> "Denied request"
        "update_policy" -> "Updated policy"
        "update_rules" -> "Updated alert rules"
        "bind_account" -> "Bound OS account"
        "unbind_account" -> "Unbound OS account"
        "publish_agent_update" -> "Published signed update"
        "push_agent_update" -> "Pushed signed agent update"
        "enroll_machine" -> "Enrolled agent machine"
        "generate_signed_client" -> "Generated signed client"
        "revoke_machine_key" -> "Revoked agent key"
        "rotate_offline_totp" -> "Rotated offline TOTP secret"
        "revoke_parent_session" -> "Revoked parent session"
        "acknowledge_alert" -> "Acknowledged alert"
        "pin_snapshot" -> "Updated snapshot pin"
        "dismiss_snapshot" -> "Dismissed snapshot"
        "export_backup" -> "Exported encrypted backup"
        "import_backup" -> "Imported encrypted backup"
        "mobile_pair_start", "mobile_pairing_start" -> "Started mobile pairing"
        "mobile_pair_redeem", "mobile_pairing_redeem" -> "Paired mobile device"
        "parent_login" -> "Signed in"
        "parent_logout" -> "Signed out"
        else -> entry.action.replace('_', ' ').replaceFirstChar {
            if (it.isLowerCase()) it.titlecase() else it.toString()
        }
    }
}

fun normalizeArchToken(raw: String?): String {
    val clean = raw?.trim()?.lowercase().orEmpty()
    return when (clean) {
        "x86_64", "amd64", "x64" -> "x64"
        "aarch64", "arm64" -> "arm64"
        else -> clean
    }
}

fun compatibleUpdatesFor(
    machine: AgentStatus,
    updates: List<StoredAgentUpdateDto>,
): List<StoredAgentUpdateDto> {
    val machineOs = machine.osFamily ?: return emptyList()
    val machineArch = normalizeArchToken(machine.arch)
    return updates
        .filter { update ->
            if (update.osFamily != machineOs) return@filter false
            val updateArch = normalizeArchToken(update.arch)
            machineArch.isEmpty() || updateArch.isEmpty() || machineArch == updateArch
        }
        .sortedByDescending { it.releasedAtEpoch }
}

data class PoliciesUiState(
    val selectedSection: PoliciesSection = PoliciesSection.CONTROLS,
    val isLoading: Boolean = true,
    val isRefreshing: Boolean = false,
    val isShowingCachedData: Boolean = false,
    val hasLoadedOnce: Boolean = false,
    val lastUpdatedAtMs: Long? = null,
    val errorBanner: String? = null,
    val snackbarMessage: String? = null,
    // Controls
    val policyRevisionId: String? = null,
    val policy: PolicyDocument? = null,
    val profiles: List<KidProfile> = emptyList(),
    val selectedProfileId: String? = null,
    val serviceBundles: Map<String, List<String>> = emptyMap(),
    val orderedBundleKeys: List<String> = emptyList(),
    val pendingToggleKeys: Set<String> = emptySet(),
    // Audit Log
    val allAuditEntries: List<AuditLogEntry> = emptyList(),
    val filteredAuditEntries: List<AuditLogEntry> = emptyList(),
    val auditChainValid: Boolean = true,
    val loadedAuditLimit: Int = PoliciesRepository.DEFAULT_AUDIT_LIMIT,
    val isLoadingMoreAudit: Boolean = false,
    val hasMoreAudit: Boolean = false,
    val availableParents: List<Pair<String, String>> = emptyList(),
    val selectedParentId: String? = null,
    val selectedAuditCategory: AuditCategoryFilter = AuditCategoryFilter.ALL,
    val auditSearchQuery: String = "",
    // Agents
    val machines: List<AgentStatus> = emptyList(),
    val onlineMachineIds: Set<String> = emptySet(),
    val updates: List<StoredAgentUpdateDto> = emptyList(),
    val signingPubkeyHex: String = "",
    val pushingMachineIds: Set<String> = emptySet(),
) {
    val selectedProfile: KidProfile?
        get() = profiles.firstOrNull { it.profileId == selectedProfileId } ?: profiles.firstOrNull()
}

class PoliciesViewModel(
    private val repository: PoliciesDataSource,
    private val eventStream: GuardEventStream,
    private val wsRefreshDebounceMs: Long = DEFAULT_WS_REFRESH_DEBOUNCE_MS,
) : ViewModel() {

    private var currentPolicy: PolicyDocument? = null
    private var currentDnsConfig: DnsProxyConfig? = null
    private var currentRevisionId: String? = null
    private var currentAuditEntries: List<AuditLogEntry> = emptyList()
    private var currentAuditChainValid: Boolean = true
    private var currentLoadedAuditLimit: Int = PoliciesRepository.DEFAULT_AUDIT_LIMIT
    private var currentMachines: List<AgentStatus> = emptyList()
    private var currentOnlineMachineIds: Set<String> = emptySet()
    private var currentUpdates: List<StoredAgentUpdateDto> = emptyList()
    private var currentSigningPubkeyHex: String = ""
    private var currentSelectedSection: PoliciesSection = PoliciesSection.CONTROLS
    private var currentSelectedProfileId: String? = null
    private var currentSelectedParentId: String? = null
    private var currentSelectedCategory: AuditCategoryFilter = AuditCategoryFilter.ALL
    private var currentAuditSearch: String = ""
    private var pendingToggleKeys: Set<String> = emptySet()
    private var pushingMachineIds: Set<String> = emptySet()
    private var lastUpdatedAtMs: Long? = null
    private var showingCachedData: Boolean = false
    private var hasLoadedOnce: Boolean = false

    private var debouncedRefreshJob: Job? = null

    private val _uiState = MutableStateFlow(PoliciesUiState())
    val uiState: StateFlow<PoliciesUiState> = _uiState.asStateFlow()

    init {
        observeEvents()
        loadInitialData()
    }

    private fun observeEvents() {
        viewModelScope.launch {
            eventStream.events.collect { event ->
                when (event) {
                    is ServerEvent.PolicyUpdated,
                    is ServerEvent.AuditEntryAdded,
                    is ServerEvent.MachineStatusChanged,
                    is ServerEvent.ApprovalResolved -> scheduleDebouncedRefresh()
                    else -> Unit
                }
            }
        }
    }

    private fun scheduleDebouncedRefresh() {
        debouncedRefreshJob?.cancel()
        debouncedRefreshJob = viewModelScope.launch {
            delay(wsRefreshDebounceMs)
            refresh(isUserPull = false)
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

            val result = repository.refreshAll(auditLimit = currentLoadedAuditLimit)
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
                        errorBanner = err.message ?: "Unable to refresh policies.",
                    )
                }
            }
        }
    }

    fun selectSection(section: PoliciesSection) {
        currentSelectedSection = section
        rebuildState()
    }

    fun selectProfile(profileId: String) {
        currentSelectedProfileId = profileId
        rebuildState()
    }

    fun selectParentFilter(parentId: String?) {
        currentSelectedParentId = parentId
        rebuildState()
    }

    fun selectAuditCategory(category: AuditCategoryFilter) {
        currentSelectedCategory = category
        rebuildState()
    }

    fun updateAuditSearchQuery(query: String) {
        currentAuditSearch = query
        rebuildState()
    }

    fun dismissSnackbar() {
        _uiState.update { it.copy(snackbarMessage = null) }
    }

    fun loadMoreAudit() {
        if (_uiState.value.isLoadingMoreAudit) return
        if (currentLoadedAuditLimit >= PoliciesRepository.MAX_AUDIT_LIMIT) return
        val nextLimit = (currentLoadedAuditLimit + PoliciesRepository.AUDIT_PAGE_STEP)
            .coerceAtMost(PoliciesRepository.MAX_AUDIT_LIMIT)
        _uiState.update { it.copy(isLoadingMoreAudit = true) }
        viewModelScope.launch {
            val result = repository.fetchAudit(nextLimit)
            result.onSuccess { audit ->
                currentLoadedAuditLimit = nextLimit
                currentAuditEntries = audit.entries
                currentAuditChainValid = audit.chainValid
                _uiState.update { it.copy(isLoadingMoreAudit = false, errorBanner = null) }
                rebuildState()
            }.onFailure { err ->
                _uiState.update {
                    it.copy(
                        isLoadingMoreAudit = false,
                        snackbarMessage = err.message ?: "Failed to load more audit entries.",
                    )
                }
            }
        }
    }

    fun toggleTrustMode(profileId: String, enabled: Boolean) {
        val policy = currentPolicy ?: return
        val prevProfile = policy.profiles.firstOrNull { it.profileId == profileId } ?: return
        val key = "trust:$profileId"
        if (key in pendingToggleKeys) return
        val prevValue = prevProfile.trustMode

        updateProfileLocally(profileId) { it.copy(trustMode = enabled) }
        pendingToggleKeys = pendingToggleKeys + key
        rebuildState()

        viewModelScope.launch {
            val result = repository.toggleTrustMode(profileId, enabled)
            pendingToggleKeys = pendingToggleKeys - key
            result.onSuccess { resp ->
                resp.revisionId?.let { currentRevisionId = it }
                persistCurrentPolicyCache()
                val label = if (enabled) "enabled" else "disabled"
                rebuildState(snackbarMessage = "Trust Mode $label for ${prevProfile.displayName}.")
            }.onFailure { err ->
                updateProfileLocally(profileId) { it.copy(trustMode = prevValue) }
                rebuildState(snackbarMessage = err.message ?: "Failed to update Trust Mode.")
            }
        }
    }

    fun toggleHolidayOverride(profileId: String, enabled: Boolean) {
        val policy = currentPolicy ?: return
        val prevProfile = policy.profiles.firstOrNull { it.profileId == profileId } ?: return
        val key = "holiday:$profileId"
        if (key in pendingToggleKeys) return
        val prevValue = prevProfile.holidayOverrideActive

        updateProfileLocally(profileId) { it.copy(holidayOverrideActive = enabled) }
        pendingToggleKeys = pendingToggleKeys + key
        rebuildState()

        viewModelScope.launch {
            val result = repository.toggleHolidayOverride(profileId, enabled)
            pendingToggleKeys = pendingToggleKeys - key
            result.onSuccess { resp ->
                resp.revisionId?.let { currentRevisionId = it }
                persistCurrentPolicyCache()
                val label = if (enabled) "enabled" else "disabled"
                rebuildState(snackbarMessage = "Holiday override $label for ${prevProfile.displayName}.")
            }.onFailure { err ->
                updateProfileLocally(profileId) { it.copy(holidayOverrideActive = prevValue) }
                rebuildState(snackbarMessage = err.message ?: "Failed to update Holiday override.")
            }
        }
    }

    fun toggleMicCurfewDisable(profileId: String, enabled: Boolean) {
        updateHardwareControl(profileId, "hw_mic:$profileId", "Mic curfew lock") {
            it.copy(micCurfewDisable = enabled)
        }
    }

    fun toggleWebcamCurfewDisable(profileId: String, enabled: Boolean) {
        updateHardwareControl(profileId, "hw_cam:$profileId", "Webcam curfew lock") {
            it.copy(webcamCurfewDisable = enabled)
        }
    }

    fun toggleMicAlertAfterCurfew(profileId: String, enabled: Boolean) {
        updateHardwareControl(profileId, "hw_mic_alert:$profileId", "After-curfew mic alert") {
            it.copy(micAlertAfterCurfew = enabled)
        }
    }

    fun toggleNightAudioMute(profileId: String, enabled: Boolean) {
        updateHardwareControl(profileId, "hw_night_mute:$profileId", "Night audio mute") {
            it.copy(nightAudioMute = enabled)
        }
    }

    private fun updateHardwareControl(
        profileId: String,
        key: String,
        label: String,
        transform: (HardwareControlsConfig) -> HardwareControlsConfig,
    ) {
        val policy = currentPolicy ?: return
        val prevProfile = policy.profiles.firstOrNull { it.profileId == profileId } ?: return
        if (key in pendingToggleKeys) return
        val prevControls = prevProfile.hardwareControls
        val newControls = transform(prevControls)

        updateProfileLocally(profileId) { it.copy(hardwareControls = newControls) }
        pendingToggleKeys = pendingToggleKeys + key
        rebuildState()

        viewModelScope.launch {
            val result = repository.updateHardwareControls(profileId, newControls)
            pendingToggleKeys = pendingToggleKeys - key
            result.onSuccess { resp ->
                resp.revisionId?.let { currentRevisionId = it }
                persistCurrentPolicyCache()
                rebuildState(snackbarMessage = "$label updated for ${prevProfile.displayName}.")
            }.onFailure { err ->
                updateProfileLocally(profileId) { it.copy(hardwareControls = prevControls) }
                rebuildState(snackbarMessage = err.message ?: "Failed to update $label.")
            }
        }
    }

    fun toggleDnsServiceBundle(profileId: String, bundleKey: String, enabled: Boolean) {
        val policy = currentPolicy ?: return
        val prevProfile = policy.profiles.firstOrNull { it.profileId == profileId } ?: return
        val key = "dns:$profileId:$bundleKey"
        if (key in pendingToggleKeys) return
        if (!policy.serviceBundles.containsKey(bundleKey)) {
            rebuildState(snackbarMessage = "Unknown DNS service bundle '$bundleKey'.")
            return
        }

        val prevServices = prevProfile.dns.enabledServices
        val bundleLabel = formatDnsBundleLabel(bundleKey)
        updateProfileLocally(profileId) { prof ->
            prof.copy(dns = prof.dns.copy(enabledServices = prevServices + (bundleKey to enabled)))
        }
        pendingToggleKeys = pendingToggleKeys + key
        rebuildState()

        viewModelScope.launch {
            val result = repository.updateDnsServiceBundle(
                currentPolicy = policy,
                currentDnsConfig = currentDnsConfig,
                profileId = profileId,
                bundleKey = bundleKey,
                enabled = enabled,
            )
            pendingToggleKeys = pendingToggleKeys - key
            result.onSuccess { (updatedPolicy, putResponse) ->
                currentPolicy = updatedPolicy
                currentRevisionId = putResponse.revisionId
                val stateLabel = if (enabled) "allowed" else "blocked"
                rebuildState(
                    snackbarMessage = "$bundleLabel $stateLabel for ${prevProfile.displayName}."
                )
            }.onFailure { err ->
                updateProfileLocally(profileId) { prof ->
                    prof.copy(dns = prof.dns.copy(enabledServices = prevServices))
                }
                rebuildState(snackbarMessage = err.message ?: "Failed to update $bundleLabel.")
            }
        }
    }

    fun pushUpdateToMachine(machineId: String, update: StoredAgentUpdateDto) {
        if (machineId in pushingMachineIds) return
        pushingMachineIds = pushingMachineIds + machineId
        rebuildState()

        viewModelScope.launch {
            val result = repository.pushSignedUpdate(
                version = update.version,
                machineId = machineId,
                target = update.target,
            )
            pushingMachineIds = pushingMachineIds - machineId
            result.onSuccess { resp ->
                val delivered = resp.deliveredMachines.size
                val msg = if (delivered > 0) {
                    "Pushed signed update v${resp.version} to $machineId."
                } else {
                    "Update v${resp.version} queued (agent currently offline)."
                }
                rebuildState(snackbarMessage = msg)
                repository.fetchAudit(currentLoadedAuditLimit).onSuccess { audit ->
                    currentAuditEntries = audit.entries
                    currentAuditChainValid = audit.chainValid
                    rebuildState()
                }
            }.onFailure { err ->
                rebuildState(snackbarMessage = err.message ?: "Failed to push update to $machineId.")
            }
        }
    }

    private fun updateProfileLocally(profileId: String, transform: (KidProfile) -> KidProfile) {
        val policy = currentPolicy ?: return
        currentPolicy = policy.copy(
            profiles = policy.profiles.map { prof ->
                if (prof.profileId == profileId) transform(prof) else prof
            }
        )
    }

    private suspend fun persistCurrentPolicyCache() {
        val policy = currentPolicy ?: return
        val dns = currentDnsConfig ?: return
        val rev = currentRevisionId ?: return
        val prev = repository.loadCached() ?: CachedPoliciesSnapshot()
        repository.saveCache(
            prev.copy(
                policyResponse = PolicyResponse(
                    revisionId = rev,
                    policy = policy,
                    dnsConfig = dns,
                ),
            )
        )
    }

    private fun applySnapshot(snapshot: CachedPoliciesSnapshot, isCached: Boolean) {
        snapshot.policyResponse?.let { pr ->
            currentPolicy = pr.policy
            currentDnsConfig = pr.dnsConfig
            currentRevisionId = pr.revisionId
            val profiles = pr.policy.profiles
            if (currentSelectedProfileId == null || profiles.none { it.profileId == currentSelectedProfileId }) {
                currentSelectedProfileId = profiles.firstOrNull()?.profileId
            }
        }
        snapshot.auditResponse?.let { ar ->
            currentAuditEntries = ar.entries
            currentAuditChainValid = ar.chainValid
        }
        snapshot.machinesResponse?.let { mr ->
            currentMachines = mr.machines
            currentOnlineMachineIds = mr.onlineMachineIds.toSet()
            currentSigningPubkeyHex = mr.signingPubkeyHex
        }
        snapshot.updatesResponse?.let { ur ->
            currentUpdates = ur.updates
            if (currentSigningPubkeyHex.isBlank()) {
                currentSigningPubkeyHex = ur.signingPubkeyHex
            }
        }
        lastUpdatedAtMs = snapshot.updatedAtMs.takeIf { it > 0L }
        showingCachedData = isCached
        hasLoadedOnce = true
        rebuildState()
    }

    private fun rebuildState(snackbarMessage: String? = _uiState.value.snackbarMessage) {
        val policy = currentPolicy
        val profiles = policy?.profiles.orEmpty()
        val orderedBundles = policy?.let(::orderedDnsBundleKeys).orEmpty()

        val parentPairs = currentAuditEntries
            .map { it.actorParentId to it.actorName }
            .distinctBy { it.first }
            .sortedBy { it.second.lowercase() }

        val query = currentAuditSearch.trim().lowercase()
        val filteredAudit = currentAuditEntries.filter { entry ->
            if (currentSelectedParentId != null && entry.actorParentId != currentSelectedParentId) {
                return@filter false
            }
            if (currentSelectedCategory != AuditCategoryFilter.ALL &&
                classifyAuditAction(entry.action) != currentSelectedCategory
            ) {
                return@filter false
            }
            if (query.isNotEmpty()) {
                val haystack = buildString {
                    append(entry.actorName.lowercase())
                    append(' ')
                    append(entry.action.lowercase())
                    append(' ')
                    append(formatAuditSummary(entry).lowercase())
                    append(' ')
                    append(entry.target.lowercase())
                    append(' ')
                    append(entry.detailJson.toString().lowercase())
                }
                if (!haystack.contains(query)) return@filter false
            }
            true
        }

        val hasMore = currentAuditEntries.size >= currentLoadedAuditLimit &&
            currentLoadedAuditLimit < PoliciesRepository.MAX_AUDIT_LIMIT

        _uiState.update {
            it.copy(
                selectedSection = currentSelectedSection,
                isShowingCachedData = showingCachedData,
                hasLoadedOnce = hasLoadedOnce,
                lastUpdatedAtMs = lastUpdatedAtMs,
                snackbarMessage = snackbarMessage,
                policyRevisionId = currentRevisionId,
                policy = policy,
                profiles = profiles,
                selectedProfileId = currentSelectedProfileId,
                serviceBundles = policy?.serviceBundles.orEmpty(),
                orderedBundleKeys = orderedBundles,
                pendingToggleKeys = pendingToggleKeys,
                allAuditEntries = currentAuditEntries,
                filteredAuditEntries = filteredAudit,
                auditChainValid = currentAuditChainValid,
                loadedAuditLimit = currentLoadedAuditLimit,
                hasMoreAudit = hasMore,
                availableParents = parentPairs,
                selectedParentId = currentSelectedParentId,
                selectedAuditCategory = currentSelectedCategory,
                auditSearchQuery = currentAuditSearch,
                machines = currentMachines,
                onlineMachineIds = currentOnlineMachineIds,
                updates = currentUpdates,
                signingPubkeyHex = currentSigningPubkeyHex,
                pushingMachineIds = pushingMachineIds,
            )
        }
    }

    class Factory(
        private val repository: PoliciesDataSource,
        private val eventStream: GuardEventStream,
    ) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            return PoliciesViewModel(
                repository = repository,
                eventStream = eventStream,
            ) as T
        }
    }

    companion object {
        const val DEFAULT_WS_REFRESH_DEBOUNCE_MS = 400L
    }
}
