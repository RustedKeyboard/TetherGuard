package com.rustedkeyboard.tetherguard.ui.policies

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Computer
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.MicOff
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.SystemUpdateAlt
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.rustedkeyboard.tetherguard.data.api.dto.AgentStatus
import com.rustedkeyboard.tetherguard.data.api.dto.AuditLogEntry
import com.rustedkeyboard.tetherguard.data.api.dto.KidProfile
import com.rustedkeyboard.tetherguard.data.api.dto.OsFamily
import com.rustedkeyboard.tetherguard.data.api.dto.StoredAgentUpdateDto
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

private val AUDIT_TIME_FORMATTER: DateTimeFormatter =
    DateTimeFormatter.ofPattern("MMM d, HH:mm:ss", Locale.getDefault())

private val HEARTBEAT_TIME_FORMATTER: DateTimeFormatter =
    DateTimeFormatter.ofPattern("MMM d, HH:mm", Locale.getDefault())

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PoliciesScreen(
    viewModel: PoliciesViewModel,
    modifier: Modifier = Modifier,
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val snackbarHostState = remember { SnackbarHostState() }

    LaunchedEffect(state.snackbarMessage) {
        val msg = state.snackbarMessage ?: return@LaunchedEffect
        snackbarHostState.showSnackbar(msg)
        viewModel.dismissSnackbar()
    }

    Box(modifier = modifier.fillMaxSize()) {
        Column(modifier = Modifier.fillMaxSize()) {
            SingleChoiceSegmentedButtonRow(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 10.dp),
            ) {
                PoliciesSection.entries.forEachIndexed { index, section ->
                    SegmentedButton(
                        selected = state.selectedSection == section,
                        onClick = { viewModel.selectSection(section) },
                        shape = SegmentedButtonDefaults.itemShape(
                            index = index,
                            count = PoliciesSection.entries.size,
                        ),
                    ) {
                        Text(section.label, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                }
            }

            if (state.isShowingCachedData && !state.errorBanner.isNullOrBlank()) {
                Surface(
                    color = MaterialTheme.colorScheme.secondaryContainer,
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 4.dp),
                    shape = MaterialTheme.shapes.small,
                ) {
                    Text(
                        text = "Showing cached data · ${state.errorBanner}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSecondaryContainer,
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                    )
                }
            } else if (!state.errorBanner.isNullOrBlank()) {
                Surface(
                    color = MaterialTheme.colorScheme.errorContainer,
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 4.dp),
                    shape = MaterialTheme.shapes.small,
                ) {
                    Text(
                        text = state.errorBanner.orEmpty(),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onErrorContainer,
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                    )
                }
            }

            PullToRefreshBox(
                isRefreshing = state.isRefreshing,
                onRefresh = { viewModel.refresh(isUserPull = true) },
                modifier = Modifier.fillMaxSize(),
            ) {
                when {
                    state.isLoading && !state.hasLoadedOnce -> {
                        Box(
                            modifier = Modifier.fillMaxSize(),
                            contentAlignment = Alignment.Center,
                        ) {
                            CircularProgressIndicator()
                        }
                    }
                    state.selectedSection == PoliciesSection.CONTROLS -> ControlsSection(
                        state = state,
                        onSelectProfile = viewModel::selectProfile,
                        onToggleTrustMode = viewModel::toggleTrustMode,
                        onToggleHoliday = viewModel::toggleHolidayOverride,
                        onToggleMicCurfew = viewModel::toggleMicCurfewDisable,
                        onToggleWebcamCurfew = viewModel::toggleWebcamCurfewDisable,
                        onToggleMicAlert = viewModel::toggleMicAlertAfterCurfew,
                        onToggleNightAudioMute = viewModel::toggleNightAudioMute,
                        onToggleDnsBundle = viewModel::toggleDnsServiceBundle,
                    )
                    state.selectedSection == PoliciesSection.AUDIT -> AuditLogSection(
                        state = state,
                        onSearchChanged = viewModel::updateAuditSearchQuery,
                        onSelectParent = viewModel::selectParentFilter,
                        onSelectCategory = viewModel::selectAuditCategory,
                        onLoadMore = viewModel::loadMoreAudit,
                    )
                    state.selectedSection == PoliciesSection.AGENTS -> AgentsSection(
                        state = state,
                        onPushUpdate = viewModel::pushUpdateToMachine,
                    )
                }
            }
        }

        SnackbarHost(
            hostState = snackbarHostState,
            modifier = Modifier
                .align(Alignment.BottomCenter)
                .padding(16.dp),
        )
    }
}

@Composable
private fun ControlsSection(
    state: PoliciesUiState,
    onSelectProfile: (String) -> Unit,
    onToggleTrustMode: (String, Boolean) -> Unit,
    onToggleHoliday: (String, Boolean) -> Unit,
    onToggleMicCurfew: (String, Boolean) -> Unit,
    onToggleWebcamCurfew: (String, Boolean) -> Unit,
    onToggleMicAlert: (String, Boolean) -> Unit,
    onToggleNightAudioMute: (String, Boolean) -> Unit,
    onToggleDnsBundle: (String, String, Boolean) -> Unit,
) {
    val profile = state.selectedProfile
    if (profile == null) {
        Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
            Text(
                text = "No kid profiles configured yet.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        return
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 96.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        if (state.profiles.size > 1) {
            item {
                LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    items(state.profiles, key = { it.profileId }) { kid ->
                        FilterChip(
                            selected = kid.profileId == profile.profileId,
                            onClick = { onSelectProfile(kid.profileId) },
                            label = { Text(kid.displayName) },
                        )
                    }
                }
            }
        }

        item {
            QuickModesCard(
                profile = profile,
                pendingToggleKeys = state.pendingToggleKeys,
                onToggleTrustMode = { enabled -> onToggleTrustMode(profile.profileId, enabled) },
                onToggleHoliday = { enabled -> onToggleHoliday(profile.profileId, enabled) },
            )
        }

        item {
            HardwareControlsCard(
                profile = profile,
                pendingToggleKeys = state.pendingToggleKeys,
                onToggleMicCurfew = { enabled -> onToggleMicCurfew(profile.profileId, enabled) },
                onToggleWebcamCurfew = { enabled -> onToggleWebcamCurfew(profile.profileId, enabled) },
                onToggleMicAlert = { enabled -> onToggleMicAlert(profile.profileId, enabled) },
                onToggleNightAudioMute = { enabled -> onToggleNightAudioMute(profile.profileId, enabled) },
            )
        }

        item {
            DnsBundlesCard(
                profile = profile,
                serviceBundles = state.serviceBundles,
                orderedBundleKeys = state.orderedBundleKeys,
                pendingToggleKeys = state.pendingToggleKeys,
                onToggleDnsBundle = { bundleKey, enabled ->
                    onToggleDnsBundle(profile.profileId, bundleKey, enabled)
                },
            )
        }

        if (!state.policyRevisionId.isNullOrBlank()) {
            item {
                Text(
                    text = "Policy revision: ${state.policyRevisionId}",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(horizontal = 4.dp),
                )
            }
        }
    }
}

@Composable
private fun QuickModesCard(
    profile: KidProfile,
    pendingToggleKeys: Set<String>,
    onToggleTrustMode: (Boolean) -> Unit,
    onToggleHoliday: (Boolean) -> Unit,
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    imageVector = Icons.Default.Security,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(20.dp),
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = "Quick Overrides · ${profile.displayName}",
                    style = MaterialTheme.typography.titleMedium,
                )
            }

            ToggleRow(
                title = "Trust Mode",
                subtitle = "Reminder-only notifications on expiry instead of hard screen lock",
                checked = profile.trustMode,
                enabled = "trust:${profile.profileId}" !in pendingToggleKeys,
                onCheckedChange = onToggleTrustMode,
            )

            HorizontalDivider()

            val holidaySummary = if (profile.holidayDateRanges.isEmpty()) {
                "Apply weekend schedule and curfew today"
            } else {
                val rangeText = profile.holidayDateRanges.joinToString(", ") {
                    "${it.label} (${it.startDate} to ${it.endDate})"
                }
                "Manual break override · Scheduled: $rangeText"
            }
            ToggleRow(
                title = "Holiday / School Break Override",
                subtitle = holidaySummary,
                checked = profile.holidayOverrideActive,
                enabled = "holiday:${profile.profileId}" !in pendingToggleKeys,
                onCheckedChange = onToggleHoliday,
            )
        }
    }
}

@Composable
private fun HardwareControlsCard(
    profile: KidProfile,
    pendingToggleKeys: Set<String>,
    onToggleMicCurfew: (Boolean) -> Unit,
    onToggleWebcamCurfew: (Boolean) -> Unit,
    onToggleMicAlert: (Boolean) -> Unit,
    onToggleNightAudioMute: (Boolean) -> Unit,
) {
    val hw = profile.hardwareControls
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    imageVector = Icons.Default.MicOff,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(20.dp),
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = "Mic & Webcam Curfew Lock",
                    style = MaterialTheme.typography.titleMedium,
                )
            }

            ToggleRow(
                title = "Disable Microphone During Curfew",
                subtitle = "Revoke mic access automatically when curfew begins",
                checked = hw.micCurfewDisable,
                enabled = "hw_mic:${profile.profileId}" !in pendingToggleKeys,
                onCheckedChange = onToggleMicCurfew,
            )
            HorizontalDivider()
            ToggleRow(
                title = "Disable Webcam During Curfew",
                subtitle = "Revoke camera access automatically when curfew begins",
                checked = hw.webcamCurfewDisable,
                enabled = "hw_cam:${profile.profileId}" !in pendingToggleKeys,
                onCheckedChange = onToggleWebcamCurfew,
            )
            HorizontalDivider()
            ToggleRow(
                title = "Alert on Mic Use After Curfew",
                subtitle = "Raise safety alert and escalation score if mic activates late",
                checked = hw.micAlertAfterCurfew,
                enabled = "hw_mic_alert:${profile.profileId}" !in pendingToggleKeys,
                onCheckedChange = onToggleMicAlert,
            )
            HorizontalDivider()
            ToggleRow(
                title = "Mute Audio Overnight",
                subtitle = "Mute system playback during curfew hours",
                checked = hw.nightAudioMute,
                enabled = "hw_night_mute:${profile.profileId}" !in pendingToggleKeys,
                onCheckedChange = onToggleNightAudioMute,
            )
        }
    }
}

@Composable
private fun DnsBundlesCard(
    profile: KidProfile,
    serviceBundles: Map<String, List<String>>,
    orderedBundleKeys: List<String>,
    pendingToggleKeys: Set<String>,
    onToggleDnsBundle: (String, Boolean) -> Unit,
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    imageVector = Icons.Default.Dns,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(20.dp),
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = "DNS Service Bundles",
                    style = MaterialTheme.typography.titleMedium,
                )
            }

            if (orderedBundleKeys.isEmpty()) {
                Text(
                    text = "No DNS service bundles defined on server policy.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else {
                orderedBundleKeys.forEachIndexed { index, bundleKey ->
                    val enabled = profile.dns.enabledServices[bundleKey] ?: true
                    val domains = serviceBundles[bundleKey].orEmpty()
                    val preview = domains.take(2).joinToString(", ") +
                        if (domains.size > 2) " (+${domains.size - 2} more)" else ""
                    ToggleRow(
                        title = formatDnsBundleLabel(bundleKey),
                        subtitle = if (enabled) "Allowed · $preview" else "Blocked · $preview",
                        checked = enabled,
                        enabled = "dns:${profile.profileId}:$bundleKey" !in pendingToggleKeys,
                        onCheckedChange = { newEnabled -> onToggleDnsBundle(bundleKey, newEnabled) },
                    )
                    if (index < orderedBundleKeys.lastIndex) {
                        HorizontalDivider()
                    }
                }
            }
        }
    }
}

@Composable
private fun ToggleRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    enabled: Boolean,
    onCheckedChange: (Boolean) -> Unit,
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Column(
            modifier = Modifier
                .weight(1f)
                .padding(end = 12.dp),
        ) {
            Text(text = title, style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Medium)
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Switch(
            checked = checked,
            enabled = enabled,
            onCheckedChange = onCheckedChange,
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun AuditLogSection(
    state: PoliciesUiState,
    onSearchChanged: (String) -> Unit,
    onSelectParent: (String?) -> Unit,
    onSelectCategory: (AuditCategoryFilter) -> Unit,
    onLoadMore: () -> Unit,
) {
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 96.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        item {
            Surface(
                color = if (state.auditChainValid) {
                    MaterialTheme.colorScheme.primaryContainer
                } else {
                    MaterialTheme.colorScheme.errorContainer
                },
                shape = MaterialTheme.shapes.small,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(
                        imageVector = if (state.auditChainValid) Icons.Default.CheckCircle else Icons.Default.Warning,
                        contentDescription = null,
                        tint = if (state.auditChainValid) {
                            MaterialTheme.colorScheme.onPrimaryContainer
                        } else {
                            MaterialTheme.colorScheme.onErrorContainer
                        },
                        modifier = Modifier.size(18.dp),
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = if (state.auditChainValid) {
                            "Audit chain verified · ${state.allAuditEntries.size} entries loaded"
                        } else {
                            "Audit hash chain verification warning — inspect entries"
                        },
                        style = MaterialTheme.typography.bodySmall,
                        fontWeight = FontWeight.Medium,
                        color = if (state.auditChainValid) {
                            MaterialTheme.colorScheme.onPrimaryContainer
                        } else {
                            MaterialTheme.colorScheme.onErrorContainer
                        },
                    )
                }
            }
        }

        item {
            OutlinedTextField(
                value = state.auditSearchQuery,
                onValueChange = onSearchChanged,
                placeholder = { Text("Search parent, action, or target...") },
                leadingIcon = { Icon(Icons.Default.Search, contentDescription = null) },
                trailingIcon = {
                    if (state.auditSearchQuery.isNotEmpty()) {
                        IconButton(onClick = { onSearchChanged("") }) {
                            Icon(Icons.Default.Close, contentDescription = "Clear search")
                        }
                    }
                },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
        }

        if (state.availableParents.size > 1) {
            item {
                LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    item {
                        FilterChip(
                            selected = state.selectedParentId == null,
                            onClick = { onSelectParent(null) },
                            label = { Text("All Parents") },
                        )
                    }
                    items(state.availableParents, key = { it.first }) { (parentId, name) ->
                        FilterChip(
                            selected = state.selectedParentId == parentId,
                            onClick = { onSelectParent(parentId) },
                            label = { Text(name) },
                        )
                    }
                }
            }
        }

        item {
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                AuditCategoryFilter.entries.forEach { category ->
                    FilterChip(
                        selected = state.selectedAuditCategory == category,
                        onClick = { onSelectCategory(category) },
                        label = { Text(category.label) },
                    )
                }
            }
        }

        if (state.filteredAuditEntries.isEmpty()) {
            item {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 32.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Icon(
                            imageVector = Icons.Default.History,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(32.dp),
                        )
                        Spacer(modifier = Modifier.height(8.dp))
                        Text(
                            text = "No matching audit entries.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        } else {
            items(state.filteredAuditEntries, key = { it.seq }) { entry ->
                AuditEntryCard(entry = entry)
            }
        }

        if (state.hasMoreAudit) {
            item {
                OutlinedButton(
                    onClick = onLoadMore,
                    enabled = !state.isLoadingMoreAudit,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    if (state.isLoadingMoreAudit) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(16.dp),
                            strokeWidth = 2.dp,
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                    }
                    Text("Load More Audit Entries")
                }
            }
        }
    }
}

@Composable
private fun AuditEntryCard(entry: AuditLogEntry) {
    var expanded by remember(entry.seq) { mutableStateOf(false) }
    val timestamp = remember(entry.tsEpoch) { formatEpoch(entry.tsEpoch, AUDIT_TIME_FORMATTER) }

    Card(
        modifier = Modifier
            .fillMaxWidth()
            .clickable { expanded = !expanded },
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = formatAuditSummary(entry),
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.weight(1f),
                )
                Text(
                    text = timestamp,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Text(
                text = "By ${entry.actorName} · Target: ${entry.target}",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (expanded) {
                Spacer(modifier = Modifier.height(4.dp))
                Surface(
                    color = MaterialTheme.colorScheme.surfaceVariant,
                    shape = MaterialTheme.shapes.extraSmall,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        text = "#${entry.seq} · ${entry.action}\n${entry.detailJson}",
                        style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                        modifier = Modifier.padding(8.dp),
                    )
                }
            }
        }
    }
}

@Composable
private fun AgentsSection(
    state: PoliciesUiState,
    onPushUpdate: (String, StoredAgentUpdateDto) -> Unit,
) {
    val onlineCount = state.machines.count { it.online || it.machineId in state.onlineMachineIds }
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 96.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Card(
                colors = CardDefaults.cardColors(
                    containerColor = MaterialTheme.colorScheme.surfaceVariant,
                ),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text(
                        text = "$onlineCount / ${state.machines.size} Agents Online",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                    )
                    val keyPreview = if (state.signingPubkeyHex.length >= 16) {
                        "${state.signingPubkeyHex.take(16)}..."
                    } else {
                        state.signingPubkeyHex.ifBlank { "Not available" }
                    }
                    Text(
                        text = "Ed25519 Signing Key: $keyPreview · ${state.updates.size} published update${if (state.updates.size == 1) "" else "s"}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }

        if (state.machines.isEmpty()) {
            item {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 32.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        text = "No connected PC agents registered yet.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        } else {
            items(state.machines, key = { it.machineId }) { machine ->
                val isOnline = machine.online || machine.machineId in state.onlineMachineIds
                val compatible = remember(machine, state.updates) {
                    compatibleUpdatesFor(machine, state.updates)
                }
                AgentCard(
                    machine = machine,
                    isOnline = isOnline,
                    compatibleUpdates = compatible,
                    isPushing = machine.machineId in state.pushingMachineIds,
                    onPushUpdate = { update -> onPushUpdate(machine.machineId, update) },
                )
            }
        }
    }
}

@Composable
private fun AgentCard(
    machine: AgentStatus,
    isOnline: Boolean,
    compatibleUpdates: List<StoredAgentUpdateDto>,
    isPushing: Boolean,
    onPushUpdate: (StoredAgentUpdateDto) -> Unit,
) {
    val osLabel = when (machine.osFamily) {
        OsFamily.Windows -> "Windows"
        OsFamily.Linux -> "Linux"
        OsFamily.MacOs -> "macOS"
        null -> "Unknown OS"
    }
    val archSuffix = machine.arch?.takeIf { it.isNotBlank() }?.let { " ($it)" }.orEmpty()
    val lastSeen = remember(machine.lastSeenEpoch) { formatEpoch(machine.lastSeenEpoch, HEARTBEAT_TIME_FORMATTER) }
    val latestUpdate = compatibleUpdates.firstOrNull()

    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.weight(1f),
                ) {
                    Icon(
                        imageVector = Icons.Default.Computer,
                        contentDescription = null,
                        tint = if (isOnline) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outline,
                        modifier = Modifier.size(20.dp),
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = machine.machineId,
                        style = MaterialTheme.typography.titleMedium,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Surface(
                    color = when {
                        isOnline -> MaterialTheme.colorScheme.primaryContainer
                        machine.offlineAlerted -> MaterialTheme.colorScheme.errorContainer
                        else -> MaterialTheme.colorScheme.surfaceVariant
                    },
                    shape = MaterialTheme.shapes.extraSmall,
                ) {
                    Text(
                        text = when {
                            isOnline -> "Online"
                            machine.offlineAlerted -> "Offline Alert"
                            else -> "Offline"
                        },
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.Medium,
                        color = when {
                            isOnline -> MaterialTheme.colorScheme.onPrimaryContainer
                            machine.offlineAlerted -> MaterialTheme.colorScheme.onErrorContainer
                            else -> MaterialTheme.colorScheme.onSurfaceVariant
                        },
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                    )
                }
            }

            Text(
                text = "$osLabel$archSuffix · Agent v${machine.agentVersion}",
                style = MaterialTheme.typography.bodyMedium,
            )
            Text(
                text = "Last heartbeat: $lastSeen · Policy: ${machine.activeRevisionId ?: "pending"}",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )

            HorizontalDivider()

            when {
                latestUpdate == null -> {
                    val targetHint = if (machine.osFamily != null) {
                        "$osLabel${machine.arch?.takeIf { it.isNotBlank() }?.let { "-$it" }.orEmpty()}"
                    } else {
                        "this OS"
                    }
                    Text(
                        text = "No signed update published for $targetHint.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                latestUpdate.version == machine.agentVersion -> {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            imageVector = Icons.Default.CheckCircle,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(16.dp),
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = "Up to date (v${latestUpdate.version}, Ed25519 verified)",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
                else -> {
                    Button(
                        onClick = { onPushUpdate(latestUpdate) },
                        enabled = !isPushing,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        if (isPushing) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(16.dp),
                                strokeWidth = 2.dp,
                                color = MaterialTheme.colorScheme.onPrimary,
                            )
                        } else {
                            Icon(
                                imageVector = Icons.Default.SystemUpdateAlt,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp),
                            )
                        }
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("Push Signed Update v${latestUpdate.version}")
                    }
                    if (latestUpdate.releaseNotes.isNotBlank()) {
                        Text(
                            text = latestUpdate.releaseNotes,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        }
    }
}

private fun formatEpoch(epochSeconds: Long, formatter: DateTimeFormatter): String {
    if (epochSeconds <= 0L) return "Unknown"
    return runCatching {
        Instant.ofEpochSecond(epochSeconds)
            .atZone(ZoneId.systemDefault())
            .format(formatter)
    }.getOrDefault("Unknown")
}
