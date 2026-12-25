package com.rustedkeyboard.tetherguard.ui.overview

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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.CameraAlt
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Computer
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Mic
import androidx.compose.material.icons.filled.MoreTime
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.School
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Timer
import androidx.compose.material.icons.filled.Videocam
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.AssistChipDefaults
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.rustedkeyboard.tetherguard.data.api.EndpointRoute
import com.rustedkeyboard.tetherguard.data.api.WebSocketConnectionState

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun OverviewScreen(
    viewModel: OverviewViewModel,
    modifier: Modifier = Modifier,
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val snackbarHostState = remember { SnackbarHostState() }

    var pendingLockKid by remember { mutableStateOf<KidCardUiModel?>(null) }
    var skipLockConfirmChecked by remember { mutableStateOf(false) }
    var customBonusKid by remember { mutableStateOf<KidCardUiModel?>(null) }
    var installPickerKid by remember { mutableStateOf<KidCardUiModel?>(null) }

    LaunchedEffect(state.snackbarMessage) {
        val msg = state.snackbarMessage ?: return@LaunchedEffect
        snackbarHostState.showSnackbar(msg)
        viewModel.dismissSnackbar()
    }

    Box(modifier = modifier.fillMaxSize()) {
        PullToRefreshBox(
            isRefreshing = state.isRefreshing,
            onRefresh = { viewModel.refresh(isUserPull = true) },
            modifier = Modifier.fillMaxSize(),
        ) {
            if (state.isLoading && state.kids.isEmpty()) {
                Box(
                    modifier = Modifier.fillMaxSize(),
                    contentAlignment = Alignment.Center,
                ) {
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        CircularProgressIndicator()
                        Text(
                            text = "Loading family overview...",
                            style = MaterialTheme.typography.bodyMedium,
                        )
                    }
                }
            } else {
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(16.dp),
                    verticalArrangement = Arrangement.spacedBy(14.dp),
                ) {
                    item(key = "connection_header") {
                        ConnectionAndSummaryHeader(
                            state = state,
                            onRefreshClick = { viewModel.refresh(isUserPull = true) },
                        )
                    }

                    if (!state.errorBanner.isNullOrBlank()) {
                        item(key = "error_banner") {
                            Card(
                                modifier = Modifier.fillMaxWidth(),
                                colors = CardDefaults.cardColors(
                                    containerColor = MaterialTheme.colorScheme.errorContainer,
                                ),
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(12.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                ) {
                                    Text(
                                        text = state.errorBanner.orEmpty(),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onErrorContainer,
                                        modifier = Modifier.weight(1f),
                                    )
                                    TextButton(onClick = { viewModel.refresh(isUserPull = true) }) {
                                        Text("Retry")
                                    }
                                }
                            }
                        }
                    }

                    if (!state.recentAuditBanner.isNullOrBlank()) {
                        item(key = "audit_banner") {
                            Card(
                                modifier = Modifier.fillMaxWidth(),
                                colors = CardDefaults.cardColors(
                                    containerColor = MaterialTheme.colorScheme.secondaryContainer,
                                ),
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(horizontal = 12.dp, vertical = 8.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                ) {
                                    Text(
                                        text = "Live Audit • ${state.recentAuditBanner}",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSecondaryContainer,
                                        modifier = Modifier.weight(1f),
                                    )
                                    IconButton(
                                        onClick = viewModel::dismissAuditBanner,
                                        modifier = Modifier.size(28.dp),
                                    ) {
                                        Icon(
                                            imageVector = Icons.Default.Close,
                                            contentDescription = "Dismiss audit notice",
                                            modifier = Modifier.size(16.dp),
                                        )
                                    }
                                }
                            }
                        }
                    }

                    if (state.kids.isEmpty()) {
                        item(key = "empty_kids") {
                            Card(modifier = Modifier.fillMaxWidth()) {
                                Column(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(24.dp),
                                    verticalArrangement = Arrangement.spacedBy(8.dp),
                                    horizontalAlignment = Alignment.CenterHorizontally,
                                ) {
                                    Text(
                                        text = "No Kid Profiles Configured Yet",
                                        style = MaterialTheme.typography.titleMedium,
                                    )
                                    Text(
                                        text = "Create kid profiles in the TetherGuard Web UI and they will appear here automatically.",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            }
                        }
                    } else {
                        items(
                            items = state.kids,
                            key = { it.profileId },
                        ) { kid ->
                            KidOverviewCard(
                                kid = kid,
                                onLockClick = {
                                    if (state.confirmBeforeLock) {
                                        skipLockConfirmChecked = false
                                        pendingLockKid = kid
                                    } else {
                                        viewModel.lockKid(kid.profileId)
                                    }
                                },
                                onBonus30Click = { viewModel.grantBonus(kid.profileId, 30) },
                                onCustomBonusClick = { customBonusKid = kid },
                                onAllowInstallsClick = {
                                    val targets = kid.installTargetMachineIds
                                    when {
                                        targets.size == 1 -> viewModel.allowInstalls(
                                            profileId = kid.profileId,
                                            machineId = targets.first(),
                                            durationMinutes = OverviewViewModel.DEFAULT_INSTALL_DURATION_MINUTES,
                                        )
                                        targets.size > 1 -> installPickerKid = kid
                                        else -> viewModel.allowInstalls(kid.profileId, "")
                                    }
                                },
                                onToggleHomeworkClick = {
                                    viewModel.toggleHomework(kid.profileId, !kid.homeworkModeActive)
                                },
                                onRequestSnapshotClick = { viewModel.requestSnapshot(kid.profileId) },
                            )
                        }
                    }
                }
            }
        }

        SnackbarHost(
            hostState = snackbarHostState,
            modifier = Modifier
                .align(Alignment.BottomCenter)
                .padding(12.dp),
        )
    }

    // Optional Lock Confirmation Dialog
    val lockTarget = pendingLockKid
    if (lockTarget != null) {
        AlertDialog(
            onDismissRequest = { pendingLockKid = null },
            title = { Text("Lock ${lockTarget.displayName} Now?") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text(
                        text = "This immediately locks ${lockTarget.displayName}'s active PC session(s).",
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Checkbox(
                            checked = skipLockConfirmChecked,
                            onCheckedChange = { skipLockConfirmChecked = it },
                        )
                        Text(
                            text = "Don't ask before locking next time",
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        if (skipLockConfirmChecked) {
                            viewModel.setConfirmBeforeLock(false)
                        }
                        viewModel.lockKid(lockTarget.profileId)
                        pendingLockKid = null
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                        contentColor = MaterialTheme.colorScheme.onError,
                    ),
                ) {
                    Text("Lock Now")
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingLockKid = null }) {
                    Text("Cancel")
                }
            },
        )
    }

    // Custom Bonus Minutes Sheet
    val bonusTarget = customBonusKid
    if (bonusTarget != null) {
        CustomBonusBottomSheet(
            kidName = bonusTarget.displayName,
            onDismiss = { customBonusKid = null },
            onGrant = { mins ->
                viewModel.grantBonus(bonusTarget.profileId, mins)
                customBonusKid = null
            },
        )
    }

    // Multi-PC Allow Installs Picker Sheet
    val installTarget = installPickerKid
    if (installTarget != null) {
        AllowInstallsMachinePickerSheet(
            kid = installTarget,
            onDismiss = { installPickerKid = null },
            onSelectMachine = { machineId ->
                viewModel.allowInstalls(
                    profileId = installTarget.profileId,
                    machineId = machineId,
                    durationMinutes = OverviewViewModel.DEFAULT_INSTALL_DURATION_MINUTES,
                )
                installPickerKid = null
            },
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ConnectionAndSummaryHeader(
    state: OverviewUiState,
    onRefreshClick: () -> Unit,
) {
    val routeSuffix = when (state.activeRoute) {
        EndpointRoute.LAN -> " • LAN"
        EndpointRoute.WAN -> " • WAN"
        EndpointRoute.UNCONFIGURED -> ""
    }
    val (statusLabel, statusContainer, statusContent) = when (val ws = state.connectionState) {
        WebSocketConnectionState.Connected -> Triple(
            "Live$routeSuffix",
            MaterialTheme.colorScheme.primaryContainer,
            MaterialTheme.colorScheme.onPrimaryContainer,
        )
        WebSocketConnectionState.Connecting -> Triple(
            "Connecting$routeSuffix...",
            MaterialTheme.colorScheme.surfaceVariant,
            MaterialTheme.colorScheme.onSurfaceVariant,
        )
        is WebSocketConnectionState.Reconnecting -> Triple(
            "Reconnecting (#${ws.attempt})",
            MaterialTheme.colorScheme.tertiaryContainer,
            MaterialTheme.colorScheme.onTertiaryContainer,
        )
        WebSocketConnectionState.AuthRejected -> Triple(
            "Session Revoked",
            MaterialTheme.colorScheme.errorContainer,
            MaterialTheme.colorScheme.onErrorContainer,
        )
        WebSocketConnectionState.Disconnected -> Triple(
            if (state.isShowingCachedData) "Offline • Cached" else "Disconnected",
            MaterialTheme.colorScheme.surfaceVariant,
            MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }

    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Surface(
                color = statusContainer,
                shape = MaterialTheme.shapes.small,
            ) {
                Text(
                    text = statusLabel,
                    style = MaterialTheme.typography.labelMedium,
                    color = statusContent,
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                )
            }
            IconButton(onClick = onRefreshClick) {
                Icon(
                    imageVector = Icons.Default.Refresh,
                    contentDescription = "Refresh dashboard",
                )
            }
        }

        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            SummaryPill("PCs Online", "${state.onlineMachinesCount}/${state.totalMachinesCount}")
            SummaryPill("Alerts", "${state.unackedAlertsCount}")
            SummaryPill("Approvals", "${state.pendingApprovalsCount}")
            if (state.unassignedAccountsCount > 0) {
                SummaryPill("Unassigned", "${state.unassignedAccountsCount}")
            }
        }
    }
}

@Composable
private fun SummaryPill(label: String, value: String) {
    Surface(
        color = MaterialTheme.colorScheme.surfaceVariant,
        shape = MaterialTheme.shapes.small,
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Text(
                text = value,
                style = MaterialTheme.typography.labelMedium,
                fontWeight = FontWeight.SemiBold,
            )
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun KidOverviewCard(
    kid: KidCardUiModel,
    onLockClick: () -> Unit,
    onBonus30Click: () -> Unit,
    onCustomBonusClick: () -> Unit,
    onAllowInstallsClick: () -> Unit,
    onToggleHomeworkClick: () -> Unit,
    onRequestSnapshotClick: () -> Unit,
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        elevation = CardDefaults.cardElevation(defaultElevation = 1.dp),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            // 1. Kid Header + Live State Badges
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = kid.displayName,
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.SemiBold,
                    )
                    val subtitle = when {
                        kid.isLocked -> "Locked"
                        kid.curfewActive -> "Curfew active"
                        kid.online -> "Active now"
                        else -> "Offline"
                    }
                    Text(
                        text = subtitle,
                        style = MaterialTheme.typography.bodySmall,
                        color = if (kid.isLocked || kid.curfewActive) {
                            MaterialTheme.colorScheme.error
                        } else if (kid.online) {
                            MaterialTheme.colorScheme.primary
                        } else {
                            MaterialTheme.colorScheme.onSurfaceVariant
                        },
                    )
                }

                if (kid.pendingActionLabel != null) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(16.dp),
                            strokeWidth = 2.dp,
                        )
                        Text(
                            text = kid.pendingActionLabel,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.primary,
                        )
                    }
                }
            }

            // 2. Active & Bound PC Badges with OS Family + Online / Tamper Indicators
            if (kid.pcs.isNotEmpty()) {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    kid.pcs.forEach { pc ->
                        PcBadgeChip(pc = pc)
                    }
                }
            } else {
                Text(
                    text = "No PCs bound yet",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }

            // 3. Remaining Daily Budget Progress Bar + Rollover Time Bank
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    val budgetLabel = if (kid.remainingMinutes != null) {
                        "${kid.remainingMinutes}m remaining of ${kid.dailyBudgetMinutes}m"
                    } else {
                        "Daily budget: ${kid.dailyBudgetMinutes}m"
                    }
                    Text(
                        text = budgetLabel,
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.Medium,
                    )
                    if (kid.timeBankMinutes != null || kid.timeBankEnabled) {
                        Surface(
                            color = MaterialTheme.colorScheme.secondaryContainer,
                            shape = MaterialTheme.shapes.small,
                        ) {
                            Text(
                                text = "Bank: ${kid.timeBankMinutes ?: 0}m",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSecondaryContainer,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                            )
                        }
                    }
                }
                if (kid.budgetProgress != null) {
                    LinearProgressIndicator(
                        progress = { kid.budgetProgress },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(8.dp),
                    )
                } else {
                    LinearProgressIndicator(
                        progress = { 0f },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(8.dp),
                    )
                }
            }

            // 4. Current Foreground App, Mic/Cam Badges & Mode Chips
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                if (!kid.activeApp.isNullOrBlank()) {
                    AssistChip(
                        onClick = {},
                        enabled = false,
                        label = { Text("App: ${kid.activeApp}") },
                        leadingIcon = {
                            Icon(
                                imageVector = Icons.Default.Computer,
                                contentDescription = null,
                                modifier = Modifier.size(16.dp),
                            )
                        },
                    )
                }
                if (kid.micActive) {
                    AssistChip(
                        onClick = {},
                        label = { Text("Mic Active") },
                        leadingIcon = {
                            Icon(
                                imageVector = Icons.Default.Mic,
                                contentDescription = null,
                                modifier = Modifier.size(16.dp),
                            )
                        },
                        colors = AssistChipDefaults.assistChipColors(
                            containerColor = MaterialTheme.colorScheme.errorContainer,
                            labelColor = MaterialTheme.colorScheme.onErrorContainer,
                            leadingIconContentColor = MaterialTheme.colorScheme.onErrorContainer,
                        ),
                    )
                }
                if (kid.camActive) {
                    AssistChip(
                        onClick = {},
                        label = { Text("Cam Active") },
                        leadingIcon = {
                            Icon(
                                imageVector = Icons.Default.Videocam,
                                contentDescription = null,
                                modifier = Modifier.size(16.dp),
                            )
                        },
                        colors = AssistChipDefaults.assistChipColors(
                            containerColor = MaterialTheme.colorScheme.errorContainer,
                            labelColor = MaterialTheme.colorScheme.onErrorContainer,
                            leadingIconContentColor = MaterialTheme.colorScheme.onErrorContainer,
                        ),
                    )
                }
                if (kid.homeworkModeActive) {
                    ModeChip(label = "Homework Mode")
                }
                if (kid.trustMode) {
                    ModeChip(label = "Trust Mode")
                }
                if (kid.holidayOverrideActive) {
                    ModeChip(label = "Holiday")
                }
            }

            HorizontalDivider()

            // 5. One-Tap Parent Action Bar
            val busy = kid.pendingActionLabel != null
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Button(
                    onClick = onLockClick,
                    enabled = !busy,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                        contentColor = MaterialTheme.colorScheme.onError,
                    ),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                ) {
                    Icon(
                        imageVector = Icons.Default.Lock,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp),
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Lock Now")
                }

                FilledTonalButton(
                    onClick = onBonus30Click,
                    enabled = !busy,
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                ) {
                    Icon(
                        imageVector = Icons.Default.Add,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp),
                    )
                    Spacer(modifier = Modifier.width(4.dp))
                    Text("+30m")
                }

                OutlinedButton(
                    onClick = onCustomBonusClick,
                    enabled = !busy,
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                ) {
                    Icon(
                        imageVector = Icons.Default.MoreTime,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp),
                    )
                    Spacer(modifier = Modifier.width(4.dp))
                    Text("Custom")
                }

                val installRemaining = kid.installModeRemainingSecs
                if (installRemaining != null && installRemaining > 0L) {
                    Button(
                        onClick = onAllowInstallsClick,
                        enabled = !busy && kid.installTargetMachineIds.isNotEmpty(),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = MaterialTheme.colorScheme.tertiary,
                            contentColor = MaterialTheme.colorScheme.onTertiary,
                        ),
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Default.Timer,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp),
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Installs ${OverviewViewModel.formatCountdown(installRemaining)}")
                    }
                } else {
                    OutlinedButton(
                        onClick = onAllowInstallsClick,
                        enabled = !busy && kid.installTargetMachineIds.isNotEmpty(),
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Default.Download,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp),
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Allow Installs (30m)")
                    }
                }

                FilterChip(
                    selected = kid.homeworkModeActive,
                    onClick = onToggleHomeworkClick,
                    enabled = !busy,
                    label = { Text("Homework") },
                    leadingIcon = {
                        Icon(
                            imageVector = Icons.Default.School,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp),
                        )
                    },
                )

                OutlinedButton(
                    onClick = onRequestSnapshotClick,
                    enabled = !busy,
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp),
                ) {
                    Icon(
                        imageVector = Icons.Default.CameraAlt,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp),
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Snapshot")
                }
            }
        }
    }
}

@Composable
private fun PcBadgeChip(pc: KidPcBadge) {
    val osLabel = OverviewViewModel.formatOsLabel(pc.osFamily)
    val (bg, fg, icon) = when {
        pc.tamperDetected -> Triple(
            MaterialTheme.colorScheme.errorContainer,
            MaterialTheme.colorScheme.onErrorContainer,
            Icons.Default.Warning,
        )
        pc.online -> Triple(
            MaterialTheme.colorScheme.primaryContainer,
            MaterialTheme.colorScheme.onPrimaryContainer,
            Icons.Default.CheckCircle,
        )
        pc.offlineAlerted -> Triple(
            MaterialTheme.colorScheme.tertiaryContainer,
            MaterialTheme.colorScheme.onTertiaryContainer,
            Icons.Default.Warning,
        )
        else -> Triple(
            MaterialTheme.colorScheme.surfaceVariant,
            MaterialTheme.colorScheme.onSurfaceVariant,
            Icons.Default.Computer,
        )
    }

    val statusSuffix = when {
        pc.tamperDetected -> " • TAMPER"
        pc.isActiveSession -> " • Active"
        pc.online -> " • Online"
        pc.offlineAlerted -> " • Offline!"
        else -> " • Offline"
    }

    Surface(
        color = bg,
        shape = MaterialTheme.shapes.small,
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 5.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(5.dp),
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = fg,
                modifier = Modifier.size(14.dp),
            )
            Text(
                text = "${pc.machineId} ($osLabel)$statusSuffix",
                style = MaterialTheme.typography.labelSmall,
                color = fg,
                fontWeight = if (pc.tamperDetected) FontWeight.Bold else FontWeight.Medium,
            )
        }
    }
}

@Composable
private fun ModeChip(label: String) {
    Surface(
        color = MaterialTheme.colorScheme.tertiaryContainer,
        shape = MaterialTheme.shapes.small,
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Icon(
                imageVector = Icons.Default.Security,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onTertiaryContainer,
                modifier = Modifier.size(14.dp),
            )
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onTertiaryContainer,
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
private fun CustomBonusBottomSheet(
    kidName: String,
    onDismiss: () -> Unit,
    onGrant: (Int) -> Unit,
) {
    var inputText by remember { mutableStateOf("45") }
    val parsed = inputText.trim().toIntOrNull()
    val valid = parsed != null && parsed in 1..480

    ModalBottomSheet(onDismissRequest = onDismiss) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Text(
                text = "Grant Bonus Time to $kidName",
                style = MaterialTheme.typography.titleLarge,
            )
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                listOf(15, 30, 60, 120).forEach { preset ->
                    FilledTonalButton(onClick = { onGrant(preset) }) {
                        Text("+${preset}m")
                    }
                }
            }
            OutlinedTextField(
                value = inputText,
                onValueChange = { next -> inputText = next.filter { it.isDigit() }.take(3) },
                label = { Text("Custom Minutes (1–480)") },
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                isError = inputText.isNotEmpty() && !valid,
                modifier = Modifier.fillMaxWidth(),
            )
            Button(
                onClick = { parsed?.let(onGrant) },
                enabled = valid,
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text("Grant Bonus")
            }
            Spacer(modifier = Modifier.height(16.dp))
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun AllowInstallsMachinePickerSheet(
    kid: KidCardUiModel,
    onDismiss: () -> Unit,
    onSelectMachine: (String) -> Unit,
) {
    ModalBottomSheet(onDismissRequest = onDismiss) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Text(
                text = "Allow Installs (30m) for ${kid.displayName}",
                style = MaterialTheme.typography.titleLarge,
            )
            Text(
                text = "Choose which PC should receive a signed 30-minute install bypass token:",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            kid.pcs.forEach { pc ->
                OutlinedButton(
                    onClick = { onSelectMachine(pc.machineId) },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        text = "${pc.machineId} (${OverviewViewModel.formatOsLabel(pc.osFamily)})" +
                            if (pc.online) " — Online" else " — Offline"
                    )
                }
            }
            Spacer(modifier = Modifier.height(16.dp))
        }
    }
}
