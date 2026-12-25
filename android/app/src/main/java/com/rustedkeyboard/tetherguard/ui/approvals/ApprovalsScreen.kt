package com.rustedkeyboard.tetherguard.ui.approvals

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
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.PersonAdd
import androidx.compose.material.icons.filled.Remove
import androidx.compose.material.icons.filled.Schedule
import androidx.compose.material.icons.filled.TaskAlt
import androidx.compose.material.icons.filled.Usb
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExposedDropdownMenuBox
import androidx.compose.material3.ExposedDropdownMenuDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.MenuAnchorType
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
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.rustedkeyboard.tetherguard.data.api.dto.KidProfile
import com.rustedkeyboard.tetherguard.ui.overview.OverviewViewModel

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ApprovalsScreen(
    viewModel: ApprovalsViewModel,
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
        PullToRefreshBox(
            isRefreshing = state.isRefreshing,
            onRefresh = { viewModel.refresh(isUserPull = true) },
            modifier = Modifier.fillMaxSize(),
        ) {
            if (state.isLoading && !state.hasLoadedOnce) {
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
                            text = "Loading approvals & accounts...",
                            style = MaterialTheme.typography.bodyMedium,
                        )
                    }
                }
            } else {
                val filtered = state.filteredApprovals
                val counts = state.categoryCounts

                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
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

                    if (state.isShowingCachedData) {
                        item(key = "cached_banner") {
                            Surface(
                                color = MaterialTheme.colorScheme.surfaceVariant,
                                shape = MaterialTheme.shapes.small,
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(
                                    text = "Showing cached approvals • Pull down to refresh",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                                )
                            }
                        }
                    }

                    item(key = "category_filters") {
                        LazyRow(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            items(ApprovalCategoryFilter.entries) { filter ->
                                val count = counts[filter] ?: 0
                                val label = if (count > 0) "${filter.label} ($count)" else filter.label
                                FilterChip(
                                    selected = state.selectedFilter == filter,
                                    onClick = { viewModel.selectFilter(filter) },
                                    label = { Text(label) },
                                )
                            }
                        }
                    }

                    item(key = "pending_header") {
                        Text(
                            text = "Pending Requests (${filtered.size})",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold,
                        )
                    }

                    if (filtered.isEmpty()) {
                        item(key = "empty_approvals") {
                            Card(modifier = Modifier.fillMaxWidth()) {
                                Column(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(20.dp),
                                    horizontalAlignment = Alignment.CenterHorizontally,
                                    verticalArrangement = Arrangement.spacedBy(4.dp),
                                ) {
                                    Text(
                                        text = "All caught up",
                                        style = MaterialTheme.typography.titleSmall,
                                    )
                                    Text(
                                        text = if (state.selectedFilter == ApprovalCategoryFilter.ALL) {
                                            "No pending kid requests right now."
                                        } else {
                                            "No pending ${state.selectedFilter.label.lowercase()} requests."
                                        },
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            }
                        }
                    } else {
                        items(
                            items = filtered,
                            key = { "approval-${it.item.id}" },
                        ) { model ->
                            ApprovalCard(
                                model = model,
                                onApprove = { overrideMins, permanentWhitelist ->
                                    viewModel.approveItem(
                                        itemId = model.item.id,
                                        overrideMinutes = overrideMins,
                                        permanentWhitelist = permanentWhitelist,
                                    )
                                },
                                onDeny = { viewModel.denyItem(model.item.id) },
                            )
                        }
                    }

                    item(key = "unassigned_header") {
                        Spacer(modifier = Modifier.height(6.dp))
                        HorizontalDivider()
                        Spacer(modifier = Modifier.height(10.dp))
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Icon(
                                imageVector = Icons.Default.PersonAdd,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(20.dp),
                            )
                            Text(
                                text = "Unassigned OS Accounts (${state.unassignedAccounts.size})",
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.SemiBold,
                            )
                        }
                    }

                    if (state.unassignedAccounts.isEmpty()) {
                        item(key = "empty_unassigned") {
                            Card(modifier = Modifier.fillMaxWidth()) {
                                Text(
                                    text = "No unassigned non-admin accounts detected across your PCs.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.padding(16.dp),
                                )
                            }
                        }
                    } else {
                        items(
                            items = state.unassignedAccounts,
                            key = { "acct-${ApprovalsViewModel.accountKey(it.account)}" },
                        ) { model ->
                            UnassignedAccountCard(
                                model = model,
                                profiles = state.profiles,
                                onBind = { profileId ->
                                    viewModel.bindAccount(model.account, profileId)
                                },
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
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ApprovalCard(
    model: ApprovalCardUiModel,
    onApprove: (overrideMinutes: Int?, permanentWhitelist: Boolean) -> Unit,
    onDeny: () -> Unit,
) {
    val item = model.item
    val defaultMins = when (item.eventKind) {
        "BonusRequested" -> (item.requestedMinutes?.toInt() ?: 30).coerceIn(1, 480)
        "ChoreSubmitted" -> (item.rewardMinutes?.toInt() ?: 20).coerceIn(1, 480)
        else -> null
    }
    var minutesText by remember(item.id, defaultMins) {
        mutableStateOf(defaultMins?.toString().orEmpty())
    }
    val parsedMinutes = minutesText.toIntOrNull()?.coerceIn(1, 480)

    val (icon, typeTitle) = when (item.eventKind) {
        "BonusRequested" -> Icons.Default.Schedule to "Time Extension"
        "ChoreSubmitted" -> Icons.Default.TaskAlt to "Chore Claim"
        "InstallBlocked" -> Icons.Default.Download to (model.executableFilename ?: "Blocked Executable")
        "UsbBlocked" -> Icons.Default.Usb to (item.usbLabel ?: "Blocked USB Drive")
        "DnsBlocked" -> Icons.Default.Language to "Blocked Domain"
        else -> Icons.Default.Schedule to ApprovalsViewModel.kindLabel(item.eventKind)
    }

    Card(
        modifier = Modifier.fillMaxWidth(),
        elevation = CardDefaults.cardElevation(defaultElevation = 1.dp),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.weight(1f),
                ) {
                    Icon(
                        imageVector = icon,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(20.dp),
                    )
                    Column {
                        Text(
                            text = typeTitle,
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold,
                        )
                        Text(
                            text = "${model.kidDisplayName} • ${item.machineId}",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
                Surface(
                    color = MaterialTheme.colorScheme.secondaryContainer,
                    shape = MaterialTheme.shapes.small,
                ) {
                    Text(
                        text = OverviewViewModel.formatOsLabel(model.osFamily),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSecondaryContainer,
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                    )
                }
            }

            when (item.eventKind) {
                "BonusRequested" -> {
                    Text(
                        text = item.reason?.takeIf { it.isNotBlank() } ?: "Requested extra screen time.",
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    MinutesEditorRow(
                        label = "Grant minutes",
                        value = minutesText,
                        onValueChange = { minutesText = it.filter(Char::isDigit).take(3) },
                        onStep = { delta ->
                            val next = ((minutesText.toIntOrNull() ?: 30) + delta).coerceIn(1, 480)
                            minutesText = next.toString()
                        },
                    )
                }
                "ChoreSubmitted" -> {
                    Text(
                        text = "Chore: ${item.choreLabel ?: item.choreId ?: "Completed chore"}",
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.Medium,
                    )
                    if (!item.choreId.isNullOrBlank() && item.choreLabel != null) {
                        Text(
                            text = "ID: ${item.choreId}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    MinutesEditorRow(
                        label = "Time Bank credit (m)",
                        value = minutesText,
                        onValueChange = { minutesText = it.filter(Char::isDigit).take(3) },
                        onStep = { delta ->
                            val next = ((minutesText.toIntOrNull() ?: 20) + delta).coerceIn(1, 480)
                            minutesText = next.toString()
                        },
                    )
                }
                "InstallBlocked" -> {
                    if (!item.exePath.isNullOrBlank()) {
                        MonospaceDetail(label = "Path", value = item.exePath)
                    }
                    MonospaceDetail(label = "SHA-256", value = item.sha256 ?: "Unavailable")
                    if (!item.reason.isNullOrBlank()) {
                        Text(
                            text = "Reason: ${item.reason}",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
                "UsbBlocked" -> {
                    MonospaceDetail(label = "Hardware ID", value = item.usbHardwareId ?: "Unknown")
                    MonospaceDetail(label = "Serial", value = item.usbSerial ?: "Unavailable")
                    if (!item.reason.isNullOrBlank()) {
                        Text(
                            text = item.reason,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
                "DnsBlocked" -> {
                    MonospaceDetail(label = "Domain", value = item.domain ?: "Unknown")
                    if (!model.activeApp.isNullOrBlank()) {
                        Text(
                            text = "Active App: ${model.activeApp}",
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                    if (!item.reason.isNullOrBlank()) {
                        Text(
                            text = "Reason: ${item.reason}",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }

            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                when (item.eventKind) {
                    "InstallBlocked" -> {
                        Button(
                            onClick = { onApprove(null, true) },
                            enabled = !model.isBusy,
                        ) {
                            Icon(Icons.Default.Check, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Whitelist Hash")
                        }
                        FilledTonalButton(
                            onClick = { onApprove(null, false) },
                            enabled = !model.isBusy,
                        ) {
                            Text("Allow 30m")
                        }
                    }
                    "UsbBlocked" -> {
                        Button(
                            onClick = { onApprove(null, true) },
                            enabled = !model.isBusy,
                        ) {
                            Icon(Icons.Default.Check, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Whitelist USB")
                        }
                    }
                    "DnsBlocked" -> {
                        Button(
                            onClick = { onApprove(null, true) },
                            enabled = !model.isBusy,
                        ) {
                            Icon(Icons.Default.Check, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Allow Domain")
                        }
                    }
                    else -> {
                        Button(
                            onClick = { onApprove(parsedMinutes, true) },
                            enabled = !model.isBusy && (parsedMinutes != null || defaultMins == null),
                        ) {
                            Icon(Icons.Default.Check, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Approve")
                        }
                    }
                }

                OutlinedButton(
                    onClick = onDeny,
                    enabled = !model.isBusy,
                    colors = ButtonDefaults.outlinedButtonColors(
                        contentColor = MaterialTheme.colorScheme.error,
                    ),
                ) {
                    Icon(Icons.Default.Close, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("Deny")
                }
            }
        }
    }
}

@Composable
private fun MinutesEditorRow(
    label: String,
    value: String,
    onValueChange: (String) -> Unit,
    onStep: (Int) -> Unit,
) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        IconButton(onClick = { onStep(-5) }) {
            Icon(Icons.Default.Remove, contentDescription = "Decrease minutes")
        }
        OutlinedTextField(
            value = value,
            onValueChange = onValueChange,
            label = { Text(label) },
            singleLine = true,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
            modifier = Modifier.width(150.dp),
        )
        IconButton(onClick = { onStep(5) }) {
            Icon(Icons.Default.Add, contentDescription = "Increase minutes")
        }
    }
}

@Composable
private fun MonospaceDetail(label: String, value: String) {
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Surface(
            color = MaterialTheme.colorScheme.surfaceVariant,
            shape = MaterialTheme.shapes.extraSmall,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(
                text = value,
                style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                modifier = Modifier.padding(horizontal = 8.dp, vertical = 5.dp),
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun UnassignedAccountCard(
    model: UnassignedAccountUiModel,
    profiles: List<KidProfile>,
    onBind: (String) -> Unit,
) {
    val account = model.account
    var expanded by remember(account.machineId, account.osUserId) { mutableStateOf(false) }
    var selectedProfileId by remember(account.machineId, account.osUserId, profiles) {
        mutableStateOf(profiles.firstOrNull()?.profileId.orEmpty())
    }
    val selectedProfileName = profiles.firstOrNull { it.profileId == selectedProfileId }?.displayName
        ?: "Select kid profile"

    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    val title = if (account.displayName.isNotBlank() && account.displayName != account.username) {
                        "${account.displayName} (${account.username})"
                    } else {
                        account.username
                    }
                    Text(
                        text = title,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Text(
                        text = "PC: ${account.machineId}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Surface(
                    color = MaterialTheme.colorScheme.secondaryContainer,
                    shape = MaterialTheme.shapes.small,
                ) {
                    Text(
                        text = model.osLabel,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSecondaryContainer,
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                    )
                }
            }

            MonospaceDetail(label = "OS User ID", value = account.osUserId)

            if (profiles.isEmpty()) {
                Text(
                    text = "Create a kid profile in the Web UI before binding accounts.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    ExposedDropdownMenuBox(
                        expanded = expanded,
                        onExpandedChange = { expanded = !expanded },
                        modifier = Modifier.weight(1f),
                    ) {
                        OutlinedTextField(
                            value = selectedProfileName,
                            onValueChange = {},
                            readOnly = true,
                            label = { Text("Bind to Kid") },
                            trailingIcon = {
                                ExposedDropdownMenuDefaults.TrailingIcon(expanded = expanded)
                            },
                            singleLine = true,
                            modifier = Modifier
                                .menuAnchor(MenuAnchorType.PrimaryNotEditable)
                                .fillMaxWidth(),
                        )
                        ExposedDropdownMenu(
                            expanded = expanded,
                            onDismissRequest = { expanded = false },
                        ) {
                            profiles.forEach { profile ->
                                DropdownMenuItem(
                                    text = { Text(profile.displayName) },
                                    onClick = {
                                        selectedProfileId = profile.profileId
                                        expanded = false
                                    },
                                )
                            }
                        }
                    }

                    Button(
                        onClick = { onBind(selectedProfileId) },
                        enabled = !model.isBinding && selectedProfileId.isNotBlank(),
                    ) {
                        if (model.isBinding) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(16.dp),
                                strokeWidth = 2.dp,
                                color = MaterialTheme.colorScheme.onPrimary,
                            )
                        } else {
                            Text("Bind")
                        }
                    }
                }
            }
        }
    }
}
