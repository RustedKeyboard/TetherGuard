package com.rustedkeyboard.tetherguard.ui.settings

import android.Manifest
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.LinkOff
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Notifications
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.rustedkeyboard.tetherguard.data.api.EndpointRoute
import com.rustedkeyboard.tetherguard.data.local.StoredCredentials
import com.rustedkeyboard.tetherguard.push.PersistentWebSocketService
import com.rustedkeyboard.tetherguard.push.PushNotificationDispatcher
import com.rustedkeyboard.tetherguard.push.UnifiedPushManager

private data class GraceOption(val seconds: Long, val label: String)

private val GRACE_OPTIONS = listOf(
    GraceOption(0L, "Immediate"),
    GraceOption(30L, "30 sec"),
    GraceOption(60L, "1 min"),
    GraceOption(300L, "5 min"),
)

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SettingsScreen(
    credentials: StoredCredentials,
    activeRoute: EndpointRoute,
    viewModel: SettingsViewModel,
    modifier: Modifier = Modifier,
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val context = LocalContext.current
    var hasNotificationPermission by remember {
        mutableStateOf(PushNotificationDispatcher.hasNotificationPermission(context))
    }
    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission(),
    ) { granted ->
        hasNotificationPermission = granted
    }
    val distributors = remember(context) { UnifiedPushManager.listDistributors(context) }

    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Text(
            text = "Device & Security Settings",
            style = MaterialTheme.typography.headlineSmall,
        )

        Card(modifier = Modifier.fillMaxWidth()) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Text(
                    text = "Paired Connection",
                    style = MaterialTheme.typography.titleMedium,
                )
                Text(
                    text = "Parent: ${credentials.parentDisplayName ?: credentials.parentId.orEmpty()} (${credentials.parentRole ?: "parent"})",
                    style = MaterialTheme.typography.bodyMedium,
                )
                Text(
                    text = "Device Label: ${credentials.deviceLabel ?: "Parent Android Device"}",
                    style = MaterialTheme.typography.bodySmall,
                )
                Text(
                    text = "Primary URL: ${credentials.primaryServerUrl ?: "Not configured"}",
                    style = MaterialTheme.typography.bodySmall,
                )
                Text(
                    text = "LAN URL: ${credentials.lanServerUrl ?: "Not configured"}",
                    style = MaterialTheme.typography.bodySmall,
                )
                Text(
                    text = "Active Route: ${activeRoute.name}",
                    style = MaterialTheme.typography.bodySmall,
                )
                val pinSummary = credentials.pinnedCaSha256?.let { "${it.take(12)}..." } ?: "System Roots"
                Text(
                    text = "TLS Trust: $pinSummary",
                    style = MaterialTheme.typography.bodySmall,
                )
                Text(
                    text = "Offline Override TOTP: ${if (credentials.offlineTotpSecretBase32 != null) "Provisioned" else "Not provisioned"}",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }

        Card(modifier = Modifier.fillMaxWidth()) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(
                    text = "Biometric / PIN App Lock",
                    style = MaterialTheme.typography.titleMedium,
                )
                Text(
                    text = "Require biometric or screen-lock verification on launch and after the app stays in the background for:",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    GRACE_OPTIONS.forEach { option ->
                        FilterChip(
                            selected = credentials.biometricGracePeriodSecs == option.seconds,
                            onClick = { viewModel.setBiometricGracePeriodSecs(option.seconds) },
                            label = { Text(option.label) },
                        )
                    }
                }
                OutlinedButton(
                    onClick = viewModel::lockNow,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Icon(
                        imageVector = Icons.Default.Lock,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp),
                    )
                    Spacer(modifier = Modifier.size(8.dp))
                    Text("Lock App Now")
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Confirm before Lock Now",
                            style = MaterialTheme.typography.bodyMedium,
                        )
                        Text(
                            text = "Ask before locking a kid's PC from the Overview bar",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Switch(
                        checked = credentials.confirmBeforeLock,
                        onCheckedChange = viewModel::setConfirmBeforeLock,
                    )
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Require biometric for widget actions",
                            style = MaterialTheme.typography.bodyMedium,
                        )
                        Text(
                            text = "Ask for biometric or PIN before Lock or +30m runs from the Home Screen widget",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Switch(
                        checked = credentials.widgetRequireBiometricConfirm,
                        onCheckedChange = viewModel::setWidgetRequireBiometricConfirm,
                    )
                }
            }
        }

        Card(modifier = Modifier.fillMaxWidth()) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(
                    text = "Notifications & Background Push",
                    style = MaterialTheme.typography.titleMedium,
                )

                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && !hasNotificationPermission) {
                    OutlinedButton(
                        onClick = {
                            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Icon(
                            imageVector = Icons.Default.Notifications,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp),
                        )
                        Spacer(modifier = Modifier.size(8.dp))
                        Text("Allow Notifications")
                    }
                }

                val upStatus = when {
                    !credentials.unifiedPushEndpoint.isNullOrBlank() ->
                        "UnifiedPush active (${credentials.unifiedPushDistributor ?: "registered"})"
                    distributors.isNotEmpty() ->
                        "UnifiedPush ready (${distributors.size} distributor${if (distributors.size == 1) "" else "s"} detected)"
                    else ->
                        "No UnifiedPush distributor installed (install ntfy for zero-GMS push)"
                }
                Text(
                    text = upStatus,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )

                if (!credentials.unifiedPushDistributor.isNullOrBlank()) {
                    OutlinedButton(
                        onClick = {
                            val dist = credentials.unifiedPushDistributor
                            UnifiedPushManager.unregister(context, dist, credentials.unifiedPushToken)
                            viewModel.saveSelectedUnifiedPushDistributor(null)
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Unregister UnifiedPush")
                    }
                } else if (distributors.isNotEmpty()) {
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        distributors.forEach { pkg ->
                            OutlinedButton(
                                onClick = {
                                    val token = viewModel.startUnifiedPushRegistration(pkg)
                                    UnifiedPushManager.register(context, pkg, token)
                                },
                            ) {
                                Text("Use ${pkg.substringAfterLast('.')}")
                            }
                        }
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Persistent WebSocket Service",
                            style = MaterialTheme.typography.bodyMedium,
                        )
                        Text(
                            text = "Optional silent foreground service for instant alerts without an ntfy server (off by default)",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Switch(
                        checked = credentials.persistentWebSocketEnabled,
                        onCheckedChange = { enabled ->
                            viewModel.setPersistentWebSocketEnabled(enabled)
                            if (enabled) {
                                PersistentWebSocketService.start(context)
                            } else {
                                PersistentWebSocketService.stop(context)
                            }
                        },
                    )
                }
            }
        }

        Card(modifier = Modifier.fillMaxWidth()) {
            Column(
                modifier = Modifier.padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(
                    text = "Device Pairing",
                    style = MaterialTheme.typography.titleMedium,
                )
                Text(
                    text = "Revokes this device's bearer session on guard-server and wipes all encrypted tokens, pinned CA data, and offline TOTP secrets from Android Keystore.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Button(
                    onClick = viewModel::requestUnpairConfirmation,
                    enabled = !state.isUnpairing,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                        contentColor = MaterialTheme.colorScheme.onError,
                    ),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    if (state.isUnpairing) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(18.dp),
                            strokeWidth = 2.dp,
                            color = MaterialTheme.colorScheme.onError,
                        )
                    } else {
                        Icon(
                            imageVector = Icons.Default.LinkOff,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp),
                        )
                        Spacer(modifier = Modifier.size(8.dp))
                        Text("Unpair / Revoke Device")
                    }
                }
            }
        }
    }

    if (state.showUnpairDialog) {
        AlertDialog(
            onDismissRequest = viewModel::dismissUnpairConfirmation,
            title = { Text("Unpair & Revoke Device?") },
            text = {
                Text(
                    "This will revoke this phone's session token on your TetherGuard server and erase all stored credentials on this device. You will need a new QR code to pair again."
                )
            },
            confirmButton = {
                Button(
                    onClick = viewModel::confirmUnpairAndRevoke,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                        contentColor = MaterialTheme.colorScheme.onError,
                    ),
                ) {
                    Text("Unpair & Revoke")
                }
            },
            dismissButton = {
                TextButton(onClick = viewModel::dismissUnpairConfirmation) {
                    Text("Cancel")
                }
            },
        )
    }
}
