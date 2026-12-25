package com.rustedkeyboard.tetherguard.ui.pairing

import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.rustedkeyboard.tetherguard.R
import com.rustedkeyboard.tetherguard.data.repo.PairingError

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PairingScreen(
    viewModel: PairingViewModel,
    unpairBannerMessage: String? = null,
    onDismissUnpairBanner: () -> Unit = {},
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Image(
                            painter = painterResource(R.drawable.ic_tetherguard_badge),
                            contentDescription = "TetherGuard",
                            modifier = Modifier.size(30.dp),
                        )
                        Text("Pair Parent Device")
                    }
                },
            )
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            if (!unpairBannerMessage.isNullOrBlank()) {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.secondaryContainer,
                    ),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(14.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(
                            text = unpairBannerMessage,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.weight(1f),
                        )
                        TextButton(onClick = onDismissUnpairBanner) {
                            Text("OK")
                        }
                    }
                }
            }

            SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                SegmentedButton(
                    selected = state.mode == PairingMode.QR_SCAN,
                    onClick = { viewModel.setMode(PairingMode.QR_SCAN) },
                    shape = SegmentedButtonDefaults.itemShape(index = 0, count = 2),
                    icon = {
                        Icon(
                            imageVector = Icons.Default.QrCodeScanner,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp),
                        )
                    },
                ) {
                    Text("Scan QR")
                }
                SegmentedButton(
                    selected = state.mode == PairingMode.MANUAL,
                    onClick = { viewModel.setMode(PairingMode.MANUAL) },
                    shape = SegmentedButtonDefaults.itemShape(index = 1, count = 2),
                    icon = {
                        Icon(
                            imageVector = Icons.Default.Edit,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp),
                        )
                    },
                ) {
                    Text("Manual Entry")
                }
            }

            if (state.isSubmitting && state.statusMessage != null) {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(16.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        CircularProgressIndicator(modifier = Modifier.size(24.dp), strokeWidth = 2.5.dp)
                        Text(
                            text = state.statusMessage.orEmpty(),
                            style = MaterialTheme.typography.bodyMedium,
                        )
                    }
                }
            } else if (!state.statusMessage.isNullOrBlank()) {
                Text(
                    text = state.statusMessage.orEmpty(),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.primary,
                )
            }

            if (state.error != null) {
                PairingErrorCard(
                    error = state.error!!,
                    showQrActions = state.mode == PairingMode.QR_SCAN,
                    onRetryScan = viewModel::retryQrScan,
                    onEditManually = viewModel::editLastScannedManually,
                )
            }

            when (state.mode) {
                PairingMode.QR_SCAN -> {
                    QrScannerView(
                        isScanningPaused = state.isSubmitting || state.error != null,
                        scanSessionId = state.scanSessionId,
                        onQrCodeScanned = viewModel::onQrCodeScanned,
                        onSwitchToManual = { viewModel.setMode(PairingMode.MANUAL) },
                    )
                }
                PairingMode.MANUAL -> {
                    ManualPairingForm(
                        state = state,
                        onServerUrlChanged = viewModel::onServerUrlChanged,
                        onPairingTokenChanged = viewModel::onPairingTokenChanged,
                        onDeviceLabelChanged = viewModel::onDeviceLabelChanged,
                        onLanUrlChanged = viewModel::onLanUrlChanged,
                        onCaSha256Changed = viewModel::onCaSha256Changed,
                        onCaCertPemChanged = viewModel::onCaCertPemChanged,
                        onTotpUriChanged = viewModel::onTotpUriChanged,
                        onToggleAdvanced = viewModel::toggleAdvanced,
                        onSubmit = viewModel::submitManualPairing,
                    )
                }
            }
        }
    }
}

@Composable
private fun PairingErrorCard(
    error: PairingError,
    showQrActions: Boolean,
    onRetryScan: () -> Unit,
    onEditManually: () -> Unit,
) {
    val title = when (error) {
        is PairingError.ExpiredOrInvalidToken -> "Pairing Code Rejected"
        is PairingError.TlsMismatch -> "TLS Certificate Verification Failed"
        is PairingError.NetworkError -> "Server Unreachable"
        is PairingError.InvalidInput -> "Invalid Pairing Details"
        is PairingError.ServerError -> "Server Error (HTTP ${error.httpCode})"
        is PairingError.StorageError -> "Secure Storage Error"
    }
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.errorContainer,
        ),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Icon(
                    imageVector = Icons.Default.Warning,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.onErrorContainer,
                )
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onErrorContainer,
                )
            }
            Text(
                text = error.userMessage,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onErrorContainer,
            )
            if (showQrActions) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = onRetryScan) {
                        Text("Scan Again")
                    }
                    TextButton(onClick = onEditManually) {
                        Text("Edit Manually")
                    }
                }
            }
        }
    }
}

@Composable
private fun ManualPairingForm(
    state: PairingUiState,
    onServerUrlChanged: (String) -> Unit,
    onPairingTokenChanged: (String) -> Unit,
    onDeviceLabelChanged: (String) -> Unit,
    onLanUrlChanged: (String) -> Unit,
    onCaSha256Changed: (String) -> Unit,
    onCaCertPemChanged: (String) -> Unit,
    onTotpUriChanged: (String) -> Unit,
    onToggleAdvanced: () -> Unit,
    onSubmit: () -> Unit,
) {
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text(
            text = "Enter your TetherGuard server HTTPS URL and single-use pairing code, or paste a full tetherguard://pair?... link.",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )

        OutlinedTextField(
            value = state.serverUrl,
            onValueChange = onServerUrlChanged,
            label = { Text("Server URL (HTTPS)") },
            placeholder = { Text("https://guard.example.com") },
            singleLine = true,
            enabled = !state.isSubmitting,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
            modifier = Modifier.fillMaxWidth(),
        )

        OutlinedTextField(
            value = state.pairingToken,
            onValueChange = onPairingTokenChanged,
            label = { Text("One-Time Pairing Token") },
            placeholder = { Text("Paste pairing token or tetherguard://pair URI") },
            singleLine = true,
            enabled = !state.isSubmitting,
            modifier = Modifier.fillMaxWidth(),
        )

        OutlinedTextField(
            value = state.deviceLabel,
            onValueChange = onDeviceLabelChanged,
            label = { Text("Device Name") },
            singleLine = true,
            enabled = !state.isSubmitting,
            modifier = Modifier.fillMaxWidth(),
        )

        TextButton(
            onClick = onToggleAdvanced,
            modifier = Modifier.align(Alignment.Start),
        ) {
            Icon(
                imageVector = if (state.advancedExpanded) Icons.Default.ExpandLess else Icons.Default.ExpandMore,
                contentDescription = null,
            )
            Text(
                text = if (state.advancedExpanded) {
                    "Hide LAN, Custom CA & Offline TOTP"
                } else {
                    "Advanced: LAN URL, Custom CA & Offline TOTP"
                },
            )
        }

        if (state.advancedExpanded) {
            OutlinedTextField(
                value = state.lanUrl,
                onValueChange = onLanUrlChanged,
                label = { Text("Optional LAN URL (HTTPS)") },
                placeholder = { Text("https://192.168.1.50:8443") },
                singleLine = true,
                enabled = !state.isSubmitting,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = state.caSha256,
                onValueChange = onCaSha256Changed,
                label = { Text("Optional CA SHA-256 Fingerprint") },
                placeholder = { Text("64-char hex SHA-256") },
                singleLine = true,
                enabled = !state.isSubmitting,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = state.caCertPem,
                onValueChange = onCaCertPemChanged,
                label = { Text("Optional Custom CA Certificate (PEM)") },
                placeholder = { Text("-----BEGIN CERTIFICATE-----") },
                minLines = 3,
                maxLines = 6,
                enabled = !state.isSubmitting,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = state.totpUri,
                onValueChange = onTotpUriChanged,
                label = { Text("Optional Offline TOTP URI (otpauth://)") },
                placeholder = { Text("otpauth://totp/...") },
                singleLine = true,
                enabled = !state.isSubmitting,
                modifier = Modifier.fillMaxWidth(),
            )
        }

        Spacer(modifier = Modifier.height(4.dp))
        Button(
            onClick = onSubmit,
            enabled = !state.isSubmitting &&
                state.serverUrl.isNotBlank() &&
                state.pairingToken.isNotBlank(),
            modifier = Modifier.fillMaxWidth(),
        ) {
            if (state.isSubmitting) {
                CircularProgressIndicator(
                    modifier = Modifier.size(18.dp),
                    strokeWidth = 2.dp,
                    color = MaterialTheme.colorScheme.onPrimary,
                )
            } else {
                Text("Pair Device")
            }
        }
    }
}
