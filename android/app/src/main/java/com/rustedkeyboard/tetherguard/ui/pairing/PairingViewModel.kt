package com.rustedkeyboard.tetherguard.ui.pairing

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.rustedkeyboard.tetherguard.data.repo.PairingError
import com.rustedkeyboard.tetherguard.data.repo.PairingPayload
import com.rustedkeyboard.tetherguard.data.repo.PairingPayloadException
import com.rustedkeyboard.tetherguard.data.repo.PairingPayloadParser
import com.rustedkeyboard.tetherguard.data.repo.PairingRepository
import com.rustedkeyboard.tetherguard.data.repo.PairingResult
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

enum class PairingMode {
    QR_SCAN,
    MANUAL,
}

data class PairingUiState(
    val mode: PairingMode = PairingMode.QR_SCAN,
    val serverUrl: String = "",
    val lanUrl: String = "",
    val pairingToken: String = "",
    val caSha256: String = "",
    val caCertPem: String = "",
    val totpUri: String = "",
    val deviceLabel: String = PairingRepository.defaultDeviceLabel(),
    val advancedExpanded: Boolean = false,
    val isSubmitting: Boolean = false,
    val statusMessage: String? = null,
    val error: PairingError? = null,
    val scanSessionId: Int = 0,
    val lastParsedPayload: PairingPayload? = null,
)

class PairingViewModel(
    private val pairingRepository: PairingRepository,
    private val onPairingSucceeded: () -> Unit,
) : ViewModel() {

    private val _uiState = MutableStateFlow(PairingUiState())
    val uiState: StateFlow<PairingUiState> = _uiState.asStateFlow()

    fun setMode(mode: PairingMode) {
        _uiState.update { state ->
            state.copy(
                mode = mode,
                error = null,
                statusMessage = null,
                scanSessionId = if (mode == PairingMode.QR_SCAN) state.scanSessionId + 1 else state.scanSessionId,
            )
        }
    }

    fun onServerUrlChanged(value: String) {
        if (tryPopulateFromPastedUri(value)) return
        _uiState.update { it.copy(serverUrl = value, error = null) }
    }

    fun onPairingTokenChanged(value: String) {
        if (tryPopulateFromPastedUri(value)) return
        _uiState.update { it.copy(pairingToken = value, error = null) }
    }

    fun onLanUrlChanged(value: String) {
        _uiState.update { it.copy(lanUrl = value, error = null) }
    }

    fun onCaSha256Changed(value: String) {
        _uiState.update { it.copy(caSha256 = value, error = null) }
    }

    fun onCaCertPemChanged(value: String) {
        _uiState.update { it.copy(caCertPem = value, error = null) }
    }

    fun onTotpUriChanged(value: String) {
        _uiState.update { it.copy(totpUri = value, error = null) }
    }

    fun onDeviceLabelChanged(value: String) {
        _uiState.update { it.copy(deviceLabel = value, error = null) }
    }

    fun toggleAdvanced() {
        _uiState.update { it.copy(advancedExpanded = !it.advancedExpanded) }
    }

    fun retryQrScan() {
        _uiState.update { state ->
            state.copy(
                error = null,
                statusMessage = null,
                scanSessionId = state.scanSessionId + 1,
            )
        }
    }

    fun editLastScannedManually() {
        val last = _uiState.value.lastParsedPayload
        _uiState.update { state ->
            state.copy(
                mode = PairingMode.MANUAL,
                serverUrl = last?.publicUrl ?: state.serverUrl,
                lanUrl = last?.lanUrl ?: state.lanUrl,
                caSha256 = last?.caSha256 ?: state.caSha256,
                caCertPem = last?.caCertPem ?: state.caCertPem,
                pairingToken = "",
                advancedExpanded = (last?.lanUrl != null || last?.caSha256 != null || last?.caCertPem != null),
                error = null,
                statusMessage = null,
            )
        }
    }

    fun onQrCodeScanned(rawPayload: String) {
        if (_uiState.value.isSubmitting) return
        val parsed = try {
            PairingPayloadParser.parse(rawPayload)
        } catch (e: PairingPayloadException) {
            _uiState.update {
                it.copy(
                    error = PairingError.InvalidInput(e.message ?: "Invalid TetherGuard QR code"),
                    statusMessage = null,
                )
            }
            return
        }
        _uiState.update { it.copy(lastParsedPayload = parsed) }
        submitPairing(parsed)
    }

    fun submitManualPairing() {
        if (_uiState.value.isSubmitting) return
        val snapshot = _uiState.value
        val parsed = try {
            PairingPayloadParser.fromManualInput(
                publicUrl = snapshot.serverUrl,
                pairingToken = snapshot.pairingToken,
                lanUrl = snapshot.lanUrl.takeIf { it.isNotBlank() },
                caSha256 = snapshot.caSha256.takeIf { it.isNotBlank() },
                caCertPem = snapshot.caCertPem.takeIf { it.isNotBlank() },
                totpUriOrSecret = snapshot.totpUri.takeIf { it.isNotBlank() },
            )
        } catch (e: PairingPayloadException) {
            _uiState.update {
                it.copy(
                    error = PairingError.InvalidInput(e.message ?: "Check server URL and pairing code"),
                    statusMessage = null,
                )
            }
            return
        }
        submitPairing(parsed)
    }

    private fun submitPairing(payload: PairingPayload) {
        val label = _uiState.value.deviceLabel
        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    isSubmitting = true,
                    error = null,
                    statusMessage = "Pairing with ${payload.publicUrl}...",
                )
            }
            when (val result = pairingRepository.pair(payload = payload, deviceLabel = label)) {
                is PairingResult.Success -> {
                    _uiState.update {
                        it.copy(
                            isSubmitting = false,
                            error = null,
                            statusMessage = null,
                            pairingToken = "",
                        )
                    }
                    onPairingSucceeded()
                }
                is PairingResult.Failure -> {
                    _uiState.update {
                        it.copy(
                            isSubmitting = false,
                            statusMessage = null,
                            error = result.error,
                        )
                    }
                }
            }
        }
    }

    private fun tryPopulateFromPastedUri(raw: String): Boolean {
        val trimmed = raw.trim()
        if (!trimmed.startsWith("tetherguard://", ignoreCase = true) && !trimmed.startsWith("{")) {
            return false
        }
        val parsed = runCatching { PairingPayloadParser.parse(trimmed) }.getOrNull() ?: return false
        _uiState.update { state ->
            state.copy(
                serverUrl = parsed.publicUrl,
                lanUrl = parsed.lanUrl.orEmpty(),
                pairingToken = parsed.pairingToken,
                caSha256 = parsed.caSha256.orEmpty(),
                caCertPem = parsed.caCertPem.orEmpty(),
                totpUri = parsed.offlineTotpSecretBase32.orEmpty(),
                advancedExpanded = parsed.lanUrl != null || parsed.caSha256 != null || parsed.caCertPem != null,
                error = null,
                statusMessage = "Parsed pairing link into fields. Tap Pair Device to connect.",
            )
        }
        return true
    }

    class Factory(
        private val pairingRepository: PairingRepository,
        private val onPairingSucceeded: () -> Unit,
    ) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            return PairingViewModel(
                pairingRepository = pairingRepository,
                onPairingSucceeded = onPairingSucceeded,
            ) as T
        }
    }
}
