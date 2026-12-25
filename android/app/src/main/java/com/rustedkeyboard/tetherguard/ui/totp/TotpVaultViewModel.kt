package com.rustedkeyboard.tetherguard.ui.totp

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.rustedkeyboard.tetherguard.data.api.Clock
import com.rustedkeyboard.tetherguard.data.local.SecureStore
import com.rustedkeyboard.tetherguard.data.local.StoredCredentials
import com.rustedkeyboard.tetherguard.data.repo.AlertsDataSource
import com.rustedkeyboard.tetherguard.security.OfflineTotpGenerator
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

data class TotpVaultUiState(
    val isProvisioned: Boolean = false,
    val isRevealed: Boolean = false,
    val rawCode: String? = null,
    val formattedCode: String? = null,
    val remainingSecs: Long = 30L,
    val progress: Float = 1f,
    val digits: Int = 6,
    val stepSecs: Long = 30L,
    val isSyncing: Boolean = false,
    val authError: String? = null,
    val statusMessage: String? = null,
) {
    override fun toString(): String =
        "TotpVaultUiState(isProvisioned=$isProvisioned, isRevealed=$isRevealed, " +
            "rawCode=${if (rawCode != null) "[REDACTED]" else "null"}, " +
            "formattedCode=${if (formattedCode != null) "[REDACTED]" else "null"}, " +
            "remainingSecs=$remainingSecs, progress=$progress, digits=$digits, " +
            "stepSecs=$stepSecs, isSyncing=$isSyncing, authError=$authError, " +
            "statusMessage=$statusMessage)"
}

/**
 * Manages the biometric-gated Offline Override (RFC 6238 TOTP) Vault.
 *
 * Security invariants:
 * - Always starts masked (`isRevealed = false`, `rawCode = null`).
 * - Generates codes 100% locally from Keystore-protected [StoredCredentials] (works in airplane mode).
 * - Immediately wipes rendered code on [mask] (navigating away or app backgrounding).
 */
class TotpVaultViewModel(
    credentialsFlow: Flow<StoredCredentials>,
    initialCredentials: StoredCredentials,
    private val syncTotpAction: suspend () -> Result<Unit>,
    private val wallClock: Clock = Clock { System.currentTimeMillis() },
    private val tickIntervalMs: Long = 250L,
) : ViewModel() {

    private var secretBase32: String? = initialCredentials.offlineTotpSecretBase32
    private var digits: Int = initialCredentials.offlineTotpDigits.coerceIn(6, 8)
    private var stepSecs: Long = initialCredentials.offlineTotpStepSecs.coerceAtLeast(10L)
    private var tickerJob: Job? = null

    private val _uiState = MutableStateFlow(
        TotpVaultUiState(
            isProvisioned = !secretBase32.isNullOrBlank(),
            digits = digits,
            stepSecs = stepSecs,
        )
    )
    val uiState: StateFlow<TotpVaultUiState> = _uiState.asStateFlow()

    init {
        viewModelScope.launch {
            credentialsFlow.collect { creds ->
                secretBase32 = creds.offlineTotpSecretBase32
                digits = creds.offlineTotpDigits.coerceIn(6, 8)
                stepSecs = creds.offlineTotpStepSecs.coerceAtLeast(10L)
                val provisioned = !secretBase32.isNullOrBlank()
                if (!provisioned) {
                    mask()
                }
                _uiState.update {
                    it.copy(
                        isProvisioned = provisioned,
                        digits = digits,
                        stepSecs = stepSecs,
                    )
                }
            }
        }
    }

    fun onBiometricVerified() {
        val secret = secretBase32?.trim()?.takeIf { it.isNotEmpty() }
        if (secret == null) {
            _uiState.update {
                it.copy(
                    isRevealed = false,
                    authError = "Offline TOTP secret is not provisioned yet. Sync from server first.",
                )
            }
            return
        }
        _uiState.update { it.copy(isRevealed = true, authError = null) }
        updateCodeOnce(secret)
        startTicker()
    }

    fun onBiometricFailed(message: String) {
        mask()
        _uiState.update {
            it.copy(authError = message.ifBlank { "Authentication required to reveal override code." })
        }
    }

    fun mask() {
        tickerJob?.cancel()
        tickerJob = null
        _uiState.update {
            it.copy(
                isRevealed = false,
                rawCode = null,
                formattedCode = null,
            )
        }
    }

    fun syncFromServer() {
        if (_uiState.value.isSyncing) return
        viewModelScope.launch {
            _uiState.update { it.copy(isSyncing = true, authError = null, statusMessage = null) }
            syncTotpAction()
                .onSuccess {
                    _uiState.update {
                        it.copy(
                            isSyncing = false,
                            statusMessage = "Offline override secret synced and saved to Keystore.",
                        )
                    }
                }
                .onFailure { err ->
                    _uiState.update {
                        it.copy(
                            isSyncing = false,
                            authError = err.message ?: "Failed to sync offline TOTP secret.",
                        )
                    }
                }
        }
    }

    private fun startTicker() {
        tickerJob?.cancel()
        tickerJob = viewModelScope.launch {
            while (true) {
                delay(tickIntervalMs)
                val secret = secretBase32?.trim()?.takeIf { it.isNotEmpty() } ?: break
                if (!_uiState.value.isRevealed) break
                updateCodeOnce(secret)
            }
        }
    }

    private fun updateCodeOnce(secret: String) {
        val nowMs = wallClock.nowMillis()
        val nowSecs = nowMs / 1_000L
        val code = runCatching {
            OfflineTotpGenerator.generateAt(
                secretBase32 = secret,
                unixEpochSecs = nowSecs,
                digits = digits,
                stepSecs = stepSecs,
            )
        }.getOrElse { err ->
            mask()
            _uiState.update {
                it.copy(authError = err.message ?: "Stored TOTP secret is invalid.")
            }
            return
        }

        val remaining = OfflineTotpGenerator.remainingSecondsInStep(nowSecs, stepSecs)
        val progress = OfflineTotpGenerator.stepProgress(nowMs, stepSecs)

        _uiState.update {
            it.copy(
                isRevealed = true,
                rawCode = code,
                formattedCode = OfflineTotpGenerator.formatCodeForDisplay(code),
                remainingSecs = remaining,
                progress = progress,
                digits = digits,
                stepSecs = stepSecs,
            )
        }
    }

    override fun onCleared() {
        super.onCleared()
        tickerJob?.cancel()
    }

    class Factory(
        private val secureStore: SecureStore,
        private val alertsRepository: AlertsDataSource,
    ) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            return TotpVaultViewModel(
                credentialsFlow = secureStore.credentials,
                initialCredentials = secureStore.credentials.value,
                syncTotpAction = {
                    alertsRepository.syncOfflineTotpSecret().map { }
                },
            ) as T
        }
    }
}
