package com.rustedkeyboard.tetherguard.ui.settings

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import com.rustedkeyboard.tetherguard.data.local.SecureStore
import com.rustedkeyboard.tetherguard.data.repo.PairingRepository
import com.rustedkeyboard.tetherguard.data.repo.UnpairResult
import com.rustedkeyboard.tetherguard.push.UnifiedPushManager
import com.rustedkeyboard.tetherguard.security.AppLockController
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

data class SettingsUiState(
    val isUnpairing: Boolean = false,
    val showUnpairDialog: Boolean = false,
)

class SettingsViewModel(
    private val secureStore: SecureStore,
    private val pairingRepository: PairingRepository,
    private val appLockController: AppLockController,
    private val onUnpairCompleted: (String) -> Unit,
) : ViewModel() {

    private val _uiState = MutableStateFlow(SettingsUiState())
    val uiState: StateFlow<SettingsUiState> = _uiState.asStateFlow()

    fun setBiometricGracePeriodSecs(gracePeriodSecs: Long) {
        secureStore.updateBiometricGracePeriodSecs(gracePeriodSecs)
    }

    fun setConfirmBeforeLock(confirm: Boolean) {
        secureStore.updateConfirmBeforeLock(confirm)
    }

    fun setWidgetRequireBiometricConfirm(require: Boolean) {
        secureStore.updateWidgetRequireBiometricConfirm(require)
    }

    fun setPersistentWebSocketEnabled(enabled: Boolean) {
        secureStore.updatePersistentWebSocketEnabled(enabled)
    }

    fun startUnifiedPushRegistration(distributor: String): String {
        val token = UnifiedPushManager.generateInstanceToken()
        secureStore.saveUnifiedPushState(
            distributor = distributor,
            endpoint = null,
            token = token,
            preserveExistingToken = false,
        )
        return token
    }

    fun saveSelectedUnifiedPushDistributor(distributor: String?) {
        secureStore.saveUnifiedPushState(
            distributor = distributor,
            endpoint = if (distributor == null) null else secureStore.credentials.value.unifiedPushEndpoint,
            token = null,
            preserveExistingToken = distributor != null,
        )
    }

    fun lockNow() {
        appLockController.lockNow()
    }

    fun requestUnpairConfirmation() {
        _uiState.update { it.copy(showUnpairDialog = true) }
    }

    fun dismissUnpairConfirmation() {
        if (!_uiState.value.isUnpairing) {
            _uiState.update { it.copy(showUnpairDialog = false) }
        }
    }

    fun confirmUnpairAndRevoke() {
        if (_uiState.value.isUnpairing) return
        viewModelScope.launch {
            _uiState.update { it.copy(isUnpairing = true, showUnpairDialog = false) }
            val result = pairingRepository.unpairAndRevoke()
            appLockController.onUnpaired()
            _uiState.update { it.copy(isUnpairing = false) }
            val message = when (result) {
                UnpairResult.RevokedRemotelyAndCleared ->
                    "Device unpaired and session revoked on TetherGuard server."
                is UnpairResult.ClearedLocallyRemoteFailed -> result.reason
            }
            onUnpairCompleted(message)
        }
    }

    class Factory(
        private val secureStore: SecureStore,
        private val pairingRepository: PairingRepository,
        private val appLockController: AppLockController,
        private val onUnpairCompleted: (String) -> Unit,
    ) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T {
            return SettingsViewModel(
                secureStore = secureStore,
                pairingRepository = pairingRepository,
                appLockController = appLockController,
                onUnpairCompleted = onUnpairCompleted,
            ) as T
        }
    }
}
