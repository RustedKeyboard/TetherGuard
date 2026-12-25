package com.rustedkeyboard.tetherguard.security

import com.rustedkeyboard.tetherguard.data.api.Clock
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

enum class LockReason {
    APP_LAUNCH,
    GRACE_PERIOD_EXPIRED,
    MANUAL_LOCK,
}

sealed interface AppLockState {
    data object Unlocked : AppLockState

    data class Locked(
        val reason: LockReason,
        val errorMessage: String? = null,
    ) : AppLockState

    data object DeviceSecurityNotConfigured : AppLockState
}

/**
 * Pure-Kotlin state machine enforcing mandatory Biometric / Device Credential lock on
 * app launch and foreground resume after a configurable grace period.
 *
 * Uses a monotonic clock (`SystemClock.elapsedRealtime()` on Android) so wall-clock
 * adjustments cannot bypass or extend the grace window.
 */
class AppLockController(
    private val clock: Clock,
    private val isPairedProvider: () -> Boolean,
    private val gracePeriodSecsProvider: () -> Long,
) {
    private val lock = Any()
    private var backgroundedAtMs: Long? = null
    private var hasInitialized = false

    private val _state = MutableStateFlow<AppLockState>(AppLockState.Unlocked)
    val state: StateFlow<AppLockState> = _state.asStateFlow()

    fun onAppCreated() = synchronized(lock) {
        if (hasInitialized) return
        hasInitialized = true
        backgroundedAtMs = null
        _state.value = if (isPairedProvider()) {
            AppLockState.Locked(LockReason.APP_LAUNCH)
        } else {
            AppLockState.Unlocked
        }
    }

    fun onAppBackgrounded() = synchronized(lock) {
        if (isPairedProvider()) {
            backgroundedAtMs = clock.nowMillis()
        } else {
            backgroundedAtMs = null
        }
    }

    fun onAppForegrounded(hasDeviceSecurity: Boolean = true) = synchronized(lock) {
        if (!isPairedProvider()) {
            backgroundedAtMs = null
            _state.value = AppLockState.Unlocked
            return
        }
        if (!hasDeviceSecurity) {
            _state.value = AppLockState.DeviceSecurityNotConfigured
            return
        }

        val current = _state.value
        if (current is AppLockState.DeviceSecurityNotConfigured) {
            _state.value = AppLockState.Locked(LockReason.APP_LAUNCH)
            return
        }
        if (current is AppLockState.Locked) {
            return
        }

        val bgMs = backgroundedAtMs ?: return
        val graceSecs = gracePeriodSecsProvider().coerceAtLeast(0L)
        val elapsedMs = clock.nowMillis() - bgMs
        val graceMs = graceSecs * 1_000L

        // Lock if grace period is 0, elapsed meets/exceeds grace, or monotonic clock went backwards.
        if (graceMs == 0L || elapsedMs < 0L || elapsedMs >= graceMs) {
            _state.value = AppLockState.Locked(LockReason.GRACE_PERIOD_EXPIRED)
        }
    }

    fun onDeviceSecurityStatus(hasDeviceSecurity: Boolean) = synchronized(lock) {
        if (!isPairedProvider()) {
            _state.value = AppLockState.Unlocked
            return
        }
        if (!hasDeviceSecurity) {
            _state.value = AppLockState.DeviceSecurityNotConfigured
        } else if (_state.value is AppLockState.DeviceSecurityNotConfigured) {
            _state.value = AppLockState.Locked(LockReason.APP_LAUNCH)
        }
    }

    fun onAuthenticationSucceeded() = synchronized(lock) {
        backgroundedAtMs = null
        _state.value = AppLockState.Unlocked
    }

    fun onAuthenticationFailed(errorMessage: String) = synchronized(lock) {
        if (!isPairedProvider()) {
            _state.value = AppLockState.Unlocked
            return
        }
        val reason = (_state.value as? AppLockState.Locked)?.reason ?: LockReason.APP_LAUNCH
        _state.value = AppLockState.Locked(
            reason = reason,
            errorMessage = errorMessage.ifBlank { "Authentication cancelled or failed. Try again." },
        )
    }

    fun lockNow() = synchronized(lock) {
        if (!isPairedProvider()) return
        backgroundedAtMs = null
        _state.value = AppLockState.Locked(LockReason.MANUAL_LOCK)
    }

    fun onPairingCompleted() = synchronized(lock) {
        hasInitialized = true
        backgroundedAtMs = null
        _state.value = AppLockState.Unlocked
    }

    fun onUnpaired() = synchronized(lock) {
        backgroundedAtMs = null
        _state.value = AppLockState.Unlocked
    }
}
