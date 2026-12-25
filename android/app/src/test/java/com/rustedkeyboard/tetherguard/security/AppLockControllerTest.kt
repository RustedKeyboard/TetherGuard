package com.rustedkeyboard.tetherguard.security

import androidx.biometric.BiometricManager.Authenticators
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class AppLockControllerTest {

    @Test
    fun unpairedColdLaunchStartsUnlockedAndPairedColdLaunchStartsLocked() {
        var nowMs = 10_000L
        var paired = false
        val unpairedController = AppLockController(
            clock = { nowMs },
            isPairedProvider = { paired },
            gracePeriodSecsProvider = { 60L },
        )
        unpairedController.onAppCreated()
        assertEquals(AppLockState.Unlocked, unpairedController.state.value)

        paired = true
        val pairedController = AppLockController(
            clock = { nowMs },
            isPairedProvider = { paired },
            gracePeriodSecsProvider = { 60L },
        )
        pairedController.onAppCreated()
        assertEquals(AppLockState.Locked(LockReason.APP_LAUNCH), pairedController.state.value)
    }

    @Test
    fun enforcesGracePeriodBoundaryImmediateLockAndClockRollback() {
        var nowMs = 100_000L
        var graceSecs = 60L
        val controller = AppLockController(
            clock = { nowMs },
            isPairedProvider = { true },
            gracePeriodSecsProvider = { graceSecs },
        )

        controller.onAppCreated()
        controller.onAuthenticationSucceeded()
        assertEquals(AppLockState.Unlocked, controller.state.value)

        // Stay in background for 59.999s -> still unlocked on resume
        controller.onAppBackgrounded()
        nowMs += 59_999L
        controller.onAppForegrounded()
        assertEquals(AppLockState.Unlocked, controller.state.value)

        // Background again and exceed 60s -> locked
        controller.onAppBackgrounded()
        nowMs += 60_000L
        controller.onAppForegrounded()
        assertEquals(AppLockState.Locked(LockReason.GRACE_PERIOD_EXPIRED), controller.state.value)

        // Unlock, set grace period to 0s (Immediate) -> locks after 1ms
        controller.onAuthenticationSucceeded()
        graceSecs = 0L
        controller.onAppBackgrounded()
        nowMs += 1L
        controller.onAppForegrounded()
        assertEquals(AppLockState.Locked(LockReason.GRACE_PERIOD_EXPIRED), controller.state.value)

        // Unlock, restore 60s grace, simulate monotonic clock rollback -> locks immediately
        controller.onAuthenticationSucceeded()
        graceSecs = 60L
        controller.onAppBackgrounded()
        nowMs -= 5_000L
        controller.onAppForegrounded()
        assertEquals(AppLockState.Locked(LockReason.GRACE_PERIOD_EXPIRED), controller.state.value)
    }

    @Test
    fun handlesManualLockAuthFailuresDeviceSecurityAndUnpair() {
        var paired = true
        val controller = AppLockController(
            clock = { 50_000L },
            isPairedProvider = { paired },
            gracePeriodSecsProvider = { 60L },
        )
        controller.onPairingCompleted()
        assertEquals(AppLockState.Unlocked, controller.state.value)

        // Manual lock
        controller.lockNow()
        assertEquals(AppLockState.Locked(LockReason.MANUAL_LOCK), controller.state.value)

        // Auth failure retains locked state and error message
        controller.onAuthenticationFailed("Authentication cancelled.")
        val failed = controller.state.value as AppLockState.Locked
        assertEquals(LockReason.MANUAL_LOCK, failed.reason)
        assertEquals("Authentication cancelled.", failed.errorMessage)

        // Missing device screen lock blocks access; enabling it transitions to Locked (not Unlocked)
        controller.onAppForegrounded(hasDeviceSecurity = false)
        assertEquals(AppLockState.DeviceSecurityNotConfigured, controller.state.value)

        controller.onDeviceSecurityStatus(hasDeviceSecurity = true)
        assertEquals(AppLockState.Locked(LockReason.APP_LAUNCH), controller.state.value)

        // Unpairing clears lock state
        paired = false
        controller.onUnpaired()
        assertEquals(AppLockState.Unlocked, controller.state.value)
    }

    @Test
    fun selectsApiSafeBiometricAuthenticators() {
        val api29 = BiometricAuthHelper.allowedAuthenticators(sdkInt = 29)
        assertEquals(Authenticators.BIOMETRIC_WEAK or Authenticators.DEVICE_CREDENTIAL, api29)
        assertTrue(api29 != (Authenticators.BIOMETRIC_STRONG or Authenticators.DEVICE_CREDENTIAL))

        val api30 = BiometricAuthHelper.allowedAuthenticators(sdkInt = 30)
        assertEquals(Authenticators.BIOMETRIC_STRONG or Authenticators.DEVICE_CREDENTIAL, api30)
    }
}
