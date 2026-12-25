package com.rustedkeyboard.tetherguard.ui.totp

import com.rustedkeyboard.tetherguard.data.local.StoredCredentials
import com.rustedkeyboard.tetherguard.ui.overview.MainDispatcherRule
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class TotpVaultViewModelTest {

    @get:Rule
    val mainDispatcherRule = MainDispatcherRule()

    @Test
    fun startsMaskedRevealsOfflineRotatesAcross30sStepAndWipesOnMask() = runTest {
        var fakeNowMs = 1_234_567_890_000L // RFC 6238 vector: 6-digit "005924"
        val creds = StoredCredentials(
            offlineTotpSecretBase32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
            offlineTotpDigits = 6,
            offlineTotpStepSecs = 30L,
        )
        val credsFlow = MutableStateFlow(creds)
        val vm = TotpVaultViewModel(
            credentialsFlow = credsFlow,
            initialCredentials = creds,
            syncTotpAction = { Result.success(Unit) },
            wallClock = { fakeNowMs },
            tickIntervalMs = 250L,
        )
        runCurrent()

        // Starts strictly masked.
        assertTrue(vm.uiState.value.isProvisioned)
        assertFalse(vm.uiState.value.isRevealed)
        assertNull(vm.uiState.value.rawCode)
        assertNull(vm.uiState.value.formattedCode)

        // Biometric failure keeps code masked.
        vm.onBiometricFailed("Cancelled")
        assertFalse(vm.uiState.value.isRevealed)
        assertEquals("Cancelled", vm.uiState.value.authError)

        // Biometric verification reveals RFC 6238 code completely offline.
        vm.onBiometricVerified()
        assertTrue(vm.uiState.value.isRevealed)
        assertEquals("005924", vm.uiState.value.rawCode)
        assertEquals("005 924", vm.uiState.value.formattedCode)
        assertEquals(30L, vm.uiState.value.remainingSecs)

        // Advance into next 30s step -> rotates cleanly.
        fakeNowMs += 30_000L
        advanceTimeBy(500L)
        runCurrent()
        val nextCode = vm.uiState.value.rawCode
        assertTrue(nextCode != null && nextCode != "005924")
        assertEquals(6, nextCode!!.length)

        // Masking wipes code immediately and cancels ticker.
        vm.mask()
        assertFalse(vm.uiState.value.isRevealed)
        assertNull(vm.uiState.value.rawCode)
        assertNull(vm.uiState.value.formattedCode)

        fakeNowMs += 30_000L
        advanceTimeBy(1_000L)
        runCurrent()
        assertNull(vm.uiState.value.rawCode)
    }
}
