package com.rustedkeyboard.tetherguard.security

import android.app.KeyguardManager
import android.content.Context
import android.os.Build
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity

/**
 * Android `BiometricPrompt` + `BiometricManager` bridge supporting both biometrics and
 * device credentials (PIN / pattern / password) safely across API 26–35+.
 */
object BiometricAuthHelper {

    /**
     * API 28–29 reject `BIOMETRIC_STRONG or DEVICE_CREDENTIAL` in `PromptInfo.Builder`;
     * using `BIOMETRIC_WEAK or DEVICE_CREDENTIAL` on API < 30 avoids `IllegalArgumentException`
     * while still permitting biometrics + screen lock fallback.
     */
    fun allowedAuthenticators(sdkInt: Int = Build.VERSION.SDK_INT): Int {
        return if (sdkInt >= Build.VERSION_CODES.R) {
            Authenticators.BIOMETRIC_STRONG or Authenticators.DEVICE_CREDENTIAL
        } else {
            Authenticators.BIOMETRIC_WEAK or Authenticators.DEVICE_CREDENTIAL
        }
    }

    fun hasDeviceSecurityConfigured(context: Context): Boolean {
        val biometricManager = BiometricManager.from(context)
        val status = biometricManager.canAuthenticate(allowedAuthenticators())
        if (status == BiometricManager.BIOMETRIC_SUCCESS) {
            return true
        }
        val keyguard = context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
        return keyguard?.isDeviceSecure == true
    }

    fun authenticate(
        activity: FragmentActivity,
        title: String = "Unlock TetherGuard",
        subtitle: String = "Verify your identity to access parental controls",
        onSucceeded: () -> Unit,
        onError: (String) -> Unit,
    ) {
        val executor = ContextCompat.getMainExecutor(activity)
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                onSucceeded()
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                val message = when (errorCode) {
                    BiometricPrompt.ERROR_USER_CANCELED,
                    BiometricPrompt.ERROR_NEGATIVE_BUTTON,
                    BiometricPrompt.ERROR_CANCELED ->
                        "Authentication cancelled. Tap Unlock to continue."
                    BiometricPrompt.ERROR_LOCKOUT,
                    BiometricPrompt.ERROR_LOCKOUT_PERMANENT ->
                        "Too many attempts. Use your device PIN/password or wait before retrying."
                    else -> errString.toString().ifBlank { "Authentication failed." }
                }
                onError(message)
            }

            override fun onAuthenticationFailed() {
                // Transient mismatch (e.g., unrecognized finger); system prompt stays open.
            }
        }

        val prompt = BiometricPrompt(activity, executor, callback)
        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setAllowedAuthenticators(allowedAuthenticators())
            .build()
        prompt.authenticate(promptInfo)
    }
}
