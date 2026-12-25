package com.rustedkeyboard.tetherguard.widget

import android.os.Bundle
import android.view.WindowManager
import android.widget.Toast
import androidx.fragment.app.FragmentActivity
import com.rustedkeyboard.tetherguard.TetherGuardApp
import com.rustedkeyboard.tetherguard.security.BiometricAuthHelper

/**
 * Translucent biometric confirmation trampoline launched by the Home Screen widget
 * when `widgetRequireBiometricConfirm` is enabled.
 */
class WidgetActionConfirmActivity : FragmentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)

        val app = application as? TetherGuardApp
        if (app == null || !app.secureStore.isPaired()) {
            Toast.makeText(this, "Open TetherGuard to pair this device first.", Toast.LENGTH_SHORT).show()
            finish()
            return
        }

        val actionRaw = intent.getStringExtra(EXTRA_ACTION)
        val action = actionRaw?.let { runCatching { WidgetQuickAction.valueOf(it) }.getOrNull() }
        val profileId = intent.getStringExtra(EXTRA_PROFILE_ID).orEmpty()
        val kidName = intent.getStringExtra(EXTRA_KID_NAME).orEmpty().ifBlank { profileId }

        if (action == null || profileId.isBlank()) {
            finish()
            return
        }

        if (!BiometricAuthHelper.hasDeviceSecurityConfigured(this)) {
            Toast.makeText(
                this,
                "Configure a device screen lock (PIN/biometric) to confirm widget actions.",
                Toast.LENGTH_LONG,
            ).show()
            finish()
            return
        }

        val title = when (action) {
            WidgetQuickAction.LOCK -> "Lock $kidName's PC?"
            WidgetQuickAction.BONUS_30M -> "Grant +30m to $kidName?"
        }
        val subtitle = when (action) {
            WidgetQuickAction.LOCK -> "Verify your identity to lock immediately"
            WidgetQuickAction.BONUS_30M -> "Verify your identity to add 30 minutes"
        }

        BiometricAuthHelper.authenticate(
            activity = this,
            title = title,
            subtitle = subtitle,
            onSucceeded = {
                WidgetUpdateHelper.enqueueWidgetAction(
                    context = applicationContext,
                    action = action,
                    profileId = profileId,
                    kidName = kidName,
                )
                Toast.makeText(
                    applicationContext,
                    if (action == WidgetQuickAction.LOCK) "Locking $kidName..." else "Granting +30m to $kidName...",
                    Toast.LENGTH_SHORT,
                ).show()
                finish()
            },
            onError = { message ->
                if (message.isNotBlank()) {
                    Toast.makeText(applicationContext, message, Toast.LENGTH_SHORT).show()
                }
                finish()
            },
        )
    }

    companion object {
        const val EXTRA_ACTION = "com.rustedkeyboard.tetherguard.widget.EXTRA_ACTION"
        const val EXTRA_PROFILE_ID = "com.rustedkeyboard.tetherguard.widget.EXTRA_PROFILE_ID"
        const val EXTRA_KID_NAME = "com.rustedkeyboard.tetherguard.widget.EXTRA_KID_NAME"
    }
}
