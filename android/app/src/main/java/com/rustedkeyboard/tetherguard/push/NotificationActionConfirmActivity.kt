package com.rustedkeyboard.tetherguard.push

import android.os.Bundle
import android.view.WindowManager
import android.widget.Toast
import androidx.fragment.app.FragmentActivity
import com.rustedkeyboard.tetherguard.TetherGuardApp
import com.rustedkeyboard.tetherguard.security.BiometricAuthHelper

/**
 * Translucent biometric confirmation trampoline for privileged notification-shade actions
 * (**Approve** and **Lock PC**) so a lockscreen swipe cannot bypass parent authentication.
 */
class NotificationActionConfirmActivity : FragmentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)

        val app = application as? TetherGuardApp
        if (app == null || !app.secureStore.isPaired()) {
            Toast.makeText(this, "Open TetherGuard to pair this device first.", Toast.LENGTH_SHORT).show()
            finish()
            return
        }

        val actionType = when (intent.action) {
            NotificationActionReceiver.ACTION_APPROVE -> ShadeQuickAction.APPROVE
            NotificationActionReceiver.ACTION_LOCK_PC -> ShadeQuickAction.LOCK_PC
            else -> {
                finish()
                return
            }
        }

        val notificationId = intent.getIntExtra(NotificationActionReceiver.EXTRA_NOTIFICATION_ID, 0)
        val channelId = intent.getStringExtra(NotificationActionReceiver.EXTRA_CHANNEL_ID)
            ?: PushChannelRouter.CHANNEL_APPROVALS
        val eventId = intent.getLongExtra(NotificationActionReceiver.EXTRA_EVENT_ID, 0L)
        val eventKind = intent.getStringExtra(NotificationActionReceiver.EXTRA_EVENT_KIND).orEmpty()
        val machineId = intent.getStringExtra(NotificationActionReceiver.EXTRA_MACHINE_ID).orEmpty()
        val profileId = intent.getStringExtra(NotificationActionReceiver.EXTRA_PROFILE_ID).orEmpty()
        val title = intent.getStringExtra(NotificationActionReceiver.EXTRA_TITLE) ?: "TetherGuard"

        if (!BiometricAuthHelper.hasDeviceSecurityConfigured(this)) {
            Toast.makeText(
                this,
                "Configure a device screen lock (PIN/biometric) to confirm notification actions.",
                Toast.LENGTH_LONG,
            ).show()
            finish()
            return
        }

        val promptTitle = when (actionType) {
            ShadeQuickAction.APPROVE -> "Approve Request?"
            ShadeQuickAction.LOCK_PC -> "Lock PC?"
            ShadeQuickAction.DENY -> "Deny Request?"
        }
        val promptSubtitle = when (actionType) {
            ShadeQuickAction.APPROVE -> "Verify your identity to grant one-time approval"
            ShadeQuickAction.LOCK_PC -> "Verify your identity to lock immediately"
            ShadeQuickAction.DENY -> "Verify your identity to deny"
        }

        BiometricAuthHelper.authenticate(
            activity = this,
            title = promptTitle,
            subtitle = promptSubtitle,
            onSucceeded = {
                NotificationActionReceiver.enqueueAction(
                    context = applicationContext,
                    actionType = actionType,
                    notificationId = notificationId,
                    channelId = channelId,
                    eventId = eventId,
                    eventKind = eventKind,
                    machineId = machineId,
                    profileId = profileId,
                    title = title,
                )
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
}
