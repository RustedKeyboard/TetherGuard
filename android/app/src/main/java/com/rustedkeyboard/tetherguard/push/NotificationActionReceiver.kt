package com.rustedkeyboard.tetherguard.push

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.Data
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import java.util.concurrent.TimeUnit

/**
 * Receives non-privileged shade quick-action broadcasts (**Deny**) directly.
 * Privileged actions (**Approve**, **Lock PC**) must pass through [NotificationActionConfirmActivity]
 * for biometric/device-credential verification before calling [enqueueAction].
 */
class NotificationActionReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != ACTION_DENY) return

        val notificationId = intent.getIntExtra(EXTRA_NOTIFICATION_ID, 0)
        val channelId = intent.getStringExtra(EXTRA_CHANNEL_ID)
            ?: PushChannelRouter.CHANNEL_APPROVALS
        val eventId = intent.getLongExtra(EXTRA_EVENT_ID, 0L)
        val eventKind = intent.getStringExtra(EXTRA_EVENT_KIND).orEmpty()
        val machineId = intent.getStringExtra(EXTRA_MACHINE_ID).orEmpty()
        val profileId = intent.getStringExtra(EXTRA_PROFILE_ID).orEmpty()
        val title = intent.getStringExtra(EXTRA_TITLE) ?: "TetherGuard"

        enqueueAction(
            context = context,
            actionType = ShadeQuickAction.DENY,
            notificationId = notificationId,
            channelId = channelId,
            eventId = eventId,
            eventKind = eventKind,
            machineId = machineId,
            profileId = profileId,
            title = title,
        )
    }

    companion object {
        const val ACTION_APPROVE = "com.rustedkeyboard.tetherguard.ACTION_APPROVE"
        const val ACTION_DENY = "com.rustedkeyboard.tetherguard.ACTION_DENY"
        const val ACTION_LOCK_PC = "com.rustedkeyboard.tetherguard.ACTION_LOCK_PC"

        const val EXTRA_NOTIFICATION_ID = "extra_notification_id"
        const val EXTRA_CHANNEL_ID = "extra_channel_id"
        const val EXTRA_EVENT_ID = "extra_event_id"
        const val EXTRA_EVENT_KIND = "extra_event_kind"
        const val EXTRA_MACHINE_ID = "extra_machine_id"
        const val EXTRA_PROFILE_ID = "extra_profile_id"
        const val EXTRA_TITLE = "extra_title"

        fun enqueueAction(
            context: Context,
            actionType: ShadeQuickAction,
            notificationId: Int,
            channelId: String,
            eventId: Long,
            eventKind: String,
            machineId: String,
            profileId: String,
            title: String,
        ) {
            PushNotificationDispatcher.updateNotificationStatus(
                context = context,
                notificationId = notificationId,
                channelId = channelId,
                title = title,
                statusText = when (actionType) {
                    ShadeQuickAction.APPROVE -> "Approving..."
                    ShadeQuickAction.DENY -> "Denying..."
                    ShadeQuickAction.LOCK_PC -> "Locking PC..."
                },
            )

            val input = Data.Builder()
                .putString(NotificationActionWorker.KEY_ACTION, actionType.name)
                .putInt(NotificationActionWorker.KEY_NOTIFICATION_ID, notificationId)
                .putString(NotificationActionWorker.KEY_CHANNEL_ID, channelId)
                .putLong(NotificationActionWorker.KEY_EVENT_ID, eventId)
                .putString(NotificationActionWorker.KEY_EVENT_KIND, eventKind)
                .putString(NotificationActionWorker.KEY_MACHINE_ID, machineId)
                .putString(NotificationActionWorker.KEY_PROFILE_ID, profileId)
                .putString(NotificationActionWorker.KEY_TITLE, title)
                .build()

            val request = OneTimeWorkRequestBuilder<NotificationActionWorker>()
                .setInputData(input)
                .setConstraints(
                    Constraints.Builder()
                        .setRequiredNetworkType(NetworkType.CONNECTED)
                        .build()
                )
                .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 10, TimeUnit.SECONDS)
                .build()

            WorkManager.getInstance(context.applicationContext).enqueue(request)
        }
    }
}
