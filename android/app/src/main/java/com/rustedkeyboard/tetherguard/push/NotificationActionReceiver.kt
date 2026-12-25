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
 * Receives shade quick-action button taps (**Approve**, **Deny**, **Lock PC**) and enqueues a
 * persistent, network-constrained [NotificationActionWorker] with exponential backoff retry.
 */
class NotificationActionReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val actionType = when (intent.action) {
            ACTION_APPROVE -> ShadeQuickAction.APPROVE
            ACTION_DENY -> ShadeQuickAction.DENY
            ACTION_LOCK_PC -> ShadeQuickAction.LOCK_PC
            else -> return
        }

        val notificationId = intent.getIntExtra(EXTRA_NOTIFICATION_ID, 0)
        val channelId = intent.getStringExtra(EXTRA_CHANNEL_ID)
            ?: PushChannelRouter.CHANNEL_APPROVALS
        val eventId = intent.getLongExtra(EXTRA_EVENT_ID, 0L)
        val eventKind = intent.getStringExtra(EXTRA_EVENT_KIND).orEmpty()
        val machineId = intent.getStringExtra(EXTRA_MACHINE_ID).orEmpty()
        val profileId = intent.getStringExtra(EXTRA_PROFILE_ID).orEmpty()
        val title = intent.getStringExtra(EXTRA_TITLE) ?: "TetherGuard"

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
    }
}
