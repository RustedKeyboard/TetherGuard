package com.rustedkeyboard.tetherguard.push

import android.Manifest
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import com.rustedkeyboard.tetherguard.MainActivity

/**
 * Builds and posts TetherGuard push notifications with alert-ID deduplication, shade quick-action
 * buttons, deep-link intents, and in-place status updates (e.g., `"Approved by Dad"`).
 */
object PushNotificationDispatcher {
    const val EXTRA_OPEN_TAB = "extra_open_tab"
    const val EXTRA_SNAPSHOT_ALERT_ID = "extra_snapshot_alert_id"
    const val EXTRA_ALERT_EVENT_ID = "extra_alert_event_id"

    private const val MAX_DEDUPE_ENTRIES = 128
    private val recentDedupeKeys = LinkedHashSet<String>()

    private fun shouldNotify(dedupeKey: String): Boolean = synchronized(recentDedupeKeys) {
        if (!recentDedupeKeys.add(dedupeKey)) {
            return false
        }
        while (recentDedupeKeys.size > MAX_DEDUPE_ENTRIES) {
            val first = recentDedupeKeys.iterator().next()
            recentDedupeKeys.remove(first)
        }
        true
    }

    fun hasNotificationPermission(context: Context): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return true
        return ContextCompat.checkSelfPermission(
            context,
            Manifest.permission.POST_NOTIFICATIONS,
        ) == PackageManager.PERMISSION_GRANTED
    }

    fun showNotification(context: Context, payload: PushNotificationPayload) {
        PushNotificationChannels.ensureChannels(context)
        if (!hasNotificationPermission(context)) return
        if (!shouldNotify(payload.dedupeKey)) return

        val channelId = PushChannelRouter.routeChannel(payload)
        val notificationId = payload.notificationId
        val targetTab = PushChannelRouter.deepLinkTargetTab(payload)

        val contentIntent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP
            putExtra(EXTRA_OPEN_TAB, targetTab)
            putExtra(EXTRA_ALERT_EVENT_ID, payload.eventId)
            if (!payload.alertId.isNullOrBlank()) {
                putExtra(EXTRA_SNAPSHOT_ALERT_ID, payload.alertId)
            }
        }
        val contentPendingIntent = PendingIntent.getActivity(
            context,
            notificationId,
            contentIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val title = buildTitle(payload)
        val body = "${payload.machineId} • ${payload.summary}"

        val priority = when (channelId) {
            PushChannelRouter.CHANNEL_ALERTS_CRITICAL -> NotificationCompat.PRIORITY_HIGH
            else -> NotificationCompat.PRIORITY_DEFAULT
        }

        val builder = NotificationCompat.Builder(context, channelId)
            .setSmallIcon(com.rustedkeyboard.tetherguard.R.drawable.ic_notification)
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setPriority(priority)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPublicVersion(buildRedactedPublicNotification(context, channelId))
            .setContentIntent(contentPendingIntent)
            .setAutoCancel(true)

        PushChannelRouter.quickActionsFor(payload).forEachIndexed { idx, action ->
            val label = when (action) {
                ShadeQuickAction.APPROVE -> "Approve"
                ShadeQuickAction.DENY -> "Deny"
                ShadeQuickAction.LOCK_PC -> "Lock PC"
            }
            val intentAction = when (action) {
                ShadeQuickAction.APPROVE -> NotificationActionReceiver.ACTION_APPROVE
                ShadeQuickAction.DENY -> NotificationActionReceiver.ACTION_DENY
                ShadeQuickAction.LOCK_PC -> NotificationActionReceiver.ACTION_LOCK_PC
            }
            val actionPendingIntent = if (
                action == ShadeQuickAction.APPROVE || action == ShadeQuickAction.LOCK_PC
            ) {
                val confirmIntent = Intent(context, NotificationActionConfirmActivity::class.java).apply {
                    this.action = intentAction
                    flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
                    putExtra(NotificationActionReceiver.EXTRA_NOTIFICATION_ID, notificationId)
                    putExtra(NotificationActionReceiver.EXTRA_CHANNEL_ID, channelId)
                    putExtra(NotificationActionReceiver.EXTRA_EVENT_ID, payload.eventId)
                    putExtra(NotificationActionReceiver.EXTRA_EVENT_KIND, payload.eventKind)
                    putExtra(NotificationActionReceiver.EXTRA_MACHINE_ID, payload.machineId)
                    putExtra(NotificationActionReceiver.EXTRA_PROFILE_ID, payload.profileId.orEmpty())
                    putExtra(NotificationActionReceiver.EXTRA_TITLE, title)
                }
                PendingIntent.getActivity(
                    context,
                    notificationId + idx + 1,
                    confirmIntent,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
                )
            } else {
                val actionIntent = Intent(context, NotificationActionReceiver::class.java).apply {
                    this.action = intentAction
                    putExtra(NotificationActionReceiver.EXTRA_NOTIFICATION_ID, notificationId)
                    putExtra(NotificationActionReceiver.EXTRA_CHANNEL_ID, channelId)
                    putExtra(NotificationActionReceiver.EXTRA_EVENT_ID, payload.eventId)
                    putExtra(NotificationActionReceiver.EXTRA_EVENT_KIND, payload.eventKind)
                    putExtra(NotificationActionReceiver.EXTRA_MACHINE_ID, payload.machineId)
                    putExtra(NotificationActionReceiver.EXTRA_PROFILE_ID, payload.profileId.orEmpty())
                    putExtra(NotificationActionReceiver.EXTRA_TITLE, title)
                }
                PendingIntent.getBroadcast(
                    context,
                    notificationId + idx + 1,
                    actionIntent,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
                )
            }
            builder.addAction(0, label, actionPendingIntent)
        }

        runCatching {
            NotificationManagerCompat.from(context).notify(notificationId, builder.build())
        }
    }

    fun updateNotificationStatus(
        context: Context,
        notificationId: Int,
        channelId: String,
        title: String,
        statusText: String,
    ) {
        if (!hasNotificationPermission(context)) return
        val updated = NotificationCompat.Builder(context, channelId)
            .setSmallIcon(com.rustedkeyboard.tetherguard.R.drawable.ic_notification)
            .setContentTitle(title)
            .setContentText(statusText)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPublicVersion(buildRedactedPublicNotification(context, channelId))
            .setAutoCancel(true)
            .setOnlyAlertOnce(true)
            .build()
        runCatching {
            NotificationManagerCompat.from(context).notify(notificationId, updated)
        }
    }

    private fun buildRedactedPublicNotification(context: Context, channelId: String) =
        NotificationCompat.Builder(context, channelId)
            .setSmallIcon(com.rustedkeyboard.tetherguard.R.drawable.ic_notification)
            .setContentTitle("TetherGuard")
            .setContentText("New parental control notification")
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .build()

    private fun buildTitle(payload: PushNotificationPayload): String {
        val kindText = when (payload.eventKind) {
            "BonusRequested" -> "Time Request"
            "ChoreSubmitted" -> "Chore Claim"
            "InstallBlocked" -> "Blocked Executable"
            "UsbBlocked" -> "Blocked USB Drive"
            "DnsBlocked" -> "Blocked Domain"
            "KidFlagged" -> "Kid Flagged Safety Concern"
            "TamperDetected" -> "Tamper Detected"
            "ClientOffline" -> "PC Offline"
            else -> "[${payload.severity.name}] Safety Alert"
        }
        return if (!payload.profileId.isNullOrBlank()) {
            "$kindText • ${payload.profileId}"
        } else {
            kindText
        }
    }
}
