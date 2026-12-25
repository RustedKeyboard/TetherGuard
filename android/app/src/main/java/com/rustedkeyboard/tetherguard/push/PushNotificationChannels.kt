package com.rustedkeyboard.tetherguard.push

import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context

/**
 * Registers all 4 TetherGuard Android notification channels on app startup.
 */
object PushNotificationChannels {
    fun ensureChannels(context: Context) {
        val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
            ?: return

        val critical = NotificationChannel(
            PushChannelRouter.CHANNEL_ALERTS_CRITICAL,
            "Critical Safety Alerts",
            NotificationManager.IMPORTANCE_HIGH,
        ).apply {
            description = "High-priority sound and vibration alerts for Critical safety rules and Kid-Flagged events."
            enableVibration(true)
            setBypassDnd(true)
        }

        val standard = NotificationChannel(
            PushChannelRouter.CHANNEL_ALERTS_STANDARD,
            "Standard Alerts & Device Health",
            NotificationManager.IMPORTANCE_DEFAULT,
        ).apply {
            description = "High/Medium alerts, tamper attempts, and offline device notifications."
        }

        val approvals = NotificationChannel(
            PushChannelRouter.CHANNEL_APPROVALS,
            "Approval Requests",
            NotificationManager.IMPORTANCE_DEFAULT,
        ).apply {
            description = "Kid time requests, chore claims, and blocked executable, USB, or domain approvals."
        }

        val wsService = NotificationChannel(
            PushChannelRouter.CHANNEL_WS_SERVICE,
            "Background Live Connection",
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = "Silent notification for the optional persistent WebSocket alert service."
            setSound(null, null)
            setShowBadge(false)
            enableVibration(false)
        }

        manager.createNotificationChannels(listOf(critical, standard, approvals, wsService))
    }
}
