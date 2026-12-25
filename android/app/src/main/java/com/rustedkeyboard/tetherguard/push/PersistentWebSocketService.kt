package com.rustedkeyboard.tetherguard.push

import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.rustedkeyboard.tetherguard.MainActivity
import com.rustedkeyboard.tetherguard.TetherGuardApp
import com.rustedkeyboard.tetherguard.data.api.dto.ServerEvent
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * Optional, off-by-default foreground service that maintains a silent persistent WebSocket
 * connection directly to `guard-server` for households that prefer not to run `ntfy` / UnifiedPush.
 */
class PersistentWebSocketService : Service() {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var collectorJob: Job? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val app = applicationContext as? TetherGuardApp ?: run {
            stopSelf()
            return START_NOT_STICKY
        }
        if (!app.secureStore.isPaired() || !app.secureStore.credentials.value.persistentWebSocketEnabled) {
            stopSelf()
            return START_NOT_STICKY
        }

        PushNotificationChannels.ensureChannels(this)

        val openAppIntent = PendingIntent.getActivity(
            this,
            SERVICE_NOTIFICATION_ID,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val notification = NotificationCompat.Builder(this, PushChannelRouter.CHANNEL_WS_SERVICE)
            .setSmallIcon(com.rustedkeyboard.tetherguard.R.drawable.ic_notification)
            .setContentTitle("TetherGuard Live Alerts")
            .setContentText("Connected for instant parental safety alerts")
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setSilent(true)
            .setOngoing(true)
            .setContentIntent(openAppIntent)
            .build()

        val fgsType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
        } else {
            0
        }
        ServiceCompat.startForeground(this, SERVICE_NOTIFICATION_ID, notification, fgsType)

        app.webSocketManager.start()
        if (collectorJob?.isActive != true) {
            collectorJob = serviceScope.launch {
                app.webSocketManager.events.collect { event ->
                    if (event is ServerEvent.AlertRaised) {
                        val payload = PushPayloadParser.fromServerEvent(event)
                        PushNotificationDispatcher.showNotification(applicationContext, payload)
                    }
                }
            }
        }
        return START_STICKY
    }

    override fun onDestroy() {
        super.onDestroy()
        collectorJob?.cancel()
        serviceScope.cancel()
    }

    companion object {
        private const val SERVICE_NOTIFICATION_ID = 7001

        fun start(context: Context) {
            val intent = Intent(context, PersistentWebSocketService::class.java)
            runCatching {
                ContextCompat.startForegroundService(context, intent)
            }
        }

        fun stop(context: Context) {
            runCatching {
                context.stopService(Intent(context, PersistentWebSocketService::class.java))
            }
        }
    }
}
