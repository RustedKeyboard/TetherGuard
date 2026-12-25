package com.rustedkeyboard.tetherguard.push

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.rustedkeyboard.tetherguard.TetherGuardApp
import com.rustedkeyboard.tetherguard.data.api.dto.RegisterPushTokenRequest
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * Receives standard UnifiedPush broadcasts from self-hosted `ntfy` or any compatible distributor.
 */
class UnifiedPushReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val app = context.applicationContext as? TetherGuardApp ?: return
        when (intent.action) {
            ACTION_NEW_ENDPOINT -> {
                val endpoint = intent.getStringExtra(EXTRA_ENDPOINT)?.trim().orEmpty()
                if (endpoint.isEmpty()) return
                val pending = goAsync()
                val currentDistributor = app.secureStore.credentials.value.unifiedPushDistributor
                app.secureStore.saveUnifiedPushState(
                    distributor = currentDistributor,
                    endpoint = endpoint,
                )
                receiverScope.launch {
                    try {
                        if (app.secureStore.isPaired()) {
                            runCatching {
                                app.apiClientFactory.apiService().registerPushToken(
                                    RegisterPushTokenRequest(
                                        provider = "unifiedpush",
                                        endpoint = endpoint,
                                    )
                                )
                            }
                        }
                    } finally {
                        pending.finish()
                    }
                }
            }

            ACTION_UNREGISTERED -> {
                val pending = goAsync()
                app.secureStore.saveUnifiedPushState(distributor = null, endpoint = null)
                receiverScope.launch {
                    try {
                        if (app.secureStore.isPaired()) {
                            runCatching {
                                app.apiClientFactory.apiService().unregisterPushToken()
                            }
                        }
                    } finally {
                        pending.finish()
                    }
                }
            }

            ACTION_REGISTRATION_FAILED -> {
                app.secureStore.saveUnifiedPushState(distributor = null, endpoint = null)
            }

            ACTION_MESSAGE -> {
                val bytes = intent.getByteArrayExtra(EXTRA_BYTES_MESSAGE)
                val text = intent.getStringExtra(EXTRA_MESSAGE)
                val payload = when {
                    bytes != null && bytes.isNotEmpty() -> PushPayloadParser.parseBytes(bytes)
                    !text.isNullOrBlank() -> PushPayloadParser.parseText(text)
                    else -> null
                } ?: return
                PushNotificationDispatcher.showNotification(context, payload)
            }
        }
    }

    companion object {
        const val ACTION_MESSAGE = "org.unifiedpush.android.connector.MESSAGE"
        const val ACTION_NEW_ENDPOINT = "org.unifiedpush.android.connector.NEW_ENDPOINT"
        const val ACTION_REGISTRATION_FAILED = "org.unifiedpush.android.connector.REGISTRATION_FAILED"
        const val ACTION_UNREGISTERED = "org.unifiedpush.android.connector.UNREGISTERED"

        private const val EXTRA_ENDPOINT = "endpoint"
        private const val EXTRA_BYTES_MESSAGE = "bytesMessage"
        private const val EXTRA_MESSAGE = "message"

        private val receiverScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    }
}
