package com.rustedkeyboard.tetherguard.push

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build

/**
 * Dependency-free UnifiedPush 2.x/3.x Android connector compatible with self-hosted `ntfy`
 * and any standard UnifiedPush distributor (zero Google Play Services or JitPack required).
 */
object UnifiedPushManager {
    const val INSTANCE_TOKEN = "tetherguard-parent"
    const val ACTION_REGISTER = "org.unifiedpush.android.distributor.REGISTER"
    const val ACTION_UNREGISTER = "org.unifiedpush.android.distributor.UNREGISTER"
    const val ACTION_LINK = "org.unifiedpush.android.distributor.LINK"
    const val EXTRA_TOKEN = "token"
    const val EXTRA_APPLICATION = "application"
    const val EXTRA_PI = "pi"
    const val EXTRA_FEATURES = "features"
    const val EXTRA_MESSAGE_FOR_DISTRIBUTOR = "message"
    const val FEATURE_BYTES_MESSAGE = "org.unifiedpush.android.distributor.feature.BYTES_MESSAGE"

    fun listDistributors(context: Context): List<String> {
        val intent = Intent(ACTION_REGISTER)
        val resolveInfos = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            context.packageManager.queryBroadcastReceivers(
                intent,
                PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_ALL.toLong()),
            )
        } else {
            @Suppress("DEPRECATION")
            context.packageManager.queryBroadcastReceivers(intent, 0)
        }
        return resolveInfos
            .mapNotNull { it.activityInfo?.packageName }
            .distinct()
            .sorted()
    }

    fun register(context: Context, distributorPackage: String) {
        val dummyPendingIntent = PendingIntent.getBroadcast(
            context,
            0,
            Intent("com.rustedkeyboard.tetherguard.UP_DUMMY"),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val intent = Intent(ACTION_REGISTER).apply {
            setPackage(distributorPackage)
            putExtra(EXTRA_TOKEN, INSTANCE_TOKEN)
            putExtra(EXTRA_APPLICATION, context.packageName)
            putExtra(EXTRA_PI, dummyPendingIntent)
            putStringArrayListExtra(EXTRA_FEATURES, arrayListOf(FEATURE_BYTES_MESSAGE))
            putExtra(EXTRA_MESSAGE_FOR_DISTRIBUTOR, "TetherGuard real-time parental safety alerts")
        }
        context.sendBroadcast(intent)
    }

    fun unregister(context: Context, distributorPackage: String) {
        val intent = Intent(ACTION_UNREGISTER).apply {
            setPackage(distributorPackage)
            putExtra(EXTRA_TOKEN, INSTANCE_TOKEN)
        }
        context.sendBroadcast(intent)
    }
}
