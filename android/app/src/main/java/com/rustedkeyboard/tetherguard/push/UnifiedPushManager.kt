package com.rustedkeyboard.tetherguard.push

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import java.security.MessageDigest
import java.security.SecureRandom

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

    private val secureRandom = SecureRandom()

    fun generateInstanceToken(): String {
        val bytes = ByteArray(16)
        secureRandom.nextBytes(bytes)
        return bytes.joinToString(separator = "") { b -> "%02x".format(b) }
    }

    fun constantTimeEquals(expected: String, actual: String): Boolean {
        if (expected.isBlank() || actual.isBlank()) return false
        return MessageDigest.isEqual(
            expected.toByteArray(Charsets.UTF_8),
            actual.toByteArray(Charsets.UTF_8),
        )
    }

    fun isValidHttpsEndpoint(endpoint: String): Boolean {
        val url = endpoint.trim().toHttpUrlOrNull() ?: return false
        return url.isHttps &&
            url.host.isNotBlank() &&
            url.username.isEmpty() &&
            url.password.isEmpty()
    }

    fun validateBroadcast(
        configuredDistributor: String?,
        expectedToken: String?,
        receivedToken: String?,
        sentFromPackage: String?,
    ): Boolean {
        val dist = configuredDistributor?.trim().orEmpty()
        val expToken = expectedToken?.trim().orEmpty()
        val recToken = receivedToken?.trim().orEmpty()
        if (dist.isEmpty() || expToken.isEmpty() || recToken.isEmpty()) {
            return false
        }
        if (!constantTimeEquals(expToken, recToken)) {
            return false
        }
        if (sentFromPackage != null && sentFromPackage != dist) {
            return false
        }
        return true
    }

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

    fun register(context: Context, distributorPackage: String, instanceToken: String) {
        require(instanceToken.isNotBlank()) { "UnifiedPush instance token must not be blank" }
        val dummyPendingIntent = PendingIntent.getBroadcast(
            context,
            0,
            Intent("com.rustedkeyboard.tetherguard.UP_DUMMY"),
            PendingIntent.FLAG_IMMUTABLE,
        )
        val intent = Intent(ACTION_REGISTER).apply {
            setPackage(distributorPackage)
            putExtra(EXTRA_TOKEN, instanceToken)
            putExtra(EXTRA_APPLICATION, context.packageName)
            putExtra(EXTRA_PI, dummyPendingIntent)
            putStringArrayListExtra(EXTRA_FEATURES, arrayListOf(FEATURE_BYTES_MESSAGE))
            putExtra(EXTRA_MESSAGE_FOR_DISTRIBUTOR, "TetherGuard real-time parental safety alerts")
        }
        context.sendBroadcast(intent)
    }

    fun unregister(context: Context, distributorPackage: String, instanceToken: String? = null) {
        val intent = Intent(ACTION_UNREGISTER).apply {
            setPackage(distributorPackage)
            putExtra(EXTRA_TOKEN, instanceToken?.takeIf { it.isNotBlank() } ?: INSTANCE_TOKEN)
        }
        context.sendBroadcast(intent)
    }
}
