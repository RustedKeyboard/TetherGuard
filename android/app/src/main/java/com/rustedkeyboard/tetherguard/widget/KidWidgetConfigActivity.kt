package com.rustedkeyboard.tetherguard.widget

import android.appwidget.AppWidgetManager
import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.compose.setContent
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import com.rustedkeyboard.tetherguard.TetherGuardApp
import com.rustedkeyboard.tetherguard.data.api.dto.KidProfile
import com.rustedkeyboard.tetherguard.security.AppLockState
import com.rustedkeyboard.tetherguard.security.BiometricAuthHelper
import kotlinx.coroutines.launch

internal object WidgetConfigSecurity {
    enum class AuthDecision {
        ALLOW_UNLOCKED,
        REQUIRE_BIOMETRIC,
        DENY_NOT_PAIRED,
        DENY_NO_DEVICE_LOCK,
    }

    fun isOwnedWidgetProvider(
        providerPackage: String?,
        providerClassName: String?,
        expectedPackage: String,
        expectedReceiverClassName: String,
    ): Boolean {
        return providerPackage == expectedPackage && providerClassName == expectedReceiverClassName
    }

    fun evaluateAuthDecision(
        isPaired: Boolean,
        isAppUnlocked: Boolean,
        hasDeviceSecurity: Boolean,
    ): AuthDecision {
        return when {
            !isPaired -> AuthDecision.DENY_NOT_PAIRED
            !hasDeviceSecurity -> AuthDecision.DENY_NO_DEVICE_LOCK
            isAppUnlocked -> AuthDecision.ALLOW_UNLOCKED
            else -> AuthDecision.REQUIRE_BIOMETRIC
        }
    }
}

/**
 * Widget configuration activity letting parents choose which kid profile(s) appear on the
 * Home Screen widget.
 */
class KidWidgetConfigActivity : FragmentActivity() {

    private var appWidgetId: Int = AppWidgetManager.INVALID_APPWIDGET_ID

    @OptIn(ExperimentalMaterial3Api::class)
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setResult(RESULT_CANCELED)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)

        appWidgetId = intent?.extras?.getInt(
            AppWidgetManager.EXTRA_APPWIDGET_ID,
            AppWidgetManager.INVALID_APPWIDGET_ID,
        ) ?: AppWidgetManager.INVALID_APPWIDGET_ID

        if (appWidgetId == AppWidgetManager.INVALID_APPWIDGET_ID) {
            finish()
            return
        }

        val widgetInfo = AppWidgetManager.getInstance(this).getAppWidgetInfo(appWidgetId)
        val isOwnedWidget = WidgetConfigSecurity.isOwnedWidgetProvider(
            providerPackage = widgetInfo?.provider?.packageName,
            providerClassName = widgetInfo?.provider?.className,
            expectedPackage = packageName,
            expectedReceiverClassName = TetherGuardWidgetReceiver::class.java.name,
        )
        if (!isOwnedWidget) {
            finish()
            return
        }

        val app = application as TetherGuardApp
        val authDecision = WidgetConfigSecurity.evaluateAuthDecision(
            isPaired = app.secureStore.isPaired(),
            isAppUnlocked = app.appLockController.state.value is AppLockState.Unlocked,
            hasDeviceSecurity = BiometricAuthHelper.hasDeviceSecurityConfigured(this),
        )
        when (authDecision) {
            WidgetConfigSecurity.AuthDecision.DENY_NOT_PAIRED -> {
                Toast.makeText(
                    this,
                    "Open TetherGuard to pair this device first.",
                    Toast.LENGTH_SHORT,
                ).show()
                finish()
                return
            }
            WidgetConfigSecurity.AuthDecision.DENY_NO_DEVICE_LOCK -> {
                Toast.makeText(
                    this,
                    "Configure a device screen lock (PIN/biometric) to configure TetherGuard widgets.",
                    Toast.LENGTH_LONG,
                ).show()
                finish()
                return
            }
            WidgetConfigSecurity.AuthDecision.ALLOW_UNLOCKED,
            WidgetConfigSecurity.AuthDecision.REQUIRE_BIOMETRIC -> Unit
        }
        val needsBiometric = authDecision == WidgetConfigSecurity.AuthDecision.REQUIRE_BIOMETRIC

        setContent {
            MaterialTheme {
                var unlocked by remember { mutableStateOf(!needsBiometric) }
                SideEffect {
                    if (!unlocked) {
                        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                    } else {
                        window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                    }
                }
                var authError by remember { mutableStateOf<String?>(null) }
                var profiles by remember { mutableStateOf<List<KidProfile>>(emptyList()) }
                val initialSelected = remember { app.secureStore.credentials.value.widgetSelectedProfileIds }
                var showAllKids by remember { mutableStateOf(initialSelected.isEmpty()) }
                val selectedIds = remember {
                    mutableStateListOf<String>().apply { addAll(initialSelected) }
                }
                val scope = rememberCoroutineScope()

                LaunchedEffect(Unit) {
                    if (needsBiometric) {
                        BiometricAuthHelper.authenticate(
                            activity = this@KidWidgetConfigActivity,
                            title = "Configure TetherGuard Widget",
                            subtitle = "Verify your identity to select kid profiles",
                            onSucceeded = { unlocked = true },
                            onError = { msg -> authError = msg },
                        )
                    }
                }

                LaunchedEffect(unlocked) {
                    if (unlocked) {
                        profiles = app.overviewCacheStore.load()?.overview?.profiles.orEmpty()
                    }
                }

                Scaffold(
                    topBar = {
                        TopAppBar(title = { Text("Configure Widget") })
                    }
                ) { innerPadding ->
                    Surface(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(innerPadding),
                    ) {
                        if (!unlocked) {
                            Column(
                                modifier = Modifier
                                    .fillMaxSize()
                                    .padding(24.dp),
                                verticalArrangement = Arrangement.Center,
                                horizontalAlignment = Alignment.CenterHorizontally,
                            ) {
                                Text(
                                    text = authError ?: "Authentication required to configure widget.",
                                    style = MaterialTheme.typography.bodyMedium,
                                )
                                Spacer(modifier = Modifier.height(16.dp))
                                Button(
                                    onClick = {
                                        BiometricAuthHelper.authenticate(
                                            activity = this@KidWidgetConfigActivity,
                                            title = "Configure TetherGuard Widget",
                                            subtitle = "Verify your identity to select kid profiles",
                                            onSucceeded = {
                                                unlocked = true
                                                authError = null
                                            },
                                            onError = { msg -> authError = msg },
                                        )
                                    }
                                ) {
                                    Text("Unlock")
                                }
                            }
                        } else {
                            Column(
                                modifier = Modifier
                                    .fillMaxSize()
                                    .padding(20.dp),
                                verticalArrangement = Arrangement.spacedBy(12.dp),
                            ) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = "Show all kids",
                                            style = MaterialTheme.typography.titleMedium,
                                        )
                                        Text(
                                            text = "Display up to 3 kid profiles automatically",
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                    }
                                    Switch(
                                        checked = showAllKids,
                                        onCheckedChange = { showAllKids = it },
                                    )
                                }

                                if (!showAllKids) {
                                    if (profiles.isEmpty()) {
                                        Text(
                                            text = "No cached kid profiles yet. Open TetherGuard to sync, then save to show all kids once loaded.",
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                    } else {
                                        LazyColumn(
                                            modifier = Modifier.weight(1f),
                                            verticalArrangement = Arrangement.spacedBy(4.dp),
                                        ) {
                                            items(profiles, key = { it.profileId }) { profile ->
                                                val checked = profile.profileId in selectedIds
                                                Row(
                                                    modifier = Modifier
                                                        .fillMaxWidth()
                                                        .clickable {
                                                            if (checked) {
                                                                selectedIds.remove(profile.profileId)
                                                            } else {
                                                                selectedIds.add(profile.profileId)
                                                            }
                                                        }
                                                        .padding(vertical = 4.dp),
                                                    verticalAlignment = Alignment.CenterVertically,
                                                ) {
                                                    Checkbox(
                                                        checked = checked,
                                                        onCheckedChange = { isChecked ->
                                                            if (isChecked) {
                                                                if (profile.profileId !in selectedIds) {
                                                                    selectedIds.add(profile.profileId)
                                                                }
                                                            } else {
                                                                selectedIds.remove(profile.profileId)
                                                            }
                                                        },
                                                    )
                                                    Text(
                                                        text = profile.displayName,
                                                        style = MaterialTheme.typography.bodyLarge,
                                                    )
                                                }
                                            }
                                        }
                                    }
                                } else {
                                    Spacer(modifier = Modifier.weight(1f))
                                }

                                Button(
                                    onClick = {
                                        val savedIds = if (showAllKids) emptyList() else selectedIds.toList()
                                        app.secureStore.updateWidgetSelectedProfileIds(savedIds)
                                        scope.launch {
                                            WidgetUpdateHelper.updateAll(applicationContext)
                                            WidgetUpdateHelper.schedulePeriodicRefresh(applicationContext)
                                            WidgetUpdateHelper.enqueueRefresh(applicationContext)
                                            val resultIntent = Intent().putExtra(
                                                AppWidgetManager.EXTRA_APPWIDGET_ID,
                                                appWidgetId,
                                            )
                                            setResult(RESULT_OK, resultIntent)
                                            finish()
                                        }
                                    },
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text("Save Widget")
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
