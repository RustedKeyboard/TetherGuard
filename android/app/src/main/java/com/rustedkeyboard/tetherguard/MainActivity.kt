package com.rustedkeyboard.tetherguard

import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Dashboard
import androidx.compose.material.icons.filled.Inbox
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Notifications
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.rustedkeyboard.tetherguard.data.api.EndpointRoute
import com.rustedkeyboard.tetherguard.data.local.StoredCredentials
import com.rustedkeyboard.tetherguard.push.PushNotificationDispatcher
import com.rustedkeyboard.tetherguard.security.AppLockState
import com.rustedkeyboard.tetherguard.security.BiometricAuthHelper
import com.rustedkeyboard.tetherguard.security.SecurityWindowPolicy
import com.rustedkeyboard.tetherguard.ui.alerts.AlertsScreen
import com.rustedkeyboard.tetherguard.ui.alerts.AlertsViewModel
import com.rustedkeyboard.tetherguard.ui.approvals.ApprovalsScreen
import com.rustedkeyboard.tetherguard.ui.approvals.ApprovalsViewModel
import com.rustedkeyboard.tetherguard.ui.lock.BiometricLockScreen
import com.rustedkeyboard.tetherguard.ui.overview.OverviewScreen
import com.rustedkeyboard.tetherguard.ui.overview.OverviewViewModel
import com.rustedkeyboard.tetherguard.ui.pairing.PairingScreen
import com.rustedkeyboard.tetherguard.ui.pairing.PairingViewModel
import com.rustedkeyboard.tetherguard.ui.policies.PoliciesScreen
import com.rustedkeyboard.tetherguard.ui.policies.PoliciesViewModel
import com.rustedkeyboard.tetherguard.ui.settings.SettingsScreen
import com.rustedkeyboard.tetherguard.ui.settings.SettingsViewModel
import com.rustedkeyboard.tetherguard.ui.totp.TotpVaultScreen
import com.rustedkeyboard.tetherguard.ui.totp.TotpVaultViewModel

private enum class PairedDestination(val label: String) {
    OVERVIEW("Overview"),
    APPROVALS("Approvals"),
    ALERTS("Alerts"),
    POLICIES("Policies"),
    TOTP("Override"),
}

class MainActivity : FragmentActivity() {

    private val app: TetherGuardApp
        get() = application as TetherGuardApp

    private var maskTotpCallback: (() -> Unit)? = null
    private val pendingDeepLinkTab = androidx.compose.runtime.mutableStateOf<String?>(null)
    private val pendingSnapshotAlertId = androidx.compose.runtime.mutableStateOf<String?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Fail closed before composing UI so startup frames never leak into recents/screenshots.
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        captureDeepLink(intent)
        app.appLockController.onAppCreated()

        setContent {
            MaterialTheme {
                val credentials by app.secureStore.credentials.collectAsStateWithLifecycle()
                val activeRoute by app.apiClientFactory.activeRoute.collectAsStateWithLifecycle()
                val lockState by app.appLockController.state.collectAsStateWithLifecycle()
                var unpairMessage by rememberSaveable { mutableStateOf<String?>(null) }
                var screenRequiresSecure by remember { mutableStateOf(false) }

                val requireSecureWindow = SecurityWindowPolicy.shouldApplyFlagSecure(
                    isPaired = credentials.isPaired,
                    isUnlocked = lockState is AppLockState.Unlocked,
                    isTotpScreenVisible = screenRequiresSecure,
                    isSnapshotViewerOpen = false,
                )
                SideEffect {
                    if (requireSecureWindow) {
                        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                    } else {
                        window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                    }
                }

                // Drive the live WebSocket connection only while paired and unlocked.
                val liveStreamActive = credentials.isPaired && lockState is AppLockState.Unlocked
                DisposableEffect(liveStreamActive) {
                    if (liveStreamActive) {
                        app.webSocketManager.start()
                    } else {
                        app.webSocketManager.stop()
                    }
                    onDispose {
                        if (liveStreamActive) {
                            app.webSocketManager.stop()
                        }
                    }
                }

                Surface(modifier = Modifier.fillMaxSize()) {
                    when {
                        credentials.isPaired && lockState !is AppLockState.Unlocked -> {
                            BiometricLockScreen(
                                lockState = lockState,
                                onRequestAuthenticate = { triggerBiometricUnlock() },
                                onRecheckDeviceSecurity = {
                                    app.appLockController.onDeviceSecurityStatus(
                                        BiometricAuthHelper.hasDeviceSecurityConfigured(this)
                                    )
                                },
                            )
                        }
                        !credentials.isPaired -> {
                            val pairingFactory = remember(app) {
                                PairingViewModel.Factory(
                                    pairingRepository = app.pairingRepository,
                                    onPairingSucceeded = {
                                        unpairMessage = null
                                        app.appLockController.onPairingCompleted()
                                    },
                                )
                            }
                            val pairingViewModel: PairingViewModel = viewModel(factory = pairingFactory)
                            PairingScreen(
                                viewModel = pairingViewModel,
                                unpairBannerMessage = unpairMessage,
                                onDismissUnpairBanner = { unpairMessage = null },
                            )
                        }
                        else -> {
                            val overviewFactory = remember(app) {
                                OverviewViewModel.Factory(
                                    repository = app.overviewRepository,
                                    eventStream = app.webSocketManager,
                                    activeRouteFlow = app.apiClientFactory.activeRoute,
                                    secureStore = app.secureStore,
                                )
                            }
                            val overviewViewModel: OverviewViewModel = viewModel(factory = overviewFactory)
                            val approvalsFactory = remember(app) {
                                ApprovalsViewModel.Factory(
                                    repository = app.approvalsRepository,
                                    eventStream = app.webSocketManager,
                                )
                            }
                            val approvalsViewModel: ApprovalsViewModel = viewModel(factory = approvalsFactory)
                            val alertsFactory = remember(app) {
                                AlertsViewModel.Factory(
                                    repository = app.alertsRepository,
                                    eventStream = app.webSocketManager,
                                )
                            }
                            val alertsViewModel: AlertsViewModel = viewModel(factory = alertsFactory)
                            val totpFactory = remember(app) {
                                TotpVaultViewModel.Factory(
                                    secureStore = app.secureStore,
                                    alertsRepository = app.alertsRepository,
                                )
                            }
                            val totpVaultViewModel: TotpVaultViewModel = viewModel(factory = totpFactory)
                            val policiesFactory = remember(app) {
                                PoliciesViewModel.Factory(
                                    repository = app.policiesRepository,
                                    eventStream = app.webSocketManager,
                                )
                            }
                            val policiesViewModel: PoliciesViewModel = viewModel(factory = policiesFactory)
                            DisposableEffect(totpVaultViewModel) {
                                maskTotpCallback = { totpVaultViewModel.mask() }
                                onDispose {
                                    totpVaultViewModel.mask()
                                    maskTotpCallback = null
                                }
                            }
                            val settingsFactory = remember(app) {
                                SettingsViewModel.Factory(
                                    secureStore = app.secureStore,
                                    pairingRepository = app.pairingRepository,
                                    appLockController = app.appLockController,
                                    onUnpairCompleted = { msg -> unpairMessage = msg },
                                )
                            }
                            val settingsViewModel: SettingsViewModel = viewModel(factory = settingsFactory)
                            PairedAppShell(
                                credentials = credentials,
                                activeRoute = activeRoute,
                                overviewViewModel = overviewViewModel,
                                approvalsViewModel = approvalsViewModel,
                                alertsViewModel = alertsViewModel,
                                policiesViewModel = policiesViewModel,
                                totpVaultViewModel = totpVaultViewModel,
                                settingsViewModel = settingsViewModel,
                                pendingDeepLinkTab = pendingDeepLinkTab.value,
                                pendingSnapshotAlertId = pendingSnapshotAlertId.value,
                                onConsumeDeepLink = {
                                    pendingDeepLinkTab.value = null
                                    pendingSnapshotAlertId.value = null
                                },
                                onSecureWindowRequiredChange = { required ->
                                    screenRequiresSecure = required
                                },
                                onRequestTotpBiometric = {
                                    triggerTotpRevealBiometric(totpVaultViewModel)
                                },
                                onLockNow = {
                                    totpVaultViewModel.mask()
                                    app.appLockController.lockNow()
                                },
                            )
                        }
                    }
                }
            }
        }
    }

    override fun onStart() {
        super.onStart()
        val hasSecurity = BiometricAuthHelper.hasDeviceSecurityConfigured(this)
        app.appLockController.onAppForegrounded(hasDeviceSecurity = hasSecurity)
        if (app.secureStore.isPaired() && app.appLockController.state.value is AppLockState.Unlocked) {
            app.webSocketManager.start()
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        captureDeepLink(intent)
    }

    private fun captureDeepLink(intent: Intent?) {
        if (intent == null) return
        intent.getStringExtra(PushNotificationDispatcher.EXTRA_OPEN_TAB)?.takeIf { it.isNotBlank() }?.let {
            pendingDeepLinkTab.value = it
        }
        intent.getStringExtra(PushNotificationDispatcher.EXTRA_SNAPSHOT_ALERT_ID)?.takeIf { it.isNotBlank() }?.let {
            pendingSnapshotAlertId.value = it
        }
    }

    override fun onStop() {
        super.onStop()
        maskTotpCallback?.invoke()
        if (!app.secureStore.credentials.value.persistentWebSocketEnabled) {
            app.webSocketManager.stop()
        }
        app.appLockController.onAppBackgrounded()
    }

    private fun triggerTotpRevealBiometric(totpVaultViewModel: TotpVaultViewModel) {
        if (!BiometricAuthHelper.hasDeviceSecurityConfigured(this)) {
            totpVaultViewModel.onBiometricFailed(
                "Configure a device screen lock (PIN, pattern, password, or biometric) to reveal the offline override code."
            )
            return
        }
        BiometricAuthHelper.authenticate(
            activity = this,
            title = "Reveal Offline Override Code",
            subtitle = "Verify your identity to view the 6-digit parent unlock code",
            onSucceeded = { totpVaultViewModel.onBiometricVerified() },
            onError = { message -> totpVaultViewModel.onBiometricFailed(message) },
        )
    }

    private fun triggerBiometricUnlock() {
        if (!BiometricAuthHelper.hasDeviceSecurityConfigured(this)) {
            app.appLockController.onDeviceSecurityStatus(hasDeviceSecurity = false)
            return
        }
        BiometricAuthHelper.authenticate(
            activity = this,
            onSucceeded = { app.appLockController.onAuthenticationSucceeded() },
            onError = { message -> app.appLockController.onAuthenticationFailed(message) },
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun PairedAppShell(
    credentials: StoredCredentials,
    activeRoute: EndpointRoute,
    overviewViewModel: OverviewViewModel,
    approvalsViewModel: ApprovalsViewModel,
    alertsViewModel: AlertsViewModel,
    policiesViewModel: PoliciesViewModel,
    totpVaultViewModel: TotpVaultViewModel,
    settingsViewModel: SettingsViewModel,
    pendingDeepLinkTab: String?,
    pendingSnapshotAlertId: String?,
    onConsumeDeepLink: () -> Unit,
    onSecureWindowRequiredChange: (Boolean) -> Unit,
    onRequestTotpBiometric: () -> Unit,
    onLockNow: () -> Unit,
) {
    var selectedTab by rememberSaveable { mutableStateOf(PairedDestination.OVERVIEW) }
    var showSettings by rememberSaveable { mutableStateOf(false) }
    val overviewState by overviewViewModel.uiState.collectAsStateWithLifecycle()
    val approvalsState by approvalsViewModel.uiState.collectAsStateWithLifecycle()
    val alertsState by alertsViewModel.uiState.collectAsStateWithLifecycle()

    LaunchedEffect(pendingDeepLinkTab, pendingSnapshotAlertId, alertsState.snapshots) {
        if (pendingDeepLinkTab == null && pendingSnapshotAlertId == null) return@LaunchedEffect
        when (pendingDeepLinkTab?.lowercase()) {
            "approvals" -> {
                showSettings = false
                selectedTab = PairedDestination.APPROVALS
                onConsumeDeepLink()
            }
            "alerts" -> {
                showSettings = false
                selectedTab = PairedDestination.ALERTS
                if (pendingSnapshotAlertId != null) {
                    val snap = alertsState.snapshots.firstOrNull { it.alertId == pendingSnapshotAlertId }
                    if (snap != null) {
                        alertsViewModel.openSnapshotViewer(snap)
                        onConsumeDeepLink()
                    } else if (alertsState.hasLoadedOnce) {
                        alertsViewModel.refresh(isUserPull = false)
                        onConsumeDeepLink()
                    }
                } else {
                    onConsumeDeepLink()
                }
            }
            "policies" -> {
                showSettings = false
                selectedTab = PairedDestination.POLICIES
                onConsumeDeepLink()
            }
            else -> onConsumeDeepLink()
        }
    }

    val approvalsBadgeCount = if (approvalsState.hasLoadedOnce) {
        approvalsState.totalBadgeCount
    } else {
        overviewState.pendingApprovalsCount + overviewState.unassignedAccountsCount
    }
    val alertsBadgeCount = if (alertsState.hasLoadedOnce) {
        alertsState.unackedAlertsCount
    } else {
        overviewState.unackedAlertsCount
    }

    val requireSecure = SecurityWindowPolicy.shouldApplyFlagSecure(
        isPaired = true,
        isUnlocked = true,
        isTotpScreenVisible = !showSettings && selectedTab == PairedDestination.TOTP,
        isSnapshotViewerOpen = alertsState.isSnapshotViewerOpen,
    )
    SideEffect {
        onSecureWindowRequiredChange(requireSecure)
    }
    LaunchedEffect(selectedTab, showSettings) {
        if (showSettings || selectedTab != PairedDestination.TOTP) {
            totpVaultViewModel.mask()
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                navigationIcon = {
                    if (showSettings) {
                        IconButton(onClick = { showSettings = false }) {
                            Icon(
                                imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                                contentDescription = "Back",
                            )
                        }
                    }
                },
                title = {
                    if (!showSettings && selectedTab == PairedDestination.OVERVIEW) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Image(
                                painter = painterResource(R.drawable.ic_tetherguard_badge),
                                contentDescription = "TetherGuard",
                                modifier = Modifier.size(28.dp),
                            )
                            Text("TetherGuard Overview")
                        }
                    } else {
                        Text(
                            text = if (showSettings) {
                                "Settings"
                            } else {
                                when (selectedTab) {
                                    PairedDestination.OVERVIEW -> "TetherGuard Overview"
                                    PairedDestination.APPROVALS -> "Approvals"
                                    PairedDestination.ALERTS -> "Safety & Alerts"
                                    PairedDestination.POLICIES -> "Policies & Audit"
                                    PairedDestination.TOTP -> "Offline Override"
                                }
                            }
                        )
                    }
                },
                actions = {
                    if (!showSettings) {
                        IconButton(onClick = { showSettings = true }) {
                            Icon(
                                imageVector = Icons.Default.Settings,
                                contentDescription = "Settings",
                            )
                        }
                    }
                    IconButton(onClick = onLockNow) {
                        Icon(
                            imageVector = Icons.Default.Lock,
                            contentDescription = "Lock app now",
                        )
                    }
                },
            )
        },
        bottomBar = {
            if (!showSettings) {
                NavigationBar {
                    NavigationBarItem(
                        selected = selectedTab == PairedDestination.OVERVIEW,
                        onClick = { selectedTab = PairedDestination.OVERVIEW },
                        icon = { Icon(Icons.Default.Dashboard, contentDescription = null) },
                        label = { Text(PairedDestination.OVERVIEW.label) },
                    )
                    NavigationBarItem(
                        selected = selectedTab == PairedDestination.APPROVALS,
                        onClick = { selectedTab = PairedDestination.APPROVALS },
                        icon = {
                            BadgedBox(
                                badge = {
                                    if (approvalsBadgeCount > 0) {
                                        Badge {
                                            Text(
                                                text = if (approvalsBadgeCount > 99) "99+" else approvalsBadgeCount.toString()
                                            )
                                        }
                                    }
                                }
                            ) {
                                Icon(Icons.Default.Inbox, contentDescription = null)
                            }
                        },
                        label = { Text(PairedDestination.APPROVALS.label) },
                    )
                    NavigationBarItem(
                        selected = selectedTab == PairedDestination.ALERTS,
                        onClick = { selectedTab = PairedDestination.ALERTS },
                        icon = {
                            BadgedBox(
                                badge = {
                                    if (alertsBadgeCount > 0) {
                                        Badge {
                                            Text(
                                                text = if (alertsBadgeCount > 99) "99+" else alertsBadgeCount.toString()
                                            )
                                        }
                                    }
                                }
                            ) {
                                Icon(Icons.Default.Notifications, contentDescription = null)
                            }
                        },
                        label = { Text(PairedDestination.ALERTS.label) },
                    )
                    NavigationBarItem(
                        selected = selectedTab == PairedDestination.POLICIES,
                        onClick = { selectedTab = PairedDestination.POLICIES },
                        icon = { Icon(Icons.Default.Tune, contentDescription = null) },
                        label = { Text(PairedDestination.POLICIES.label) },
                    )
                    NavigationBarItem(
                        selected = selectedTab == PairedDestination.TOTP,
                        onClick = { selectedTab = PairedDestination.TOTP },
                        icon = { Icon(Icons.Default.Key, contentDescription = null) },
                        label = { Text(PairedDestination.TOTP.label) },
                    )
                }
            }
        },
    ) { innerPadding ->
        if (showSettings) {
            SettingsScreen(
                credentials = credentials,
                activeRoute = activeRoute,
                viewModel = settingsViewModel,
                modifier = Modifier.padding(innerPadding),
            )
        } else {
            when (selectedTab) {
                PairedDestination.OVERVIEW -> {
                    OverviewScreen(
                        viewModel = overviewViewModel,
                        modifier = Modifier.padding(innerPadding),
                    )
                }
                PairedDestination.APPROVALS -> {
                    ApprovalsScreen(
                        viewModel = approvalsViewModel,
                        modifier = Modifier.padding(innerPadding),
                    )
                }
                PairedDestination.ALERTS -> {
                    AlertsScreen(
                        viewModel = alertsViewModel,
                        modifier = Modifier.padding(innerPadding),
                    )
                }
                PairedDestination.POLICIES -> {
                    PoliciesScreen(
                        viewModel = policiesViewModel,
                        modifier = Modifier.padding(innerPadding),
                    )
                }
                PairedDestination.TOTP -> {
                    TotpVaultScreen(
                        viewModel = totpVaultViewModel,
                        onRequestBiometricReveal = onRequestTotpBiometric,
                        modifier = Modifier.padding(innerPadding),
                    )
                }
            }
        }
    }
}
