package com.rustedkeyboard.tetherguard

import android.app.Application
import android.os.SystemClock
import com.rustedkeyboard.tetherguard.data.api.AndroidNetworkStateProvider
import com.rustedkeyboard.tetherguard.data.api.Clock
import com.rustedkeyboard.tetherguard.data.api.GuardApiClientFactory
import com.rustedkeyboard.tetherguard.data.api.GuardWebSocketManager
import com.rustedkeyboard.tetherguard.data.local.AlertsCacheStore
import com.rustedkeyboard.tetherguard.data.local.ApprovalsCacheStore
import com.rustedkeyboard.tetherguard.data.local.GuardDatabase
import com.rustedkeyboard.tetherguard.data.local.OverviewCacheStore
import com.rustedkeyboard.tetherguard.data.local.PoliciesCacheStore
import com.rustedkeyboard.tetherguard.data.local.RoomAlertsCacheStore
import com.rustedkeyboard.tetherguard.data.local.RoomApprovalsCacheStore
import com.rustedkeyboard.tetherguard.data.local.RoomOverviewCacheStore
import com.rustedkeyboard.tetherguard.data.local.RoomPoliciesCacheStore
import com.rustedkeyboard.tetherguard.data.local.SecureStore
import com.rustedkeyboard.tetherguard.data.repo.AlertsRepository
import com.rustedkeyboard.tetherguard.data.repo.ApprovalsRepository
import com.rustedkeyboard.tetherguard.data.repo.OverviewRepository
import com.rustedkeyboard.tetherguard.data.repo.PairingRepository
import com.rustedkeyboard.tetherguard.data.repo.PoliciesRepository
import com.rustedkeyboard.tetherguard.push.PersistentWebSocketService
import com.rustedkeyboard.tetherguard.push.PushNotificationChannels
import com.rustedkeyboard.tetherguard.push.UnifiedPushManager
import com.rustedkeyboard.tetherguard.security.AppLockController
import com.rustedkeyboard.tetherguard.widget.WidgetUpdateHelper

class TetherGuardApp : Application() {
    lateinit var secureStore: SecureStore
        private set

    lateinit var guardDatabase: GuardDatabase
        private set

    lateinit var overviewCacheStore: OverviewCacheStore
        private set

    lateinit var approvalsCacheStore: ApprovalsCacheStore
        private set

    lateinit var alertsCacheStore: AlertsCacheStore
        private set

    lateinit var policiesCacheStore: PoliciesCacheStore
        private set

    lateinit var apiClientFactory: GuardApiClientFactory
        private set

    lateinit var webSocketManager: GuardWebSocketManager
        private set

    lateinit var overviewRepository: OverviewRepository
        private set

    lateinit var approvalsRepository: ApprovalsRepository
        private set

    lateinit var alertsRepository: AlertsRepository
        private set

    lateinit var policiesRepository: PoliciesRepository
        private set

    lateinit var pairingRepository: PairingRepository
        private set

    lateinit var appLockController: AppLockController
        private set

    override fun onCreate() {
        super.onCreate()
        PushNotificationChannels.ensureChannels(this)
        val networkStateProvider = AndroidNetworkStateProvider(this)
        secureStore = SecureStore.createAndroid(this)
        guardDatabase = GuardDatabase.create(this)
        val cacheCipher = secureStore.createRoomPayloadCipher()
        overviewCacheStore = RoomOverviewCacheStore(guardDatabase.overviewCacheDao(), cacheCipher)
        approvalsCacheStore = RoomApprovalsCacheStore(guardDatabase.approvalsCacheDao(), cacheCipher)
        alertsCacheStore = RoomAlertsCacheStore(guardDatabase.alertsCacheDao(), cacheCipher)
        policiesCacheStore = RoomPoliciesCacheStore(guardDatabase.policiesCacheDao(), cacheCipher)
        apiClientFactory = GuardApiClientFactory(
            secureStore = secureStore,
            networkStateProvider = networkStateProvider,
        )
        webSocketManager = GuardWebSocketManager(
            wsClientProvider = { apiClientFactory.webSocketClient() },
            isPairedProvider = { secureStore.isPaired() },
        )
        overviewRepository = OverviewRepository(
            apiServiceProvider = { apiClientFactory.apiService() },
            cacheStore = overviewCacheStore,
            onSnapshotUpdated = { WidgetUpdateHelper.requestAsyncUpdate(this) },
        )
        approvalsRepository = ApprovalsRepository(
            apiServiceProvider = { apiClientFactory.apiService() },
            cacheStore = approvalsCacheStore,
        )
        alertsRepository = AlertsRepository(
            apiServiceProvider = { apiClientFactory.apiService() },
            cacheStore = alertsCacheStore,
            secureStore = secureStore,
        )
        policiesRepository = PoliciesRepository(
            apiServiceProvider = { apiClientFactory.apiService() },
            cacheStore = policiesCacheStore,
        )
        pairingRepository = PairingRepository(
            secureStore = secureStore,
            apiClientFactory = apiClientFactory,
            networkStateProvider = networkStateProvider,
            onLocalDataCleared = {
                PersistentWebSocketService.stop(this)
                secureStore.credentials.value.let { creds ->
                    creds.unifiedPushDistributor?.let { dist ->
                        runCatching { UnifiedPushManager.unregister(this, dist, creds.unifiedPushToken) }
                    }
                }
                webSocketManager.stop()
                overviewCacheStore.clear()
                approvalsCacheStore.clear()
                alertsCacheStore.clear()
                policiesCacheStore.clear()
                WidgetUpdateHelper.requestAsyncUpdate(this)
            },
        )
        appLockController = AppLockController(
            clock = Clock { SystemClock.elapsedRealtime() },
            isPairedProvider = { secureStore.isPaired() },
            gracePeriodSecsProvider = { secureStore.credentials.value.biometricGracePeriodSecs },
        )
        if (secureStore.isPaired() && secureStore.credentials.value.persistentWebSocketEnabled) {
            PersistentWebSocketService.start(this)
        }
    }
}
