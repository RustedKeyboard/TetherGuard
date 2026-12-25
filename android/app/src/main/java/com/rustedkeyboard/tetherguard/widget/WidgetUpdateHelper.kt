package com.rustedkeyboard.tetherguard.widget

import android.content.Context
import androidx.glance.appwidget.updateAll
import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.workDataOf
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import java.util.concurrent.TimeUnit

object WidgetUpdateHelper {
    private const val PERIODIC_REFRESH_WORK_NAME = "tetherguard_widget_periodic_refresh"
    private const val MANUAL_REFRESH_WORK_NAME = "tetherguard_widget_manual_refresh"
    private val updateScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    @Volatile
    var lastStatusBanner: String? = null
        private set

    suspend fun updateAll(context: Context, statusBanner: String? = null) {
        lastStatusBanner = statusBanner
        runCatching {
            TetherGuardWidget().updateAll(context.applicationContext)
        }
    }

    fun requestAsyncUpdate(context: Context, statusBanner: String? = null) {
        val appContext = context.applicationContext
        updateScope.launch {
            updateAll(appContext, statusBanner)
        }
    }

    fun enqueueRefresh(context: Context) {
        val request = OneTimeWorkRequestBuilder<WidgetRefreshWorker>()
            .setConstraints(
                Constraints.Builder()
                    .setRequiredNetworkType(NetworkType.CONNECTED)
                    .build()
            )
            .build()
        WorkManager.getInstance(context.applicationContext).enqueueUniqueWork(
            MANUAL_REFRESH_WORK_NAME,
            ExistingWorkPolicy.REPLACE,
            request,
        )
    }

    fun schedulePeriodicRefresh(context: Context) {
        val request = PeriodicWorkRequestBuilder<WidgetRefreshWorker>(15, TimeUnit.MINUTES)
            .setConstraints(
                Constraints.Builder()
                    .setRequiredNetworkType(NetworkType.CONNECTED)
                    .build()
            )
            .build()
        WorkManager.getInstance(context.applicationContext).enqueueUniquePeriodicWork(
            PERIODIC_REFRESH_WORK_NAME,
            ExistingPeriodicWorkPolicy.KEEP,
            request,
        )
    }

    fun cancelPeriodicRefresh(context: Context) {
        WorkManager.getInstance(context.applicationContext)
            .cancelUniqueWork(PERIODIC_REFRESH_WORK_NAME)
    }

    fun enqueueWidgetAction(
        context: Context,
        action: WidgetQuickAction,
        profileId: String,
        kidName: String,
    ) {
        val input = workDataOf(
            WidgetActionWorker.KEY_ACTION to action.name,
            WidgetActionWorker.KEY_PROFILE_ID to profileId,
            WidgetActionWorker.KEY_KID_NAME to kidName,
        )
        val request = OneTimeWorkRequestBuilder<WidgetActionWorker>()
            .setInputData(input)
            .setConstraints(
                Constraints.Builder()
                    .setRequiredNetworkType(NetworkType.CONNECTED)
                    .build()
            )
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 15, TimeUnit.SECONDS)
            .build()
        WorkManager.getInstance(context.applicationContext).enqueue(request)
    }
}
