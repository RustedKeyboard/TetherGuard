package com.rustedkeyboard.tetherguard.widget

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import com.rustedkeyboard.tetherguard.TetherGuardApp

class WidgetRefreshWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val app = applicationContext as? TetherGuardApp ?: return Result.failure()
        if (!app.secureStore.isPaired()) {
            WidgetUpdateHelper.updateAll(applicationContext)
            return Result.success()
        }
        val result = app.overviewRepository.refreshOverview()
        WidgetUpdateHelper.updateAll(
            context = applicationContext,
            statusBanner = if (result.isFailure) "Offline · cached" else null,
        )
        return if (result.isSuccess) Result.success() else Result.retry()
    }
}
