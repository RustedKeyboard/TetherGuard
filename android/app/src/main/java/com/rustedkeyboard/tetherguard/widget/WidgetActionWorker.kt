package com.rustedkeyboard.tetherguard.widget

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import com.rustedkeyboard.tetherguard.TetherGuardApp

class WidgetActionWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val app = applicationContext as? TetherGuardApp ?: return Result.failure()
        if (!app.secureStore.isPaired()) {
            WidgetUpdateHelper.updateAll(applicationContext)
            return Result.failure()
        }

        val actionRaw = inputData.getString(KEY_ACTION) ?: return Result.failure()
        val action = runCatching { WidgetQuickAction.valueOf(actionRaw) }.getOrNull()
            ?: return Result.failure()
        val profileId = inputData.getString(KEY_PROFILE_ID).orEmpty()
        val kidName = inputData.getString(KEY_KID_NAME).orEmpty()

        val executor = WidgetActionExecutor(
            apiServiceProvider = { app.apiClientFactory.apiService() },
            overviewRepository = app.overviewRepository,
            actorNameProvider = {
                val creds = app.secureStore.credentials.value
                creds.parentDisplayName ?: creds.parentId ?: "Parent"
            },
        )

        val result = executor.execute(
            action = action,
            profileId = profileId,
            kidName = kidName,
            runAttemptCount = runAttemptCount,
        )

        WidgetUpdateHelper.updateAll(applicationContext, statusBanner = result.message)

        return when (result.outcome) {
            WidgetExecutionOutcome.SUCCESS -> Result.success()
            WidgetExecutionOutcome.RETRY -> Result.retry()
            WidgetExecutionOutcome.PERMANENT_FAILURE -> Result.failure()
        }
    }

    companion object {
        const val KEY_ACTION = "widget_action"
        const val KEY_PROFILE_ID = "widget_profile_id"
        const val KEY_KID_NAME = "widget_kid_name"
    }
}
