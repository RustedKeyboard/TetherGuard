package com.rustedkeyboard.tetherguard.push

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import com.rustedkeyboard.tetherguard.TetherGuardApp
import com.rustedkeyboard.tetherguard.data.api.GuardApiService
import com.rustedkeyboard.tetherguard.data.api.dto.ActionRequest
import com.rustedkeyboard.tetherguard.data.api.dto.ResolveApprovalRequest
import kotlinx.coroutines.CancellationException
import retrofit2.HttpException
import java.io.IOException

enum class ExecutionOutcome {
    SUCCESS,
    RETRY,
    PERMANENT_FAILURE,
}

data class ExecutionResult(
    val outcome: ExecutionOutcome,
    val statusTitle: String,
    val statusText: String,
)

/**
 * Pure, JVM-testable background executor invoked by [NotificationActionWorker] for shade
 * quick-actions (**Approve**, **Deny**, **Lock PC**) with transient error retry classification.
 */
class NotificationActionExecutor(
    private val apiServiceProvider: () -> GuardApiService,
    private val actorNameProvider: () -> String,
) {
    suspend fun execute(
        action: ShadeQuickAction,
        eventId: Long,
        profileId: String,
        machineId: String,
        title: String,
        runAttemptCount: Int,
        maxAttempts: Int = MAX_ATTEMPTS,
    ): ExecutionResult {
        val actorName = actorNameProvider().trim().ifEmpty { "Parent" }
        return try {
            val service = apiServiceProvider()
            when (action) {
                ShadeQuickAction.APPROVE -> {
                    if (eventId <= 0L) {
                        return ExecutionResult(
                            ExecutionOutcome.PERMANENT_FAILURE,
                            title,
                            "Invalid approval request ID",
                        )
                    }
                    service.resolveApproval(
                        id = eventId,
                        request = ResolveApprovalRequest(
                            decision = "approve",
                            permanentWhitelist = false,
                        ),
                    )
                    ExecutionResult(
                        ExecutionOutcome.SUCCESS,
                        title,
                        "Approved by $actorName",
                    )
                }
                ShadeQuickAction.DENY -> {
                    if (eventId <= 0L) {
                        return ExecutionResult(
                            ExecutionOutcome.PERMANENT_FAILURE,
                            title,
                            "Invalid approval request ID",
                        )
                    }
                    service.resolveApproval(
                        id = eventId,
                        request = ResolveApprovalRequest(decision = "deny"),
                    )
                    ExecutionResult(
                        ExecutionOutcome.SUCCESS,
                        title,
                        "Denied by $actorName",
                    )
                }
                ShadeQuickAction.LOCK_PC -> {
                    if (profileId.isBlank()) {
                        return ExecutionResult(
                            ExecutionOutcome.PERMANENT_FAILURE,
                            title,
                            "Missing kid profile for remote lock",
                        )
                    }
                    service.postKidAction(
                        profileId = profileId,
                        request = ActionRequest.Lock(
                            machineId = machineId.takeIf { it.isNotBlank() },
                            reason = "Locked from critical alert notification",
                        ),
                    )
                    ExecutionResult(
                        ExecutionOutcome.SUCCESS,
                        title,
                        "PC locked by $actorName",
                    )
                }
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: HttpException) {
            val code = e.code()
            val transient = code == 429 || code >= 500
            when {
                transient && runAttemptCount < maxAttempts -> ExecutionResult(
                    ExecutionOutcome.RETRY,
                    title,
                    "Retrying after temporary error (HTTP $code)...",
                )
                code == 409 -> ExecutionResult(
                    ExecutionOutcome.PERMANENT_FAILURE,
                    title,
                    "Already resolved",
                )
                code == 401 || code == 403 -> ExecutionResult(
                    ExecutionOutcome.PERMANENT_FAILURE,
                    title,
                    "Session expired or unauthorized — open TetherGuard",
                )
                else -> ExecutionResult(
                    ExecutionOutcome.PERMANENT_FAILURE,
                    title,
                    "Action failed (HTTP $code)",
                )
            }
        } catch (e: IOException) {
            if (runAttemptCount < maxAttempts) {
                ExecutionResult(
                    ExecutionOutcome.RETRY,
                    title,
                    "Server unreachable — will retry automatically",
                )
            } else {
                ExecutionResult(
                    ExecutionOutcome.PERMANENT_FAILURE,
                    title,
                    "Failed after retries — open TetherGuard",
                )
            }
        } catch (e: Exception) {
            ExecutionResult(
                ExecutionOutcome.PERMANENT_FAILURE,
                title,
                e.message?.takeIf { it.isNotBlank() } ?: "Action failed",
            )
        }
    }

    companion object {
        const val MAX_ATTEMPTS = 4
    }
}

class NotificationActionWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val app = applicationContext as? TetherGuardApp ?: return Result.failure()
        val actionRaw = inputData.getString(KEY_ACTION) ?: return Result.failure()
        val action = runCatching { ShadeQuickAction.valueOf(actionRaw) }.getOrNull()
            ?: return Result.failure()

        val notificationId = inputData.getInt(KEY_NOTIFICATION_ID, 0)
        val channelId = inputData.getString(KEY_CHANNEL_ID) ?: PushChannelRouter.CHANNEL_APPROVALS
        val eventId = inputData.getLong(KEY_EVENT_ID, 0L)
        val machineId = inputData.getString(KEY_MACHINE_ID).orEmpty()
        val profileId = inputData.getString(KEY_PROFILE_ID).orEmpty()
        val title = inputData.getString(KEY_TITLE) ?: "TetherGuard"

        val executor = NotificationActionExecutor(
            apiServiceProvider = { app.apiClientFactory.apiService() },
            actorNameProvider = {
                val creds = app.secureStore.credentials.value
                creds.parentDisplayName ?: creds.parentId ?: "Parent"
            },
        )

        val result = executor.execute(
            action = action,
            eventId = eventId,
            profileId = profileId,
            machineId = machineId,
            title = title,
            runAttemptCount = runAttemptCount,
        )

        return when (result.outcome) {
            ExecutionOutcome.SUCCESS -> {
                PushNotificationDispatcher.updateNotificationStatus(
                    context = applicationContext,
                    notificationId = notificationId,
                    channelId = channelId,
                    title = result.statusTitle,
                    statusText = result.statusText,
                )
                Result.success()
            }
            ExecutionOutcome.RETRY -> Result.retry()
            ExecutionOutcome.PERMANENT_FAILURE -> {
                PushNotificationDispatcher.updateNotificationStatus(
                    context = applicationContext,
                    notificationId = notificationId,
                    channelId = channelId,
                    title = result.statusTitle,
                    statusText = result.statusText,
                )
                Result.failure()
            }
        }
    }

    companion object {
        const val KEY_ACTION = "action"
        const val KEY_NOTIFICATION_ID = "notification_id"
        const val KEY_CHANNEL_ID = "channel_id"
        const val KEY_EVENT_ID = "event_id"
        const val KEY_EVENT_KIND = "event_kind"
        const val KEY_MACHINE_ID = "machine_id"
        const val KEY_PROFILE_ID = "profile_id"
        const val KEY_TITLE = "title"
    }
}
