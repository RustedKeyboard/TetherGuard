package com.rustedkeyboard.tetherguard.widget

import com.rustedkeyboard.tetherguard.data.api.GuardApiService
import com.rustedkeyboard.tetherguard.data.api.dto.ActionRequest
import com.rustedkeyboard.tetherguard.data.repo.OverviewDataSource
import kotlinx.coroutines.CancellationException
import retrofit2.HttpException
import java.io.IOException

enum class WidgetQuickAction {
    LOCK,
    BONUS_30M,
}

enum class WidgetExecutionOutcome {
    SUCCESS,
    RETRY,
    PERMANENT_FAILURE,
}

data class WidgetExecutionResult(
    val outcome: WidgetExecutionOutcome,
    val message: String,
)

/**
 * Pure JVM-testable executor invoked by [WidgetActionWorker] for Home Screen widget actions.
 */
class WidgetActionExecutor(
    private val apiServiceProvider: () -> GuardApiService,
    private val overviewRepository: OverviewDataSource,
    private val actorNameProvider: () -> String,
) {
    suspend fun execute(
        action: WidgetQuickAction,
        profileId: String,
        kidName: String,
        runAttemptCount: Int,
        maxAttempts: Int = MAX_ATTEMPTS,
    ): WidgetExecutionResult {
        if (profileId.isBlank()) {
            return WidgetExecutionResult(
                WidgetExecutionOutcome.PERMANENT_FAILURE,
                "Missing kid profile for widget action",
            )
        }
        val cleanKid = kidName.trim().ifEmpty { profileId }
        val actor = actorNameProvider().trim().ifEmpty { "Parent" }

        return try {
            val service = apiServiceProvider()
            val message = when (action) {
                WidgetQuickAction.LOCK -> {
                    service.postKidAction(
                        profileId = profileId,
                        request = ActionRequest.Lock(reason = "Locked from Home Screen widget"),
                    )
                    "Locked $cleanKid (by $actor)"
                }
                WidgetQuickAction.BONUS_30M -> {
                    service.postKidAction(
                        profileId = profileId,
                        request = ActionRequest.GrantBonus(minutes = BONUS_MINUTES),
                    )
                    "+${BONUS_MINUTES}m granted to $cleanKid"
                }
            }
            // Best-effort refresh so Room cache & widget reflect updated state right away.
            runCatching { overviewRepository.refreshOverview() }
            WidgetExecutionResult(WidgetExecutionOutcome.SUCCESS, message)
        } catch (e: CancellationException) {
            throw e
        } catch (e: HttpException) {
            val code = e.code()
            val transient = code == 429 || code >= 500
            when {
                transient && runAttemptCount < maxAttempts -> WidgetExecutionResult(
                    WidgetExecutionOutcome.RETRY,
                    "Temporary error (HTTP $code) — retrying",
                )
                code == 401 || code == 403 -> WidgetExecutionResult(
                    WidgetExecutionOutcome.PERMANENT_FAILURE,
                    "Session expired — open TetherGuard",
                )
                code == 404 -> WidgetExecutionResult(
                    WidgetExecutionOutcome.PERMANENT_FAILURE,
                    "Kid profile not found",
                )
                else -> WidgetExecutionResult(
                    WidgetExecutionOutcome.PERMANENT_FAILURE,
                    "Widget action failed (HTTP $code)",
                )
            }
        } catch (e: IOException) {
            if (runAttemptCount < maxAttempts) {
                WidgetExecutionResult(
                    WidgetExecutionOutcome.RETRY,
                    "Server unreachable — will retry",
                )
            } else {
                WidgetExecutionResult(
                    WidgetExecutionOutcome.PERMANENT_FAILURE,
                    "Failed to reach server",
                )
            }
        } catch (e: Exception) {
            WidgetExecutionResult(
                WidgetExecutionOutcome.PERMANENT_FAILURE,
                e.message?.takeIf { it.isNotBlank() } ?: "Widget action failed",
            )
        }
    }

    companion object {
        const val BONUS_MINUTES = 30
        const val MAX_ATTEMPTS = 4
    }
}
