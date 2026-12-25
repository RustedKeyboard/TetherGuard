package com.rustedkeyboard.tetherguard.widget

import android.content.Context
import android.content.Intent
import androidx.compose.runtime.Composable
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.glance.Button
import androidx.glance.GlanceId
import androidx.glance.GlanceModifier
import androidx.glance.GlanceTheme
import androidx.glance.action.ActionParameters
import androidx.glance.action.actionParametersOf
import androidx.glance.action.actionStartActivity
import androidx.glance.action.clickable
import androidx.glance.appwidget.GlanceAppWidget
import androidx.glance.appwidget.action.ActionCallback
import androidx.glance.appwidget.action.actionRunCallback
import androidx.glance.appwidget.action.actionStartActivity
import androidx.glance.appwidget.cornerRadius
import androidx.glance.appwidget.provideContent
import androidx.glance.background
import androidx.glance.layout.Alignment
import androidx.glance.layout.Column
import androidx.glance.layout.Row
import androidx.glance.layout.Spacer
import androidx.glance.layout.fillMaxSize
import androidx.glance.layout.fillMaxWidth
import androidx.glance.layout.height
import androidx.glance.layout.padding
import androidx.glance.layout.width
import androidx.glance.text.FontWeight
import androidx.glance.text.Text
import androidx.glance.text.TextStyle
import com.rustedkeyboard.tetherguard.MainActivity
import com.rustedkeyboard.tetherguard.TetherGuardApp

private val PARAM_ACTION = ActionParameters.Key<String>("widget_action")
private val PARAM_PROFILE_ID = ActionParameters.Key<String>("widget_profile_id")
private val PARAM_KID_NAME = ActionParameters.Key<String>("widget_kid_name")

class TetherGuardWidget : GlanceAppWidget() {

    override suspend fun provideGlance(context: Context, id: GlanceId) {
        val app = context.applicationContext as? TetherGuardApp
        val creds = app?.secureStore?.credentials?.value
        val snapshot = app?.overviewCacheStore?.load()
        val uiState = KidWidgetStateMapper.map(
            isPaired = creds?.isPaired == true,
            snapshot = snapshot,
            selectedProfileIds = creds?.widgetSelectedProfileIds.orEmpty(),
            nowMs = System.currentTimeMillis(),
            statusBanner = WidgetUpdateHelper.lastStatusBanner,
        )
        val requireBiometric = creds?.let(KidWidgetStateMapper::shouldRequireBiometric) ?: true

        provideContent {
            GlanceTheme {
                WidgetContent(
                    context = context,
                    uiState = uiState,
                    requireBiometric = requireBiometric,
                )
            }
        }
    }
}

@Composable
private fun WidgetContent(
    context: Context,
    uiState: KidWidgetUiState,
    requireBiometric: Boolean,
) {
    Column(
        modifier = GlanceModifier
            .fillMaxSize()
            .background(GlanceTheme.colors.surface)
            .cornerRadius(16.dp)
            .padding(12.dp),
    ) {
        Row(
            modifier = GlanceModifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = "TetherGuard",
                style = TextStyle(
                    color = GlanceTheme.colors.onSurface,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold,
                ),
                modifier = GlanceModifier
                    .defaultWeight()
                    .clickable(actionStartActivity<MainActivity>()),
            )
            if (uiState.isPaired) {
                Text(
                    text = uiState.lastUpdatedLabel,
                    style = TextStyle(
                        color = GlanceTheme.colors.onSurfaceVariant,
                        fontSize = 11.sp,
                    ),
                )
                Spacer(modifier = GlanceModifier.width(8.dp))
                Text(
                    text = "Refresh",
                    style = TextStyle(
                        color = GlanceTheme.colors.primary,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Medium,
                    ),
                    modifier = GlanceModifier.clickable(actionRunCallback<WidgetRefreshCallback>()),
                )
            }
        }

        if (!uiState.statusBanner.isNullOrBlank()) {
            Spacer(modifier = GlanceModifier.height(4.dp))
            Text(
                text = uiState.statusBanner,
                style = TextStyle(
                    color = GlanceTheme.colors.primary,
                    fontSize = 11.sp,
                ),
                maxLines = 1,
            )
        }

        Spacer(modifier = GlanceModifier.height(8.dp))

        when {
            !uiState.isPaired -> {
                Column(
                    modifier = GlanceModifier.fillMaxSize(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Text(
                        text = "Device not paired yet",
                        style = TextStyle(
                            color = GlanceTheme.colors.onSurfaceVariant,
                            fontSize = 13.sp,
                        ),
                    )
                    Spacer(modifier = GlanceModifier.height(8.dp))
                    Button(
                        text = "Open TetherGuard to pair",
                        onClick = actionStartActivity<MainActivity>(),
                    )
                }
            }
            uiState.rows.isEmpty() -> {
                Column(
                    modifier = GlanceModifier.fillMaxSize(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Text(
                        text = "No kid profiles synced yet",
                        style = TextStyle(
                            color = GlanceTheme.colors.onSurfaceVariant,
                            fontSize = 13.sp,
                        ),
                    )
                    Spacer(modifier = GlanceModifier.height(8.dp))
                    Button(
                        text = "Open Dashboard",
                        onClick = actionStartActivity<MainActivity>(),
                    )
                }
            }
            else -> {
                uiState.rows.forEachIndexed { idx, row ->
                    KidWidgetItemRow(
                        context = context,
                        row = row,
                        requireBiometric = requireBiometric,
                    )
                    if (idx < uiState.rows.lastIndex) {
                        Spacer(modifier = GlanceModifier.height(6.dp))
                    }
                }
            }
        }
    }
}

@Composable
private fun KidWidgetItemRow(
    context: Context,
    row: KidWidgetRow,
    requireBiometric: Boolean,
) {
    val dot = if (row.online) "●" else "○"
    val lockAction = if (requireBiometric) {
        actionStartActivity(
            Intent(context, WidgetActionConfirmActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
                putExtra(WidgetActionConfirmActivity.EXTRA_ACTION, WidgetQuickAction.LOCK.name)
                putExtra(WidgetActionConfirmActivity.EXTRA_PROFILE_ID, row.profileId)
                putExtra(WidgetActionConfirmActivity.EXTRA_KID_NAME, row.displayName)
            }
        )
    } else {
        actionRunCallback<WidgetQuickActionCallback>(
            actionParametersOf(
                PARAM_ACTION to WidgetQuickAction.LOCK.name,
                PARAM_PROFILE_ID to row.profileId,
                PARAM_KID_NAME to row.displayName,
            )
        )
    }
    val bonusAction = if (requireBiometric) {
        actionStartActivity(
            Intent(context, WidgetActionConfirmActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
                putExtra(WidgetActionConfirmActivity.EXTRA_ACTION, WidgetQuickAction.BONUS_30M.name)
                putExtra(WidgetActionConfirmActivity.EXTRA_PROFILE_ID, row.profileId)
                putExtra(WidgetActionConfirmActivity.EXTRA_KID_NAME, row.displayName)
            }
        )
    } else {
        actionRunCallback<WidgetQuickActionCallback>(
            actionParametersOf(
                PARAM_ACTION to WidgetQuickAction.BONUS_30M.name,
                PARAM_PROFILE_ID to row.profileId,
                PARAM_KID_NAME to row.displayName,
            )
        )
    }

    Row(
        modifier = GlanceModifier
            .fillMaxWidth()
            .background(GlanceTheme.colors.surfaceVariant)
            .cornerRadius(10.dp)
            .padding(horizontal = 8.dp, vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(modifier = GlanceModifier.defaultWeight()) {
            Text(
                text = "$dot ${row.displayName}",
                style = TextStyle(
                    color = GlanceTheme.colors.onSurface,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Medium,
                ),
                maxLines = 1,
            )
            Text(
                text = "${row.remainingLabel} · ${row.subtitle}",
                style = TextStyle(
                    color = GlanceTheme.colors.onSurfaceVariant,
                    fontSize = 11.sp,
                ),
                maxLines = 1,
            )
        }
        Spacer(modifier = GlanceModifier.width(4.dp))
        Button(
            text = "Lock",
            onClick = lockAction,
        )
        Spacer(modifier = GlanceModifier.width(4.dp))
        Button(
            text = "+30m",
            onClick = bonusAction,
        )
    }
}

class WidgetRefreshCallback : ActionCallback {
    override suspend fun onAction(
        context: Context,
        glanceId: GlanceId,
        parameters: ActionParameters,
    ) {
        WidgetUpdateHelper.enqueueRefresh(context)
    }
}

class WidgetQuickActionCallback : ActionCallback {
    override suspend fun onAction(
        context: Context,
        glanceId: GlanceId,
        parameters: ActionParameters,
    ) {
        val actionRaw = parameters[PARAM_ACTION] ?: return
        val action = runCatching { WidgetQuickAction.valueOf(actionRaw) }.getOrNull() ?: return
        val profileId = parameters[PARAM_PROFILE_ID] ?: return
        val kidName = parameters[PARAM_KID_NAME].orEmpty()
        WidgetUpdateHelper.enqueueWidgetAction(
            context = context,
            action = action,
            profileId = profileId,
            kidName = kidName,
        )
    }
}
