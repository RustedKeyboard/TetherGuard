package com.rustedkeyboard.tetherguard.widget

import android.content.Context
import androidx.glance.appwidget.GlanceAppWidget
import androidx.glance.appwidget.GlanceAppWidgetReceiver

class TetherGuardWidgetReceiver : GlanceAppWidgetReceiver() {
    override val glanceAppWidget: GlanceAppWidget = TetherGuardWidget()

    override fun onEnabled(context: Context) {
        super.onEnabled(context)
        WidgetUpdateHelper.schedulePeriodicRefresh(context)
        WidgetUpdateHelper.enqueueRefresh(context)
    }

    override fun onDisabled(context: Context) {
        super.onDisabled(context)
        WidgetUpdateHelper.cancelPeriodicRefresh(context)
    }
}
