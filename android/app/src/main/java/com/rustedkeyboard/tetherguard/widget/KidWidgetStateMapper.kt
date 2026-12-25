package com.rustedkeyboard.tetherguard.widget

import com.rustedkeyboard.tetherguard.data.local.CachedOverviewSnapshot
import com.rustedkeyboard.tetherguard.data.local.StoredCredentials
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale

data class KidWidgetRow(
    val profileId: String,
    val displayName: String,
    val online: Boolean,
    val isLocked: Boolean,
    val curfewActive: Boolean,
    val homeworkActive: Boolean,
    val remainingLabel: String,
    val subtitle: String,
)

data class KidWidgetUiState(
    val isPaired: Boolean,
    val rows: List<KidWidgetRow> = emptyList(),
    val lastUpdatedLabel: String = "",
    val statusBanner: String? = null,
)

/**
 * Pure JVM-testable mapper producing Glance widget UI state from cached overview data
 * and user-selected kid profiles.
 */
object KidWidgetStateMapper {

    private val TIME_FORMATTER: DateTimeFormatter =
        DateTimeFormatter.ofPattern("HH:mm", Locale.getDefault())

    fun shouldRequireBiometric(credentials: StoredCredentials): Boolean {
        return credentials.widgetRequireBiometricConfirm
    }

    fun formatRemainingLabel(
        remainingMinutes: Int?,
        online: Boolean,
        isLocked: Boolean,
        curfewActive: Boolean,
    ): String {
        return when {
            isLocked -> "Locked"
            curfewActive -> "Curfew"
            remainingMinutes != null -> formatMinutesLeft(remainingMinutes)
            online -> "Online"
            else -> "Offline"
        }
    }

    fun map(
        isPaired: Boolean,
        snapshot: CachedOverviewSnapshot?,
        selectedProfileIds: List<String>,
        nowMs: Long,
        statusBanner: String? = null,
        maxRows: Int = 3,
    ): KidWidgetUiState {
        if (!isPaired) {
            return KidWidgetUiState(
                isPaired = false,
                statusBanner = statusBanner,
            )
        }
        val overview = snapshot?.overview
        if (overview == null || overview.profiles.isEmpty()) {
            return KidWidgetUiState(
                isPaired = true,
                rows = emptyList(),
                lastUpdatedLabel = "Syncing...",
                statusBanner = statusBanner,
            )
        }

        val profilesById = overview.profiles.associateBy { it.profileId }
        val filteredProfiles = if (selectedProfileIds.isNotEmpty()) {
            val matched = selectedProfileIds.mapNotNull { profilesById[it] }
            matched.ifEmpty { overview.profiles }
        } else {
            overview.profiles
        }

        val rows = filteredProfiles.take(maxRows.coerceAtLeast(1)).map { profile ->
            val live = overview.kidLiveStatus[profile.profileId]
            val online = live?.online == true
            val isLocked = live?.isLocked == true
            val curfewActive = live?.curfewActive == true
            val homeworkActive = live?.homeworkModeActive ?: profile.homeworkMode.enabledManual
            val remainingLabel = formatRemainingLabel(
                remainingMinutes = live?.remainingMinutes,
                online = online,
                isLocked = isLocked,
                curfewActive = curfewActive,
            )
            val pcText = when {
                !live?.activePcs.isNullOrEmpty() -> live!!.activePcs.joinToString(", ")
                !live?.boundPcs.isNullOrEmpty() -> live!!.boundPcs.first()
                online -> "Active PC"
                else -> "Offline"
            }
            val tags = buildList {
                add(pcText)
                if (homeworkActive) add("Homework")
                if (profile.trustMode) add("Trust")
                if (profile.holidayOverrideActive) add("Holiday")
            }
            KidWidgetRow(
                profileId = profile.profileId,
                displayName = profile.displayName,
                online = online,
                isLocked = isLocked,
                curfewActive = curfewActive,
                homeworkActive = homeworkActive,
                remainingLabel = remainingLabel,
                subtitle = tags.joinToString(" · "),
            )
        }

        val updatedMs = snapshot.updatedAtMs.takeIf { it > 0L } ?: nowMs
        val updatedLabel = runCatching {
            val timeStr = Instant.ofEpochMilli(updatedMs)
                .atZone(ZoneId.systemDefault())
                .format(TIME_FORMATTER)
            "Updated $timeStr"
        }.getOrDefault("Updated")

        return KidWidgetUiState(
            isPaired = true,
            rows = rows,
            lastUpdatedLabel = updatedLabel,
            statusBanner = statusBanner,
        )
    }

    private fun formatMinutesLeft(minutes: Int): String {
        val safe = minutes.coerceAtLeast(0)
        return if (safe >= 60) {
            val h = safe / 60
            val m = safe % 60
            if (m == 0) "${h}h left" else "${h}h ${m}m left"
        } else {
            "${safe}m left"
        }
    }
}
