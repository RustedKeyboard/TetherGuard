package com.rustedkeyboard.tetherguard.security

/**
 * Pure policy determining when `WindowManager.LayoutParams.FLAG_SECURE` must be enforced
 * to block screenshots, screen recording, and recents thumbnails.
 */
object SecurityWindowPolicy {
    fun shouldApplyFlagSecure(
        isPaired: Boolean,
        isUnlocked: Boolean,
        isTotpScreenVisible: Boolean,
        isSnapshotViewerOpen: Boolean,
    ): Boolean {
        return !isPaired || !isUnlocked || isTotpScreenVisible || isSnapshotViewerOpen
    }
}
