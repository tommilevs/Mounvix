package com.mounvix.app.data.folderpair

import java.util.concurrent.atomic.AtomicBoolean

/** Fresh local metadata provided explicitly by a future consumer. No
 * automatic read, grant acquisition or route discovery. Not loggable data.
 */
internal class LiveForegroundCurrent(
    val profile: LiveProfileIdentity?,
    val enrollment: LiveConfigRead,
    val localReadGrantVerified: Boolean,
    val history: FolderPairState?
)

internal enum class LiveForegroundBlock {
    REVIEW_REQUIRED, CONFIRMATION_REQUIRED, REVIEW_USED, REVIEW_EXPIRED,
    PROFILE_CHANGED, ENROLLMENT_UNAVAILABLE, ENROLLMENT_CHANGED,
    LOCAL_GRANT_UNVERIFIED, HISTORY_UNVERIFIED, HISTORY_CHANGED,
    ADMISSION_REQUIRED, ADMISSION_NOT_CONSUMED, CANCELLED,
    METADATA_UNAVAILABLE, PREVIEW_UNAVAILABLE, RESULT_STALE, DISPLAY_UNAVAILABLE
}

internal sealed interface LiveForegroundReviewResult {
    data class Reviewed(val review: LiveForegroundReview) : LiveForegroundReviewResult
    data class Blocked(val reason: LiveForegroundBlock) : LiveForegroundReviewResult
}

/** A one-use association of an explicitly reviewed local snapshot, not an
 * admission, capability or permission. No persistence or background retry.
 */
internal class LiveForegroundReview private constructor(
    private val profile: LiveProfileIdentity,
    private val config: LiveFolderPairConfig,
    private val enrollmentDigest: String,
    private val historyRevision: Long,
    private val reviewedAtMs: Long
) {
    private val used = AtomicBoolean(false)
    internal fun claim() = used.compareAndSet(false, true)
    internal fun validAt(nowMs: Long) =
        nowMs >= reviewedAtMs && nowMs - reviewedAtMs < REVIEW_LIFETIME_MS

    internal fun validate(current: LiveForegroundCurrent): LiveForegroundBlock? =
        checkForegroundCurrent(profile, config, historyRevision, current)
            ?: if (enrollmentFingerprint(config) != enrollmentDigest) LiveForegroundBlock.ENROLLMENT_CHANGED else null

    companion object {
        private const val REVIEW_LIFETIME_MS = 120_000L

        fun review(expectedProfile: LiveProfileIdentity, expectedPair: LiveFolderPairConfig,
                   current: LiveForegroundCurrent, explicitReview: Boolean, nowMs: Long): LiveForegroundReviewResult {
            if (!explicitReview) return LiveForegroundReviewResult.Blocked(LiveForegroundBlock.REVIEW_REQUIRED)
            if (nowMs < 0) return LiveForegroundReviewResult.Blocked(LiveForegroundBlock.REVIEW_EXPIRED)
            checkForegroundCurrent(expectedProfile, expectedPair, null, current)?.let {
                return LiveForegroundReviewResult.Blocked(it)
            }
            return LiveForegroundReviewResult.Reviewed(LiveForegroundReview(expectedProfile, expectedPair,
                enrollmentFingerprint(expectedPair), checkNotNull(current.history).revision, nowMs))
        }
    }
}

private fun checkForegroundCurrent(
    profile: LiveProfileIdentity,
    config: LiveFolderPairConfig,
    expectedHistoryRevision: Long?,
    current: LiveForegroundCurrent
): LiveForegroundBlock? {
    if (current.profile != profile || !config.matchesProfile(profile)) return LiveForegroundBlock.PROFILE_CHANGED
    if (current.enrollment !is LiveConfigRead.Saved) return LiveForegroundBlock.ENROLLMENT_UNAVAILABLE
    if (current.enrollment.config != config) return LiveForegroundBlock.ENROLLMENT_CHANGED
    if (!current.localReadGrantVerified) return LiveForegroundBlock.LOCAL_GRANT_UNVERIFIED
    val history = current.history ?: return LiveForegroundBlock.HISTORY_UNVERIFIED
    if (!verifiedLiveHistory(history, config.identity, expectedHistoryRevision ?: history.revision))
        return LiveForegroundBlock.HISTORY_CHANGED
    return null
}

/** Injection only. There is deliberately no default port, Android facade
 * construction, trusted-route issuer or production caller. An actual future
 * read-only facade must use the existing runner to consume the admission.
 */
internal fun interface ForegroundReadOnlyPreviewPort {
    fun preview(config: LiveFolderPairConfig, admission: LivePreviewAdmission,
                history: FolderPairState, cancellation: InventoryCancellation): LiveFolderPairResult
}

internal sealed interface LiveForegroundPreviewResult {
    data class Ready(val display: LivePreviewDisplayResult.Ready) : LiveForegroundPreviewResult
    data class Blocked(
        val reason: LiveForegroundBlock,
        val displayReason: LivePreviewDisplayBlock? = null,
        val liveFailure: LivePreviewFailure? = null
    ) : LiveForegroundPreviewResult
}

/** Optional future foreground orchestration; not an admission issuer, no
 * activation/UI route, no WorkManager and no mutation. Separate explicit
 * confirmation claims the reviewed snapshot once even on denial. A supplied
 * admission still needs independent trusted provisioning and runner consume.
 */
internal object LiveForegroundPreview {
    fun confirm(
        review: LiveForegroundReview?,
        explicitConfirmation: Boolean,
        admission: LivePreviewAdmission?,
        current: () -> LiveForegroundCurrent,
        clock: () -> Long,
        port: ForegroundReadOnlyPreviewPort,
        cancellation: InventoryCancellation = InventoryCancellation.NONE
    ): LiveForegroundPreviewResult {
        fun blocked(reason: LiveForegroundBlock) = LiveForegroundPreviewResult.Blocked(reason)
        fun cancelled() = try { cancellation.isCancelled() } catch (_: RuntimeException) { true }
        if (!explicitConfirmation || review == null) return blocked(LiveForegroundBlock.CONFIRMATION_REQUIRED)
        if (!review.claim()) return blocked(LiveForegroundBlock.REVIEW_USED)
        if (cancelled()) return blocked(LiveForegroundBlock.CANCELLED)
        if (admission == null) return blocked(LiveForegroundBlock.ADMISSION_REQUIRED)
        val before: LiveForegroundCurrent
        val startedAt: Long
        try {
            before = current()
            startedAt = clock()
        } catch (_: Exception) { return blocked(LiveForegroundBlock.METADATA_UNAVAILABLE) }
        if (!review.validAt(startedAt)) return blocked(LiveForegroundBlock.REVIEW_EXPIRED)
        review.validate(before)?.let { return blocked(it) }
        val config = (before.enrollment as LiveConfigRead.Saved).config
        val history = checkNotNull(before.history)
        if (!admission.available(config, startedAt)) return blocked(LiveForegroundBlock.ADMISSION_REQUIRED)
        if (cancelled()) return blocked(LiveForegroundBlock.CANCELLED)
        val result = try { port.preview(config, admission, history, cancellation) }
            catch (_: Exception) {
                return blocked(if (cancelled()) LiveForegroundBlock.CANCELLED else LiveForegroundBlock.PREVIEW_UNAVAILABLE)
            }
        if (cancelled()) return blocked(LiveForegroundBlock.CANCELLED)
        val after: LiveForegroundCurrent
        val endedAt: Long
        try {
            after = current()
            endedAt = clock()
        } catch (_: Exception) { return blocked(LiveForegroundBlock.METADATA_UNAVAILABLE) }
        if (cancelled()) return blocked(LiveForegroundBlock.CANCELLED)
        if (endedAt < startedAt || !review.validAt(endedAt)) return blocked(LiveForegroundBlock.REVIEW_EXPIRED)
        review.validate(after)?.let { return blocked(it) }
        if (!admission.valid(config, endedAt)) return blocked(LiveForegroundBlock.ADMISSION_REQUIRED)
        if (result is LiveFolderPairResult.Ready) {
            // Do not accept a cached/foreign result or a port that skipped the
            // existing admission consumption. This is not a new consume path.
            if (!admission.wasConsumed()) return blocked(LiveForegroundBlock.ADMISSION_NOT_CONSUMED)
            if (result.preview.createdAtMs !in startedAt..endedAt) return blocked(LiveForegroundBlock.RESULT_STALE)
        }
        return when (val display = LivePreviewDisplay.project(result, after.profile, after.enrollment,
            after.localReadGrantVerified, after.history, endedAt)) {
            is LivePreviewDisplayResult.Ready -> LiveForegroundPreviewResult.Ready(display)
            is LivePreviewDisplayResult.Unavailable -> LiveForegroundPreviewResult.Blocked(
                LiveForegroundBlock.DISPLAY_UNAVAILABLE, display.reason, display.liveFailure)
        }
    }
}
