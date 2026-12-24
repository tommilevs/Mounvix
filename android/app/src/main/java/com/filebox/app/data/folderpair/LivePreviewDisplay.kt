package com.mounvix.app.data.folderpair

/** Shared exact pair/revision check. Revision zero is verified empty state,
 * not an unavailable or corrupt history read. */
internal fun verifiedLiveHistory(current: FolderPairState, identity: PairIdentity, revision: Long): Boolean =
    current.identity == identity && current.revision == revision && revision >= 0 &&
        (revision != 0L || current.history.isEmpty() && current.checkpoint == null)

/** Exact ephemeral association for a successfully observed preview only.
 * It carries no admission or permission. Keep private enrollment fields in
 * this opaque binding; callers may render only the detached overview.
 */
internal class LivePreviewDisplayBinding private constructor(
    private val config: LiveFolderPairConfig,
    private val profile: LiveProfileIdentity,
    private val enrollmentDigest: String,
    private val previewId: String,
    private val historyRevision: Long,
    private val createdAtMs: Long,
    private val expiresAtMs: Long,
    private val rowCount: Int
) {
    internal fun matchesProfile(current: LiveProfileIdentity?) = current == profile

    internal fun matchesEnrollment(current: LiveConfigRead): Boolean =
        current == LiveConfigRead.Saved(config) && enrollmentFingerprint(config) == enrollmentDigest

    internal fun matchesPreview(preview: FolderPairPreview): Boolean =
        preview.previewId == previewId && preview.policy == config.policy &&
            preview.historyRevision == historyRevision && preview.createdAtMs == createdAtMs &&
            preview.expiresAtMs == expiresAtMs && preview.size == rowCount

    internal fun matchesHistory(current: FolderPairState): Boolean =
        verifiedLiveHistory(current, config.identity, historyRevision)

    companion object {
        internal fun capture(config: LiveFolderPairConfig, profile: LiveProfileIdentity,
                             preview: FolderPairPreview, history: FolderPairState?): LivePreviewDisplayBinding? {
            if (!config.matchesProfile(profile) || preview.policy != config.policy ||
                preview.policy.allowPreviewTrash || preview.historyRevision < 0 ||
                preview.historyRevision != (history?.revision ?: 0L) ||
                history?.let { !verifiedLiveHistory(it, config.identity, preview.historyRevision) } == true ||
                preview.createdAtMs < 0 || preview.expiresAtMs <= preview.createdAtMs) return null
            return LivePreviewDisplayBinding(config, profile, enrollmentFingerprint(config),
                preview.previewId, preview.historyRevision, preview.createdAtMs, preview.expiresAtMs, preview.size)
        }
    }
}

internal enum class LivePreviewDisplayBlock {
    RESULT_UNAVAILABLE, BINDING_REQUIRED, PREVIEW_MISMATCH, PROFILE_CHANGED,
    ENROLLMENT_CHANGED, LOCAL_GRANT_UNVERIFIED, HISTORY_UNVERIFIED, HISTORY_CHANGED,
    EXPIRED, DISPLAY_LIMIT, INCONSISTENT
}

internal sealed interface LivePreviewDisplayResult {
    data class Unavailable(val reason: LivePreviewDisplayBlock, val liveFailure: LivePreviewFailure? = null) : LivePreviewDisplayResult
    /** Bounded detached counts only. No path, URL, pin, digest, credential,
     * receipt or authority token; even valid candidates require revalidation.
     */
    data class Ready(val overview: PreviewActionOverview, val observedAtMs: Long, val expiresAtMs: Long) : LivePreviewDisplayResult
}

/** Pure display projection for a future foreground consumer. Explicit fresh
 * local profile/config/grant/history inputs are required; null history means
 * unverified (a verified missing store returns an empty revision-zero state).
 * No endpoint, store, scheduler, route or admission issuer is reachable here.
 */
internal object LivePreviewDisplay {
    private const val PAGE_SIZE = 64

    fun project(
        result: LiveFolderPairResult,
        currentProfile: LiveProfileIdentity?,
        currentConfig: LiveConfigRead,
        localReadGrantVerified: Boolean,
        currentHistory: FolderPairState?,
        nowMs: Long,
        maxRows: Int = PREVIEW_DISPLAY_MAX_ROWS
    ): LivePreviewDisplayResult {
        fun unavailable(reason: LivePreviewDisplayBlock) = LivePreviewDisplayResult.Unavailable(reason)
        val ready = when (result) {
            is LiveFolderPairResult.Blocked -> return LivePreviewDisplayResult.Unavailable(
                LivePreviewDisplayBlock.RESULT_UNAVAILABLE, result.reason)
            is LiveFolderPairResult.Ready -> result
        }
        val binding = ready.displayBinding ?: return unavailable(LivePreviewDisplayBlock.BINDING_REQUIRED)
        val preview = ready.preview
        if (!binding.matchesPreview(preview)) return unavailable(LivePreviewDisplayBlock.PREVIEW_MISMATCH)
        if (!binding.matchesProfile(currentProfile)) return unavailable(LivePreviewDisplayBlock.PROFILE_CHANGED)
        if (!binding.matchesEnrollment(currentConfig)) return unavailable(LivePreviewDisplayBlock.ENROLLMENT_CHANGED)
        if (!localReadGrantVerified) return unavailable(LivePreviewDisplayBlock.LOCAL_GRANT_UNVERIFIED)
        if (currentHistory == null) return unavailable(LivePreviewDisplayBlock.HISTORY_UNVERIFIED)
        if (!binding.matchesHistory(currentHistory)) return unavailable(LivePreviewDisplayBlock.HISTORY_CHANGED)
        if (nowMs < preview.createdAtMs || nowMs >= preview.expiresAtMs)
            return unavailable(LivePreviewDisplayBlock.EXPIRED)
        if (maxRows !in 1..PREVIEW_DISPLAY_MAX_ROWS || preview.size > maxRows)
            return unavailable(LivePreviewDisplayBlock.DISPLAY_LIMIT)
        return try {
            val rows = ArrayList<PreviewRow>(preview.size)
            var cursor: PreviewPageToken? = null
            var pages = 0
            val maxPages = maxOf(1, (maxRows + PAGE_SIZE - 1) / PAGE_SIZE)
            do {
                if (++pages > maxPages) return unavailable(LivePreviewDisplayBlock.INCONSISTENT)
                val page = preview.page(cursor, PAGE_SIZE)
                if (page.rows.size > PAGE_SIZE || page.rows.size > preview.size - rows.size ||
                    page.next != null && page.rows.size != PAGE_SIZE) return unavailable(LivePreviewDisplayBlock.INCONSISTENT)
                rows.addAll(page.rows)
                cursor = page.next
                if (cursor != null && (cursor.owner != preview.previewId || cursor.offset != rows.size ||
                        rows.size >= preview.size)) return unavailable(LivePreviewDisplayBlock.INCONSISTENT)
            } while (cursor != null)
            if (rows.size != preview.size) return unavailable(LivePreviewDisplayBlock.INCONSISTENT)
            val overview = verifiedPreviewActionOverview(rows, preview.summary, preview.policy.direction,
                allowPreviewTrash = false, maxRows = maxRows) ?: return unavailable(LivePreviewDisplayBlock.INCONSISTENT)
            LivePreviewDisplayResult.Ready(overview, preview.createdAtMs, preview.expiresAtMs)
        } catch (_: RuntimeException) { unavailable(LivePreviewDisplayBlock.INCONSISTENT) }
    }
}
