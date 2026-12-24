package com.mounvix.app.data.folderpair

import java.util.Collections

/** Hard upper bound for complete advisory presentation, not inventory or
 * execution admission. Larger previews have no directional display here.
 */
internal const val PREVIEW_DISPLAY_MAX_ROWS = 256

/** Detached aggregate only, with saturated bytes explicitly unknown. */
internal class PreviewActionOverview internal constructor(
    counts: Map<PreviewCategory, Int>,
    actions: Map<PairAction, Int>,
    val rowCount: Int,
    val estimatedTransferBytes: Long?,
    val candidatesNeedingStrongEvidence: Int
) {
    private val counts = Collections.unmodifiableMap(LinkedHashMap(counts))
    private val actions = Collections.unmodifiableMap(LinkedHashMap(actions))
    fun count(category: PreviewCategory): Int = counts[category] ?: 0
    fun count(action: PairAction): Int = actions[action] ?: 0
}

/** Shared complete-row validation for demo and future live display only.
 * Never reinterpret a blocked/unverified row or return an executable plan.
 */
internal fun verifiedPreviewActionOverview(
    rows: List<PreviewRow>,
    summary: PreviewSummary,
    direction: PairDirection,
    allowPreviewTrash: Boolean,
    maxRows: Int
): PreviewActionOverview? {
    if (maxRows !in 1..PREVIEW_DISPLAY_MAX_ROWS || rows.size > maxRows ||
        rows.map { it.relativePath }.distinct().size != rows.size) return null
    val counts = mutableMapOf<PreviewCategory, Int>()
    val actions = mutableMapOf<PairAction, Int>()
    var bytes = 0L
    var saturated = false
    var needsStrong = 0
    for (row in rows) {
        if (!FolderPairPlanner.isRelativePath(row.relativePath)) return null
        val expected = when (row.action) {
            PairAction.CREATE_LEFT, PairAction.CREATE_RIGHT, PairAction.UPDATE_LEFT, PairAction.UPDATE_RIGHT ->
                PreviewCategory.TRANSFER_CANDIDATE
            PairAction.PREVIEW_TRASH_LEFT, PairAction.PREVIEW_TRASH_RIGHT -> PreviewCategory.TRASH_CANDIDATE
            PairAction.PRESERVE_CONFLICT -> PreviewCategory.CONFLICT
            PairAction.NONE -> PreviewCategory.NO_CHANGE
            PairAction.FILTERED -> PreviewCategory.FILTERED
            PairAction.KEEP_PRESENT -> PreviewCategory.KEEP_PRESENT
            PairAction.BLOCKED, null -> PreviewCategory.BLOCKED
        }
        if (row.category != expected || row.issues.isNotEmpty() && expected != PreviewCategory.BLOCKED ||
            row.estimatedTransferBytes < 0 || expected != PreviewCategory.TRANSFER_CANDIDATE && row.estimatedTransferBytes != 0L)
            return null
        if (row.needsStrongEvidence) {
            if (expected !in setOf(PreviewCategory.TRANSFER_CANDIDATE, PreviewCategory.TRASH_CANDIDATE)) return null
            needsStrong++
        }
        when (row.action) {
            PairAction.CREATE_LEFT, PairAction.UPDATE_LEFT, PairAction.PREVIEW_TRASH_LEFT ->
                if (direction == PairDirection.LEFT_TO_RIGHT) return null
            PairAction.CREATE_RIGHT, PairAction.UPDATE_RIGHT, PairAction.PREVIEW_TRASH_RIGHT ->
                if (direction == PairDirection.RIGHT_TO_LEFT) return null
            else -> Unit
        }
        when (row.action) {
            PairAction.CREATE_LEFT, PairAction.CREATE_RIGHT -> if (row.reason != PairReason.NEW_SOURCE) return null
            PairAction.UPDATE_LEFT, PairAction.UPDATE_RIGHT -> if (row.reason != PairReason.SOURCE_CHANGED) return null
            PairAction.PREVIEW_TRASH_LEFT, PairAction.PREVIEW_TRASH_RIGHT ->
                if (!allowPreviewTrash || row.reason != PairReason.EXPLICIT_TRASH_PREVIEW) return null
            else -> Unit
        }
        counts[row.category] = (counts[row.category] ?: 0) + 1
        row.action?.let { actions[it] = (actions[it] ?: 0) + 1 }
        if (row.estimatedTransferBytes > Long.MAX_VALUE - bytes) {
            saturated = true
            bytes = Long.MAX_VALUE
        } else bytes += row.estimatedTransferBytes
    }
    if (PreviewCategory.values().any { summary.count(it) != (counts[it] ?: 0) } ||
        summary.candidatesNeedingStrongEvidence != needsStrong ||
        summary.estimatedTransferBytes != bytes || summary.byteEstimateSaturated != saturated) return null
    return PreviewActionOverview(counts, actions, rows.size, if (saturated) null else bytes, needsStrong)
}
