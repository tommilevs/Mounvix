package com.mounvix.app.data.folderpair

import java.util.Collections
import java.util.UUID

/**
 * Bounds for one complete dry-run. Evidence budget is a conservative logical
 * metadata estimate, not a JVM heap measurement. A capped/cancelled preview
 * is discarded and cannot be acknowledged.
 */
data class PreviewLimits(
    val inventory: InventoryLimits = InventoryLimits(),
    val probePageSize: Int = 100,
    val maxRows: Int = 4096,
    val maxEvidenceBytes: Long = 8L * 1024 * 1024,
    val lifetimeMs: Long = 5L * 60 * 1000
) {
    init {
        require(probePageSize in 1..FolderPairPlanner.MAX_PAGE_SIZE)
        require(maxRows in 1..16_384)
        require(maxEvidenceBytes in 1..16L * 1024 * 1024)
        require(lifetimeMs in 1..30L * 60 * 1000)
    }
}

enum class PreviewCategory {
    TRANSFER_CANDIDATE, TRASH_CANDIDATE, CONFLICT, BLOCKED, NO_CHANGE, FILTERED, KEEP_PRESENT
}

data class PreviewRow(
    val relativePath: String,
    val category: PreviewCategory,
    val action: PairAction?,
    val reason: PairReason?,
    val issues: Set<InventoryIssue>,
    val estimatedTransferBytes: Long,
    /** Even a candidate without this flag still needs revalidation and conditional commit. */
    val needsStrongEvidence: Boolean
)

data class PreviewSummary(
    val counts: Map<PreviewCategory, Int>,
    val estimatedTransferBytes: Long,
    val byteEstimateSaturated: Boolean,
    val candidatesNeedingStrongEvidence: Int
) {
    fun count(category: PreviewCategory): Int = counts[category] ?: 0
}

data class PreviewPageToken internal constructor(internal val owner: String, internal val offset: Int)
data class PreviewPage(val rows: List<PreviewRow>, val next: PreviewPageToken?)

internal data class PreviewRecord(val display: PreviewRow, val plan: PairPlanRow?)

/** In-memory immutable dry-run; deliberately not a mutation job or persisted approval. */
class FolderPairPreview internal constructor(
    internal val policy: FolderPairPolicy,
    internal val limits: PreviewLimits,
    val historyRevision: Long,
    val createdAtMs: Long,
    val expiresAtMs: Long,
    val summary: PreviewSummary,
    records: List<PreviewRecord>
) {
    val previewId: String = UUID.randomUUID().toString()
    private val ordered = Collections.unmodifiableList(records.toList())
    private val byPath by lazy(LazyThreadSafetyMode.PUBLICATION) { ordered.associateBy { it.display.relativePath } }
    val size: Int get() = ordered.size

    fun page(token: PreviewPageToken? = null, limit: Int = 100): PreviewPage {
        require(limit in 1..FolderPairPlanner.MAX_PAGE_SIZE)
        val offset = token?.let {
            require(it.owner == previewId && it.offset in 0 until ordered.size) { "stale/foreign preview token" }
            it.offset
        } ?: 0
        val end = minOf(offset + limit, ordered.size)
        return PreviewPage(ordered.subList(offset, end).map { it.display },
            if (end < ordered.size) PreviewPageToken(previewId, end) else null)
    }

    internal fun record(path: String): PreviewRecord? = byPath[path]
}

enum class PreviewFailure {
    INVENTORY_BLOCKED, ROW_LIMIT, EVIDENCE_LIMIT, CANCELLED,
    PREVIEW_MISMATCH, POLICY_CHANGED, HISTORY_CHANGED, EXPIRED,
    INVALID_SELECTION, TRASH_APPROVAL_REQUIRED
}

sealed interface PreviewBuildResult {
    data class Ready(val preview: FolderPairPreview) : PreviewBuildResult
    data class Blocked(val reason: PreviewFailure, val inventoryFailure: InventoryFailure? = null) : PreviewBuildResult
}

/** Selection and trash consent refer to exact reviewed paths, never a global delete switch. */
data class PreviewReviewRequest(
    val previewId: String,
    val selectedPaths: List<String>,
    val approvedTrashPaths: Set<String> = emptySet()
)

/**
 * Explicit dry-run review marker, held in memory only. This is not authorization
 * for network/local mutation. Revalidation returns observations, not command data.
 */
class PreviewAcknowledgment internal constructor(
    val previewId: String,
    selectedPaths: List<String>,
    approvedTrashPaths: Set<String>,
    val reviewedAtMs: Long,
    val expiresAtMs: Long
) {
    val selectedPaths: List<String> = Collections.unmodifiableList(selectedPaths.toList())
    val approvedTrashPaths: Set<String> = Collections.unmodifiableSet(LinkedHashSet(approvedTrashPaths))
}

sealed interface PreviewReviewResult {
    data class Acknowledged(val review: PreviewAcknowledgment) : PreviewReviewResult
    data class Blocked(val reason: PreviewFailure) : PreviewReviewResult
}

data class PreviewRevalidationRow(
    val relativePath: String,
    val result: PlanRevalidation,
    val issues: Set<InventoryIssue>
)

sealed interface PreviewRevalidationResult {
    /** MATCHED is evidence only; not a write permit or transfer-ready command. */
    data class Report(val rows: List<PreviewRevalidationRow>) : PreviewRevalidationResult {
        val matched: Int get() = rows.count { it.result == PlanRevalidation.MATCHED }
        val allMatched: Boolean get() = rows.isNotEmpty() && matched == rows.size
    }
    data class Blocked(val reason: PreviewFailure, val inventoryFailure: InventoryFailure? = null) : PreviewRevalidationResult
}

/**
 * Read-only coordination across bounded inventory, planner and immutable private
 * history snapshot. Does not open a state store, write files, schedule work or
 * call a transport directly. Endpoints in this foundation are injected; actual
 * provider adapters/Android UI/network execution remain separate work.
 */
object FolderPairPreviewCoordinator {
    fun build(
        policy: FolderPairPolicy,
        left: FolderPairInventoryEndpoint,
        right: FolderPairInventoryEndpoint,
        history: FolderPairState?,
        nowMs: Long,
        limits: PreviewLimits = PreviewLimits(),
        cancellation: InventoryCancellation = InventoryCancellation.NONE
    ): PreviewBuildResult {
        require(nowMs >= 0)
        if (cancellation.isCancelled()) return PreviewBuildResult.Blocked(PreviewFailure.CANCELLED)
        val snapshot = policy.copy(filter = policy.filter.snapshot())
        val index = when (val inventory = FolderPairInventory.build(
            snapshot.identity, left, right, history, limits.inventory, cancellation)) {
            is InventoryBuildResult.Blocked -> return PreviewBuildResult.Blocked(reason(inventory.reason), inventory.reason)
            is InventoryBuildResult.Ready -> inventory.index
        }
        if (index.size > limits.maxRows) return PreviewBuildResult.Blocked(PreviewFailure.ROW_LIMIT)
        val records = ArrayList<PreviewRecord>(index.size)
        val counts = linkedMapOf<PreviewCategory, Int>()
        var bytes = 0L
        var saturated = false
        var needsStrong = 0
        var metadata = 0L
        var cursor: InventoryPageToken? = null
        do {
            if (cancellation.isCancelled()) return PreviewBuildResult.Blocked(PreviewFailure.CANCELLED)
            val page = when (val evidence = FolderPairInventory.observePage(index, left, right,
                index.historyRevision, cursor, limits.probePageSize, cancellation)) {
                is InventoryEvidenceResult.Blocked -> return PreviewBuildResult.Blocked(reason(evidence.reason), evidence.reason)
                is InventoryEvidenceResult.Page -> evidence
            }
            val planned = FolderPairPlanner.plan(snapshot, page.rows.mapNotNull { it.input }, nowMs)
                .rows.associateBy { it.input.relativePath }
            for (row in page.rows) {
                if (cancellation.isCancelled()) return PreviewBuildResult.Blocked(PreviewFailure.CANCELLED)
                metadata += evidenceCost(row)
                if (metadata > limits.maxEvidenceBytes)
                    return PreviewBuildResult.Blocked(PreviewFailure.EVIDENCE_LIMIT)
                val plan = planned[row.candidate.relativePath]
                val display = display(row, plan)
                records.add(PreviewRecord(display, plan))
                counts[display.category] = (counts[display.category] ?: 0) + 1
                if (display.needsStrongEvidence) needsStrong++
                if (display.estimatedTransferBytes > Long.MAX_VALUE - bytes) {
                    saturated = true
                    bytes = Long.MAX_VALUE
                } else bytes += display.estimatedTransferBytes
            }
            cursor = page.next
        } while (cursor != null)
        if (cancellation.isCancelled()) return PreviewBuildResult.Blocked(PreviewFailure.CANCELLED)
        // Every candidate must have been accounted for; never acknowledge a partial result.
        if (records.size != index.size) return PreviewBuildResult.Blocked(PreviewFailure.INVENTORY_BLOCKED)
        val summary = PreviewSummary(Collections.unmodifiableMap(LinkedHashMap(counts)), bytes, saturated, needsStrong)
        return PreviewBuildResult.Ready(FolderPairPreview(snapshot, limits,
            index.historyRevision, nowMs, plusCap(nowMs, limits.lifetimeMs), summary, records))
    }

    fun acknowledge(
        preview: FolderPairPreview,
        request: PreviewReviewRequest,
        policyNow: FolderPairPolicy,
        historyRevisionNow: Long,
        nowMs: Long
    ): PreviewReviewResult {
        if (request.previewId != preview.previewId) return PreviewReviewResult.Blocked(PreviewFailure.PREVIEW_MISMATCH)
        val stale = current(preview, policyNow, historyRevisionNow, nowMs)
        if (stale != null) return PreviewReviewResult.Blocked(stale)
        val invalid = validateSelection(preview, request.selectedPaths, request.approvedTrashPaths)
        if (invalid != null) return PreviewReviewResult.Blocked(invalid)
        return PreviewReviewResult.Acknowledged(PreviewAcknowledgment(preview.previewId,
            request.selectedPaths.sorted(), request.approvedTrashPaths, nowMs, preview.expiresAtMs))
    }

    /**
     * Rebuild the complete bounded candidate index to catch aliases/ancestors
     * appearing on other pages. Probe only the explicitly reviewed paths; no
     * writes even for matched evidence. A caller must separately implement
     * conditional/no-overwrite publication, safe recoverable trash and receipt
     * verification, and must reload the current history before invoking this.
     */
    fun revalidate(
        preview: FolderPairPreview,
        review: PreviewAcknowledgment,
        policyNow: FolderPairPolicy,
        historyNow: FolderPairState?,
        left: FolderPairInventoryEndpoint,
        right: FolderPairInventoryEndpoint,
        nowMs: Long,
        cancellation: InventoryCancellation = InventoryCancellation.NONE
    ): PreviewRevalidationResult {
        if (review.previewId != preview.previewId || review.expiresAtMs != preview.expiresAtMs)
            return PreviewRevalidationResult.Blocked(PreviewFailure.PREVIEW_MISMATCH)
        if (nowMs < review.reviewedAtMs || nowMs > review.expiresAtMs)
            return PreviewRevalidationResult.Blocked(PreviewFailure.EXPIRED)
        if (historyNow != null && historyNow.identity != preview.policy.identity)
            return PreviewRevalidationResult.Blocked(PreviewFailure.HISTORY_CHANGED)
        val revision = historyNow?.revision ?: 0L
        current(preview, policyNow, revision, nowMs)?.let { return PreviewRevalidationResult.Blocked(it) }
        validateSelection(preview, review.selectedPaths, review.approvedTrashPaths)?.let {
            return PreviewRevalidationResult.Blocked(it)
        }
        if (cancellation.isCancelled()) return PreviewRevalidationResult.Blocked(PreviewFailure.CANCELLED)
        val index = when (val inventory = FolderPairInventory.build(
            policyNow.identity, left, right, historyNow, preview.limits.inventory, cancellation)) {
            is InventoryBuildResult.Blocked -> return PreviewRevalidationResult.Blocked(reason(inventory.reason), inventory.reason)
            is InventoryBuildResult.Ready -> inventory.index
        }
        if (index.size > preview.limits.maxRows) return PreviewRevalidationResult.Blocked(PreviewFailure.ROW_LIMIT)
        val evidence = when (val result = FolderPairInventory.observePaths(index, left, right, revision,
            review.selectedPaths, cancellation)) {
            is InventoryEvidenceResult.Blocked -> return PreviewRevalidationResult.Blocked(reason(result.reason), result.reason)
            is InventoryEvidenceResult.Page -> result
        }
        if (evidence.rows.size != review.selectedPaths.size)
            return PreviewRevalidationResult.Blocked(PreviewFailure.INVENTORY_BLOCKED)
        var metadata = 0L
        val rows = evidence.rows.map { row ->
            if (cancellation.isCancelled()) return PreviewRevalidationResult.Blocked(PreviewFailure.CANCELLED)
            metadata += evidenceCost(row)
            if (metadata > preview.limits.maxEvidenceBytes)
                return PreviewRevalidationResult.Blocked(PreviewFailure.EVIDENCE_LIMIT)
            val original = checkNotNull(preview.record(row.candidate.relativePath)?.plan)
            val fresh = row.input
            val result = if (fresh == null) PlanRevalidation.STALE
            else FolderPairPlanner.revalidate(original, policyNow, fresh, nowMs,
                row.candidate.relativePath in review.approvedTrashPaths)
            PreviewRevalidationRow(row.candidate.relativePath, result, row.issues)
        }
        if (cancellation.isCancelled()) return PreviewRevalidationResult.Blocked(PreviewFailure.CANCELLED)
        return PreviewRevalidationResult.Report(Collections.unmodifiableList(rows))
    }

    private fun current(preview: FolderPairPreview, policy: FolderPairPolicy, revision: Long, nowMs: Long): PreviewFailure? =
        when {
            nowMs < preview.createdAtMs || nowMs > preview.expiresAtMs -> PreviewFailure.EXPIRED
            policy != preview.policy -> PreviewFailure.POLICY_CHANGED
            revision != preview.historyRevision -> PreviewFailure.HISTORY_CHANGED
            else -> null
        }

    private fun validateSelection(preview: FolderPairPreview, paths: List<String>, approvedTrash: Set<String>): PreviewFailure? {
        if (paths.size !in 1..FolderPairPlanner.MAX_PAGE_SIZE || paths.distinct().size != paths.size ||
            approvedTrash.size > paths.size) return PreviewFailure.INVALID_SELECTION
        val trash = linkedSetOf<String>()
        for (path in paths) {
            val row = preview.record(path)?.display ?: return PreviewFailure.INVALID_SELECTION
            when (row.category) {
                PreviewCategory.TRANSFER_CANDIDATE -> Unit
                PreviewCategory.TRASH_CANDIDATE -> trash.add(path)
                else -> return PreviewFailure.INVALID_SELECTION
            }
        }
        if (approvedTrash.any { it !in trash }) return PreviewFailure.INVALID_SELECTION
        if (trash.any { it !in approvedTrash }) return PreviewFailure.TRASH_APPROVAL_REQUIRED
        return null
    }

    private fun display(row: InventoryEvidenceRow, plan: PairPlanRow?): PreviewRow {
        val action = plan?.action
        val category = when (action) {
            PairAction.CREATE_LEFT, PairAction.CREATE_RIGHT, PairAction.UPDATE_LEFT, PairAction.UPDATE_RIGHT ->
                PreviewCategory.TRANSFER_CANDIDATE
            PairAction.PREVIEW_TRASH_LEFT, PairAction.PREVIEW_TRASH_RIGHT -> PreviewCategory.TRASH_CANDIDATE
            PairAction.PRESERVE_CONFLICT -> PreviewCategory.CONFLICT
            PairAction.NONE -> PreviewCategory.NO_CHANGE
            PairAction.FILTERED -> PreviewCategory.FILTERED
            PairAction.KEEP_PRESENT -> PreviewCategory.KEEP_PRESENT
            PairAction.BLOCKED, null -> PreviewCategory.BLOCKED
        }
        fun strong(evidence: SideEvidence): Boolean =
            evidence.quality == EvidenceQuality.VERIFIED && when (val observation = evidence.observation) {
                PathObservation.Missing -> true
                is PathObservation.Present -> observation.version?.let { it.sha256 != null || it.contentRevision != null } == true
                PathObservation.Unknown -> false
            }
        val needsStrong = (category == PreviewCategory.TRANSFER_CANDIDATE || category == PreviewCategory.TRASH_CANDIDATE) &&
            (plan == null || !strong(plan.input.left) || !strong(plan.input.right))
        return PreviewRow(row.candidate.relativePath, category, action, plan?.reason,
            Collections.unmodifiableSet(LinkedHashSet(row.issues)), plan?.estimatedTransferBytes ?: 0, needsStrong)
    }

    private fun evidenceCost(row: InventoryEvidenceRow): Long {
        fun text(value: String?): Long = value?.toByteArray(Charsets.UTF_8)?.size?.toLong() ?: 0
        fun version(v: FileVersion?): Long = if (v == null) 0 else 96 + text(v.sha256) + text(v.contentRevision)
        fun common(receipt: LastCommonReceipt?): Long = if (receipt == null) 0 else
            128 + text(receipt.relativePath) + version(receipt.left) + version(receipt.right)
        val historyCost = when (val record = row.candidate.history) {
            is PairHistoryRecord.Common -> common(record.receipt)
            is PairHistoryRecord.Tombstone -> common(record.receipt.lastCommon) + 96 + text(record.receipt.localTrashReceiptId)
            null -> 0
        }
        val input = row.input
        return 256 + text(row.candidate.relativePath) + historyCost +
            if (input == null) 0 else version((input.left.observation as? PathObservation.Present)?.version) +
                version((input.right.observation as? PathObservation.Present)?.version)
    }

    private fun reason(failure: InventoryFailure) =
        if (failure == InventoryFailure.CANCELLED) PreviewFailure.CANCELLED else PreviewFailure.INVENTORY_BLOCKED
    private fun plusCap(a: Long, b: Long) = if (b > Long.MAX_VALUE - a) Long.MAX_VALUE else a + b
}
