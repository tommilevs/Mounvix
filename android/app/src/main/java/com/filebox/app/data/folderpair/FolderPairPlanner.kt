package com.mounvix.app.data.folderpair

import java.text.Normalizer
import java.util.Locale

/** Pure, preview-only sync planning. Endpoints are opaque profile/root IDs, never credentials. */
enum class PairDirection { LEFT_TO_RIGHT, RIGHT_TO_LEFT, BIDIRECTIONAL }
enum class PairEntryKind { FILE, DIRECTORY, UNSUPPORTED }
enum class EvidenceQuality { VERIFIED, PARTIAL, UNAVAILABLE }

data class PairIdentity(val pairId: String, val leftRootId: String, val rightRootId: String) {
    init {
        require(listOf(pairId, leftRootId, rightRootId).all { it.isNotBlank() && it.length <= 512 })
        require(leftRootId != rightRootId) { "FolderPair roots must differ" }
    }
}

/**
 * A contentRevision, when supplied, must be a provider-guaranteed content revision,
 * scoped to the endpoint (not an ETag with unknown semantics and not a SAF URI).
 * A modified timestamp describes a precision window, not proof of content equality.
 */
data class FileVersion(
    val sizeBytes: Long,
    val modifiedMs: Long? = null,
    val timestampPrecisionMs: Long = 1,
    val sha256: String? = null,
    val contentRevision: String? = null
) {
    init {
        require(sizeBytes >= 0)
        require(modifiedMs == null || modifiedMs >= 0)
        require(timestampPrecisionMs in 1..86_400_000)
        require(sha256 == null || sha256.length == 64 && sha256.all { it in '0'..'9' || it in 'a'..'f' })
        require(contentRevision == null || contentRevision.isNotBlank() && contentRevision.length <= 512)
    }
}

sealed interface PathObservation {
    data class Present(val kind: PairEntryKind, val version: FileVersion?) : PathObservation {
        init { require((kind == PairEntryKind.FILE) == (version != null)) }
    }
    /** Explicitly verified path absence; never construct from omitted list rows. */
    data object Missing : PathObservation
    data object Unknown : PathObservation
}

data class SideEvidence(
    val rootId: String,
    val quality: EvidenceQuality,
    val observation: PathObservation
)

/** Only produce after a verified common copy/comparison, with separate provider revisions. */
data class LastCommonReceipt(
    val identity: PairIdentity,
    val relativePath: String,
    val left: FileVersion,
    val right: FileVersion
) {
    init {
        require(FolderPairPlanner.isRelativePath(relativePath))
        require(left.sizeBytes == right.sizeBytes)
        require(left.sha256 == null || right.sha256 == null || left.sha256 == right.sha256)
    }
}

/**
 * Case-insensitive extension and filename masks (* and ? only, no regex/recursive glob).
 * All configured include criteria must pass and any exclusion wins. Both known files
 * must pass size/age rules to avoid replacing or removing a filtered destination.
 */
data class PairFilter(
    val includeExtensions: Set<String> = emptySet(),
    val excludeExtensions: Set<String> = emptySet(),
    val includeMasks: Set<String> = emptySet(),
    val excludeMasks: Set<String> = emptySet(),
    val minBytes: Long? = null,
    val maxBytes: Long? = null,
    val minAgeMs: Long? = null,
    val maxAgeMs: Long? = null
) {
    init {
        require(includeExtensions.size <= 32 && excludeExtensions.size <= 32)
        require((includeExtensions + excludeExtensions).all {
            it.length in 1..24 && it.all { c -> c.isLetterOrDigit() }
        })
        require(includeMasks.size <= 16 && excludeMasks.size <= 16)
        require((includeMasks + excludeMasks).all {
            it.length in 1..64 && it.none { c -> c == '/' || c == '\\' || c.isISOControl() }
        })
        require(listOfNotNull(minBytes, maxBytes, minAgeMs, maxAgeMs).all { it >= 0 })
        require(minBytes == null || maxBytes == null || minBytes <= maxBytes)
        require(minAgeMs == null || maxAgeMs == null || minAgeMs <= maxAgeMs)
    }

    internal fun permits(path: String, versions: List<FileVersion>, nowMs: Long): Boolean {
        val name = path.substringAfterLast('/').lowercase(Locale.ROOT)
        val ext = if (name.lastIndexOf('.') > 0) name.substringAfterLast('.') else ""
        if (excludeExtensions.any { it.lowercase(Locale.ROOT) == ext } ||
            excludeMasks.any { wildcard(it.lowercase(Locale.ROOT), name) }) return false
        if (includeExtensions.isNotEmpty() && includeExtensions.none { it.lowercase(Locale.ROOT) == ext }) return false
        if (includeMasks.isNotEmpty() && includeMasks.none { wildcard(it.lowercase(Locale.ROOT), name) }) return false
        return versions.all { version ->
            if (minBytes != null && version.sizeBytes < minBytes || maxBytes != null && version.sizeBytes > maxBytes) {
                false
            } else if (minAgeMs == null && maxAgeMs == null) {
                true
            } else {
                val modified = version.modifiedMs ?: return@all false
                val latest = saturatingAdd(modified, version.timestampPrecisionMs - 1)
                if (latest > nowMs) return@all false
                val youngest = nowMs - latest
                val oldest = nowMs - modified
                (minAgeMs == null || youngest >= minAgeMs) && (maxAgeMs == null || oldest <= maxAgeMs)
            }
        }
    }

    // Greedy bounded filename matching. Both pattern and filename lengths are validated.
    private fun wildcard(pattern: String, name: String): Boolean {
        var p = 0
        var n = 0
        var star = -1
        var retry = 0
        while (n < name.length) {
            when {
                p < pattern.length && pattern[p] == '*' -> { star = p++; retry = n }
                p < pattern.length && (pattern[p] == '?' || pattern[p] == name[n]) -> { p++; n++ }
                star >= 0 -> { p = star + 1; n = ++retry }
                else -> return false
            }
        }
        while (p < pattern.length && pattern[p] == '*') p++
        return p == pattern.length
    }

    internal fun snapshot() = copy(
        includeExtensions = includeExtensions.toSet(),
        excludeExtensions = excludeExtensions.toSet(),
        includeMasks = includeMasks.toSet(),
        excludeMasks = excludeMasks.toSet()
    )
}

data class FolderPairPolicy(
    val identity: PairIdentity,
    val direction: PairDirection,
    val allowPreviewTrash: Boolean = false,
    val filter: PairFilter = PairFilter()
)

data class PairPathInput(
    val relativePath: String,
    val left: SideEvidence,
    val right: SideEvidence,
    val receipt: LastCommonReceipt? = null
)

enum class PairAction {
    NONE, FILTERED, BLOCKED, KEEP_PRESENT,
    CREATE_RIGHT, CREATE_LEFT, UPDATE_RIGHT, UPDATE_LEFT,
    PRESERVE_CONFLICT, PREVIEW_TRASH_LEFT, PREVIEW_TRASH_RIGHT
}

enum class PairReason {
    BOTH_MISSING, SAME_CONTENT, BOTH_UNCHANGED, FILTER, UNVERIFIED, WRONG_ENDPOINT,
    RECEIPT_MISMATCH, UNSAFE_PATH, PATH_COLLISION, NON_FILE,
    NEW_SOURCE, SOURCE_CHANGED, NO_COMMON_RECEIPT, TARGET_DIVERGED,
    BOTH_DIVERGED_OR_UNCERTAIN, MISSING_WITH_HISTORY, ONE_WAY_TARGET_ONLY,
    DELETION_DISABLED, EXPLICIT_TRASH_PREVIEW
}

data class PairPlanRow(
    val policy: FolderPairPolicy,
    val input: PairPathInput,
    val action: PairAction,
    val reason: PairReason,
    val estimatedTransferBytes: Long = 0
)

data class PairPlanPage(
    val rows: List<PairPlanRow>,
    val counts: Map<PairAction, Int>,
    val estimatedTransferBytes: Long,
    val byteEstimateSaturated: Boolean
)

enum class PlanRevalidation {
    /** Metadata still agrees using strong evidence; executor must still use conditional operations. */
    MATCHED,
    STALE,
    NEEDS_STRONG_EVIDENCE,
    NEEDS_TRASH_APPROVAL,
    NOT_MUTATION
}

object FolderPairPlanner {
    const val MAX_PAGE_SIZE = 500
    private enum class Delta { SAME, CHANGED, UNCERTAIN }

    fun isRelativePath(path: String): Boolean =
        path.length in 1..1024 && path.split('/').all { segment ->
            segment.isNotEmpty() && segment.length <= 255 && segment != "." && segment != ".." &&
                segment.none { it == '\\' || it == ':' || it.isISOControl() } &&
                !segment.endsWith('.') && !segment.endsWith(' ') &&
                !segment.equals(".mounvix-volume-id", ignoreCase = true)
        }

    private fun collisionKey(path: String): String =
        Normalizer.normalize(Normalizer.normalize(path, Normalizer.Form.NFC).lowercase(Locale.ROOT), Normalizer.Form.NFC)

    /**
     * Caller enumerates and joins a bounded page by validated relative path. A row is
     * only eligible if both path observations are independently verified. An omitted,
     * partial or unavailable endpoint must be Unknown, never Missing.
     */
    fun plan(policy: FolderPairPolicy, inputs: List<PairPathInput>, nowMs: Long): PairPlanPage {
        require(nowMs >= 0)
        require(inputs.size <= MAX_PAGE_SIZE) { "FolderPair page exceeds $MAX_PAGE_SIZE rows" }
        val snapshot = policy.copy(filter = policy.filter.snapshot())
        val validInputs = inputs.filter { isRelativePath(it.relativePath) }
        val validKeys = validInputs.groupingBy { collisionKey(it.relativePath) }.eachCount()
        val nonDirectoryPaths = validInputs.filter { input ->
            listOf(input.left.observation, input.right.observation).any {
                it is PathObservation.Present && it.kind != PairEntryKind.DIRECTORY
            }
        }.map { collisionKey(it.relativePath) }.toSet()
        val conflictingKeys = mutableSetOf<String>()
        for (key in validKeys.keys) {
            var parent = key
            while ('/' in parent) {
                parent = parent.substringBeforeLast('/')
                if (parent in nonDirectoryPaths || (validKeys[parent] ?: 0) > 1) {
                    conflictingKeys.add(key)
                    conflictingKeys.add(parent)
                }
            }
        }
        val rows = inputs.sortedBy { it.relativePath }.map { input ->
            when {
                !isRelativePath(input.relativePath) -> row(snapshot, input, PairAction.BLOCKED, PairReason.UNSAFE_PATH)
                validKeys[collisionKey(input.relativePath)] != 1 || collisionKey(input.relativePath) in conflictingKeys ->
                    row(snapshot, input, PairAction.BLOCKED, PairReason.PATH_COLLISION)
                else -> decide(snapshot, input, nowMs)
            }
        }
        var bytes = 0L
        var saturated = false
        for (r in rows) {
            if (r.estimatedTransferBytes > Long.MAX_VALUE - bytes) saturated = true
            bytes = saturatingAdd(bytes, r.estimatedTransferBytes)
        }
        return PairPlanPage(rows, rows.groupingBy { it.action }.eachCount(), bytes, saturated)
    }

    private fun decide(policy: FolderPairPolicy, input: PairPathInput, nowMs: Long): PairPlanRow {
        fun result(a: PairAction, reason: PairReason, bytes: Long = 0) = row(policy, input, a, reason, bytes)
        if (input.left.rootId != policy.identity.leftRootId || input.right.rootId != policy.identity.rightRootId) {
            return result(PairAction.BLOCKED, PairReason.WRONG_ENDPOINT)
        }
        val receipt = input.receipt
        if (receipt != null && (receipt.identity != policy.identity || receipt.relativePath != input.relativePath)) {
            return result(PairAction.BLOCKED, PairReason.RECEIPT_MISMATCH)
        }
        val l = input.left.observation
        val r = input.right.observation
        if (input.left.quality != EvidenceQuality.VERIFIED || input.right.quality != EvidenceQuality.VERIFIED ||
            l == PathObservation.Unknown || r == PathObservation.Unknown) {
            return result(PairAction.BLOCKED, PairReason.UNVERIFIED)
        }
        if (l is PathObservation.Present && l.kind != PairEntryKind.FILE ||
            r is PathObservation.Present && r.kind != PairEntryKind.FILE) {
            return result(PairAction.BLOCKED, PairReason.NON_FILE)
        }
        val lv = (l as? PathObservation.Present)?.version
        val rv = (r as? PathObservation.Present)?.version
        if (!policy.filter.permits(input.relativePath, listOfNotNull(lv, rv), nowMs)) {
            return result(PairAction.FILTERED, PairReason.FILTER)
        }
        if (lv == null && rv == null) return result(PairAction.NONE, PairReason.BOTH_MISSING)
        if (lv != null && rv != null) {
            if (sameContent(lv, rv)) return result(PairAction.NONE, PairReason.SAME_CONTENT)
            if (receipt == null) return result(PairAction.PRESERVE_CONFLICT, PairReason.NO_COMMON_RECEIPT)
            val ld = compareVersion(receipt.left, lv)
            val rd = compareVersion(receipt.right, rv)
            if (ld == Delta.SAME && rd == Delta.SAME) return result(PairAction.NONE, PairReason.BOTH_UNCHANGED)
            if (ld == Delta.CHANGED && rd == Delta.SAME && policy.direction != PairDirection.RIGHT_TO_LEFT)
                return result(PairAction.UPDATE_RIGHT, PairReason.SOURCE_CHANGED, lv.sizeBytes)
            if (rd == Delta.CHANGED && ld == Delta.SAME && policy.direction != PairDirection.LEFT_TO_RIGHT)
                return result(PairAction.UPDATE_LEFT, PairReason.SOURCE_CHANGED, rv.sizeBytes)
            val oneWayTargetChanged = policy.direction == PairDirection.LEFT_TO_RIGHT && rd != Delta.SAME ||
                policy.direction == PairDirection.RIGHT_TO_LEFT && ld != Delta.SAME
            return result(PairAction.PRESERVE_CONFLICT,
                if (oneWayTargetChanged) PairReason.TARGET_DIVERGED else PairReason.BOTH_DIVERGED_OR_UNCERTAIN)
        }

        val leftPresent = lv != null
        val present = lv ?: checkNotNull(rv)
        val directedSourcePresent = (leftPresent && policy.direction == PairDirection.LEFT_TO_RIGHT) ||
            (!leftPresent && policy.direction == PairDirection.RIGHT_TO_LEFT)
        // Explicit one-way source can populate a verified missing destination. No overwrite.
        if (directedSourcePresent || policy.direction == PairDirection.BIDIRECTIONAL && receipt == null) {
            return result(if (leftPresent) PairAction.CREATE_RIGHT else PairAction.CREATE_LEFT,
                PairReason.NEW_SOURCE, present.sizeBytes)
        }
        if (receipt == null) return result(PairAction.KEEP_PRESENT, PairReason.ONE_WAY_TARGET_ONLY)
        val previous = if (leftPresent) receipt.left else receipt.right
        if (compareVersion(previous, present) != Delta.SAME) {
            return result(PairAction.PRESERVE_CONFLICT, PairReason.MISSING_WITH_HISTORY)
        }
        return if (!policy.allowPreviewTrash) {
            result(PairAction.KEEP_PRESENT, PairReason.DELETION_DISABLED)
        } else {
            // Recoverable-trash preview only; not an instruction to delete.
            result(if (leftPresent) PairAction.PREVIEW_TRASH_LEFT else PairAction.PREVIEW_TRASH_RIGHT,
                PairReason.EXPLICIT_TRASH_PREVIEW)
        }
    }

    private fun row(policy: FolderPairPolicy, input: PairPathInput, action: PairAction, reason: PairReason, bytes: Long = 0) =
        PairPlanRow(policy, input, action, reason, bytes)

    private fun sameContent(a: FileVersion, b: FileVersion) =
        a.sizeBytes == b.sizeBytes && a.sha256 != null && a.sha256 == b.sha256

    private fun compareVersion(old: FileVersion, current: FileVersion): Delta {
        if (old.sizeBytes != current.sizeBytes) return Delta.CHANGED
        if (old.sha256 != null && current.sha256 != null) {
            return if (old.sha256 == current.sha256) Delta.SAME else Delta.CHANGED
        }
        if (old.contentRevision != null && current.contentRevision != null) {
            return if (old.contentRevision == current.contentRevision) Delta.SAME else Delta.CHANGED
        }
        val a = old.modifiedMs
        val b = current.modifiedMs
        if (a != null && b != null && (saturatingAdd(a, old.timestampPrecisionMs - 1) < b ||
                saturatingAdd(b, current.timestampPrecisionMs - 1) < a)) return Delta.CHANGED
        // Same size/time may hide concurrent edits, especially on SMB/FAT timestamps.
        return Delta.UNCERTAIN
    }

    /**
     * Read-only stale preview check. Fresh observations must be explicitly verified on
     * the same endpoint/path; metadata-only equality is not enough. MATCHED is not
     * authorization to mutate: an executor must support conditional/no-overwrite commit,
     * recoverable trash, re-check parents and canonical aliases across all pages, and
     * persist receipts only after readback.
     */
    fun revalidate(
        original: PairPlanRow,
        policyNow: FolderPairPolicy,
        fresh: PairPathInput,
        nowMs: Long,
        approveTrashPreview: Boolean = false
    ): PlanRevalidation {
        val trash = original.action == PairAction.PREVIEW_TRASH_LEFT || original.action == PairAction.PREVIEW_TRASH_RIGHT
        if (original.action !in setOf(PairAction.CREATE_LEFT, PairAction.CREATE_RIGHT, PairAction.UPDATE_LEFT,
                PairAction.UPDATE_RIGHT, PairAction.PREVIEW_TRASH_LEFT, PairAction.PREVIEW_TRASH_RIGHT)) {
            return PlanRevalidation.NOT_MUTATION
        }
        if (policyNow != original.policy || fresh.relativePath != original.input.relativePath || fresh.receipt != original.input.receipt)
            return PlanRevalidation.STALE
        val newDecision = plan(policyNow, listOf(fresh), nowMs).rows.single()
        if (newDecision.action != original.action || newDecision.reason != original.reason) return PlanRevalidation.STALE
        fun evidenceDelta(old: SideEvidence, current: SideEvidence): Delta {
            if (old.rootId != current.rootId || old.quality != EvidenceQuality.VERIFIED ||
                current.quality != EvidenceQuality.VERIFIED) return Delta.CHANGED
            val a = old.observation
            val b = current.observation
            if (a == PathObservation.Missing && b == PathObservation.Missing) return Delta.SAME
            if (a is PathObservation.Present && b is PathObservation.Present && a.kind == PairEntryKind.FILE &&
                b.kind == PairEntryKind.FILE && a.version != null && b.version != null) return compareVersion(a.version, b.version)
            return Delta.CHANGED
        }
        val deltas = listOf(evidenceDelta(original.input.left, fresh.left), evidenceDelta(original.input.right, fresh.right))
        if (Delta.CHANGED in deltas) return PlanRevalidation.STALE
        if (Delta.UNCERTAIN in deltas) return PlanRevalidation.NEEDS_STRONG_EVIDENCE
        if (trash && !approveTrashPreview) return PlanRevalidation.NEEDS_TRASH_APPROVAL
        return PlanRevalidation.MATCHED
    }
}

private fun saturatingAdd(a: Long, b: Long): Long =
    if (b > Long.MAX_VALUE - a) Long.MAX_VALUE else a + b
