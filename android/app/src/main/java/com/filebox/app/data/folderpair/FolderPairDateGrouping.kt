package com.mounvix.app.data.folderpair

import java.text.Normalizer
import java.time.Instant
import java.time.LocalDateTime
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.time.format.ResolverStyle
import java.util.Locale

/** Supplied by a future bounded metadata reader; this foundation never opens
 * a file or decodes an image. Metadata provenance must be independently
 * verified against a strong source version and exact root/path. The byte
 * count describes the bounded header read, not bytes retained by this model.
 */
internal data class ExifDateEvidence(
    val sourceRootId: String,
    val relativePath: String,
    val sourceVersion: FileVersion,
    val quality: EvidenceQuality,
    val headerBytes: Int,
    val dateTimeOriginal: String?,
    val offsetTimeOriginal: String? = null,
    /** Explicit absence proof from a trusted bounded reader. Null date alone
     * is UNKNOWN, not absence; never set this for invalid or partial reads.
     */
    val originalDateAbsentVerified: Boolean = false
)

/** Independent target/ancestor probe (not omission from any file listing). */
internal data class GroupingDestinationEvidence(val relativePath: String, val evidence: SideEvidence)

internal data class DateGroupingLimits(
    val maxPreviewRows: Int = 1024,
    val maxMetadataItems: Int = 1024,
    val maxDestinationEvidence: Int = 4096,
    val maxHeaderBytesTotal: Long = 8L * 1024 * 1024
) {
    init {
        require(maxPreviewRows in 1..4096 && maxMetadataItems in 1..4096 &&
            maxDestinationEvidence in 1..16_384 && maxHeaderBytesTotal in 1..32L*1024*1024)
    }
}

internal enum class DateGroupingStatus {
    DISABLED, NOT_CREATE_CANDIDATE, NOT_PHOTO, ORIGINAL_LAYOUT, UNSAFE_NAME,
    METADATA_UNKNOWN, DESTINATION_UNKNOWN, DESTINATION_CONFLICT, PROPOSED
}
internal enum class DateGroupingFailure { POLICY_MISMATCH, EXPIRED, CANCELLED, LIMIT, AMBIGUOUS_EVIDENCE }
internal enum class DateGroupingDateSource { EXIF_ORIGINAL, MTIME_UTC }

internal data class DateGroupingRow(
    val originalPath: String,
    val originalAction: PairAction?,
    val destinationRootId: String?,
    /** Non-executable display proposal; only populated after independent
     * evidence and cross-preview collision checks. Never changes the planner.
     */
    val proposedPath: String?,
    val status: DateGroupingStatus,
    /** Provenance for an actual path proposal or unchanged original layout.
     * UTC mtime must never be shown as an EXIF local capture date.
     */
    val dateSource: DateGroupingDateSource? = null
)

internal sealed interface DateGroupingResult {
    data class Ready(val rows: List<DateGroupingRow>) : DateGroupingResult
    data class Blocked(val reason: DateGroupingFailure) : DateGroupingResult
}

/** Client-side dry-run only. Takes the complete immutable preview, including
 * filtered/blocked/conflict rows, so grouping cannot hide collisions across
 * pages. Explicit opt-in modes allow UTC mtime only when EXIF absence was
 * positively verified; missing/invalid evidence and filename dates are never
 * used. No inferred absence, updates relocated or write/trash/receipt/scheduler/network methods.
 */
internal object FolderPairDateGrouping {
    private const val MAX_HEADER_BYTES = 64 * 1024
    private val dateFormat = DateTimeFormatter.ofPattern("uuuu:MM:dd HH:mm:ss", Locale.ROOT)
        .withResolverStyle(ResolverStyle.STRICT)
    private data class Key(val root: String, val canonical: String)
    private data class Existing(val path: String, val evidence: SideEvidence?)
    private data class Candidate(val original: PreviewRow, val root: String, val target: String, val dateSource: DateGroupingDateSource)
    private data class GroupingDate(val date: LocalDateTime, val source: DateGroupingDateSource)
    private enum class Presence { MISSING, DIRECTORY, OTHER, UNKNOWN, CONFLICT }

    fun plan(
        preview: FolderPairPreview,
        rules: FolderPairRuleSettings,
        metadata: List<ExifDateEvidence>,
        destinations: List<GroupingDestinationEvidence>,
        nowMs: Long,
        limits: DateGroupingLimits = DateGroupingLimits(),
        cancellation: InventoryCancellation = InventoryCancellation.NONE
    ): DateGroupingResult {
        fun blocked(reason: DateGroupingFailure) = DateGroupingResult.Blocked(reason)
        if (rules.identity != preview.policy.identity || rules.policyFor(preview.policy) != preview.policy)
            return blocked(DateGroupingFailure.POLICY_MISMATCH)
        if (nowMs < preview.createdAtMs || nowMs >= preview.expiresAtMs) return blocked(DateGroupingFailure.EXPIRED)
        if (cancellation.isCancelled()) return blocked(DateGroupingFailure.CANCELLED)
        if (preview.size > limits.maxPreviewRows || metadata.size > limits.maxMetadataItems ||
            destinations.size > limits.maxDestinationEvidence) return blocked(DateGroupingFailure.LIMIT)
        val roots = setOf(rules.identity.leftRootId, rules.identity.rightRootId)
        val meta = HashMap<Key, ExifDateEvidence>()
        var bytes = 0L
        for (m in metadata) {
            if (cancellation.isCancelled()) return blocked(DateGroupingFailure.CANCELLED)
            if (m.sourceRootId !in roots || !validPath(m.relativePath) ||
                m.headerBytes !in 1..MAX_HEADER_BYTES || m.dateTimeOriginal?.length?.let { it > 32 } == true ||
                m.offsetTimeOriginal?.length?.let { it > 8 } == true ||
                m.headerBytes.toLong() > limits.maxHeaderBytesTotal - bytes) return blocked(DateGroupingFailure.LIMIT)
            bytes += m.headerBytes
            if (meta.put(key(m.sourceRootId, m.relativePath), m) != null)
                return blocked(DateGroupingFailure.AMBIGUOUS_EVIDENCE)
        }
        val proofs = HashMap<Key, GroupingDestinationEvidence>()
        for (d in destinations) {
            if (cancellation.isCancelled()) return blocked(DateGroupingFailure.CANCELLED)
            if (d.evidence.rootId !in roots || !validPath(d.relativePath))
                return blocked(DateGroupingFailure.AMBIGUOUS_EVIDENCE)
            if (proofs.put(key(d.evidence.rootId, d.relativePath), d) != null)
                return blocked(DateGroupingFailure.AMBIGUOUS_EVIDENCE)
        }
        val ordered = ArrayList<PreviewRow>(preview.size)
        var token: PreviewPageToken? = null
        do {
            if (cancellation.isCancelled()) return blocked(DateGroupingFailure.CANCELLED)
            val page = preview.page(token, FolderPairPlanner.MAX_PAGE_SIZE)
            ordered.addAll(page.rows)
            token = page.next
        } while (token != null)
        if (ordered.size != preview.size) return blocked(DateGroupingFailure.AMBIGUOUS_EVIDENCE)

        // Index original target occupancy and other planned destination files
        // before proposing any grouping. Unknown/ambiguous preview rows remain
        // obstacles even when a fresh but contradictory probe is supplied.
        val existing = HashMap<Key, MutableList<Existing>>()
        val normalTargets = HashMap<Key, MutableSet<String>>()
        for (row in ordered) {
            if (cancellation.isCancelled()) return blocked(DateGroupingFailure.CANCELLED)
            val plan = preview.record(row.relativePath)?.plan
            for ((root, evidence) in listOf(
                rules.identity.leftRootId to plan?.input?.left,
                rules.identity.rightRootId to plan?.input?.right)) {
                if (validPath(row.relativePath))
                    existing.getOrPut(key(root, row.relativePath)) { ArrayList() }.add(Existing(row.relativePath, evidence))
            }
            if (row.category == PreviewCategory.TRANSFER_CANDIDATE && validPath(row.relativePath)) {
                val root = destinationRoot(rules.identity, row.action)
                if (root != null) normalTargets.getOrPut(key(root, row.relativePath)) { HashSet() }.add(row.relativePath)
            }
        }

        val output = LinkedHashMap<String, DateGroupingRow>()
        val candidates = ArrayList<Candidate>()
        fun emit(row: PreviewRow, root: String?, status: DateGroupingStatus, path: String? = null,
                 dateSource: DateGroupingDateSource? = null) {
            output[row.relativePath] = DateGroupingRow(row.relativePath, row.action, root, path, status, dateSource)
        }
        for (row in ordered) {
            if (cancellation.isCancelled()) return blocked(DateGroupingFailure.CANCELLED)
            if (rules.grouping == PairDateGrouping.NONE) { emit(row, null, DateGroupingStatus.DISABLED); continue }
            val plan = preview.record(row.relativePath)?.plan
            val targetRoot = destinationRoot(rules.identity, row.action)
            if (row.category != PreviewCategory.TRANSFER_CANDIDATE ||
                row.action !in setOf(PairAction.CREATE_LEFT, PairAction.CREATE_RIGHT) || plan == null || targetRoot == null) {
                emit(row, targetRoot, DateGroupingStatus.NOT_CREATE_CANDIDATE); continue
            }
            val leaf = row.relativePath.substringAfterLast('/')
            val extension = leaf.substringAfterLast('.', "").lowercase(Locale.ROOT)
            if (extension !in PairFileType.PHOTO.extensions) { emit(row, targetRoot, DateGroupingStatus.NOT_PHOTO); continue }
            if (!validPath(row.relativePath) || leaf != Normalizer.normalize(leaf, Normalizer.Form.NFC)) {
                emit(row, targetRoot, DateGroupingStatus.UNSAFE_NAME); continue
            }
            val source = if (row.action == PairAction.CREATE_RIGHT) plan.input.left else plan.input.right
            val originalTarget = if (row.action == PairAction.CREATE_RIGHT) plan.input.right else plan.input.left
            val version = (source.observation as? PathObservation.Present)?.version
            val evidence = meta[key(source.rootId, row.relativePath)]
            if (source.quality != EvidenceQuality.VERIFIED || originalTarget.rootId != targetRoot ||
                originalTarget.quality != EvidenceQuality.VERIFIED || originalTarget.observation != PathObservation.Missing ||
                version == null || version.sha256 == null && version.contentRevision == null ||
                evidence == null || evidence.relativePath != row.relativePath || evidence.sourceVersion != version ||
                evidence.quality != EvidenceQuality.VERIFIED) {
                emit(row, targetRoot, DateGroupingStatus.METADATA_UNKNOWN); continue
            }
            val chosen = groupingDate(evidence, version, rules.grouping, preview.createdAtMs)
            if (chosen == null) { emit(row, targetRoot, DateGroupingStatus.METADATA_UNKNOWN); continue }
            val date = chosen.date
            // EXIF is the original local capture date, whereas explicitly
            // permitted mtime uses UTC. Keep those sources distinguishable.
            val year = date.year.toString().padStart(4, '0')
            val month = date.monthValue.toString().padStart(2, '0')
            val day = date.dayOfMonth.toString().padStart(2, '0')
            val target = year + "/" + month + "/" +
                (if (rules.grouping.includesDay) day + "/" else "") + leaf
            if (!validPath(target)) { emit(row, targetRoot, DateGroupingStatus.UNSAFE_NAME); continue }
            if (target == row.relativePath) {
                emit(row, targetRoot, DateGroupingStatus.ORIGINAL_LAYOUT, dateSource = chosen.source)
                continue
            }
            candidates.add(Candidate(row, targetRoot, target, chosen.source))
        }

        val groupedTargets = candidates.groupBy { key(it.root, it.target) }
        fun presence(root: String, path: String): Presence {
            val k = key(root, path)
            val known = existing[k].orEmpty()
            if (known.size > 1 || known.any { it.path != path }) return Presence.CONFLICT
            fun classify(e: SideEvidence?): Presence {
                if (e == null || e.rootId != root || e.quality != EvidenceQuality.VERIFIED) return Presence.UNKNOWN
                return when (val obs = e.observation) {
                    PathObservation.Missing -> Presence.MISSING
                    PathObservation.Unknown -> Presence.UNKNOWN
                    is PathObservation.Present -> if (obs.kind == PairEntryKind.DIRECTORY) Presence.DIRECTORY else Presence.OTHER
                }
            }
            val fresh = proofs[k] ?: return Presence.UNKNOWN
            if (fresh.relativePath != path) return Presence.CONFLICT
            val result = classify(fresh.evidence)
            val prior = known.singleOrNull()?.let { classify(it.evidence) }
            if (prior != null) {
                if (prior == Presence.UNKNOWN || result == Presence.UNKNOWN) return Presence.UNKNOWN
                if (prior != result) return Presence.CONFLICT
            }
            return result
        }
        for (c in candidates) {
            if (cancellation.isCancelled()) return blocked(DateGroupingFailure.CANCELLED)
            val k = key(c.root, c.target)
            if (groupedTargets[k]!!.size != 1 || normalTargets[k].orEmpty().any { it != c.original.relativePath }) {
                emit(c.original, c.root, DateGroupingStatus.DESTINATION_CONFLICT); continue
            }
            val knownTarget = existing[k].orEmpty()
            if (knownTarget.any { it.evidence?.let { e -> e.quality == EvidenceQuality.VERIFIED && e.observation is PathObservation.Present } == true }) {
                emit(c.original, c.root, DateGroupingStatus.DESTINATION_CONFLICT); continue
            }
            val targetState = presence(c.root, c.target)
            if (targetState != Presence.MISSING) {
                emit(c.original, c.root, if (targetState == Presence.UNKNOWN) DateGroupingStatus.DESTINATION_UNKNOWN
                    else DateGroupingStatus.DESTINATION_CONFLICT); continue
            }
            var parent = c.target.substringBeforeLast('/')
            var unsafe = false
            var unknown = false
            var childPresent = false // exact target is verified missing
            while (parent.isNotEmpty()) {
                val pkey = key(c.root, parent)
                if (normalTargets[pkey].orEmpty().isNotEmpty() || groupedTargets[pkey].orEmpty().isNotEmpty() ||
                    existing[pkey].orEmpty().any { prior -> prior.evidence?.let { e ->
                        e.quality == EvidenceQuality.VERIFIED && (e.observation as? PathObservation.Present)?.kind?.let { it != PairEntryKind.DIRECTORY } == true
                    } == true }) unsafe = true
                when (presence(c.root, parent)) {
                    Presence.OTHER, Presence.CONFLICT -> unsafe = true
                    Presence.UNKNOWN -> unknown = true
                    Presence.MISSING -> if (childPresent) unsafe = true
                    Presence.DIRECTORY -> childPresent = true
                }
                parent = parent.substringBeforeLast('/', "")
            }
            when {
                unsafe -> emit(c.original, c.root, DateGroupingStatus.DESTINATION_CONFLICT)
                unknown -> emit(c.original, c.root, DateGroupingStatus.DESTINATION_UNKNOWN)
                else -> emit(c.original, c.root, DateGroupingStatus.PROPOSED, c.target, c.dateSource)
            }
        }
        if (cancellation.isCancelled()) return blocked(DateGroupingFailure.CANCELLED)
        // Keep original order and all non-proposal rows. Nothing is mutated.
        return DateGroupingResult.Ready(ordered.map { output[it.relativePath] ?: return blocked(DateGroupingFailure.AMBIGUOUS_EVIDENCE) })
    }

    /** Only explicit, internally consistent absence may select UTC mtime.
     * The whole timestamp precision interval must fit one selected calendar
     * bucket and not extend beyond the time of the verified preview.
     */
    private fun groupingDate(evidence: ExifDateEvidence, version: FileVersion,
                             grouping: PairDateGrouping, observedAtMs: Long): GroupingDate? {
        if (!evidence.originalDateAbsentVerified)
            return captureDate(evidence)?.let { GroupingDate(it, DateGroupingDateSource.EXIF_ORIGINAL) }
        if (!grouping.allowsMtimeFallback || evidence.dateTimeOriginal != null ||
            evidence.offsetTimeOriginal != null) return null
        val modified = version.modifiedMs ?: return null
        val precisionTail = version.timestampPrecisionMs - 1
        if (modified > observedAtMs || precisionTail > observedAtMs - modified) return null
        return try {
            val first = LocalDateTime.ofInstant(Instant.ofEpochMilli(modified), ZoneOffset.UTC)
            val last = LocalDateTime.ofInstant(Instant.ofEpochMilli(modified + precisionTail), ZoneOffset.UTC)
            if (first.year !in 1900..2100 || first.year != last.year ||
                first.month != last.month || grouping.includesDay && first.dayOfMonth != last.dayOfMonth)
                return null
            GroupingDate(first, DateGroupingDateSource.MTIME_UTC)
        } catch (_: Exception) { null }
    }

    private fun captureDate(evidence: ExifDateEvidence): LocalDateTime? { return try {
        val raw = evidence.dateTimeOriginal ?: return null
        if (raw.length != 19) return null
        val date = LocalDateTime.parse(raw, dateFormat)
        if (date.year !in 1900..2100) return null
        evidence.offsetTimeOriginal?.let { offset ->
            if (!offset.matches(Regex("[+-][0-9]{2}:[0-9]{2}"))) return null
            ZoneOffset.of(offset)
        }
        date
    } catch (_: Exception) { null } }

    private fun destinationRoot(identity: PairIdentity, action: PairAction?) = when (action) {
        PairAction.CREATE_LEFT, PairAction.UPDATE_LEFT -> identity.leftRootId
        PairAction.CREATE_RIGHT, PairAction.UPDATE_RIGHT -> identity.rightRootId
        else -> null
    }
    private fun validPath(path: String) = FolderPairPlanner.isRelativePath(path) && Charsets.UTF_8.newEncoder().canEncode(path)
    private fun key(root: String, path: String) = Key(root, Normalizer.normalize(
        Normalizer.normalize(path, Normalizer.Form.NFC).lowercase(Locale.ROOT), Normalizer.Form.NFC))
}
