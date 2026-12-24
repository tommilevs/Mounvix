package com.mounvix.app.data.folderpair

import java.time.Instant

/** Read-only foreground demo worker. No StorageSource, HTTP client, SAF, files
 * or WorkManager scheduling. Synthetic evidence is explicitly labeled demo data.
 */
internal sealed interface DemoPreviewResult {
    data class Ready(
        val config: FolderPairDemoConfig, val summary: PreviewSummary, val rows: List<PreviewRow>,
        val grouping: PairDateGrouping = PairDateGrouping.NONE,
        val dateRows: List<DateGroupingRow> = emptyList(),
        val fileType: PairFileType? = null,
        val historyExample: Boolean = false
    ) : DemoPreviewResult
    data class Blocked(val reason: DemoPreviewFailure) : DemoPreviewResult
}
internal enum class DemoPreviewFailure { DISABLED, PROFILE_CHANGED, CONFIG_CHANGED, CANCELLED, INVENTORY_BLOCKED, GROUPING_BLOCKED, SCENARIO_CONFLICT }

/** Fixed synthetic paths only; never inferred from user files. */
internal enum class DemoHistoryExample(val relativePath: String) {
    ABSENT_UNCHANGED("history-absent-unchanged.txt"),
    ABSENT_CHANGED("history-absent-changed.txt"),
    TOMBSTONE_REAPPEARED("history-tombstone-reappeared.txt")
}

internal const val DEMO_MAX_PREVIEW_ROWS = 16

internal object FolderPairDemoPreviewWorker {
    fun run(
        config: FolderPairDemoConfig,
        activeProfileKey: () -> String?,
        currentConfig: () -> DemoConfigRead,
        nowMs: Long,
        cancellation: InventoryCancellation = InventoryCancellation.NONE,
        grouping: PairDateGrouping = PairDateGrouping.NONE,
        fileType: PairFileType? = null,
        historyExample: Boolean = false
    ): DemoPreviewResult {
        fun check(): DemoPreviewFailure? = when {
            cancellation.isCancelled() -> DemoPreviewFailure.CANCELLED
            !config.enabled -> DemoPreviewFailure.DISABLED
            activeProfileKey() != config.profileKey -> DemoPreviewFailure.PROFILE_CHANGED
            currentConfig() != DemoConfigRead.Saved(config) -> DemoPreviewFailure.CONFIG_CHANGED
            else -> null
        }
        check()?.let { return DemoPreviewResult.Blocked(it) }
        // Grouping requires the canonical no-trash policy. Never weaken it.
        if (historyExample && grouping != PairDateGrouping.NONE)
            return DemoPreviewResult.Blocked(DemoPreviewFailure.SCENARIO_CONFLICT)
        val id = config.identity
        val old = FileVersion(1024, sha256 = "a".repeat(64))
        val changed = FileVersion(1024, sha256 = "b".repeat(64))
        // Deliberately include new files both ways, same file, a conflict, and
        // a listing row whose other-side state is unknown. Missing is explicit,
        // never inferred from omitted inventory rows (even in demo).
        // Photos exist ONLY in the optional synthetic grouping example.
        // Keep the ordinary five-row demo and its counts unchanged.
        val fixture = if (grouping == PairDateGrouping.NONE) null else dateFixture(id, grouping)
        val history = if (historyExample) historyFixture(id, old, changed) else null
        val localPhotos = fixture?.leftFiles.orEmpty()
        val remotePhotos = fixture?.rightFiles.orEmpty()
        val left = DemoEndpoint(id.leftRootId,
            mapOf("local-only.zip" to old, "same.txt" to old, "conflict.docx" to old, "unknown.bin" to old) + localPhotos + history?.leftFiles.orEmpty(),
            setOf("remote-only.pdf") + remotePhotos.keys + history?.leftMissing.orEmpty())
        val right = DemoEndpoint(id.rightRootId,
            mapOf("remote-only.pdf" to old, "same.txt" to old, "conflict.docx" to changed) + remotePhotos + history?.rightFiles.orEmpty(),
            setOf("local-only.zip") + localPhotos.keys)
        // Synthetic only: an explicit filename-extension group restricts
        // candidates through the existing planner; unknown evidence still blocks.
        val rules = FolderPairRuleSettings.create(id, includeTypes = setOfNotNull(fileType), grouping = grouping)
        val limits = PreviewLimits(inventory = InventoryLimits(pageSize = 4, maxPagesPerEndpoint = 4,
            maxEntriesPerEndpoint = 16, maxJoinedEntries = 24), probePageSize = 4, maxRows = DEMO_MAX_PREVIEW_ROWS)
        // Only the explicit in-memory fixture may preview a trash candidate.
        // config.policy, real-pair rules and all persistence remain unchanged.
        val policy = rules.policyFor(config.policy).copy(allowPreviewTrash = historyExample)
        val result = FolderPairPreviewCoordinator.build(policy, left, right, history?.state, nowMs, limits, cancellation)
        check()?.let { return DemoPreviewResult.Blocked(it) }
        return when (result) {
            is PreviewBuildResult.Ready -> {
                val preview = result.preview
                val dateRows = if (fixture == null) emptyList() else {
                    val planned = FolderPairDateGrouping.plan(preview, rules, fixture.metadata,
                        fixture.destinations, nowMs, DateGroupingLimits(maxPreviewRows = DEMO_MAX_PREVIEW_ROWS,
                            maxMetadataItems = 8, maxDestinationEvidence = 24, maxHeaderBytesTotal = 8192), cancellation)
                    check()?.let { return DemoPreviewResult.Blocked(it) }
                    when (planned) {
                        is DateGroupingResult.Ready -> planned.rows.filter { it.originalPath in fixture.paths }
                            .also { if (it.size != fixture.paths.size)
                                return DemoPreviewResult.Blocked(DemoPreviewFailure.GROUPING_BLOCKED) }
                        is DateGroupingResult.Blocked -> return DemoPreviewResult.Blocked(
                            if (planned.reason == DateGroupingFailure.CANCELLED) DemoPreviewFailure.CANCELLED
                            else DemoPreviewFailure.GROUPING_BLOCKED)
                    }
                }
                val page = preview.page(limit = DEMO_MAX_PREVIEW_ROWS)
                if (page.next != null || page.rows.size != preview.size)
                    return DemoPreviewResult.Blocked(DemoPreviewFailure.INVENTORY_BLOCKED)
                DemoPreviewResult.Ready(config, preview.summary, page.rows, grouping, dateRows, fileType, historyExample)
            }
            is PreviewBuildResult.Blocked -> DemoPreviewResult.Blocked(
                if (result.reason == PreviewFailure.CANCELLED) DemoPreviewFailure.CANCELLED else DemoPreviewFailure.INVENTORY_BLOCKED)
        }
    }

    private data class DemoHistoryFixture(
        val state: FolderPairState,
        val leftFiles: Map<String, FileVersion>,
        val rightFiles: Map<String, FileVersion>,
        val leftMissing: Set<String>
    )

    /** Only fictitious last-common/tombstone records, in memory. No real
     * receipt creation, journal write, acknowledgment or deletion. Fixed
     * left absence lets the actual direction policy choose copy vs trash.
     */
    private fun historyFixture(id: PairIdentity, old: FileVersion, changed: FileVersion): DemoHistoryFixture {
        val unchanged = DemoHistoryExample.ABSENT_UNCHANGED.relativePath
        val edited = DemoHistoryExample.ABSENT_CHANGED.relativePath
        val tombstone = DemoHistoryExample.TOMBSTONE_REAPPEARED.relativePath
        fun common(path: String) = LastCommonReceipt(id, path, old, old)
        val state = FolderPairState(id, 1, mapOf(
            unchanged to PairHistoryRecord.Common(common(unchanged)),
            edited to PairHistoryRecord.Common(common(edited)),
            tombstone to PairHistoryRecord.Tombstone(ConfirmedTrashReceipt(
                common(tombstone), PairSide.RIGHT, "demo-trash-receipt", 0))
        ), null)
        return DemoHistoryFixture(state, mapOf(tombstone to old),
            mapOf(unchanged to old, edited to changed), setOf(unchanged, edited))
    }

    private data class DemoDateFixture(
        val leftFiles: Map<String, FileVersion>,
        val rightFiles: Map<String, FileVersion>,
        val metadata: List<ExifDateEvidence>,
        val destinations: List<GroupingDestinationEvidence>
    ) {
        val paths get() = leftFiles.keys + rightFiles.keys
    }

    /** Fixed in-memory examples in each direction. These are fictitious
     * independent evidence/probes for the existing grouping engine, never
     * measurements or statements about device or remote folders.
     */
    private fun dateFixture(id: PairIdentity, grouping: PairDateGrouping): DemoDateFixture {
        val metadata = ArrayList<ExifDateEvidence>()
        val destinations = LinkedHashMap<Pair<String, String>, GroupingDestinationEvidence>()
        val photo = FileVersion(1024, modifiedMs = Instant.parse("2024-06-03T12:00:00Z").toEpochMilli(),
            sha256 = "c".repeat(64))
        fun proof(root: String, path: String, state: PathObservation) {
            destinations[root to path] = GroupingDestinationEvidence(path,
                SideEvidence(root, EvidenceQuality.VERIFIED, state))
        }
        fun side(prefix: String, source: String, target: String): Map<String, FileVersion> {
            val files = LinkedHashMap<String, FileVersion>()
            for (kind in listOf("exif", "mtime", "collision", "unknown")) {
                val leaf = "$prefix-photo-$kind.jpg"
                val absent = kind == "mtime"
                files[leaf] = photo
                metadata.add(ExifDateEvidence(source, leaf, photo, EvidenceQuality.VERIFIED, 512,
                    if (absent) null else "2024:06:02 23:59:58",
                    if (absent) null else "+02:00", originalDateAbsentVerified = absent))
                val directory = PathObservation.Present(PairEntryKind.DIRECTORY, null)
                proof(target, "2024", directory)
                proof(target, "2024/06", directory)
                val parent = if (grouping.includesDay) {
                    ("2024/06/" + if (absent) "03" else "02").also { proof(target, it, directory) }
                } else "2024/06"
                // The unknown example intentionally has no independent target proof.
                if (kind != "unknown") proof(target, "$parent/$leaf",
                    if (kind == "collision") PathObservation.Present(PairEntryKind.FILE, photo)
                    else PathObservation.Missing)
            }
            return files
        }
        return DemoDateFixture(side("local", id.leftRootId, id.rightRootId),
            side("remote", id.rightRootId, id.leftRootId), metadata, destinations.values.toList())
    }

    private class DemoEndpoint(
        override val rootId: String,
        private val files: Map<String, FileVersion>,
        private val missing: Set<String>
    ) : FolderPairInventoryEndpoint {
        override fun openInventory(cancellation: InventoryCancellation): FolderPairInventoryCursor {
            val paths = files.keys.sorted()
            var offset = 0
            return object : FolderPairInventoryCursor {
                override fun nextPage(maxEntries: Int, cancellation: InventoryCancellation): InventoryListingPage {
                    if (cancellation.isCancelled()) return InventoryListingPage(rootId, emptyList(), InventoryListingStatus.INCOMPLETE)
                    val end = minOf(offset + maxEntries, paths.size)
                    val rows = paths.subList(offset, end).map { InventoryListedEntry(it, PairEntryKind.FILE) }
                    offset = end
                    return InventoryListingPage(rootId, rows,
                        if (offset == paths.size) InventoryListingStatus.COMPLETE else InventoryListingStatus.MORE)
                }
                override fun close() = Unit
            }
        }

        override fun observe(relativePath: String, cancellation: InventoryCancellation): InventoryPathObservation {
            val state = if (cancellation.isCancelled()) PathObservation.Unknown
                else files[relativePath]?.let { PathObservation.Present(PairEntryKind.FILE, it) }
                    ?: if (relativePath in missing) PathObservation.Missing else PathObservation.Unknown
            return InventoryPathObservation(relativePath,
                SideEvidence(rootId, if (state == PathObservation.Unknown) EvidenceQuality.UNAVAILABLE else EvidenceQuality.VERIFIED, state))
        }
    }
}
