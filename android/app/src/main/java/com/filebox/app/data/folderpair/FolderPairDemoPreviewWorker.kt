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
        val fileType: PairFileType? = null
    ) : DemoPreviewResult
    data class Blocked(val reason: DemoPreviewFailure) : DemoPreviewResult
}
internal enum class DemoPreviewFailure { DISABLED, PROFILE_CHANGED, CONFIG_CHANGED, CANCELLED, INVENTORY_BLOCKED, GROUPING_BLOCKED }

internal object FolderPairDemoPreviewWorker {
    fun run(
        config: FolderPairDemoConfig,
        activeProfileKey: () -> String?,
        currentConfig: () -> DemoConfigRead,
        nowMs: Long,
        cancellation: InventoryCancellation = InventoryCancellation.NONE,
        grouping: PairDateGrouping = PairDateGrouping.NONE,
        fileType: PairFileType? = null
    ): DemoPreviewResult {
        fun check(): DemoPreviewFailure? = when {
            cancellation.isCancelled() -> DemoPreviewFailure.CANCELLED
            !config.enabled -> DemoPreviewFailure.DISABLED
            activeProfileKey() != config.profileKey -> DemoPreviewFailure.PROFILE_CHANGED
            currentConfig() != DemoConfigRead.Saved(config) -> DemoPreviewFailure.CONFIG_CHANGED
            else -> null
        }
        check()?.let { return DemoPreviewResult.Blocked(it) }
        val id = config.identity
        val old = FileVersion(1024, sha256 = "a".repeat(64))
        val changed = FileVersion(1024, sha256 = "b".repeat(64))
        // Deliberately include new files both ways, same file, a conflict, and
        // a listing row whose other-side state is unknown. Missing is explicit,
        // never inferred from omitted inventory rows (even in demo).
        // Photos exist ONLY in the optional synthetic grouping example.
        // Keep the ordinary five-row demo and its counts unchanged.
        val fixture = if (grouping == PairDateGrouping.NONE) null else dateFixture(id, grouping)
        val localPhotos = fixture?.leftFiles.orEmpty()
        val remotePhotos = fixture?.rightFiles.orEmpty()
        val left = DemoEndpoint(id.leftRootId,
            mapOf("local-only.zip" to old, "same.txt" to old, "conflict.docx" to old, "unknown.bin" to old) + localPhotos,
            setOf("remote-only.pdf") + remotePhotos.keys)
        val right = DemoEndpoint(id.rightRootId,
            mapOf("remote-only.pdf" to old, "same.txt" to old, "conflict.docx" to changed) + remotePhotos,
            setOf("local-only.zip") + localPhotos.keys)
        // Synthetic only: an explicit filename-extension group restricts
        // candidates through the existing planner; unknown evidence still blocks.
        val rules = FolderPairRuleSettings.create(id, includeTypes = setOfNotNull(fileType), grouping = grouping)
        val limits = PreviewLimits(inventory = InventoryLimits(pageSize = 4, maxPagesPerEndpoint = 4,
            maxEntriesPerEndpoint = 16, maxJoinedEntries = 24), probePageSize = 4, maxRows = 16)
        val result = FolderPairPreviewCoordinator.build(rules.policyFor(config.policy), left, right, null, nowMs, limits, cancellation)
        check()?.let { return DemoPreviewResult.Blocked(it) }
        return when (result) {
            is PreviewBuildResult.Ready -> {
                val preview = result.preview
                val dateRows = if (fixture == null) emptyList() else {
                    val planned = FolderPairDateGrouping.plan(preview, rules, fixture.metadata,
                        fixture.destinations, nowMs, DateGroupingLimits(maxPreviewRows = 16,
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
                DemoPreviewResult.Ready(config, preview.summary, preview.page(limit = 16).rows, grouping, dateRows, fileType)
            }
            is PreviewBuildResult.Blocked -> DemoPreviewResult.Blocked(
                if (result.reason == PreviewFailure.CANCELLED) DemoPreviewFailure.CANCELLED else DemoPreviewFailure.INVENTORY_BLOCKED)
        }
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
