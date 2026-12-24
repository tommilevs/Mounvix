package com.mounvix.app.data.folderpair

/** Read-only foreground demo worker. No StorageSource, HTTP client, SAF, files
 * or WorkManager scheduling. Synthetic evidence is explicitly labeled demo data.
 */
internal sealed interface DemoPreviewResult {
    data class Ready(val config: FolderPairDemoConfig, val summary: PreviewSummary, val rows: List<PreviewRow>) : DemoPreviewResult
    data class Blocked(val reason: DemoPreviewFailure) : DemoPreviewResult
}
internal enum class DemoPreviewFailure { DISABLED, PROFILE_CHANGED, CONFIG_CHANGED, CANCELLED, INVENTORY_BLOCKED }

internal object FolderPairDemoPreviewWorker {
    fun run(
        config: FolderPairDemoConfig,
        activeProfileKey: () -> String?,
        currentConfig: () -> DemoConfigRead,
        nowMs: Long,
        cancellation: InventoryCancellation = InventoryCancellation.NONE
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
        val left = DemoEndpoint(id.leftRootId,
            mapOf("local-only.zip" to old, "same.txt" to old, "conflict.docx" to old, "unknown.bin" to old),
            setOf("remote-only.pdf"))
        val right = DemoEndpoint(id.rightRootId,
            mapOf("remote-only.pdf" to old, "same.txt" to old, "conflict.docx" to changed),
            setOf("local-only.zip"))
        val limits = PreviewLimits(inventory = InventoryLimits(pageSize = 4, maxPagesPerEndpoint = 4,
            maxEntriesPerEndpoint = 16, maxJoinedEntries = 24), probePageSize = 4, maxRows = 16)
        val result = FolderPairPreviewCoordinator.build(config.policy, left, right, null, nowMs, limits, cancellation)
        check()?.let { return DemoPreviewResult.Blocked(it) }
        return when (result) {
            is PreviewBuildResult.Ready -> DemoPreviewResult.Ready(config, result.preview.summary, result.preview.page(limit = 16).rows)
            is PreviewBuildResult.Blocked -> DemoPreviewResult.Blocked(
                if (result.reason == PreviewFailure.CANCELLED) DemoPreviewFailure.CANCELLED else DemoPreviewFailure.INVENTORY_BLOCKED)
        }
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
