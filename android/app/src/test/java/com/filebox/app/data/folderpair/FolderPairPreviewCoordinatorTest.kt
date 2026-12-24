package com.mounvix.app.data.folderpair

import org.junit.Assert.*
import org.junit.Test

class FolderPairPreviewCoordinatorTest {
    private val id = PairIdentity("pair", "local-id", "remote-id")
    private val old = FileVersion(10, sha256 = "a".repeat(64))
    private val changed = FileVersion(10, sha256 = "b".repeat(64))
    private val policy = FolderPairPolicy(id, PairDirection.BIDIRECTIONAL, allowPreviewTrash = true)
    private val now = 1000L

    private class Endpoint(
        override val rootId: String,
        val listing: Map<String, PairEntryKind>,
        val probes: Map<String, SideEvidence>,
        val cancelAfterPage: (() -> Unit)? = null
    ) : FolderPairInventoryEndpoint {
        var opens = 0
        var closes = 0
        var probesMade = 0
        override fun openInventory(cancellation: InventoryCancellation): FolderPairInventoryCursor {
            opens++
            val ordered = listing.entries.sortedBy { it.key }
            var offset = 0
            return object : FolderPairInventoryCursor {
                override fun nextPage(maxEntries: Int, cancellation: InventoryCancellation): InventoryListingPage {
                    val end = minOf(offset + maxEntries, ordered.size)
                    val entries = ordered.subList(offset, end).map { InventoryListedEntry(it.key, it.value) }
                    offset = end
                    cancelAfterPage?.invoke()
                    return InventoryListingPage(rootId, entries,
                        if (offset == ordered.size) InventoryListingStatus.COMPLETE else InventoryListingStatus.MORE)
                }
                override fun close() { closes++ }
            }
        }
        override fun observe(relativePath: String, cancellation: InventoryCancellation): InventoryPathObservation {
            probesMade++
            return InventoryPathObservation(relativePath,
                probes[relativePath] ?: SideEvidence(rootId, EvidenceQuality.UNAVAILABLE, PathObservation.Unknown))
        }
    }

    private fun present(root: String, v: FileVersion = old) =
        SideEvidence(root, EvidenceQuality.VERIFIED, PathObservation.Present(PairEntryKind.FILE, v))
    private fun missing(root: String) = SideEvidence(root, EvidenceQuality.VERIFIED, PathObservation.Missing)
    private fun endpoint(root: String, files: Map<String, FileVersion>, absent: Set<String> = emptySet(),
                         extraProbes: Map<String, SideEvidence> = emptyMap()) =
        Endpoint(root, files.mapValues { PairEntryKind.FILE },
            files.mapValues { present(root, it.value) } + absent.associateWith { missing(root) } + extraProbes)

    private data class Fixture(val left: Endpoint, val right: Endpoint, val history: FolderPairState)
    private fun fixture(): Fixture {
        val common = LastCommonReceipt(id, "trash", old, old)
        val tombstone = LastCommonReceipt(id, "z", old, old)
        val history = FolderPairState(id, 4L, mapOf(
            "trash" to PairHistoryRecord.Common(common),
            "z" to PairHistoryRecord.Tombstone(ConfirmedTrashReceipt(tombstone, PairSide.RIGHT, "local-trash", 10))
        ), null)
        val left = endpoint(id.leftRootId, mapOf("upload" to old, "conflict" to old, "both" to old, "blocked" to old),
            setOf("trash"))
        val right = endpoint(id.rightRootId, mapOf("conflict" to changed, "both" to old, "trash" to old),
            setOf("upload"), mapOf("blocked" to SideEvidence(id.rightRootId, EvidenceQuality.PARTIAL, PathObservation.Missing)))
        return Fixture(left, right, history)
    }

    private fun ready(f: Fixture, limits: PreviewLimits = PreviewLimits(probePageSize = 1)): FolderPairPreview =
        (FolderPairPreviewCoordinator.build(policy, f.left, f.right, f.history, now, limits) as PreviewBuildResult.Ready).preview

    private fun review(preview: FolderPairPreview, paths: List<String>, trash: Set<String> = emptySet(),
                       policyNow: FolderPairPolicy = policy, revision: Long = preview.historyRevision,
                       time: Long = now) =
        FolderPairPreviewCoordinator.acknowledge(preview, PreviewReviewRequest(preview.previewId, paths, trash),
            policyNow, revision, time)

    @Test fun boundedPagedPreviewSummarizesCandidatesConflictsBlockedAndTombstone() {
        val f = fixture()
        val preview = ready(f)
        assertEquals(6, preview.size)
        assertEquals(1, preview.summary.count(PreviewCategory.TRANSFER_CANDIDATE))
        assertEquals(1, preview.summary.count(PreviewCategory.TRASH_CANDIDATE))
        assertEquals(1, preview.summary.count(PreviewCategory.CONFLICT))
        assertEquals(2, preview.summary.count(PreviewCategory.BLOCKED))
        assertEquals(1, preview.summary.count(PreviewCategory.NO_CHANGE))
        assertEquals(10L, preview.summary.estimatedTransferBytes)
        assertEquals(0, preview.summary.candidatesNeedingStrongEvidence)
        assertEquals(1, f.left.closes)
        assertEquals(1, f.right.closes)
        // No probe for tombstone, and every other candidate was explicitly observed.
        assertEquals(5, f.left.probesMade)
        assertEquals(5, f.right.probesMade)
        val first = preview.page(limit = 2)
        val second = preview.page(first.next, 2)
        val third = preview.page(second.next, 2)
        val rows = first.rows + second.rows + third.rows
        assertEquals(listOf("blocked", "both", "conflict", "trash", "upload", "z"), rows.map { it.relativePath })
        assertNull(third.next)
        assertTrue(InventoryIssue.UNVERIFIED_PROBE in rows.first().issues)
        assertTrue(InventoryIssue.TOMBSTONE_REVALIDATION_REQUIRED in rows.last().issues)
        // Preview pages are local and do not recontact adapters.
        assertEquals(5, f.left.probesMade)
        assertEquals(5, f.right.probesMade)
    }

    @Test fun reviewIsExplicitPerPathAndTrashRequiresSeparateExactApproval() {
        val preview = ready(fixture())
        assertEquals(PreviewReviewResult.Blocked(PreviewFailure.INVALID_SELECTION), review(preview, listOf("conflict")))
        assertEquals(PreviewReviewResult.Blocked(PreviewFailure.INVALID_SELECTION), review(preview, listOf("blocked")))
        assertEquals(PreviewReviewResult.Blocked(PreviewFailure.INVALID_SELECTION), review(preview, listOf("upload", "upload")))
        assertEquals(PreviewReviewResult.Blocked(PreviewFailure.TRASH_APPROVAL_REQUIRED), review(preview, listOf("trash")))
        assertEquals(PreviewReviewResult.Blocked(PreviewFailure.INVALID_SELECTION), review(preview, listOf("upload"), setOf("trash")))
        val accepted = review(preview, listOf("upload", "trash"), setOf("trash")) as PreviewReviewResult.Acknowledged
        assertEquals(listOf("trash", "upload"), accepted.review.selectedPaths)
        assertEquals(setOf("trash"), accepted.review.approvedTrashPaths)
        assertEquals(PreviewReviewResult.Blocked(PreviewFailure.PREVIEW_MISMATCH),
            FolderPairPreviewCoordinator.acknowledge(preview, PreviewReviewRequest("foreign", listOf("upload")),
                policy, preview.historyRevision, now))
        assertEquals(PreviewReviewResult.Blocked(PreviewFailure.POLICY_CHANGED),
            review(preview, listOf("upload"), policyNow = policy.copy(direction = PairDirection.LEFT_TO_RIGHT)))
        assertEquals(PreviewReviewResult.Blocked(PreviewFailure.HISTORY_CHANGED),
            review(preview, listOf("upload"), revision = preview.historyRevision + 1))
        assertEquals(PreviewReviewResult.Blocked(PreviewFailure.EXPIRED),
            review(preview, listOf("upload"), time = preview.expiresAtMs + 1))
    }

    @Test fun freshReviewRebuildsWholeInventoryButOnlyProbesSelectedPaths() {
        val f = fixture()
        val preview = ready(f)
        val ack = (review(preview, listOf("upload", "trash"), setOf("trash")) as PreviewReviewResult.Acknowledged).review
        val fresh = fixture()
        val result = FolderPairPreviewCoordinator.revalidate(preview, ack, policy, fresh.history,
            fresh.left, fresh.right, now + 1) as PreviewRevalidationResult.Report
        assertTrue(result.allMatched)
        assertEquals(2, result.matched)
        assertEquals(listOf("trash", "upload"), result.rows.map { it.relativePath })
        assertEquals(1, fresh.left.opens)
        assertEquals(1, fresh.right.opens)
        assertEquals(2, fresh.left.probesMade)
        assertEquals(2, fresh.right.probesMade)
    }

    @Test fun staleDestinationAndNewCrossPageAliasCannotMatchReviewedTransfer() {
        val f = fixture()
        val preview = ready(f)
        val ack = (review(preview, listOf("upload")) as PreviewReviewResult.Acknowledged).review
        val left = endpoint(id.leftRootId, mapOf("upload" to old), emptySet())
        val destinationAppeared = endpoint(id.rightRootId, mapOf("upload" to changed))
        val stale = FolderPairPreviewCoordinator.revalidate(preview, ack, policy, f.history,
            left, destinationAppeared, now + 1) as PreviewRevalidationResult.Report
        assertEquals(PlanRevalidation.STALE, stale.rows.single().result)
        val aliasLeft = endpoint(id.leftRootId, mapOf("upload" to old))
        val aliasRight = endpoint(id.rightRootId, mapOf("UPLOAD" to changed))
        val alias = FolderPairPreviewCoordinator.revalidate(preview, ack, policy, f.history,
            aliasLeft, aliasRight, now + 1) as PreviewRevalidationResult.Report
        assertEquals(PlanRevalidation.STALE, alias.rows.single().result)
        assertTrue(InventoryIssue.PATH_ALIAS in alias.rows.single().issues)
        assertEquals(0, aliasLeft.probesMade)
        assertEquals(0, aliasRight.probesMade)
    }

    @Test fun weakMetadataCandidateCannotBeRevalidatedAsMatched() {
        val weak = FileVersion(10, 100, 2000)
        val left = endpoint(id.leftRootId, mapOf("a" to weak))
        val right = endpoint(id.rightRootId, emptyMap(), setOf("a"))
        val preview = (FolderPairPreviewCoordinator.build(policy, left, right, null, now) as PreviewBuildResult.Ready).preview
        assertEquals(1, preview.summary.candidatesNeedingStrongEvidence)
        assertTrue(preview.page().rows.single().needsStrongEvidence)
        val ack = (review(preview, listOf("a")) as PreviewReviewResult.Acknowledged).review
        val result = FolderPairPreviewCoordinator.revalidate(preview, ack, policy, null,
            endpoint(id.leftRootId, mapOf("a" to weak)), endpoint(id.rightRootId, emptyMap(), setOf("a")),
            now + 1) as PreviewRevalidationResult.Report
        assertEquals(PlanRevalidation.NEEDS_STRONG_EVIDENCE, result.rows.single().result)
        assertFalse(result.allMatched)
    }

    @Test fun rowAndMetadataCapsAndCancellationDiscardIncompletePreview() {
        val f = fixture()
        assertEquals(PreviewBuildResult.Blocked(PreviewFailure.ROW_LIMIT),
            FolderPairPreviewCoordinator.build(policy, f.left, f.right, f.history, now, PreviewLimits(maxRows = 1)))
        assertEquals(0, f.left.probesMade)
        val f2 = fixture()
        assertEquals(PreviewBuildResult.Blocked(PreviewFailure.EVIDENCE_LIMIT),
            FolderPairPreviewCoordinator.build(policy, f2.left, f2.right, f2.history, now,
                PreviewLimits(probePageSize = 1, maxEvidenceBytes = 1)))
        var cancelled = false
        val left = Endpoint(id.leftRootId, mapOf("a" to PairEntryKind.FILE), mapOf("a" to present(id.leftRootId)),
            cancelAfterPage = { cancelled = true })
        val right = endpoint(id.rightRootId, emptyMap(), setOf("a"))
        assertEquals(PreviewBuildResult.Blocked(PreviewFailure.CANCELLED, InventoryFailure.CANCELLED),
            FolderPairPreviewCoordinator.build(policy, left, right, null, now,
                cancellation = InventoryCancellation { cancelled }))
        assertEquals(1, left.closes)
        assertEquals(0, right.opens)
    }

    @Test fun expiredReviewAndChangedHistoryAreRejectedBeforeOpeningAdapters() {
        val preview = ready(fixture())
        val ack = (review(preview, listOf("upload")) as PreviewReviewResult.Acknowledged).review
        val fresh = fixture()
        assertEquals(PreviewRevalidationResult.Blocked(PreviewFailure.EXPIRED),
            FolderPairPreviewCoordinator.revalidate(preview, ack, policy, fresh.history,
                fresh.left, fresh.right, preview.expiresAtMs + 1))
        assertEquals(PreviewRevalidationResult.Blocked(PreviewFailure.HISTORY_CHANGED),
            FolderPairPreviewCoordinator.revalidate(preview, ack, policy, fresh.history.copy(revision = 5),
                fresh.left, fresh.right, now + 1))
        assertEquals(PreviewRevalidationResult.Blocked(PreviewFailure.CANCELLED),
            FolderPairPreviewCoordinator.revalidate(preview, ack, policy, fresh.history,
                fresh.left, fresh.right, now + 1, InventoryCancellation { true }))
        assertEquals(0, fresh.left.opens)
        assertEquals(0, fresh.right.opens)
    }

    @Test fun foreignPreviewPageTokenAndByteSaturation() {
        val first = ready(fixture())
        val second = ready(fixture())
        val token = first.page(limit = 1).next!!
        try {
            second.page(token)
            fail("foreign page token accepted")
        } catch (_: IllegalArgumentException) {}
        val huge = old.copy(sizeBytes = Long.MAX_VALUE)
        val preview = (FolderPairPreviewCoordinator.build(policy,
            endpoint(id.leftRootId, mapOf("a" to huge, "b" to huge)),
            endpoint(id.rightRootId, emptyMap(), setOf("a", "b")), null, now) as PreviewBuildResult.Ready).preview
        assertEquals(Long.MAX_VALUE, preview.summary.estimatedTransferBytes)
        assertTrue(preview.summary.byteEstimateSaturated)
    }
}
