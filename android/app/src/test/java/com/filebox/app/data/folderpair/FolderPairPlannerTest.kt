package com.mounvix.app.data.folderpair

import org.junit.Assert.*
import org.junit.Test

class FolderPairPlannerTest {
    private val id = PairIdentity("pair", "local-tree", "remote-profile")
    private val both = FolderPairPolicy(id, PairDirection.BIDIRECTIONAL)
    private val now = 100_000L
    private val old = FileVersion(10, 1000, sha256 = "a".repeat(64))
    private val changed = FileVersion(20, 2000, sha256 = "b".repeat(64))
    private val other = FileVersion(10, 1000, sha256 = "c".repeat(64))

    private fun file(v: FileVersion) = PathObservation.Present(PairEntryKind.FILE, v)
    private fun row(left: PathObservation, right: PathObservation, receipt: LastCommonReceipt? = null,
                    path: String = "image.jpg", quality: EvidenceQuality = EvidenceQuality.VERIFIED) =
        PairPathInput(path, SideEvidence(id.leftRootId, quality, left), SideEvidence(id.rightRootId, quality, right), receipt)
    private fun receipt(path: String = "image.jpg") = LastCommonReceipt(id, path, old, old)
    private fun action(input: PairPathInput, policy: FolderPairPolicy = both) =
        FolderPairPlanner.plan(policy, listOf(input), now).rows.single()

    @Test fun firstSyncNeverOverwritesDifferentVersionAndUploadsOnlyToVerifiedAbsence() {
        assertEquals(PairAction.PRESERVE_CONFLICT, action(row(file(old), file(other))).action)
        assertEquals(PairAction.NONE, action(row(file(old), file(old))).action)
        assertEquals(PairAction.CREATE_RIGHT, action(row(file(old), PathObservation.Missing)).action)
        assertEquals(PairAction.CREATE_LEFT, action(row(PathObservation.Missing, file(old))).action)
        assertEquals(PairAction.BLOCKED, action(row(file(old), PathObservation.Unknown)).action)
    }

    @Test fun oneChangedSideCanUpdateOnlyUnchangedCounterpart() {
        assertEquals(PairAction.UPDATE_RIGHT, action(row(file(changed), file(old), receipt())).action)
        assertEquals(PairAction.UPDATE_LEFT, action(row(file(old), file(changed), receipt())).action)
        assertEquals(PairAction.PRESERVE_CONFLICT, action(row(file(changed), file(other), receipt())).action)
        assertEquals(PairAction.NONE, action(row(file(changed), file(changed), receipt())).action)
        assertEquals(PairAction.NONE, action(row(file(old), file(old), receipt())).action)
    }

    @Test fun absentOrOfflineNeverImpliesDeletionAndTrashRequiresExplicitApproval() {
        val input = row(PathObservation.Missing, file(old), receipt())
        assertEquals(PairAction.KEEP_PRESENT, action(input).action)
        val policy = both.copy(allowPreviewTrash = true)
        val preview = action(input, policy)
        assertEquals(PairAction.PREVIEW_TRASH_RIGHT, preview.action)
        assertEquals(PlanRevalidation.NEEDS_TRASH_APPROVAL, FolderPairPlanner.revalidate(preview, policy, input, now))
        assertEquals(PlanRevalidation.MATCHED, FolderPairPlanner.revalidate(preview, policy, input, now, true))
        for (q in listOf(EvidenceQuality.PARTIAL, EvidenceQuality.UNAVAILABLE)) {
            assertEquals(PairAction.BLOCKED, action(input.copy(left = input.left.copy(quality = q)), policy).action)
        }
        assertEquals(PairAction.CREATE_LEFT, action(row(PathObservation.Missing, file(old)), policy).action)
        assertEquals(PairAction.PRESERVE_CONFLICT, action(row(PathObservation.Missing, file(changed), receipt()), policy).action)
        assertEquals(PlanRevalidation.STALE, FolderPairPlanner.revalidate(preview, policy,
            row(PathObservation.Unknown, file(old), receipt()), now, true))
    }

    @Test fun oneWayProtectsDestinationChangesAndNeverCopiesBack() {
        val upload = both.copy(direction = PairDirection.LEFT_TO_RIGHT)
        assertEquals(PairAction.KEEP_PRESENT, action(row(PathObservation.Missing, file(old)), upload).action)
        assertEquals(PairAction.PRESERVE_CONFLICT, action(row(file(old), file(changed), receipt()), upload).action)
        assertEquals(PairAction.UPDATE_RIGHT, action(row(file(changed), file(old), receipt()), upload).action)
        assertEquals(PairAction.CREATE_RIGHT, action(row(file(old), PathObservation.Missing, receipt()), upload).action)
        val download = both.copy(direction = PairDirection.RIGHT_TO_LEFT)
        assertEquals(PairAction.CREATE_LEFT, action(row(PathObservation.Missing, file(old), receipt()), download).action)
        assertEquals(PairAction.KEEP_PRESENT, action(row(file(old), PathObservation.Missing), download).action)
    }

    @Test fun coarseTimestampCannotProveUnchangedAndStalePreviewIsDetected() {
        val weak = FileVersion(10, 1000, 2000)
        val known = LastCommonReceipt(id, "image.jpg", weak, old)
        assertEquals(PairAction.PRESERVE_CONFLICT, action(row(file(weak.copy(modifiedMs = 1500)), file(other), known)).action)
        val input = row(file(weak), PathObservation.Missing)
        val preview = action(input)
        assertEquals(PairAction.CREATE_RIGHT, preview.action)
        assertEquals(PlanRevalidation.NEEDS_STRONG_EVIDENCE, FolderPairPlanner.revalidate(preview, both, input, now))
        val reliable = row(file(old), PathObservation.Missing)
        val reliablePlan = action(reliable)
        assertEquals(PlanRevalidation.MATCHED, FolderPairPlanner.revalidate(reliablePlan, both, reliable, now))
        assertEquals(PlanRevalidation.STALE, FolderPairPlanner.revalidate(reliablePlan, both,
            row(file(other), PathObservation.Missing), now))
        assertEquals(PlanRevalidation.STALE, FolderPairPlanner.revalidate(reliablePlan, both,
            row(file(old), file(other)), now))
        assertEquals(PlanRevalidation.STALE, FolderPairPlanner.revalidate(reliablePlan,
            both.copy(direction = PairDirection.LEFT_TO_RIGHT), reliable, now))
    }

    @Test fun revisionsAreOnlyComparedWithinEndpointAndReceiptIsBoundToPairAndPath() {
        val leftRev = FileVersion(1, contentRevision = "same")
        val rightRev = FileVersion(1, contentRevision = "same")
        val input = row(file(leftRev), file(rightRev))
        assertEquals(PairAction.PRESERVE_CONFLICT, action(input).action)
        val common = LastCommonReceipt(id, "image.jpg", leftRev, rightRev)
        assertEquals(PairAction.NONE, action(input.copy(receipt = common)).action)
        assertEquals(PairAction.UPDATE_RIGHT, action(row(file(leftRev.copy(contentRevision = "new")), file(rightRev), common)).action)
        assertEquals(PairReason.RECEIPT_MISMATCH, action(row(file(old), file(other), receipt("elsewhere.jpg"))).reason)
        assertEquals(PairReason.WRONG_ENDPOINT, action(input.copy(left = input.left.copy(rootId = "foreign"))).reason)
    }

    @Test fun filtersExcludeWinsAndUnknownAgeOrFilteredDestinationCannotBeOverwritten() {
        val policy = both.copy(filter = PairFilter(includeExtensions = setOf("JPG"), includeMasks = setOf("IMG*"),
            excludeMasks = setOf("*private*"), minBytes = 5, maxBytes = 30, minAgeMs = 100, maxAgeMs = 100_000))
        fun checked(path: String, left: FileVersion = old, right: PathObservation = PathObservation.Missing) =
            action(row(file(left), right, path = path), policy).action
        assertEquals(PairAction.CREATE_RIGHT, checked("x/IMG_123.jpg"))
        assertEquals(PairAction.FILTERED, checked("IMG_private.jpg"))
        assertEquals(PairAction.FILTERED, checked("IMG_123.png"))
        assertEquals(PairAction.FILTERED, checked("IMG_123.jpg", old.copy(modifiedMs = null)))
        assertEquals(PairAction.FILTERED, checked("IMG_123.jpg", right = file(old.copy(sizeBytes = 40))))
        assertEquals(PairAction.FILTERED, checked("IMG_123.jpg", old.copy(modifiedMs = 99_800, timestampPrecisionMs = 500)))
    }

    @Test fun folderAncestorConflictAndCanonicalUnicodeAliasesAreBlocked() {
        val page = FolderPairPlanner.plan(both, listOf(
            row(file(old), PathObservation.Missing, path = "folder"),
            row(PathObservation.Missing, file(old), path = "folder/child.jpg")
        ), now)
        assertTrue(page.rows.all { it.reason == PairReason.PATH_COLLISION })
        val unicode = FolderPairPlanner.plan(both, listOf(
            row(file(old), PathObservation.Missing, path = "\u00e9.jpg"),
            row(file(old), PathObservation.Missing, path = "e\u0301.jpg")
        ), now)
        assertTrue(unicode.rows.all { it.reason == PairReason.PATH_COLLISION })
        val hidden = both.copy(filter = PairFilter(includeExtensions = setOf("jpg"), includeMasks = setOf("*x.jpg")))
        assertEquals(PairAction.CREATE_RIGHT, action(row(file(old), PathObservation.Missing, path = ".x.jpg"), hidden).action)
        assertEquals(PairAction.CREATE_RIGHT, action(row(file(old), PathObservation.Missing, path = "**x.jpg"), hidden).action)
    }

    @Test fun pagesBoundedAndDeterministicAndRejectPathAliases() {
        val inputs = listOf(row(file(old), PathObservation.Missing, path = "z.jpg"),
            row(file(old), PathObservation.Missing, path = "a.jpg"))
        val page = FolderPairPlanner.plan(both, inputs, now)
        assertEquals(listOf("a.jpg", "z.jpg"), page.rows.map { it.input.relativePath })
        assertEquals(20L, page.estimatedTransferBytes)
        assertEquals(2, page.counts[PairAction.CREATE_RIGHT])
        val aliases = FolderPairPlanner.plan(both, listOf(
            inputs[0].copy(relativePath = "A.JPG"), inputs[1]), now)
        assertTrue(aliases.rows.all { it.reason == PairReason.PATH_COLLISION })
        for (path in listOf("../bad", "/absolute", "a//b", "a\\b", "bad.", "C:bad", "sub/.mounvix-volume-id")) {
            assertEquals(PairReason.UNSAFE_PATH, action(inputs[0].copy(relativePath = path)).reason)
        }
        val directory = PathObservation.Present(PairEntryKind.DIRECTORY, null)
        assertEquals(PairReason.NON_FILE, action(row(directory, file(old))).reason)
        try {
            FolderPairPlanner.plan(both, List(FolderPairPlanner.MAX_PAGE_SIZE + 1) { inputs[0] }, now)
            fail("unbounded input accepted")
        } catch (_: IllegalArgumentException) {}
        val huge = old.copy(sizeBytes = Long.MAX_VALUE)
        val saturation = FolderPairPlanner.plan(both,
            listOf(row(file(huge), PathObservation.Missing, path = "a"),
                row(file(huge), PathObservation.Missing, path = "b")), now)
        assertEquals(Long.MAX_VALUE, saturation.estimatedTransferBytes)
        assertTrue(saturation.byteEstimateSaturated)
    }
}
