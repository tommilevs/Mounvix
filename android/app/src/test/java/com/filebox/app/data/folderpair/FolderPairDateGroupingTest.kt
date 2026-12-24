package com.mounvix.app.data.folderpair

import org.junit.Assert.*
import org.junit.Test

class FolderPairDateGroupingTest {
    private val id = PairIdentity("pair", "local", "remote")
    private val old = FileVersion(1024, sha256 = "a".repeat(64))
    private val changed = FileVersion(1024, sha256 = "b".repeat(64))
    private val now = 1000L
    private val rules = FolderPairRuleSettings.create(id, grouping = PairDateGrouping.EXIF_YEAR_MONTH_DAY)
    private fun file(v: FileVersion = old) = PathObservation.Present(PairEntryKind.FILE, v)
    private val dir = PathObservation.Present(PairEntryKind.DIRECTORY, null)

    private class Endpoint(override val rootId: String,
                           private val rows: Map<String, PathObservation.Present>,
                           private val missing: Set<String>) : FolderPairInventoryEndpoint {
        override fun openInventory(cancellation: InventoryCancellation): FolderPairInventoryCursor {
            var entries = rows.entries.sortedBy { it.key }
            return object : FolderPairInventoryCursor {
                override fun nextPage(maxEntries: Int, cancellation: InventoryCancellation): InventoryListingPage {
                    val current = entries.take(maxEntries)
                    entries = entries.drop(current.size)
                    return InventoryListingPage(rootId, current.map { InventoryListedEntry(it.key, it.value.kind) },
                        if (entries.isEmpty()) InventoryListingStatus.COMPLETE else InventoryListingStatus.MORE)
                }
                override fun close() = Unit
            }
        }
        override fun observe(relativePath: String, cancellation: InventoryCancellation): InventoryPathObservation {
            val state = rows[relativePath] ?: if (relativePath in missing) PathObservation.Missing else PathObservation.Unknown
            return InventoryPathObservation(relativePath,
                SideEvidence(rootId, if (state == PathObservation.Unknown) EvidenceQuality.UNAVAILABLE else EvidenceQuality.VERIFIED, state))
        }
    }

    private fun preview(left: Map<String, PathObservation.Present> = mapOf("a.jpg" to file()),
                        right: Map<String, PathObservation.Present> = emptyMap(),
                        leftMissing: Set<String> = right.keys - left.keys,
                        rightMissing: Set<String> = left.keys - right.keys,
                        history: FolderPairState? = null,
                        r: FolderPairRuleSettings = rules): FolderPairPreview =
        (FolderPairPreviewCoordinator.build(r.policyFor(FolderPairPolicy(id, PairDirection.BIDIRECTIONAL)),
            Endpoint(id.leftRootId, left, leftMissing), Endpoint(id.rightRootId, right, rightMissing),
            history, now, PreviewLimits(inventory = InventoryLimits(pageSize = 1), probePageSize = 1))
            as PreviewBuildResult.Ready).preview

    private fun exif(path: String = "a.jpg", v: FileVersion = old, date: String? = "2025:03:04 23:59:58") =
        ExifDateEvidence(id.leftRootId, path, v, EvidenceQuality.VERIFIED, 1024, date, "+02:00")
    private fun proof(path: String, observation: PathObservation = PathObservation.Missing,
                      quality: EvidenceQuality = EvidenceQuality.VERIFIED) =
        GroupingDestinationEvidence(path, SideEvidence(id.rightRootId, quality, observation))
    private fun proofs(leaf: String = "a.jpg") =
        listOf(proof("2025"), proof("2025/03"), proof("2025/03/04"), proof("2025/03/04/"+leaf))
    private fun result(p: FolderPairPreview = preview(), metadata: List<ExifDateEvidence> = listOf(exif()),
                       target: List<GroupingDestinationEvidence> = proofs(), r: FolderPairRuleSettings = rules,
                       limits: DateGroupingLimits = DateGroupingLimits()) =
        FolderPairDateGrouping.plan(p, r, metadata, target, now+1, limits)
    private fun row(r: DateGroupingResult, path: String = "a.jpg") =
        (r as DateGroupingResult.Ready).rows.single { it.originalPath == path }

    @Test fun onlyExplicitVerifiedNewFileProposalUsesOriginalLocalCaptureDate() {
        val p = preview()
        val r = row(result(p))
        assertEquals(DateGroupingStatus.PROPOSED, r.status)
        assertEquals("2025/03/04/a.jpg", r.proposedPath)
        assertEquals(PairAction.CREATE_RIGHT, r.originalAction)
        assertEquals("a.jpg", p.page().rows.single().relativePath)
        assertEquals(PairAction.CREATE_RIGHT, p.page().rows.single().action)
        assertEquals(DateGroupingStatus.DESTINATION_UNKNOWN, row(result(target = emptyList())).status)
        assertEquals(DateGroupingStatus.DESTINATION_UNKNOWN, row(result(target = proofs().dropLast(1))).status)
        assertNull(row(result(target = emptyList())).proposedPath)
    }

    @Test fun unverifiedAbsentOrWeakMetadataNeverUsesFileDateFallback() {
        val weak = FileVersion(1024, modifiedMs = 1000)
        val weakPreview = preview(left = mapOf("a.jpg" to file(weak)))
        for (m in listOf(exif(date = null), exif(date = "2025:02:30 10:00:00"),
            exif().copy(quality = EvidenceQuality.PARTIAL), exif(v = changed),
            exif().copy(offsetTimeOriginal = "+99:00"), exif().copy(sourceRootId = id.rightRootId))) {
            assertEquals(DateGroupingStatus.METADATA_UNKNOWN, row(result(metadata = listOf(m))).status)
        }
        assertEquals(DateGroupingStatus.METADATA_UNKNOWN, row(result(p = weakPreview, metadata = listOf(exif(v = weak)))).status)
        assertEquals(DateGroupingStatus.METADATA_UNKNOWN, row(result(metadata = emptyList())).status)
    }

    @Test fun targetAncestorUnknownExistingOrCaseAliasBlocks() {
        val exact = "2025/03/04/a.jpg"
        assertEquals(DateGroupingStatus.DESTINATION_UNKNOWN, row(result(target = proofs().dropLast(1) + proof(exact, quality = EvidenceQuality.PARTIAL))).status)
        assertEquals(DateGroupingStatus.DESTINATION_CONFLICT, row(result(target = proofs().dropLast(1) + proof(exact, file()))).status)
        assertEquals(DateGroupingStatus.DESTINATION_CONFLICT, row(result(target = proofs().dropLast(1) + proof("2025/03/04/A.JPG"))).status)
        assertEquals(DateGroupingStatus.DESTINATION_CONFLICT, row(result(target = listOf(proof("2025", file())) + proofs().drop(1))).status)
        assertEquals(DateGroupingStatus.DESTINATION_CONFLICT, row(result(target =
            listOf(proof("2025"), proof("2025/03", dir), proof("2025/03/04"), proof(exact)))).status)
        val occupied = preview(right = mapOf("2025" to dir,"2025/03" to dir,"2025/03/04" to dir,exact to file()))
        assertEquals(DateGroupingStatus.DESTINATION_CONFLICT, row(result(p = occupied)).status)
    }

    @Test fun fullPreviewCrossPageCaseAndSameNameCollisionsBlockAllProposals() {
        val one = "camera1/photo.JPG"
        val two = "camera2/photo.jpg"
        val p = preview(left = mapOf("camera1" to dir,one to file(),"camera2" to dir,two to file()))
        val r = result(p, listOf(exif(one),exif(two)), proofs("photo.jpg"))
        assertEquals(DateGroupingStatus.DESTINATION_CONFLICT, row(r,one).status)
        assertEquals(DateGroupingStatus.DESTINATION_CONFLICT, row(r,two).status)
        assertNull(row(r,one).proposedPath)
        assertNull(row(r,two).proposedPath)
    }

    @Test fun updateConflictFilteredUnknownAndNonPhotoRowsRemainNotRelocated() {
        val common = LastCommonReceipt(id,"update.jpg",old,old)
        val history = FolderPairState(id,1,mapOf("update.jpg" to PairHistoryRecord.Common(common)),null)
        val left = mapOf("update.jpg" to file(changed),"conflict.jpg" to file(),"unknown.jpg" to file(),"notes.txt" to file(),"skip.jpg" to file())
        val right = mapOf("update.jpg" to file(),"conflict.jpg" to file(changed))
        val r = FolderPairRuleSettings.create(id, excludeMasks = "skip*", grouping = PairDateGrouping.EXIF_YEAR_MONTH_DAY)
        val p = preview(left,right,rightMissing = setOf("notes.txt","skip.jpg"),history = history,r = r)
        val output = result(p = p,r = r,metadata = emptyList(),target = emptyList())
        for (path in listOf("update.jpg","conflict.jpg","unknown.jpg","skip.jpg"))
            assertEquals(DateGroupingStatus.NOT_CREATE_CANDIDATE,row(output,path).status)
        assertEquals(DateGroupingStatus.NOT_PHOTO,row(output,"notes.txt").status)
    }

    @Test fun boundedPolicyMismatchExpiryCancellationAndDuplicateEvidenceFailWholePreview() {
        val p = preview()
        assertEquals(DateGroupingResult.Blocked(DateGroupingFailure.AMBIGUOUS_EVIDENCE),
            result(metadata = listOf(exif(),exif())))
        assertEquals(DateGroupingResult.Blocked(DateGroupingFailure.AMBIGUOUS_EVIDENCE),
            result(target = proofs()+proof("2025/03/04/A.JPG")))
        assertEquals(DateGroupingResult.Blocked(DateGroupingFailure.LIMIT),result(limits = DateGroupingLimits(maxHeaderBytesTotal = 1)))
        assertEquals(DateGroupingResult.Blocked(DateGroupingFailure.EXPIRED),
            FolderPairDateGrouping.plan(p,rules,listOf(exif()),proofs(),p.expiresAtMs))
        assertEquals(DateGroupingResult.Blocked(DateGroupingFailure.CANCELLED),
            FolderPairDateGrouping.plan(p,rules,listOf(exif()),proofs(),now,cancellation = InventoryCancellation{true}))
        val other = FolderPairRuleSettings.create(id, includeMasks = "x*", grouping = PairDateGrouping.EXIF_YEAR_MONTH_DAY)
        assertEquals(DateGroupingResult.Blocked(DateGroupingFailure.POLICY_MISMATCH), result(r = other))
        val none = FolderPairRuleSettings.create(id)
        assertEquals(DateGroupingStatus.DISABLED,row(result(r = none,metadata = emptyList(),target = emptyList())).status)
    }
}
