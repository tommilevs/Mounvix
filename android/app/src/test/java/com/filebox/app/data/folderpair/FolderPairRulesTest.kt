package com.mounvix.app.data.folderpair

import org.junit.Assert.*
import org.junit.Test

class FolderPairRulesTest {
    private val id = PairIdentity("pair", "local", "remote")
    private val now = 10L*86_400_000
    private val version = FileVersion(2048, now-2*86_400_000, sha256 = "a".repeat(64))
    private fun present(v: FileVersion = version) = SideEvidence(id.leftRootId, EvidenceQuality.VERIFIED,
        PathObservation.Present(PairEntryKind.FILE, v))
    private val missing = SideEvidence(id.rightRootId, EvidenceQuality.VERIFIED, PathObservation.Missing)
    private fun input(path: String, v: FileVersion = version) = PairPathInput(path, present(v), missing)
    private val base = FolderPairPolicy(id, PairDirection.BIDIRECTIONAL, allowPreviewTrash = true)

    @Test fun typesExtensionsMasksSizeAgeProjectToExistingPlannerAndExcludeWins() {
        val rules = FolderPairRuleSettings.create(id, includeTypes = setOf(PairFileType.PHOTO),
            includeExtensions = ".PDF", excludeExtensions = "heic", includeMasks = "*.*", excludeMasks = "skip*",
            minKiB = 1, maxKiB = 3, minAgeDays = 1, maxAgeDays = 7)
        val policy = rules.policyFor(base)
        assertFalse(policy.allowPreviewTrash)
        val paths = listOf(input("photo.JPG"), input("file.pdf"), input("skip.jpg"), input("photo.heic"),
            input("file.zip"), input("too-small.jpg", version.copy(sizeBytes = 10)),
            input("old.jpg", version.copy(modifiedMs = 0)))
        val results = FolderPairPlanner.plan(policy, paths, now).rows.associate { it.input.relativePath to it.action }
        assertEquals(PairAction.CREATE_RIGHT, results["photo.JPG"])
        assertEquals(PairAction.CREATE_RIGHT, results["file.pdf"])
        for (excluded in paths.drop(2)) assertEquals(PairAction.FILTERED, results[excluded.relativePath])
        assertEquals(RuleEligibility.ELIGIBLE, rules.eligibility(paths[0], now))
        assertEquals(RuleEligibility.EXCLUDED, rules.eligibility(paths[2], now))
    }

    @Test fun unknownAgeAndPrecisionStayIneligibleNotMissingOrTrash() {
        val rules = FolderPairRuleSettings.create(id, minAgeDays = 1)
        val noTime = input("file.jpg", version.copy(modifiedMs = null))
        assertEquals(RuleEligibility.UNKNOWN_METADATA, rules.eligibility(noTime, now))
        val boundary = input("boundary.jpg", version.copy(modifiedMs = now-86_400_000, timestampPrecisionMs = 2000))
        assertEquals(RuleEligibility.UNKNOWN_METADATA, rules.eligibility(boundary, now))
        val unknown = input("unknown.jpg").copy(right = SideEvidence(id.rightRootId, EvidenceQuality.UNAVAILABLE, PathObservation.Unknown))
        assertEquals(RuleEligibility.UNVERIFIED, rules.eligibility(unknown, now))
        val prior = LastCommonReceipt(id, "kept.jpg", version, version)
        val gone = input("kept.jpg").copy(receipt = prior)
        val rows = FolderPairPlanner.plan(rules.policyFor(base), listOf(noTime,boundary,unknown,gone), now).rows
        assertEquals(PairAction.BLOCKED, rows.single { it.input.relativePath=="unknown.jpg" }.action)
        assertEquals(PairAction.KEEP_PRESENT, rows.single { it.input.relativePath=="kept.jpg" }.action)
        assertFalse(rows.any { it.action == PairAction.PREVIEW_TRASH_LEFT || it.action == PairAction.PREVIEW_TRASH_RIGHT })
    }

    @Test fun rejectsOversizedInvalidAndForeignRules() {
        for (action in listOf<() -> Unit>(
            { FolderPairRuleSettings.create(id, includeExtensions = "jpg,,png") },
            { FolderPairRuleSettings.create(id, includeMasks = "dir/*.jpg") },
            { FolderPairRuleSettings.create(id, excludeMasks = "x".repeat(65)) },
            { FolderPairRuleSettings.create(id, includeExtensions = "x".repeat(25)) },
            { FolderPairRuleSettings.create(id, minKiB = Long.MAX_VALUE) },
            { FolderPairRuleSettings.create(id, minKiB = 5, maxKiB = 2) },
            { FolderPairRuleSettings.create(id, maxAgeDays = FolderPairRuleSettings.MAX_AGE_DAYS+1) },
            { FolderPairRuleSettings.create(id, includeTypes = PairFileType.values().toSet(), includeExtensions = "other") },
            { FolderPairRuleSettings.create(id).policyFor(base.copy(identity = PairIdentity("other","local","remote"))) }
        )) assertThrows(IllegalArgumentException::class.java) { action() }
    }
}
