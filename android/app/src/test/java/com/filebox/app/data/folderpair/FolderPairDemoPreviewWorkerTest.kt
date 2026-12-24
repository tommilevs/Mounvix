package com.mounvix.app.data.folderpair

import org.junit.Assert.*
import org.junit.Test
import org.junit.Rule
import org.junit.rules.TemporaryFolder
import java.time.Instant

class FolderPairDemoPreviewWorkerTest {
    @get:Rule val temp = TemporaryFolder()
    private val key = "a".repeat(64)
    private fun config(direction: PairDirection = PairDirection.BIDIRECTIONAL) =
        FolderPairDemoConfig.create(key, "Local demo", "Remote demo", direction)

    @Test fun demoShowsTransferConflictUnknownAndSameWithoutTrash() {
        val c = config()
        val r = FolderPairDemoPreviewWorker.run(c, { key }, { DemoConfigRead.Saved(c) }, 1000)
            as DemoPreviewResult.Ready
        assertEquals(5, r.rows.size)
        assertEquals(PairDateGrouping.NONE, r.grouping)
        assertTrue(r.dateRows.isEmpty())
        assertEquals(2, r.summary.count(PreviewCategory.TRANSFER_CANDIDATE))
        assertEquals(1, r.summary.count(PreviewCategory.CONFLICT))
        assertEquals(1, r.summary.count(PreviewCategory.BLOCKED))
        assertEquals(1, r.summary.count(PreviewCategory.NO_CHANGE))
        assertEquals(0, r.summary.count(PreviewCategory.TRASH_CANDIDATE))
        assertFalse(c.policy.allowPreviewTrash)
        assertEquals(PreviewCategory.BLOCKED, r.rows.single { it.relativePath == "unknown.bin" }.category)
        assertEquals(PreviewCategory.CONFLICT, r.rows.single { it.relativePath == "conflict.docx" }.category)
        val one = config(PairDirection.LEFT_TO_RIGHT)
        val left = FolderPairDemoPreviewWorker.run(one, { key }, { DemoConfigRead.Saved(one) }, 1000)
            as DemoPreviewResult.Ready
        assertEquals(1, left.summary.count(PreviewCategory.TRANSFER_CANDIDATE))
        assertEquals(0, left.summary.count(PreviewCategory.TRASH_CANDIDATE))
    }

    @Test fun typeFilterUsesPlannerAndDoesNotHideUnknownEvidence() {
        val c = config()
        fun run(type: PairFileType?) = FolderPairDemoPreviewWorker.run(c, { key },
            { DemoConfigRead.Saved(c) }, 1000, fileType = type) as DemoPreviewResult.Ready
        val archive = run(PairFileType.ARCHIVE)
        assertEquals(PairFileType.ARCHIVE, archive.fileType)
        assertEquals(5, archive.rows.size)
        assertEquals(1, archive.summary.count(PreviewCategory.TRANSFER_CANDIDATE))
        assertEquals(3, archive.summary.count(PreviewCategory.FILTERED))
        assertEquals(1, archive.summary.count(PreviewCategory.BLOCKED))
        assertEquals(1024L, archive.summary.estimatedTransferBytes)
        assertEquals(PreviewCategory.TRANSFER_CANDIDATE, archive.rows.single { it.relativePath == "local-only.zip" }.category)
        val unknown = archive.rows.single { it.relativePath == "unknown.bin" }
        assertEquals(PreviewCategory.BLOCKED, unknown.category)
        assertTrue(InventoryIssue.UNVERIFIED_PROBE in unknown.issues)
        assertNull(unknown.action) // blocked inventory is never passed to planner
        val document = run(PairFileType.DOCUMENT)
        assertEquals(1, document.summary.count(PreviewCategory.TRANSFER_CANDIDATE))
        assertEquals(1, document.summary.count(PreviewCategory.CONFLICT))
        assertEquals(1, document.summary.count(PreviewCategory.NO_CHANGE))
        for (type in listOf(PairFileType.PHOTO, PairFileType.VIDEO, PairFileType.AUDIO)) {
            val result = run(type)
            assertEquals(0, result.summary.count(PreviewCategory.TRANSFER_CANDIDATE))
            assertEquals(4, result.summary.count(PreviewCategory.FILTERED))
            assertEquals(1, result.summary.count(PreviewCategory.BLOCKED))
            assertEquals(0L, result.summary.estimatedTransferBytes)
            assertEquals(0, result.summary.count(PreviewCategory.TRASH_CANDIDATE))
        }
        assertNull(run(null).fileType)
        assertEquals(2, run(null).summary.count(PreviewCategory.TRANSFER_CANDIDATE))
    }

    @Test fun typeFilterIsAppliedBeforeDateGroupingAndCannotAuthorizeAnything() {
        val c = config()
        val at = Instant.parse("2025-01-01T00:00:00Z").toEpochMilli()
        val mode = PairDateGrouping.EXIF_OR_MTIME_YEAR_MONTH
        fun run(type: PairFileType) = FolderPairDemoPreviewWorker.run(c, { key },
            { DemoConfigRead.Saved(c) }, at, grouping = mode, fileType = type) as DemoPreviewResult.Ready
        val archive = run(PairFileType.ARCHIVE)
        assertEquals(13, archive.rows.size)
        assertEquals(1, archive.summary.count(PreviewCategory.TRANSFER_CANDIDATE))
        assertEquals(8, archive.dateRows.size)
        assertTrue(archive.dateRows.all {
            it.status == DateGroupingStatus.NOT_CREATE_CANDIDATE && it.proposedPath == null && it.dateSource == null
        })
        val photo = run(PairFileType.PHOTO)
        assertEquals(8, photo.summary.count(PreviewCategory.TRANSFER_CANDIDATE))
        assertEquals(4, photo.dateRows.count { it.status == DateGroupingStatus.PROPOSED })
        assertEquals(1, photo.summary.count(PreviewCategory.BLOCKED))
        assertEquals(0, photo.summary.count(PreviewCategory.TRASH_CANDIDATE))
        assertEquals(DemoPreviewResult.Blocked(DemoPreviewFailure.CONFIG_CHANGED),
            FolderPairDemoPreviewWorker.run(c, { key }, { DemoConfigRead.Missing }, at,
                grouping = mode, fileType = PairFileType.PHOTO))
    }

    @Test fun optInDemoUsesActualDateGroupingProofsAndKeepsOriginalPlan() {
        val c = config()
        val at = Instant.parse("2025-01-01T00:00:00Z").toEpochMilli()
        val strict = FolderPairDemoPreviewWorker.run(c, { key }, { DemoConfigRead.Saved(c) }, at,
            grouping = PairDateGrouping.EXIF_YEAR_MONTH_DAY) as DemoPreviewResult.Ready
        val fallback = FolderPairDemoPreviewWorker.run(c, { key }, { DemoConfigRead.Saved(c) }, at,
            grouping = PairDateGrouping.EXIF_OR_MTIME_YEAR_MONTH_DAY) as DemoPreviewResult.Ready
        assertEquals(13, fallback.rows.size)
        assertEquals(strict.rows, fallback.rows)
        assertEquals(strict.summary, fallback.summary)
        assertEquals(8, fallback.dateRows.size)
        assertEquals(PairDateGrouping.EXIF_OR_MTIME_YEAR_MONTH_DAY, fallback.grouping)
        for (prefix in listOf("local", "remote")) {
            fun row(kind: String) = fallback.dateRows.single { it.originalPath == "$prefix-photo-$kind.jpg" }
            val exif = row("exif")
            assertEquals(DateGroupingStatus.PROPOSED, exif.status)
            assertEquals(DateGroupingDateSource.EXIF_ORIGINAL, exif.dateSource)
            assertEquals("2024/06/02/$prefix-photo-exif.jpg", exif.proposedPath)
            val mtime = row("mtime")
            assertEquals(DateGroupingStatus.PROPOSED, mtime.status)
            assertEquals(DateGroupingDateSource.MTIME_UTC, mtime.dateSource)
            assertEquals("2024/06/03/$prefix-photo-mtime.jpg", mtime.proposedPath)
            assertEquals(DateGroupingStatus.METADATA_UNKNOWN,
                strict.dateRows.single { it.originalPath == mtime.originalPath }.status)
            assertEquals(DateGroupingStatus.DESTINATION_CONFLICT, row("collision").status)
            assertEquals(DateGroupingStatus.DESTINATION_UNKNOWN, row("unknown").status)
            for (kind in listOf("collision", "unknown")) {
                assertNull(row(kind).proposedPath)
                assertNull(row(kind).dateSource)
            }
        }
        assertEquals(0, fallback.summary.count(PreviewCategory.TRASH_CANDIDATE))
        assertEquals(10, fallback.summary.count(PreviewCategory.TRANSFER_CANDIDATE))
    }

    @Test fun groupingDirectionMonthAndStaleResultsStayBounded() {
        val c = config(PairDirection.RIGHT_TO_LEFT)
        val at = Instant.parse("2025-01-01T00:00:00Z").toEpochMilli()
        val mode = PairDateGrouping.EXIF_OR_MTIME_YEAR_MONTH
        val ready = FolderPairDemoPreviewWorker.run(c, { key }, { DemoConfigRead.Saved(c) }, at,
            grouping = mode) as DemoPreviewResult.Ready
        assertEquals(8, ready.dateRows.size)
        assertEquals("2024/06/remote-photo-mtime.jpg",
            ready.dateRows.single { it.originalPath == "remote-photo-mtime.jpg" }.proposedPath)
        assertTrue(ready.dateRows.filter { it.originalPath.startsWith("local-") }.all {
            it.status == DateGroupingStatus.NOT_CREATE_CANDIDATE && it.proposedPath == null
        })
        var reads = 0
        assertEquals(DemoPreviewResult.Blocked(DemoPreviewFailure.CONFIG_CHANGED),
            FolderPairDemoPreviewWorker.run(c, { key },
                { if (++reads <= 2) DemoConfigRead.Saved(c) else DemoConfigRead.Missing }, at,
                grouping = mode))
        reads = 0
        var cancelled = false
        assertEquals(DemoPreviewResult.Blocked(DemoPreviewFailure.CANCELLED),
            FolderPairDemoPreviewWorker.run(c, { key }, {
                if (++reads == 2) cancelled = true
                DemoConfigRead.Saved(c)
            }, at, InventoryCancellation { cancelled }, grouping = mode))
    }

    @Test fun disabledProfileChangedConfigChangedAndCancelledFailClosed() {
        val c = config()
        val disabled = c.copy(enabled = false)
        assertEquals(DemoPreviewResult.Blocked(DemoPreviewFailure.DISABLED),
            FolderPairDemoPreviewWorker.run(disabled, { key }, { DemoConfigRead.Saved(disabled) }, 1000))
        assertEquals(DemoPreviewResult.Blocked(DemoPreviewFailure.PROFILE_CHANGED),
            FolderPairDemoPreviewWorker.run(c, { null }, { DemoConfigRead.Saved(c) }, 1000))
        assertEquals(DemoPreviewResult.Blocked(DemoPreviewFailure.CONFIG_CHANGED),
            FolderPairDemoPreviewWorker.run(c, { key }, { DemoConfigRead.Missing }, 1000))
        assertEquals(DemoPreviewResult.Blocked(DemoPreviewFailure.CANCELLED),
            FolderPairDemoPreviewWorker.run(c, { key }, { DemoConfigRead.Saved(c) }, 1000, InventoryCancellation { true }))
        var reads = 0
        assertEquals(DemoPreviewResult.Blocked(DemoPreviewFailure.PROFILE_CHANGED),
            FolderPairDemoPreviewWorker.run(c, { if (++reads == 1) key else "b".repeat(64) },
                { DemoConfigRead.Saved(c) }, 1000))
        var stateReads = 0
        assertEquals(DemoPreviewResult.Blocked(DemoPreviewFailure.CONFIG_CHANGED),
            FolderPairDemoPreviewWorker.run(c, { key },
                { if (++stateReads == 1) DemoConfigRead.Saved(c) else DemoConfigRead.Missing }, 1000))
    }

    @Test fun explicitSyntheticHistoryDistinguishesTrashConflictAndStaleTombstone() {
        val c = config()
        val r = FolderPairDemoPreviewWorker.run(c, { key }, { DemoConfigRead.Saved(c) }, 1000,
            historyExample = true) as DemoPreviewResult.Ready
        assertTrue(r.historyExample)
        assertEquals(8, r.rows.size)
        fun row(example: DemoHistoryExample) = r.rows.single { it.relativePath == example.relativePath }
        val trash = row(DemoHistoryExample.ABSENT_UNCHANGED)
        assertEquals(PreviewCategory.TRASH_CANDIDATE, trash.category)
        assertEquals(PairAction.PREVIEW_TRASH_RIGHT, trash.action)
        assertEquals(PairReason.EXPLICIT_TRASH_PREVIEW, trash.reason)
        assertEquals(0L, trash.estimatedTransferBytes)
        val conflict = row(DemoHistoryExample.ABSENT_CHANGED)
        assertEquals(PreviewCategory.CONFLICT, conflict.category)
        assertEquals(PairAction.PRESERVE_CONFLICT, conflict.action)
        assertEquals(PairReason.MISSING_WITH_HISTORY, conflict.reason)
        val stale = row(DemoHistoryExample.TOMBSTONE_REAPPEARED)
        assertEquals(PreviewCategory.BLOCKED, stale.category)
        assertNull(stale.action)
        assertTrue(InventoryIssue.TOMBSTONE_REVALIDATION_REQUIRED in stale.issues)
        assertEquals(1, r.summary.count(PreviewCategory.TRASH_CANDIDATE))
        assertEquals(2, r.summary.count(PreviewCategory.CONFLICT))
        assertEquals(2, r.summary.count(PreviewCategory.BLOCKED))
        assertEquals(2, r.summary.count(PreviewCategory.TRANSFER_CANDIDATE))
        assertEquals(2048L, r.summary.estimatedTransferBytes)
        assertFalse(c.policy.allowPreviewTrash) // never alter demo config or real policy
        val ordinary = FolderPairDemoPreviewWorker.run(c, { key }, { DemoConfigRead.Saved(c) }, 1000)
            as DemoPreviewResult.Ready
        assertFalse(ordinary.historyExample)
        assertEquals(5, ordinary.rows.size)
        assertEquals(0, ordinary.summary.count(PreviewCategory.TRASH_CANDIDATE))
    }

    @Test fun historyScenarioUsesActualDirectionAndFilterWithoutChangingGroupingTrust() {
        fun run(direction: PairDirection, fileType: PairFileType? = null): DemoPreviewResult.Ready {
            val c = config(direction)
            return FolderPairDemoPreviewWorker.run(c, { key }, { DemoConfigRead.Saved(c) }, 1000,
                fileType = fileType, historyExample = true) as DemoPreviewResult.Ready
        }
        val one = run(PairDirection.LEFT_TO_RIGHT)
        assertEquals(PairAction.PREVIEW_TRASH_RIGHT, one.rows.single {
            it.relativePath == DemoHistoryExample.ABSENT_UNCHANGED.relativePath }.action)
        val reverse = run(PairDirection.RIGHT_TO_LEFT)
        for (example in listOf(DemoHistoryExample.ABSENT_UNCHANGED, DemoHistoryExample.ABSENT_CHANGED))
            assertEquals(PairAction.CREATE_LEFT, reverse.rows.single { it.relativePath == example.relativePath }.action)
        assertEquals(0, reverse.summary.count(PreviewCategory.TRASH_CANDIDATE))
        val filtered = run(PairDirection.BIDIRECTIONAL, PairFileType.ARCHIVE)
        assertEquals(0, filtered.summary.count(PreviewCategory.TRASH_CANDIDATE))
        assertEquals(PreviewCategory.FILTERED, filtered.rows.single {
            it.relativePath == DemoHistoryExample.ABSENT_UNCHANGED.relativePath }.category)
        assertEquals(PreviewCategory.BLOCKED, filtered.rows.single {
            it.relativePath == DemoHistoryExample.TOMBSTONE_REAPPEARED.relativePath }.category)
        val c = config()
        assertEquals(DemoPreviewResult.Blocked(DemoPreviewFailure.SCENARIO_CONFLICT),
            FolderPairDemoPreviewWorker.run(c, { key }, { DemoConfigRead.Saved(c) }, 1000,
                grouping = PairDateGrouping.EXIF_YEAR_MONTH, historyExample = true))
        assertEquals(DemoPreviewResult.Blocked(DemoPreviewFailure.CONFIG_CHANGED),
            FolderPairDemoPreviewWorker.run(c, { key }, { DemoConfigRead.Missing }, 1000, historyExample = true))
        assertEquals(DemoPreviewResult.Blocked(DemoPreviewFailure.CANCELLED),
            FolderPairDemoPreviewWorker.run(c, { key }, { DemoConfigRead.Saved(c) }, 1000,
                InventoryCancellation { true }, historyExample = true))
    }

    @Test fun privateConfigPersistsWithProfileIsolationAndCompareAndSwap() {
        val dir = temp.newFolder()
        val store = FolderPairDemoConfigStore(dir)
        val c = config()
        assertEquals(DemoConfigRead.Missing, store.load(key))
        assertTrue(store.save(c, DemoConfigRead.Missing))
        val restart = FolderPairDemoConfigStore(dir)
        assertEquals(DemoConfigRead.Saved(c), restart.load(key))
        assertEquals(DemoConfigRead.Missing, restart.load("b".repeat(64)))
        assertFalse(restart.save(c.copy(enabled = false), DemoConfigRead.Missing))
        assertFalse(restart.save(config(), DemoConfigRead.Saved(c))) // pair identity cannot drift
        val disabled = c.copy(enabled = false)
        assertTrue(restart.save(disabled, DemoConfigRead.Saved(c)))
        assertEquals(DemoConfigRead.Saved(disabled), store.load(key))
        val text = dir.listFiles()!!.single().readBytes().toString(Charsets.ISO_8859_1)
        assertFalse(text.contains("https://"))
        assertTrue(text.contains(key))
    }

    @Test fun corruptionAndForeignProfileRecordAreNotOverwritten() {
        val dir = temp.newFolder()
        val store = FolderPairDemoConfigStore(dir)
        val c = config()
        assertTrue(store.save(c, DemoConfigRead.Missing))
        val source = dir.listFiles()!!.single()
        val foreign = dir.resolve("pair-" + "b".repeat(64) + ".cfg")
        source.copyTo(foreign)
        assertEquals(DemoConfigRead.Unavailable, store.load("b".repeat(64)))
        val bytes = source.readBytes()
        bytes[8] = (bytes[8].toInt() xor 1).toByte()
        source.writeBytes(bytes)
        assertEquals(DemoConfigRead.Unavailable, store.load(key))
        assertFalse(store.save(c, DemoConfigRead.Unavailable))
        assertArrayEquals(bytes, source.readBytes())
        assertFalse(store.save(c, DemoConfigRead.Missing))
    }

    @Test fun boundedProfileRecordsAndLabels() {
        val dir = temp.newFolder()
        val store = FolderPairDemoConfigStore(dir)
        for (i in 0..7) {
            val k = i.toString().repeat(64)
            assertTrue(store.save(FolderPairDemoConfig.create(k, "L", "R", PairDirection.BIDIRECTIONAL), DemoConfigRead.Missing))
        }
        assertFalse(store.save(FolderPairDemoConfig.create("8".repeat(64), "L", "R", PairDirection.BIDIRECTIONAL), DemoConfigRead.Missing))
        assertEquals(8, dir.listFiles()!!.size)
        for (label in listOf("", "a".repeat(65), "path/part", "path\\part", "\u0000")) {
            assertThrows(IllegalArgumentException::class.java) {
                FolderPairDemoConfig.create(key, label, "R", PairDirection.BIDIRECTIONAL)
            }
        }
        assertEquals(DemoConfigRead.Unavailable, store.load("../etc"))
    }
}
