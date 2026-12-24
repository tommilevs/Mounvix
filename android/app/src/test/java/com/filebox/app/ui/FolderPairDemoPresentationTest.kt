package com.mounvix.app.ui
import com.mounvix.app.data.folderpair.*
import org.junit.Assert.*
import org.junit.Test
import java.time.Instant

class FolderPairDemoPresentationTest {
    private val key = "a".repeat(64)
    private fun preview(direction: PairDirection): DemoPreviewResult.Ready {
        val c = FolderPairDemoConfig.create(key, "Local demo", "Remote demo", direction)
        return FolderPairDemoPreviewWorker.run(c, { key }, { DemoConfigRead.Saved(c) }, 1000) as DemoPreviewResult.Ready
    }
    @Test fun demoExplainsActualReasonsAndCandidateBytes() {
        val p = preview(PairDirection.BIDIRECTIONAL)
        val rows = p.rows.associateBy { it.relativePath }
        assertTrue(demoRowExplanation(rows.getValue("local-only.zip")).contains("локальной стороны на серверную"))
        assertTrue(demoRowExplanation(rows.getValue("remote-only.pdf")).contains("серверной стороны на локальную"))
        assertTrue(demoRowExplanation(rows.getValue("conflict.docx")).contains("общего подтверждённого состояния нет"))
        assertEquals(PreviewCategory.BLOCKED, rows.getValue("unknown.bin").category)
        assertTrue(demoRowExplanation(rows.getValue("unknown.bin")).contains("Результат недоступен"))
        assertTrue(demoRowExplanation(rows.getValue("unknown.bin")).contains("Проверка состояния недоступна"))
        assertTrue(demoRowExplanation(rows.getValue("same.txt")).contains("Содержимое совпадает"))
        assertEquals("Оценка объёма кандидатов на передачу: 2048 байт (не размер фактической синхронизации).", demoTransferEstimate(p.summary))
        val one = preview(PairDirection.LEFT_TO_RIGHT)
        assertTrue(demoRowExplanation(one.rows.single { it.relativePath == "remote-only.pdf" }).contains("выбранного направления"))
        assertEquals("Оценка объёма кандидатов на передачу: 1024 байт (не размер фактической синхронизации).", demoTransferEstimate(one.summary))
    }
    @Test fun unavailableOverflowAndWeakEvidenceDoNotPromiseTransfer() {
        val p = preview(PairDirection.BIDIRECTIONAL)
        val row = p.rows.single { it.relativePath == "local-only.zip" }
        assertTrue(demoRowExplanation(row.copy(needsStrongEvidence = true)).contains("Надёжность данных требует дополнительной проверки"))
        assertTrue(demoRowExplanation(row.copy(action = null, reason = null, category = PreviewCategory.BLOCKED,
            issues = setOf(InventoryIssue.UNVERIFIED_PROBE, InventoryIssue.LISTING_CHANGED))).contains("Результат недоступен"))
        assertTrue(demoTransferEstimate(p.summary.copy(byteEstimateSaturated = true)).contains("недоступна"))
        assertFalse(demoTransferEstimate(p.summary.copy(byteEstimateSaturated = true)).contains("2048"))
        assertTrue(demoTransferEstimate(p.summary.copy(estimatedTransferBytes = -1)).contains("недоступна"))
        assertTrue(demoTransferEstimate(p.summary.copy(counts = emptyMap())).contains("недоступна"))
        assertTrue(demoTransferEstimate(p.summary.copy(counts = mapOf(PreviewCategory.TRANSFER_CANDIDATE to -1))).contains("недоступна"))
        assertTrue(demoPreviewFailureText(DemoPreviewFailure.INVENTORY_BLOCKED).contains("недоступен"))
    }
    @Test fun dateGroupingShowsSyntheticProvenanceAndBlockedRowsWithoutRenamePromise() {
        val c = FolderPairDemoConfig.create(key, "Local demo", "Remote demo", PairDirection.BIDIRECTIONAL)
        val at = Instant.parse("2025-01-01T00:00:00Z").toEpochMilli()
        val p = FolderPairDemoPreviewWorker.run(c, { key }, { DemoConfigRead.Saved(c) }, at,
            grouping = PairDateGrouping.EXIF_OR_MTIME_YEAR_MONTH_DAY) as DemoPreviewResult.Ready
        fun explain(kind: String) = demoDateGroupingExplanation(p.dateRows.single { it.originalPath == "local-photo-$kind.jpg" })
        assertTrue(explain("exif").contains("EXIF"))
        assertTrue(explain("mtime").contains("mtime UTC"))
        assertTrue(explain("mtime").contains("не дата съёмки"))
        assertTrue(explain("mtime").contains("2024/06/03/local-photo-mtime.jpg"))
        assertTrue(explain("mtime").contains("не переименовывает"))
        assertTrue(explain("collision").contains("конфликт"))
        assertTrue(explain("unknown").contains("не подтверждён"))
        for (mode in PairDateGrouping.values()) {
            assertFalse(demoDateGroupingLabel(mode).contains(mode.name))
        }
        val trace = p.dateRows.first()
        for (status in DateGroupingStatus.values()) {
            val text = demoDateGroupingExplanation(trace.copy(status = status))
            assertFalse(text.contains(status.name))
        }
        assertFalse(demoDateGroupingExplanation(trace.copy(status = DateGroupingStatus.PROPOSED,
            proposedPath = "unverified.jpg", dateSource = null)).contains("unverified.jpg"))
    }

    @Test fun historyExamplesShowSyntheticEvidenceAndActualBlockedActions() {
        val c = FolderPairDemoConfig.create(key, "Local demo", "Remote demo", PairDirection.BIDIRECTIONAL)
        val p = FolderPairDemoPreviewWorker.run(c, { key }, { DemoConfigRead.Saved(c) }, 1000,
            historyExample = true) as DemoPreviewResult.Ready
        fun row(example: DemoHistoryExample) = p.rows.single { it.relativePath == example.relativePath }
        val deleted = row(DemoHistoryExample.ABSENT_UNCHANGED)
        assertTrue(demoHistoryEvidence(deleted.relativePath)!!.contains("версия не менялась"))
        assertTrue(demoRowExplanation(deleted).contains("кандидат на корзину"))
        assertTrue(demoRowExplanation(deleted).contains("действие заблокировано"))
        val conflict = row(DemoHistoryExample.ABSENT_CHANGED)
        assertTrue(demoHistoryEvidence(conflict.relativePath)!!.contains("версия изменилась"))
        assertTrue(demoRowExplanation(conflict).contains("Сохранить обе версии"))
        val stale = row(DemoHistoryExample.TOMBSTONE_REAPPEARED)
        assertTrue(demoHistoryEvidence(stale.relativePath)!!.contains("условной записи"))
        assertTrue(demoRowExplanation(stale).contains("повторной проверки"))
        assertTrue(demoRowExplanation(stale).contains("действия заблокированы"))
        assertNull(demoHistoryEvidence("unknown.bin"))
        assertTrue(demoPreviewFailureText(DemoPreviewFailure.SCENARIO_CONFLICT).contains("отдельно"))
    }

    @Test fun everyTypedReasonActionAndIssueHasDisplay() {
        val row = preview(PairDirection.BIDIRECTIONAL).rows.first()
        for (reason in PairReason.values()) assertFalse(demoRowExplanation(row.copy(reason = reason)).contains(reason.name))
        for (action in PairAction.values()) assertFalse(demoRowExplanation(row.copy(action = action)).contains(action.name))
        for (issue in InventoryIssue.values()) assertFalse(demoRowExplanation(row.copy(issues = setOf(issue))).contains(issue.name))
        for (failure in DemoPreviewFailure.values()) assertFalse(demoPreviewFailureText(failure).contains(failure.name))
    }
}
