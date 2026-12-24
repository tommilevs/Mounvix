package com.mounvix.app.ui
import com.mounvix.app.data.folderpair.*
import org.junit.Assert.*
import org.junit.Test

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
    @Test fun everyTypedReasonActionAndIssueHasDisplay() {
        val row = preview(PairDirection.BIDIRECTIONAL).rows.first()
        for (reason in PairReason.values()) assertFalse(demoRowExplanation(row.copy(reason = reason)).contains(reason.name))
        for (action in PairAction.values()) assertFalse(demoRowExplanation(row.copy(action = action)).contains(action.name))
        for (issue in InventoryIssue.values()) assertFalse(demoRowExplanation(row.copy(issues = setOf(issue))).contains(issue.name))
        for (failure in DemoPreviewFailure.values()) assertFalse(demoPreviewFailureText(failure).contains(failure.name))
    }
}
