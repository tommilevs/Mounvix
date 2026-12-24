package com.mounvix.app.ui

import com.mounvix.app.data.folderpair.DateGroupingDateSource
import com.mounvix.app.data.folderpair.DateGroupingRow
import com.mounvix.app.data.folderpair.DateGroupingStatus
import com.mounvix.app.data.folderpair.PairDateGrouping
import com.mounvix.app.data.folderpair.PairFileType
import com.mounvix.app.data.folderpair.DEMO_MAX_PREVIEW_ROWS
import com.mounvix.app.data.folderpair.DemoHistoryExample
import com.mounvix.app.data.folderpair.DemoPreviewFailure
import com.mounvix.app.data.folderpair.DemoPreviewResult
import com.mounvix.app.data.folderpair.FolderPairPlanner
import com.mounvix.app.data.folderpair.PairDirection
import com.mounvix.app.data.folderpair.InventoryIssue
import com.mounvix.app.data.folderpair.PairAction
import com.mounvix.app.data.folderpair.PairReason
import com.mounvix.app.data.folderpair.PreviewCategory
import com.mounvix.app.data.folderpair.PreviewRow
import com.mounvix.app.data.folderpair.PreviewSummary

/** Presentation only: does not collect evidence or authorize any operation. */
internal fun demoRowExplanation(row: PreviewRow): String = buildString {
    append(when (row.action) {
        PairAction.CREATE_RIGHT -> "Кандидат: новый файл с локальной стороны на серверную."
        PairAction.CREATE_LEFT -> "Кандидат: новый файл с серверной стороны на локальную."
        PairAction.UPDATE_RIGHT -> "Кандидат: обновление с локальной стороны на серверную."
        PairAction.UPDATE_LEFT -> "Кандидат: обновление с серверной стороны на локальную."
        PairAction.PRESERVE_CONFLICT -> "Сохранить обе версии."
        PairAction.PREVIEW_TRASH_LEFT -> "Только кандидат на корзину локальной стороны; действие заблокировано."
        PairAction.PREVIEW_TRASH_RIGHT -> "Только кандидат на корзину серверной стороны; действие заблокировано."
        PairAction.NONE -> "Изменения не предлагаются."
        PairAction.FILTERED -> "Исключено из плана."
        PairAction.KEEP_PRESENT -> "Оставить существующий файл."
        PairAction.BLOCKED, null -> "Результат недоступен; действия заблокированы."
    })
    append(" ")
    append(when (row.reason) {
        PairReason.BOTH_MISSING -> "Отсутствие подтверждено с обеих сторон."
        PairReason.SAME_CONTENT -> "Содержимое совпадает."
        PairReason.BOTH_UNCHANGED -> "Обе версии не изменились относительно подтверждённого состояния."
        PairReason.FILTER -> "Условия фильтра не выполнены."
        PairReason.UNVERIFIED -> "Подтверждение состояния недоступно."
        PairReason.WRONG_ENDPOINT -> "Корень стороны не соответствует выбранной паре."
        PairReason.RECEIPT_MISMATCH -> "Подтверждённое состояние не относится к этой паре или пути."
        PairReason.UNSAFE_PATH -> "Путь не прошёл проверку безопасности."
        PairReason.PATH_COLLISION -> "Обнаружена неоднозначность пути."
        PairReason.NON_FILE -> "Объект не является поддерживаемым обычным файлом."
        PairReason.NEW_SOURCE -> "Новый файл отсутствует на другой стороне по подтверждённым данным."
        PairReason.SOURCE_CHANGED -> "Источник изменился, целевая версия не изменилась."
        PairReason.NO_COMMON_RECEIPT -> "Версии различаются, общего подтверждённого состояния нет."
        PairReason.TARGET_DIVERGED -> "Целевая версия изменилась или её состояние не подтверждено."
        PairReason.BOTH_DIVERGED_OR_UNCERTAIN -> "Обе версии изменились или их состояние неопределённо."
        PairReason.MISSING_WITH_HISTORY -> "Одна сторона отсутствует, другая отличается от подтверждённого состояния или не проверена."
        PairReason.ONE_WAY_TARGET_ONLY -> "Файл есть только на целевой стороне выбранного направления."
        PairReason.DELETION_DISABLED -> "Удаление отключено."
        PairReason.EXPLICIT_TRASH_PREVIEW -> "Только предварительный план корзины, не разрешение на удаление."
        null -> "Причина планировщика недоступна."
    })
    for (issue in row.issues.sortedBy { it.ordinal }) {
        append(" ")
        append(when (issue) {
            InventoryIssue.PATH_ALIAS -> "Неоднозначный псевдоним пути."
            InventoryIssue.ANCESTOR_CONFLICT -> "Конфликт родительского пути."
            InventoryIssue.UNLISTED_PARENT -> "Родительская папка отсутствует в списке."
            InventoryIssue.UNSUPPORTED_ENTRY -> "Неподдерживаемый тип объекта."
            InventoryIssue.TOMBSTONE_REVALIDATION_REQUIRED -> "Запись об отсутствии требует повторной проверки."
            InventoryIssue.UNVERIFIED_PROBE -> "Проверка состояния недоступна."
            InventoryIssue.LISTING_CHANGED -> "Список изменился во время проверки."
        })
    }
    if (row.needsStrongEvidence) append(" Надёжность данных требует дополнительной проверки.")
}

/** Explain fixed fictional input evidence, independently of the actual
 * planner's action/reason. Never a real file history or receipt.
 */
internal fun demoHistoryEvidence(path: String): String? =
    when (DemoHistoryExample.values().firstOrNull { it.relativePath == path }) {
        DemoHistoryExample.ABSENT_UNCHANGED ->
            "ДЕМО: по условной записи обе стороны ранее совпадали; локальное отсутствие подтверждено, серверная версия не менялась."
        DemoHistoryExample.ABSENT_CHANGED ->
            "ДЕМО: по условной записи обе стороны ранее совпадали; локальное отсутствие подтверждено, серверная версия изменилась."
        DemoHistoryExample.TOMBSTONE_REAPPEARED ->
            "ДЕМО: файл появился в локальном списке после условной записи о прежней корзине. Историю нужно повторно проверить; это не разрешение на удаление."
        null -> null
    }

internal sealed interface DemoDryRunOverview {
    data class Ready(val lines: List<String>) : DemoDryRunOverview
    data object Unavailable : DemoDryRunOverview
}

/** The demo exposes a complete bounded page, not an arbitrary partial list.
 * Check the independent coordinator summary against each displayed action
 * before rendering any totals or candidate rows. No execution/approval.
 */
internal fun demoDryRunOverview(demo: DemoPreviewResult.Ready): DemoDryRunOverview {
    val unavailable = DemoDryRunOverview.Unavailable
    val rows = demo.rows
    val summary = demo.summary
    if (rows.size > DEMO_MAX_PREVIEW_ROWS || rows.map { it.relativePath }.distinct().size != rows.size ||
        demo.historyExample && demo.grouping != PairDateGrouping.NONE) return unavailable
    val counts = mutableMapOf<PreviewCategory, Int>()
    val actions = mutableMapOf<PairAction, Int>()
    var bytes = 0L
    var saturated = false
    var needsStrong = 0
    for (row in rows) {
        if (!FolderPairPlanner.isRelativePath(row.relativePath)) return unavailable
        val expected = when (row.action) {
            PairAction.CREATE_LEFT, PairAction.CREATE_RIGHT, PairAction.UPDATE_LEFT, PairAction.UPDATE_RIGHT ->
                PreviewCategory.TRANSFER_CANDIDATE
            PairAction.PREVIEW_TRASH_LEFT, PairAction.PREVIEW_TRASH_RIGHT -> PreviewCategory.TRASH_CANDIDATE
            PairAction.PRESERVE_CONFLICT -> PreviewCategory.CONFLICT
            PairAction.NONE -> PreviewCategory.NO_CHANGE
            PairAction.FILTERED -> PreviewCategory.FILTERED
            PairAction.KEEP_PRESENT -> PreviewCategory.KEEP_PRESENT
            PairAction.BLOCKED, null -> PreviewCategory.BLOCKED
        }
        if (row.category != expected || row.issues.isNotEmpty() && expected != PreviewCategory.BLOCKED ||
            row.estimatedTransferBytes < 0 || expected != PreviewCategory.TRANSFER_CANDIDATE && row.estimatedTransferBytes != 0L)
            return unavailable
        if (row.needsStrongEvidence) {
            if (expected !in setOf(PreviewCategory.TRANSFER_CANDIDATE, PreviewCategory.TRASH_CANDIDATE)) return unavailable
            needsStrong++
        }
        when (row.action) {
            PairAction.CREATE_LEFT, PairAction.UPDATE_LEFT, PairAction.PREVIEW_TRASH_LEFT ->
                if (demo.config.direction == PairDirection.LEFT_TO_RIGHT) return unavailable
            PairAction.CREATE_RIGHT, PairAction.UPDATE_RIGHT, PairAction.PREVIEW_TRASH_RIGHT ->
                if (demo.config.direction == PairDirection.RIGHT_TO_LEFT) return unavailable
            else -> Unit
        }
        when (row.action) {
            PairAction.CREATE_LEFT, PairAction.CREATE_RIGHT -> if (row.reason != PairReason.NEW_SOURCE) return unavailable
            PairAction.UPDATE_LEFT, PairAction.UPDATE_RIGHT -> if (row.reason != PairReason.SOURCE_CHANGED) return unavailable
            PairAction.PREVIEW_TRASH_LEFT, PairAction.PREVIEW_TRASH_RIGHT ->
                if (!demo.historyExample || row.reason != PairReason.EXPLICIT_TRASH_PREVIEW) return unavailable
            else -> Unit
        }
        counts[row.category] = (counts[row.category] ?: 0) + 1
        row.action?.let { actions[it] = (actions[it] ?: 0) + 1 }
        if (row.estimatedTransferBytes > Long.MAX_VALUE - bytes) {
            saturated = true
            bytes = Long.MAX_VALUE
        } else bytes += row.estimatedTransferBytes
    }
    if (PreviewCategory.values().any { summary.count(it) != (counts[it] ?: 0) } ||
        summary.candidatesNeedingStrongEvidence != needsStrong ||
        summary.estimatedTransferBytes != bytes || summary.byteEstimateSaturated != saturated) return unavailable
    fun count(action: PairAction) = actions[action] ?: 0
    return DemoDryRunOverview.Ready(listOf(
        "Новые файлы (кандидаты): локальная → серверная: ${count(PairAction.CREATE_RIGHT)}; серверная → локальная: ${count(PairAction.CREATE_LEFT)}.",
        "Обновление существующих (кандидаты): локальная → серверная: ${count(PairAction.UPDATE_RIGHT)}; серверная → локальная: ${count(PairAction.UPDATE_LEFT)}.",
        "Корзина (только кандидаты, заблокировано): локальная сторона: ${count(PairAction.PREVIEW_TRASH_LEFT)}; серверная сторона: ${count(PairAction.PREVIEW_TRASH_RIGHT)}.",
        "Кандидатов, требующих усиленного подтверждения: $needsStrong. Повторная проверка перед действием нужна всем кандидатам."
    ))
}

internal fun demoTransferEstimate(summary: PreviewSummary): String {
    val candidates = summary.count(PreviewCategory.TRANSFER_CANDIDATE)
    return if (summary.byteEstimateSaturated || summary.estimatedTransferBytes < 0 ||
        candidates < 0 || (candidates == 0 && summary.estimatedTransferBytes != 0L))
        "Оценка объёма кандидатов на передачу недоступна."
    else "Оценка объёма кандидатов на передачу: ${summary.estimatedTransferBytes} байт (не размер фактической синхронизации)."
}

internal fun demoPreviewFailureText(failure: DemoPreviewFailure): String = when (failure) {
    DemoPreviewFailure.DISABLED -> "Пробный просмотр выключен."
    DemoPreviewFailure.PROFILE_CHANGED -> "Пробный просмотр остановлен: профиль изменился."
    DemoPreviewFailure.CONFIG_CHANGED -> "Пробный просмотр остановлен: настройки пары изменились."
    DemoPreviewFailure.CANCELLED -> "Пробный просмотр отменён."
    DemoPreviewFailure.INVENTORY_BLOCKED -> "Пробный план недоступен: проверка списка не завершена полностью."
    DemoPreviewFailure.GROUPING_BLOCKED -> "Демонстрационная группировка недоступна: проверка не завершена полностью."
    DemoPreviewFailure.SCENARIO_CONFLICT -> "Примеры истории и группировки доступны только отдельно."
}

internal fun demoFileTypeLabel(type: PairFileType?): String = when (type) {
    null -> "Все типы файлов"
    PairFileType.PHOTO -> "Фотографии"
    PairFileType.VIDEO -> "Видео"
    PairFileType.AUDIO -> "Аудио"
    PairFileType.DOCUMENT -> "Документы"
    PairFileType.ARCHIVE -> "Архивы"
}

internal fun demoDateGroupingLabel(grouping: PairDateGrouping): String = when (grouping) {
    PairDateGrouping.NONE -> "Без группировки"
    PairDateGrouping.EXIF_YEAR_MONTH -> "EXIF: год/месяц"
    PairDateGrouping.EXIF_YEAR_MONTH_DAY -> "EXIF: год/месяц/день"
    PairDateGrouping.EXIF_OR_MTIME_YEAR_MONTH -> "EXIF, иначе mtime UTC: год/месяц"
    PairDateGrouping.EXIF_OR_MTIME_YEAR_MONTH_DAY -> "EXIF, иначе mtime UTC: год/месяц/день"
}

/** Display actual synthetic planner traces, never an executable destination. */
internal fun demoDateGroupingExplanation(row: DateGroupingRow): String {
    val source = when (row.dateSource) {
        DateGroupingDateSource.EXIF_ORIGINAL -> "EXIF, дата съёмки"
        DateGroupingDateSource.MTIME_UTC -> "mtime UTC, не дата съёмки"
        null -> null
    }
    return when (row.status) {
        DateGroupingStatus.DISABLED -> "ДЕМО: группировка выключена."
        DateGroupingStatus.NOT_CREATE_CANDIDATE -> "ДЕМО: для выбранного направления или операции группировка не предлагается."
        DateGroupingStatus.NOT_PHOTO -> "ДЕМО: это не фото."
        DateGroupingStatus.ORIGINAL_LAYOUT -> if (source != null) "ДЕМО: исходный путь уже соответствует дате ($source)."
            else "ДЕМО: источник даты не подтверждён."
        DateGroupingStatus.UNSAFE_NAME -> "ДЕМО: имя или путь не прошли проверку."
        DateGroupingStatus.METADATA_UNKNOWN -> "ДЕМО: дата или отсутствие EXIF не подтверждены; предложение заблокировано."
        DateGroupingStatus.DESTINATION_UNKNOWN -> "ДЕМО: целевой путь или его родитель не подтверждён; предложение заблокировано."
        DateGroupingStatus.DESTINATION_CONFLICT -> "ДЕМО: конфликт целевого пути; сохраняем исходный план без предложения группировки."
        DateGroupingStatus.PROPOSED -> if (row.proposedPath != null && source != null)
            "ДЕМО: предложенный путь ${row.proposedPath} ($source). Только просмотр, не переименовывает файлы."
            else "ДЕМО: предложение пути не подтверждено."
    }
}
