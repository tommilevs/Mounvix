package com.mounvix.app.ui

import com.mounvix.app.data.folderpair.DemoPreviewFailure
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
}
