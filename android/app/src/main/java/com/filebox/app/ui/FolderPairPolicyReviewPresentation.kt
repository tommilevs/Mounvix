package com.mounvix.app.ui

import com.mounvix.app.data.folderpair.LiveConfigRead
import com.mounvix.app.data.folderpair.LiveFolderPairConfig
import com.mounvix.app.data.folderpair.LiveProfileIdentity
import com.mounvix.app.data.folderpair.PreviewPolicyDraft
import com.mounvix.app.data.folderpair.PreviewPolicyDraftAssessment
import com.mounvix.app.data.folderpair.PreviewPolicyDraftEditor
import com.mounvix.app.data.folderpair.PreviewPolicyDraftStatus
import com.mounvix.app.data.folderpair.PreviewWorkPolicySpec

/** Pure presentation/advisory review; never returns a registrar or a route. */
internal data class PolicyReviewDisplay(
    val status: PreviewPolicyDraftStatus,
    val lines: List<String>
)

internal fun reviewPolicyDraft(
    expectedProfile: LiveProfileIdentity,
    expectedPair: LiveFolderPairConfig,
    currentProfile: LiveProfileIdentity?,
    currentPair: LiveConfigRead,
    draft: PreviewPolicyDraft
): PolicyReviewDisplay {
    val result = if (currentProfile != null && currentProfile != expectedProfile)
        PreviewPolicyDraftAssessment(PreviewPolicyDraftStatus.ENROLLMENT_CHANGED)
    else PreviewPolicyDraftEditor.assess(currentProfile, currentPair, expectedPair, draft)
    val candidate = result.candidate
    val spec = if (result.status == PreviewPolicyDraftStatus.READY_FOR_REVIEW &&
        currentProfile != null && candidate?.matches(currentProfile, currentPair) == true) candidate.spec else null
    if (spec != null) return PolicyReviewDisplay(result.status, policyReviewLines(spec))
    val status = if (result.status == PreviewPolicyDraftStatus.READY_FOR_REVIEW)
        PreviewPolicyDraftStatus.ENROLLMENT_CHANGED else result.status
    return PolicyReviewDisplay(status, listOf(when (status) {
        PreviewPolicyDraftStatus.OPT_IN_REQUIRED -> "Нажмите «Проверить черновик»."
        PreviewPolicyDraftStatus.PROFILE_REQUIRED, PreviewPolicyDraftStatus.ENROLLMENT_UNAVAILABLE,
        PreviewPolicyDraftStatus.ENROLLMENT_CHANGED -> "Профиль или сохранённая пара изменились либо недоступны. Черновик сброшен."
        PreviewPolicyDraftStatus.SSID_RESTRICTION_INVALID -> "Укажите 1–16 различных точных имён Wi-Fi (1–32 байта UTF-8), без кавычек, пустых строк и управляющих символов; требуется Wi-Fi."
        PreviewPolicyDraftStatus.UTC_WINDOW_INVALID -> "Выберите дни и допустимое время UTC ЧЧ:ММ. Начало раньше конца; только конец может быть 24:00."
        PreviewPolicyDraftStatus.READY_FOR_REVIEW -> error("unreachable")
    }))
}

private val utcDayLabels = listOf("Пн", "Вт", "Ср", "Чт", "Пт", "Сб", "Вс")

internal fun policyReviewDayLabel(index: Int): String = utcDayLabels[index]

internal fun policyReviewNames(text: String): List<String> =
    if (text.isEmpty()) emptyList() else text.split('\n') // exact whitespace; no trim/filter

private fun reviewMinute(minute: Int): String =
    (minute / 60).toString().padStart(2, '0') + ":" + (minute % 60).toString().padStart(2, '0')

private fun policyReviewLines(spec: PreviewWorkPolicySpec): List<String> = listOf(
    "Черновик проверен локально. Не сохранён, не зарегистрирован и не запущен.",
    if (spec.requireWifi) "Wi-Fi: требуется" else "Wi-Fi: не требуется в черновике",
    if (spec.requireCharging) "Зарядка: требуется" else "Зарядка: не требуется в черновике",
    if (spec.ssids.isEmpty()) "SSID: без списка ограничений" else "SSID: ${spec.ssids.size} имён в списке; текущая сеть не подтверждена.",
    spec.utcWindow?.let { window ->
        val days = utcDayLabels.filterIndexed { index, _ -> (window.daysMask and (1 shl index)) != 0 }
        "UTC: ${days.joinToString(", ")} ${reviewMinute(window.startMinute)}–${reviewMinute(window.endMinuteExclusive)} (конец не включён)"
    } ?: "UTC: без ограничения по времени",
    "Фоновый доступ к подписанному маршруту и подтверждение SSID недоступны. Эта проверка не создаёт и не изменяет фоновую задачу."
)
