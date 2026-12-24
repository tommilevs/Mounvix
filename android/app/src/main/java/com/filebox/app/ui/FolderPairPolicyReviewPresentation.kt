package com.mounvix.app.ui

import com.mounvix.app.data.folderpair.LiveConfigRead
import com.mounvix.app.data.folderpair.LiveFolderPairConfig
import com.mounvix.app.data.folderpair.LiveProfileIdentity
import com.mounvix.app.data.folderpair.PreviewPolicyDraft
import com.mounvix.app.data.folderpair.PreviewPolicyDraftAssessment
import com.mounvix.app.data.folderpair.PreviewPolicyDraftEditor
import com.mounvix.app.data.folderpair.PreviewPolicyDraftStatus
import com.mounvix.app.data.folderpair.PreviewRegistrationCompatibility
import com.mounvix.app.data.folderpair.PreviewRegistrationRead
import com.mounvix.app.data.folderpair.PreviewWorkPolicySpec
import com.mounvix.app.data.folderpair.previewRegistrationCompatibility

/** Pure presentation/advisory review; never returns a registrar or a route. */
/** Fresh explicit-review metadata only; the grant is a point-in-time local
 * permission observation, never provider access or route admission.
 */
internal data class PolicyReviewCurrent(
    val profile: LiveProfileIdentity?,
    val pair: LiveConfigRead,
    val localReadGrantVerified: Boolean,
    val registration: PreviewRegistrationRead = PreviewRegistrationRead.Unavailable
)

internal fun readPolicyReviewCurrent(
    expectedProfile: LiveProfileIdentity,
    expectedPair: LiveFolderPairConfig,
    currentProfile: () -> LiveProfileIdentity?,
    currentConfig: () -> LiveConfigRead,
    hasExactReadGrant: (LiveFolderPairConfig) -> Boolean,
    loadRegistration: (String) -> PreviewRegistrationRead
): PolicyReviewCurrent {
    val profile = currentProfile()
    if (profile != expectedProfile) return PolicyReviewCurrent(profile, LiveConfigRead.Unavailable, false)
    val record = currentConfig()
    if (record != LiveConfigRead.Saved(expectedPair)) return PolicyReviewCurrent(profile, record, false)
    val granted = try { hasExactReadGrant(expectedPair) } catch (_: RuntimeException) { false }
    val after = currentProfile()
    if (after != profile) return PolicyReviewCurrent(after, LiveConfigRead.Unavailable, false)
    val afterRecord = currentConfig()
    val finalProfile = currentProfile()
    if (finalProfile != profile) return PolicyReviewCurrent(finalProfile, LiveConfigRead.Unavailable, false)
    if (!granted || afterRecord != record) return PolicyReviewCurrent(profile, afterRecord, false)
    // One bounded private metadata read for this exact saved pair only.
    val registration = try { loadRegistration(expectedPair.pairId) }
        catch (_: RuntimeException) { PreviewRegistrationRead.Unavailable }
    val registryProfile = currentProfile()
    if (registryProfile != profile) return PolicyReviewCurrent(registryProfile, LiveConfigRead.Unavailable, false)
    val registryRecord = currentConfig()
    val registryFinalProfile = currentProfile()
    return if (registryFinalProfile != profile) PolicyReviewCurrent(registryFinalProfile, LiveConfigRead.Unavailable, false)
    else if (registryRecord != record) PolicyReviewCurrent(profile, registryRecord, false)
    else PolicyReviewCurrent(profile, registryRecord, true, registration)
}

internal data class PolicyReviewDisplay(
    val status: PreviewPolicyDraftStatus,
    val lines: List<String>,
    val registrationCompatibility: PreviewRegistrationCompatibility? = null
) {
    val resetsDraft: Boolean get() = status in setOf(PreviewPolicyDraftStatus.PROFILE_REQUIRED,
        PreviewPolicyDraftStatus.ENROLLMENT_UNAVAILABLE, PreviewPolicyDraftStatus.ENROLLMENT_CHANGED,
        PreviewPolicyDraftStatus.LOCAL_GRANT_UNVERIFIED)
}

internal fun policyReviewResetText(status: PreviewPolicyDraftStatus): String =
    if (status == PreviewPolicyDraftStatus.LOCAL_GRANT_UNVERIFIED)
        "Сохранённое разрешение на чтение отсутствует или не подтверждено. Черновик сброшен; обновите настройки пары."
    else "Профиль или сохранённая пара изменились либо недоступны. Черновик сброшен; обновите настройки пары."

internal fun reviewPolicyDraft(
    expectedProfile: LiveProfileIdentity,
    expectedPair: LiveFolderPairConfig,
    current: PolicyReviewCurrent,
    draft: PreviewPolicyDraft
): PolicyReviewDisplay {
    val currentProfile = current.profile
    val currentPair = current.pair
    val result = if (currentProfile != null && currentProfile != expectedProfile)
        PreviewPolicyDraftAssessment(PreviewPolicyDraftStatus.ENROLLMENT_CHANGED)
    else PreviewPolicyDraftEditor.assess(currentProfile, currentPair, expectedPair, draft)
    val grantRequired = result.status !in setOf(PreviewPolicyDraftStatus.OPT_IN_REQUIRED,
        PreviewPolicyDraftStatus.PROFILE_REQUIRED, PreviewPolicyDraftStatus.ENROLLMENT_UNAVAILABLE,
        PreviewPolicyDraftStatus.ENROLLMENT_CHANGED)
    if (grantRequired && !current.localReadGrantVerified)
        return PolicyReviewDisplay(PreviewPolicyDraftStatus.LOCAL_GRANT_UNVERIFIED,
            listOf(policyReviewResetText(PreviewPolicyDraftStatus.LOCAL_GRANT_UNVERIFIED)))
    val candidate = result.candidate
    val spec = if (result.status == PreviewPolicyDraftStatus.READY_FOR_REVIEW &&
        currentProfile != null && candidate?.matches(currentProfile, currentPair) == true) candidate.spec else null
    if (spec != null && currentProfile != null) {
        val compatibility = previewRegistrationCompatibility(current.registration, expectedPair, currentProfile, spec)
        return PolicyReviewDisplay(result.status, policyReviewLines(spec) + policyRegistrationLine(compatibility), compatibility)
    }
    val status = if (result.status == PreviewPolicyDraftStatus.READY_FOR_REVIEW)
        PreviewPolicyDraftStatus.ENROLLMENT_CHANGED else result.status
    return PolicyReviewDisplay(status, listOf(when (status) {
        PreviewPolicyDraftStatus.OPT_IN_REQUIRED -> "Нажмите «Проверить черновик»."
        PreviewPolicyDraftStatus.PROFILE_REQUIRED, PreviewPolicyDraftStatus.ENROLLMENT_UNAVAILABLE,
        PreviewPolicyDraftStatus.ENROLLMENT_CHANGED, PreviewPolicyDraftStatus.LOCAL_GRANT_UNVERIFIED -> policyReviewResetText(status)
        PreviewPolicyDraftStatus.SSID_RESTRICTION_INVALID -> "Укажите 1–16 различных точных имён Wi-Fi (1–32 байта UTF-8), без кавычек, пустых строк и управляющих символов; требуется Wi-Fi."
        PreviewPolicyDraftStatus.UTC_WINDOW_INVALID -> "Выберите дни и допустимое время UTC ЧЧ:ММ. Начало раньше конца; только конец может быть 24:00."
        PreviewPolicyDraftStatus.READY_FOR_REVIEW -> error("unreachable")
    }))
}

private fun policyRegistrationLine(compatibility: PreviewRegistrationCompatibility): String = when (compatibility) {
    PreviewRegistrationCompatibility.NO_RECORD ->
        "На момент проверки сохранённая запись регистрации отсутствует. Это не готовность к регистрации."
    PreviewRegistrationCompatibility.MATCHES ->
        "Черновик совпадает с сохранённой записью условий. Это не статус фоновой задачи."
    PreviewRegistrationCompatibility.DIFFERENT ->
        "Сохранённая запись условий или её привязка отличается. Автоматическая замена запрещена; требуется отдельный пересмотр."
    PreviewRegistrationCompatibility.UNAVAILABLE ->
        "Сохранённая запись условий недоступна или не подтверждена. Состояние неизвестно; замена не предлагается."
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
