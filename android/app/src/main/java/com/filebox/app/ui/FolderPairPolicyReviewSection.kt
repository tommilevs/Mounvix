package com.mounvix.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.mounvix.app.data.folderpair.LiveConfigRead
import com.mounvix.app.data.folderpair.LiveFolderPairConfig
import com.mounvix.app.data.folderpair.LiveProfileIdentity
import com.mounvix.app.data.folderpair.PreviewPolicyDraft
import com.mounvix.app.data.folderpair.PreviewPolicyDraftStatus
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch

/** Explicit transient review only, keyed to the exact saved enrollment.
 * No rememberSaveable, preference, work registration or provider access.
 */
@Composable
internal fun SavedPairPolicyReviewSection(
    profileRevision: Int,
    profile: LiveProfileIdentity,
    pair: LiveFolderPairConfig,
    readCurrent: suspend () -> Pair<LiveProfileIdentity?, LiveConfigRead>
) = key(profileRevision, profile, pair) {
    var open by remember { mutableStateOf(false) }
    var invalidated by remember { mutableStateOf(false) }
    if (invalidated) {
        Text("Профиль или пара недоступны. Черновик сброшен; обновите настройки пары.", style = MaterialTheme.typography.bodySmall)
    } else if (!open) {
        OutlinedButton(modifier = Modifier.fillMaxWidth(), onClick = { open = true }) {
            Text("Открыть черновик условий предпросмотра (без сохранения)")
        }
    } else {
        PolicyReviewForm(profile, pair, readCurrent, onClose = { open = false },
            onInvalidated = { open = false; invalidated = true })
    }
}

@Composable
private fun PolicyReviewForm(
    profile: LiveProfileIdentity,
    pair: LiveFolderPairConfig,
    readCurrent: suspend () -> Pair<LiveProfileIdentity?, LiveConfigRead>,
    onClose: () -> Unit,
    onInvalidated: () -> Unit
) {
    val scope = rememberCoroutineScope()
    var wifi by remember { mutableStateOf(true) }
    var charging by remember { mutableStateOf(false) }
    var restrictSsids by remember { mutableStateOf(false) }
    var ssidText by remember { mutableStateOf("") }
    var ssidTooLong by remember { mutableStateOf(false) }
    var restrictUtc by remember { mutableStateOf(false) }
    var days by remember { mutableStateOf(0) }
    var start by remember { mutableStateOf("") }
    var end by remember { mutableStateOf("") }
    var startTooLong by remember { mutableStateOf(false) }
    var endTooLong by remember { mutableStateOf(false) }
    var checking by remember { mutableStateOf(false) }
    var result by remember { mutableStateOf<PolicyReviewDisplay?>(null) }

    fun clearDraft() {
        wifi = true; charging = false; restrictSsids = false; ssidText = ""; ssidTooLong = false
        restrictUtc = false; days = 0; start = ""; end = ""; startTooLong = false; endTooLong = false
    }

    Column(verticalArrangement = Arrangement.spacedBy(4.dp), modifier = Modifier.fillMaxWidth()) {
        Text("Черновик условий сохранённой пары", style = MaterialTheme.typography.titleSmall)
        Text("Только локальная проверка. Черновик не сохраняется; расписание, доступ к файлам и подключение не включаются.",
            style = MaterialTheme.typography.bodySmall)
        PolicyReviewChoice("Требовать Wi-Fi", wifi, !checking) {
            wifi = it; result = null
        }
        PolicyReviewChoice("Требовать зарядку", charging, !checking) {
            charging = it; result = null
        }
        PolicyReviewChoice("Ограничить имена Wi-Fi (SSID)", restrictSsids, !checking) {
            restrictSsids = it
            if (!it) { ssidText = ""; ssidTooLong = false }
            result = null
        }
        if (restrictSsids) {
            Text("По одному точному имени в строке, до 16; пробелы значимы. Текущая сеть не проверяется.",
                style = MaterialTheme.typography.bodySmall)
            OutlinedTextField(value = ssidText, onValueChange = {
                ssidTooLong = it.length > 527 || it.count { ch -> ch == '\n' } >= 16
                if (!ssidTooLong) ssidText = it
                result = null
            }, label = { Text("Имена Wi-Fi (только в этом черновике)") },
                enabled = !checking, isError = ssidTooLong, minLines = 2, maxLines = 4,
                keyboardOptions = KeyboardOptions(autoCorrect = false), modifier = Modifier.fillMaxWidth())
            if (ssidTooLong) Text("Список слишком длинный. Измените или очистите поле.", style = MaterialTheme.typography.bodySmall)
        }
        PolicyReviewChoice("Ограничить дни и время UTC", restrictUtc, !checking) {
            restrictUtc = it
            if (!it) { days = 0; start = ""; end = ""; startTooLong = false; endTooLong = false }
            result = null
        }
        if (restrictUtc) {
            Text("Время UTC, без пересчёта часового пояса. Интервал в пределах одного дня; конец не включён.",
                style = MaterialTheme.typography.bodySmall)
            for (index in 0..6) {
                val bit = 1 shl index
                PolicyReviewChoice(policyReviewDayLabel(index), (days and bit) != 0, !checking) {
                    days = if (it) days or bit else days and bit.inv()
                    result = null
                }
            }
            OutlinedTextField(value = start, onValueChange = {
                startTooLong = it.length > 5
                if (!startTooLong) start = it
                result = null
            }, label = { Text("Начало UTC (ЧЧ:ММ)") }, singleLine = true,
                enabled = !checking, isError = startTooLong, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(value = end, onValueChange = {
                endTooLong = it.length > 5
                if (!endTooLong) end = it
                result = null
            }, label = { Text("Конец UTC (24:00 допустимо)") }, singleLine = true,
                enabled = !checking, isError = endTooLong, modifier = Modifier.fillMaxWidth())
            if (startTooLong || endTooLong) Text("Введите не более пяти символов в каждом поле.", style = MaterialTheme.typography.bodySmall)
        }
        OutlinedButton(modifier = Modifier.fillMaxWidth(),
            enabled = !checking && !ssidTooLong && !startTooLong && !endTooLong,
            onClick = {
                if (!checking) {
                    val draft = PreviewPolicyDraft(optIn = true, requireWifi = wifi, requireCharging = charging,
                        restrictSsids = restrictSsids, ssidNames = policyReviewNames(ssidText),
                        restrictUtcWindow = restrictUtc, utcDaysMask = days, utcStart = start, utcEnd = end)
                    result = null
                    checking = true
                    scope.launch {
                        try {
                            val (currentProfile, currentPair) = readCurrent()
                            val reviewed = reviewPolicyDraft(profile, pair, currentProfile, currentPair, draft)
                            if (reviewed.status in setOf(PreviewPolicyDraftStatus.PROFILE_REQUIRED,
                                    PreviewPolicyDraftStatus.ENROLLMENT_UNAVAILABLE, PreviewPolicyDraftStatus.ENROLLMENT_CHANGED)) {
                                clearDraft()
                                onInvalidated()
                            } else result = reviewed
                        } catch (e: CancellationException) { throw e }
                        catch (_: Exception) {
                            clearDraft()
                            onInvalidated()
                        } finally { checking = false }
                    }
                }
            }) { Text(if (checking) "Локальная проверка…" else "Проверить черновик (без запуска)") }
        result?.lines?.forEach { Text(it, style = MaterialTheme.typography.bodySmall) }
        OutlinedButton(modifier = Modifier.fillMaxWidth(), onClick = { clearDraft(); result = null; onClose() }) { Text("Закрыть и очистить черновик") }
    }
}

@Composable
private fun PolicyReviewChoice(label: String, checked: Boolean, enabled: Boolean, onChange: (Boolean) -> Unit) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Checkbox(checked = checked, onCheckedChange = onChange, enabled = enabled)
        Text(label)
    }
}
