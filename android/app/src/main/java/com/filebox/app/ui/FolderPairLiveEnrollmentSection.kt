package com.mounvix.app.ui

import android.app.Activity
import android.content.Intent
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.mounvix.app.data.folderpair.AndroidFolderPairPreviewWork
import com.mounvix.app.data.folderpair.AndroidSafReadOnlyTree
import com.mounvix.app.data.folderpair.EnrollmentGrant
import com.mounvix.app.data.folderpair.EnrollmentValidation
import com.mounvix.app.data.folderpair.LiveConfigRead
import com.mounvix.app.data.folderpair.LiveEnrollmentDraft
import com.mounvix.app.data.folderpair.LiveEnrollmentEditor
import com.mounvix.app.data.folderpair.LiveProfileIdentity
import com.mounvix.app.data.folderpair.PairDirection
import com.mounvix.app.data.folderpair.PreviewHistoryOutcome
import com.mounvix.app.data.folderpair.PreviewPairHealth
import com.mounvix.app.data.folderpair.PreviewPairHealthReader
import com.mounvix.app.data.folderpair.ScheduleReason
import com.mounvix.app.data.folderpair.createAndroidLiveFolderPairPreview
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.time.Instant

/**
 * Offline enrollment only. No signed-route admission button, live preview,
 * backend login/probe, data writes, scheduler or broad storage permissions.
 * A new SAF grant is requested with the system picker by the user; read-only
 * persistence is deferred until the user explicitly saves a validated record.
 */
@Composable
internal fun FolderPairLiveEnrollmentSection(profileRevision: Int) {
    val context = LocalContext.current.applicationContext
    val facade = remember(context) { createAndroidLiveFolderPairPreview(context) }
    val scope = rememberCoroutineScope()
    var profile by remember { mutableStateOf<LiveProfileIdentity?>(null) }
    var loadedRevision by remember(profileRevision) { mutableStateOf<Int?>(null) }
    var saved by remember { mutableStateOf<LiveConfigRead>(LiveConfigRead.Missing) }
    var draft by remember { mutableStateOf(LiveEnrollmentDraft()) }
    var busy by remember { mutableStateOf(false) }
    var health by remember(profileRevision) { mutableStateOf<PreviewPairHealth?>(null) }
    var status by remember { mutableStateOf<String?>(null) }
    var pickerProfileKey by remember { mutableStateOf<String?>(null) }
    var activeJob by remember { mutableStateOf<Job?>(null) }
    var forgetConfirmation by remember(profileRevision) { mutableStateOf<LiveConfigRead.Saved?>(null) }

    fun hasPersistedRead(uri: Uri): Boolean = try {
        AndroidSafReadOnlyTree.create(context, uri) != null
    } catch (_: RuntimeException) { false }

    suspend fun reload() {
        health = null
        val (result, pairHealth) = withContext(Dispatchers.IO) {
            val current = facade.currentProfileIdentity()
            val record = if (current == null) LiveConfigRead.Missing else facade.load()
            val grant = (record as? LiveConfigRead.Saved)?.config?.safTreeUri?.let {
                if (hasPersistedRead(Uri.parse(it))) EnrollmentGrant.PERSISTED_READ else EnrollmentGrant.NONE
            } ?: EnrollmentGrant.NONE
            val pairHealth = if (current != null && record is LiveConfigRead.Saved) {
                // Constructors for the existing private stores only; no
                // WorkManager instance, registration, provider scan or write.
                PreviewPairHealthReader.read(current, record.config, facade::currentProfileIdentity, facade::load,
                    AndroidFolderPairPreviewWork.registry(context)::load,
                    AndroidFolderPairPreviewWork.journal(context)::load)
            } else null
            Triple(current, record, grant) to pairHealth
        }
        profile = result.first
        saved = result.second
        draft = LiveEnrollmentDraft.from(result.second, result.third)
        health = pairHealth
        loadedRevision = profileRevision
    }

    LaunchedEffect(profileRevision) {
        activeJob?.cancel()
        pickerProfileKey = null
        profile = null
        health = null
        draft = LiveEnrollmentDraft()
        busy = true
        try { reload(); status = null }
        catch (e: CancellationException) { throw e }
        catch (_: Exception) { status = "Не удалось загрузить конфигурацию." }
        finally { busy = false }
    }

    fun launchAction(action: suspend () -> Unit) {
        if (busy) return
        busy = true
        health = null
        status = null
        activeJob = scope.launch {
            try { action() }
            catch (e: CancellationException) { throw e }
            catch (_: Exception) { status = "Настройки не сохранены." }
            finally { busy = false }
        }
    }

    val picker = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        val oldKey = pickerProfileKey
        pickerProfileKey = null
        if (result.resultCode == Activity.RESULT_OK && oldKey != null && oldKey == profile?.key) {
            val data = result.data
            val uri = data?.data
            if (uri == null || AndroidSafReadOnlyTree.validateTreeUri(context, uri) == null) {
                status = "Поддерживается только локальная папка системного хранилища Android."
            } else {
                val flags = data?.flags ?: 0
                val grant = when {
                    hasPersistedRead(uri) -> EnrollmentGrant.PERSISTED_READ
                    flags and Intent.FLAG_GRANT_READ_URI_PERMISSION != 0 &&
                        flags and Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION != 0 -> EnrollmentGrant.PICKED_READ_PERSISTABLE
                    else -> EnrollmentGrant.NONE
                }
                draft = draft.copy(treeUri = uri.toString(), grant = grant,
                    pinConfirmedOutOfBand = false, replacementConfirmed = false)
                status = if (grant == EnrollmentGrant.NONE) "Нет сохраняемого разрешения на чтение." else null
            }
        }
    }

    val assessment = remember(profile, saved, draft) { LiveEnrollmentEditor.assess(profile, saved, draft) }
    val editable = !busy && profile != null && saved != LiveConfigRead.Unavailable
    val existing = saved as? LiveConfigRead.Saved

    Column(verticalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
        Text("FolderPair — настройка реальной пары", style = MaterialTheme.typography.titleMedium)
        Text("Реальный просмотр ВЫКЛЮЧЕН. Здесь сохраняются только локальные настройки. Для подключения нужно отдельно развернуть доверенный сервер подписанных DAV-ответов; запуск и фоновые задания недоступны.",
            style = MaterialTheme.typography.bodySmall)
        Text(if (profile == null) "Текущий профиль Mounvix не загружен." else "Настройки привязаны к текущему профилю Mounvix.",
            style = MaterialTheme.typography.bodySmall)
        if (existing != null) {
            if (!busy && profile?.let(existing.config::matchesProfile) == true) {
                health?.let { SavedPairPreviewHealth(it) }
                val reviewProfile = profile
                if (loadedRevision == profileRevision && reviewProfile != null && assessment.candidate == existing.config) {
                    SavedPairPolicyReviewSection(profileRevision, reviewProfile, existing.config) {
                        withContext(Dispatchers.IO) {
                            // Existing exact persisted-read metadata check only;
                            // no SAF query, grant acquisition or WorkManager.
                            readPolicyReviewCurrent(reviewProfile, existing.config,
                                facade::currentProfileIdentity, facade::load,
                                { AndroidFolderPairPreviewWork.hasReadGrant(context, it) },
                                { AndroidFolderPairPreviewWork.registry(context).load(it) })
                        }
                    }
                }
            }
            Text("Конфигурация сохранена. Это не разрешение на подключение.")
            OutlinedButton(enabled = editable, modifier = Modifier.fillMaxWidth(),
                onClick = { forgetConfirmation = existing }) {
                Text("Забыть сохранённую пару (только настройки)")
            }
        }
        OutlinedButton(enabled = editable, modifier = Modifier.fillMaxWidth(), onClick = {
            pickerProfileKey = profile?.key
            picker.launch(Intent(Intent.ACTION_OPEN_DOCUMENT_TREE).apply {
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION)
            })
        }) { Text("Выбрать локальную папку (только чтение)") }
        if (draft.treeUri.isNotBlank()) {
            Text("Папка: " + draft.treeUri, style = MaterialTheme.typography.bodySmall)
            Text(when (draft.grant) {
                EnrollmentGrant.PERSISTED_READ -> "Разрешение на чтение сохранено."
                EnrollmentGrant.PICKED_READ_PERSISTABLE -> "Разрешение будет сохранено только при сохранении пары."
                EnrollmentGrant.NONE -> "Разрешение на чтение отсутствует; выберите папку снова."
            }, style = MaterialTheme.typography.bodySmall)
        }
        OutlinedTextField(value = draft.remoteRootUri, onValueChange = {
            if (it.length <= 4096) draft = draft.copy(remoteRootUri = it, pinConfirmedOutOfBand = false, replacementConfirmed = false)
        }, label = { Text("Точный HTTPS URL корня DAV (со слешем)") }, singleLine = true,
            enabled = editable, modifier = Modifier.fillMaxWidth())
        OutlinedTextField(value = draft.remoteRootId, onValueChange = {
            if (it.length <= 512) draft = draft.copy(remoteRootId = it, pinConfirmedOutOfBand = false, replacementConfirmed = false)
        }, label = { Text("Подписываемый ID корня (от администратора)") }, singleLine = true,
            enabled = editable, modifier = Modifier.fillMaxWidth())
        OutlinedTextField(value = draft.publicPin, onValueChange = {
            if (it.length <= 2048) draft = draft.copy(publicPin = it, pinConfirmedOutOfBand = false, replacementConfirmed = false)
        }, label = { Text("Публичный RSA ключ (PUBLIC KEY PEM / Base64)") },
            minLines = 3, maxLines = 5, enabled = editable, modifier = Modifier.fillMaxWidth())
        Text("Импортируйте публичный ключ из независимого доверенного источника. Приватный ключ не принимается.",
            style = MaterialTheme.typography.bodySmall)
        assessment.publicFingerprint?.let { fingerprint ->
            Text("SHA-256 отпечаток: " + fingerprint, style = MaterialTheme.typography.bodySmall)
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(checked = draft.pinConfirmedOutOfBand, enabled = editable,
                    onCheckedChange = { draft = draft.copy(pinConfirmedOutOfBand = it) })
                Text("Сверил отпечаток с независимым доверенным источником.")
            }
        }
        Text("Направление будущего просмотра: " + enrollmentDirection(draft.direction))
        for (option in PairDirection.values()) {
            OutlinedButton(enabled = editable && draft.direction != option,
                onClick = { draft = draft.copy(direction = option) }, modifier = Modifier.fillMaxWidth()) {
                Text(enrollmentDirection(option))
            }
        }
        if (assessment.replacesEnrollment) Row(verticalAlignment = Alignment.CenterVertically) {
            Checkbox(checked = draft.replacementConfirmed, enabled = editable,
                onCheckedChange = { draft = draft.copy(replacementConfirmed = it) })
            Text("Заменить прежнюю конфигурацию новой парой (без переноса истории).")
        }
        Text(enrollmentStatus(assessment.status), style = MaterialTheme.typography.bodySmall)
        Button(enabled = editable && assessment.status == EnrollmentValidation.READY,
            modifier = Modifier.fillMaxWidth(), onClick = {
                val candidate = assessment.candidate ?: return@Button
                val expected = saved
                val selected = draft
                val current = profile ?: return@Button
                val replace = assessment.replacesEnrollment
                launchAction {
                    val ok = withContext(Dispatchers.IO) {
                        if (facade.currentProfileIdentity() != current) return@withContext false
                        val uri = Uri.parse(candidate.safTreeUri)
                        if (AndroidSafReadOnlyTree.validateTreeUri(context, uri) == null) return@withContext false
                        val hadGrant = hasPersistedRead(uri)
                        var newlyPersisted = false
                        var committed = false
                        try {
                            if (!hadGrant) {
                                if (selected.grant != EnrollmentGrant.PICKED_READ_PERSISTABLE) return@withContext false
                                context.contentResolver.takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION)
                                newlyPersisted = true
                            }
                            if (!hasPersistedRead(uri)) return@withContext false
                            committed = facade.save(candidate, expected, replace)
                            committed
                        } catch (_: RuntimeException) { false }
                        finally {
                            // Only release the exact read grant acquired by this
                            // failed save, never a previously persisted grant.
                            if (newlyPersisted && !committed) runCatching {
                                context.contentResolver.releasePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION)
                            }
                        }
                    }
                    reload()
                    status = if (ok) "Настройки сохранены. Реальный просмотр не включён." else "Не удалось сохранить: проверьте профиль и разрешение."
                }
            }) { Text("Сохранить настройки (без подключения)") }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(enabled = !busy, onClick = { launchAction { reload() } }) { Text("Отмена изменений") }
            OutlinedButton(enabled = !busy, onClick = { launchAction { reload() } }) { Text("Обновить") }
        }
        if (busy) Text("Локальная проверка…")
        status?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
    }

    forgetConfirmation?.let { expected ->
        AlertDialog(
            onDismissRequest = { forgetConfirmation = null },
            title = { Text("Забыть настройки этой пары?") },
            text = { Text("Удаляются только сохранённые локальные настройки выбранной пары. Файлы, профиль сервера, разрешения на чтение и история не изменяются. Подключение не выполняется.") },
            confirmButton = {
                Button(enabled = editable && saved == expected, onClick = {
                    val current = profile ?: return@Button
                    forgetConfirmation = null
                    launchAction {
                        val ok = withContext(Dispatchers.IO) {
                            facade.currentProfileIdentity() == current &&
                                facade.forget(expected, explicitConfirmation = true)
                        }
                        reload()
                        status = if (ok) "Настройки пары удалены. Файлы и разрешения не изменены."
                            else "Настройки не удалены: проверьте текущий профиль и конфигурацию."
                    }
                }) { Text("Забыть настройки") }
            },
            dismissButton = {
                OutlinedButton(onClick = { forgetConfirmation = null }) { Text("Отмена") }
            }
        )
    }
}

@Composable
private fun SavedPairPreviewHealth(health: PreviewPairHealth) {
    Text("Журнал предпросмотра пары", style = MaterialTheme.typography.titleSmall)
    Text("Только локальные записи: запуск фоновых задач, сервер и файлы не проверяются.",
        style = MaterialTheme.typography.bodySmall)
    when (health) {
        PreviewPairHealth.NoRegistration -> Text("Запись регистрации предпросмотра отсутствует.")
        PreviewPairHealth.Unavailable -> Text("Журнал недоступен или его привязка изменилась.")
        is PreviewPairHealth.Recorded -> {
            Text(if (health.registrationActive) "В записи регистрация активна (не статус фоновой задачи)."
                else "В записи регистрация неактивна (не статус фоновой задачи).")
            Text("Сохранённые условия (не проверка текущего окружения):", style = MaterialTheme.typography.bodySmall)
            for (line in previewConstraintLines(health.constraints)) {
                Text(line, style = MaterialTheme.typography.bodySmall)
            }
            Text("Состояние журнала на: " + Instant.ofEpochMilli(health.snapshotAtMs), style = MaterialTheme.typography.bodySmall)
            Text("Последний завершённый предпросмотр: " +
                (health.lastCompletedAtMs?.let { Instant.ofEpochMilli(it).toString() } ?: "нет записи"),
                style = MaterialTheme.typography.bodySmall)
            if (health.unfinishedCheckpoint) Text("Есть незавершённая контрольная точка. Это не подтверждает текущий запуск.",
                style = MaterialTheme.typography.bodySmall)
            Text("Записей в журнале: ${health.retainedEntries}; вытеснено: ${health.droppedEntries}; показано последних: ${health.recent.size}.",
                style = MaterialTheme.typography.bodySmall)
            for (event in health.recent) {
                val detail = if (event.outcome == PreviewHistoryOutcome.SKIPPED)
                    previewHealthSkipReason(event.skipReason) else "Наблюдалось строк: ${event.rowsObserved}"
                Text("${Instant.ofEpochMilli(event.endedAtMs)}: ${previewHealthOutcome(event.outcome)}. $detail",
                    style = MaterialTheme.typography.bodySmall)
            }
        }
    }
}

private fun previewHealthOutcome(outcome: PreviewHistoryOutcome) = when (outcome) {
    PreviewHistoryOutcome.COMPLETE -> "Предпросмотр завершён"
    PreviewHistoryOutcome.BLOCKED -> "Предпросмотр заблокирован"
    PreviewHistoryOutcome.CANCELLED -> "Предпросмотр отменён"
    PreviewHistoryOutcome.INTERRUPTED -> "Предпросмотр прерван"
    PreviewHistoryOutcome.SKIPPED -> "Предпросмотр пропущен"
}

private fun previewHealthSkipReason(reason: ScheduleReason?): String = when (reason) {
    ScheduleReason.ENVIRONMENT_STALE -> "Нет свежих сведений об условиях."
    ScheduleReason.WIFI_REQUIRED -> "Требуется Wi-Fi."
    ScheduleReason.CHARGING_REQUIRED -> "Требуется зарядка."
    ScheduleReason.SSID_UNVERIFIED -> "Сеть Wi-Fi не подтверждена."
    ScheduleReason.SSID_NOT_ALLOWED -> "Сеть Wi-Fi не разрешена."
    ScheduleReason.ADMISSION_UNAVAILABLE -> "Нет разрешения на проверенный маршрут."
    ScheduleReason.TIME_WINDOW_BLOCKED -> "Вне разрешённого времени UTC."
    else -> "Точная причина ограничения недоступна."
}

private fun enrollmentDirection(direction: PairDirection) = when (direction) {
    PairDirection.LEFT_TO_RIGHT -> "Локальная → серверная"
    PairDirection.RIGHT_TO_LEFT -> "Серверная → локальная"
    PairDirection.BIDIRECTIONAL -> "Двусторонняя"
}

private fun enrollmentStatus(validation: EnrollmentValidation) = when (validation) {
    EnrollmentValidation.PROFILE_REQUIRED -> "Сначала сохраните профиль Mounvix."
    EnrollmentValidation.RECORD_UNAVAILABLE -> "Сохранённая конфигурация недоступна; не перезаписываем автоматически."
    EnrollmentValidation.TREE_REQUIRED -> "Выберите локальную папку."
    EnrollmentValidation.TREE_INVALID -> "Недопустимый локальный источник."
    EnrollmentValidation.READ_GRANT_REQUIRED -> "Требуется разрешение на чтение выбранной папки."
    EnrollmentValidation.ROOT_URI_INVALID -> "Нужен канонический HTTPS URL корня со слешем."
    EnrollmentValidation.ROOT_ID_INVALID -> "Укажите точный подписываемый ID корня."
    EnrollmentValidation.PUBLIC_PIN_INVALID -> "Нужен действительный публичный RSA ключ 2048–4096 бит."
    EnrollmentValidation.ROOT_OUTSIDE_PROFILE -> "Корень должен находиться внутри HTTPS адреса текущего профиля."
    EnrollmentValidation.PIN_CONFIRMATION_REQUIRED -> "Сверьте отпечаток публичного ключа вне сервера."
    EnrollmentValidation.REPLACEMENT_CONFIRMATION_REQUIRED -> "Подтвердите замену конфигурации новой парой."
    EnrollmentValidation.READY -> "Данные проверены локально. Подключение не проверялось и не включено."
}
