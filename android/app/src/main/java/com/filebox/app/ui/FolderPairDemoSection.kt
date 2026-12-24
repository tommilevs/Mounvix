package com.mounvix.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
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
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.mounvix.app.data.feed.FeedRepository
import com.mounvix.app.data.feed.stableFeedProfileKey
import com.mounvix.app.data.folderpair.DemoConfigRead
import com.mounvix.app.data.folderpair.DemoPreviewResult
import com.mounvix.app.data.folderpair.FolderPairDemoConfig
import com.mounvix.app.data.folderpair.FolderPairDemoConfigStore
import com.mounvix.app.data.folderpair.FolderPairDemoPreviewWorker
import com.mounvix.app.data.folderpair.InventoryCancellation
import com.mounvix.app.data.folderpair.PairDirection
import com.mounvix.app.data.folderpair.PairDateGrouping
import com.mounvix.app.data.folderpair.PairFileType
import com.mounvix.app.data.folderpair.PreviewCategory
import java.io.File
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Explicit opt-in demo only: no real folder permission or WebDAV request.
 * Profile credentials are loaded through the existing encrypted repository;
 * only its stable non-secret identity reaches the demo worker or config store.
 */
@Composable
internal fun FolderPairDemoSection(profileRevision: Int) {
    val context = LocalContext.current.applicationContext
    val repository = remember(context) { FeedRepository.from(context) }
    val store = remember(context) { FolderPairDemoConfigStore(File(context.noBackupFilesDir, "folderpair-demo")) }
    val scope = rememberCoroutineScope()
    var activeKey by remember { mutableStateOf<String?>(null) }
    var saved by remember { mutableStateOf<DemoConfigRead>(DemoConfigRead.Missing) }
    var leftLabel by remember { mutableStateOf("Локальная папка (демо)") }
    var rightLabel by remember { mutableStateOf("Серверная папка (демо)") }
    var direction by remember { mutableStateOf(PairDirection.BIDIRECTIONAL) }
    var grouping by remember(profileRevision) { mutableStateOf(PairDateGrouping.NONE) }
    var historyExample by remember(profileRevision) { mutableStateOf(false) }
    var fileType by remember(profileRevision) { mutableStateOf<PairFileType?>(null) }
    var typeMenuExpanded by remember(profileRevision) { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var ready by remember(profileRevision) { mutableStateOf<DemoPreviewResult.Ready?>(null) }
    var message by remember { mutableStateOf<String?>(null) }
    var activeJob by remember { mutableStateOf<Job?>(null) }

    fun profileKey(): String? = repository.loadProfile()?.let { stableFeedProfileKey(it.baseUrl, it.username) }
    suspend fun reload() {
        val (key, config) = withContext(Dispatchers.IO) {
            val current = profileKey()
            current to (current?.let(store::load) ?: DemoConfigRead.Missing)
        }
        activeKey = key
        saved = config
        val existing = (config as? DemoConfigRead.Saved)?.config
        leftLabel = existing?.leftLabel ?: "Локальная папка (демо)"
        rightLabel = existing?.rightLabel ?: "Серверная папка (демо)"
        direction = existing?.direction ?: PairDirection.BIDIRECTIONAL
        grouping = PairDateGrouping.NONE
        historyExample = false
        fileType = null
        typeMenuExpanded = false
        ready = null
    }

    // Same-screen profile save/disable invalidates any running or displayed
    // preview, including on account switch to another profile with saved config.
    LaunchedEffect(profileRevision) {
        activeJob?.cancel()
        activeKey = null
        ready = null
        busy = true
        try {
            reload()
            message = null
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            message = "Не удалось загрузить пробную пару"
        } finally { busy = false }
    }

    fun launchAction(action: suspend () -> Unit) {
        if (busy) return
        busy = true
        ready = null
        message = null
        activeJob = scope.launch {
            try { action() }
            catch (e: CancellationException) { throw e }
            catch (_: Exception) { message = "Пробный просмотр недоступен" }
            finally { busy = false }
        }
    }

    val existing = (saved as? DemoConfigRead.Saved)?.config
    val editable = !busy && activeKey != null && saved != DemoConfigRead.Unavailable
    val unchanged = existing != null && existing.leftLabel == leftLabel.trim() &&
        existing.rightLabel == rightLabel.trim() && existing.direction == direction

    Column(verticalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
        Text("FolderPair — пробный просмотр", style = MaterialTheme.typography.titleMedium)
        Text("Только демонстрационные файлы. Ничего не копируется и не удаляется, сеть и фоновые задания не используются.",
            style = MaterialTheme.typography.bodySmall)
        Text("Реальная синхронизация пока отключена. Для WebDAV необходимы HTTPS, закреплённый ключ и подписанное подтверждение корня/ответа.",
            style = MaterialTheme.typography.bodySmall)
        if (activeKey == null && !busy) Text("Сначала сохраните профиль Mounvix выше.", style = MaterialTheme.typography.bodySmall)
        if (saved == DemoConfigRead.Unavailable) Text("Настройки пробной пары повреждены или недоступны; не перезаписываем их автоматически.")
        OutlinedTextField(leftLabel, { if (it.length <= 64) { leftLabel = it; ready = null } },
            label = { Text("Название локальной стороны (не путь)") }, singleLine = true,
            enabled = editable, modifier = Modifier.fillMaxWidth())
        OutlinedTextField(rightLabel, { if (it.length <= 64) { rightLabel = it; ready = null } },
            label = { Text("Название серверной стороны (не путь)") }, singleLine = true,
            enabled = editable, modifier = Modifier.fillMaxWidth())
        Text("Направление пробного просмотра: " + directionLabel(direction))
        for (option in PairDirection.values()) {
            OutlinedButton(onClick = { direction = option; ready = null }, enabled = editable && direction != option,
                modifier = Modifier.fillMaxWidth()) { Text(directionLabel(option)) }
        }
        Button(enabled = editable, modifier = Modifier.fillMaxWidth(), onClick = {
            val key = activeKey ?: return@Button
            val previous = saved
            val draft = try {
                existing?.copy(leftLabel = leftLabel.trim(), rightLabel = rightLabel.trim(),
                    direction = direction, enabled = true)
                    ?: FolderPairDemoConfig.create(key, leftLabel, rightLabel, direction)
            } catch (_: IllegalArgumentException) {
                message = "Названия: 1–64 символа, без разделителей пути."; return@Button
            }
            launchAction {
                val ok = withContext(Dispatchers.IO) { profileKey() == key && store.save(draft, previous) }
                reload()
                message = if (ok) "Пробная пара сохранена для текущего профиля." else "Настройки не сохранены: профиль или запись изменились."
            }
        }) { Text("Сохранить и включить демо") }
        if (existing?.enabled == true) {
            OutlinedButton(enabled = editable, modifier = Modifier.fillMaxWidth(), onClick = {
                val previous = saved
                launchAction {
                    val ok = withContext(Dispatchers.IO) { profileKey() == existing.profileKey &&
                        store.save(existing.copy(enabled = false), previous) }
                    reload()
                    message = if (ok) "Пробный просмотр выключен." else "Не удалось выключить пробную пару."
                }
            }) { Text("Выключить демо") }
        }
        Text("Группировка фото только в демо: " + demoDateGroupingLabel(grouping))
        Text("Условные примеры EXIF и mtime UTC, конфликтов и неизвестных данных. Выбор не сохраняется и не относится к реальным папкам.",
            style = MaterialTheme.typography.bodySmall)
        for (option in PairDateGrouping.values()) {
            OutlinedButton(onClick = { grouping = option; ready = null }, enabled = editable && !historyExample && grouping != option,
                modifier = Modifier.fillMaxWidth()) { Text(demoDateGroupingLabel(option)) }
        }
        Text("Условная история и корзина (только демо): " + if (historyExample) "показаны" else "выключены")
        Text("Этот пример использует вымышленные записи последней общей версии и прежней корзины. Кандидаты не выполняются, история не записывается. Группировка фото доступна отдельно.",
            style = MaterialTheme.typography.bodySmall)
        OutlinedButton(onClick = { historyExample = !historyExample; ready = null },
            enabled = editable && grouping == PairDateGrouping.NONE, modifier = Modifier.fillMaxWidth()) {
            Text(if (historyExample) "Скрыть условную историю" else "Показать условную историю и кандидаты корзины")
        }
        Text("Фильтр типов по расширениям, только в демо. Выбор не сохраняется. Образцы фото появляются при включённой группировке.",
            style = MaterialTheme.typography.bodySmall)
        Box(modifier = Modifier.fillMaxWidth()) {
            OutlinedButton(onClick = { typeMenuExpanded = true }, enabled = editable,
                modifier = Modifier.fillMaxWidth()) { Text(demoFileTypeLabel(fileType)) }
            DropdownMenu(expanded = typeMenuExpanded && editable, onDismissRequest = { typeMenuExpanded = false }) {
                for (option in listOf<PairFileType?>(null) + PairFileType.values()) {
                    DropdownMenuItem(text = { Text(demoFileTypeLabel(option)) }, onClick = {
                        if (fileType != option) { fileType = option; ready = null }
                        typeMenuExpanded = false
                    })
                }
            }
        }
        Button(enabled = editable && existing?.enabled == true && unchanged, modifier = Modifier.fillMaxWidth(), onClick = {
            val config = existing ?: return@Button
            val selectedGrouping = grouping
            val selectedType = fileType
            val selectedHistory = historyExample
            launchAction {
                val job = currentCoroutineContext()[Job]
                val result = withContext(Dispatchers.IO) {
                    FolderPairDemoPreviewWorker.run(config, ::profileKey, { store.load(config.profileKey) },
                        System.currentTimeMillis(), InventoryCancellation { job?.isActive == false }, grouping = selectedGrouping, fileType = selectedType,
                        historyExample = selectedHistory)
                }
                when (result) {
                    is DemoPreviewResult.Ready -> ready = result
                    is DemoPreviewResult.Blocked -> message = demoPreviewFailureText(result.reason)
                }
            }
        }) { Text("Построить пробный план (dry-run)") }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(enabled = !busy, onClick = { launchAction { reload() } }) { Text("Обновить профиль") }
            if (busy) OutlinedButton(onClick = { activeJob?.cancel(); ready = null }) { Text("Отмена") }
        }
        if (busy) Text("Проверка…")
        message?.let { Text(it, style = MaterialTheme.typography.bodySmall) }
        ready?.let { demo ->
            // The worker has checked current config before/after; do not show
            // results associated with another active profile or edited draft.
            if (demo.config == existing && unchanged && activeKey == demo.config.profileKey &&
                demo.grouping == grouping && demo.fileType == fileType && demo.historyExample == historyExample) {
                Text("ДЕМО: " + demo.config.leftLabel + " ↔ " + demo.config.rightLabel,
                    style = MaterialTheme.typography.titleSmall)
                Text("Фильтр: " + demoFileTypeLabel(demo.fileType), style = MaterialTheme.typography.bodySmall)
                val overview = demoDryRunOverview(demo)
                if (overview !is DemoDryRunOverview.Ready) {
                    Text("ДЕМО: сводка или строки неполны либо противоречат друг другу. План недоступен.",
                        style = MaterialTheme.typography.bodySmall)
                    return@let
                }
                for (category in PreviewCategory.values()) {
                    val count = demo.summary.count(category)
                    if (count > 0) Text(categoryLabel(category) + ": " + count)
                }
                for (line in overview.lines) Text(line, style = MaterialTheme.typography.bodySmall)
                Text(demoTransferEstimate(demo.summary), style = MaterialTheme.typography.bodySmall)
                for (row in demo.rows) {
                    Text(row.relativePath + ": " + categoryLabel(row.category),
                        style = MaterialTheme.typography.bodySmall)
                    Text(demoRowExplanation(row), style = MaterialTheme.typography.bodySmall)
                    if (demo.historyExample) demoHistoryEvidence(row.relativePath)?.let { evidence ->
                        Text(evidence, style = MaterialTheme.typography.bodySmall)
                    }
                    demo.dateRows.firstOrNull { it.originalPath == row.relativePath }?.let { trace ->
                        Text(demoDateGroupingExplanation(trace), style = MaterialTheme.typography.bodySmall)
                    }
                }
                Text("Конфликт сохраняет обе версии; неизвестное состояние блокирует действие. Это не разрешение на выполнение.",
                    style = MaterialTheme.typography.bodySmall)
            }
        }
    }
}

private fun directionLabel(direction: PairDirection) = when (direction) {
    PairDirection.LEFT_TO_RIGHT -> "Локальная → серверная"
    PairDirection.RIGHT_TO_LEFT -> "Серверная → локальная"
    PairDirection.BIDIRECTIONAL -> "Двусторонняя"
}

private fun categoryLabel(category: PreviewCategory) = when (category) {
    PreviewCategory.TRANSFER_CANDIDATE -> "Кандидат на передачу (новый файл / обновление)"
    PreviewCategory.TRASH_CANDIDATE -> "Кандидат на корзину (заблокировано)"
    PreviewCategory.CONFLICT -> "Конфликт — сохранить версии"
    PreviewCategory.BLOCKED -> "Неизвестно / заблокировано"
    PreviewCategory.NO_CHANGE -> "Без изменений"
    PreviewCategory.FILTERED -> "Исключено фильтром"
    PreviewCategory.KEEP_PRESENT -> "Оставить существующий файл"
}
