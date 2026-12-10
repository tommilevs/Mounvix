# Mounvix M4 SAF Autoupload Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpower-subagent-driven-development (recommended) or superpower-executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

> Для исполнителей: выполнять задачи по порядку, сначала тесты, затем реализацию. Работать только в текущем локальном feature-worktree. Ничего не отправлять в GitHub и не менять живой LXC.

**Цель:** сделать автозагрузку из SAF повторяемой по ключу дерево/документ/получатель, не пропускать файлы после ошибок, запрещать передачу по не-Wi‑Fi и показывать настоящее состояние WorkManager.

**Архитектура:** Room хранит receipts, retry attempts, legacy cutoff и terminal run state. Worker выполняет metadata-only обход SAF; `AutouploadPlanner` выбирает до 500 eligible-кандидатов; `ConnectivityManager` и cancellable upload API защищают каждый сетевой transfer. UI объединяет WorkManager Flow и Room Flow.

**Технологии:** Kotlin, Compose, Room 2.6.1, WorkManager 2.9.0, SAF/`DocumentsContract`, `ConnectivityManager`, существующие WebDAV/SMB/SFTP адаптеры. Сторонние зависимости не добавлять, если стандартные Android API достаточны.

**Спецификация:** [M4 design](../specs/2026-11-19-mounvix-m4-saf-autoupload-design.md).

## Глобальные ограничения

- Не менять ручную загрузку, двустороннюю синхронизацию, формат Android-релиза или серверный binary.
- Не вычислять content hash. Receipt использует provider authority + `DocumentsContract.getDocumentId(uri)` в SHA-256 digest, без сохранения raw document ID/content URI.
- Ключ получателя строится без пароля/токена; он учитывает адаптер, стабильный root identity, account/user ID и нормализованный destination.
- Сохранять legacy `autoupload_last_ms` только как cutoff для tree/destination, выбранных при migration; неизвестного получателя не угадывать и cutoff к нему не привязывать.
- Сохранить пользовательские `favorites`/`recents`: явная Room `Migration(1, 2)`, destructive fallback удалить. Неизвестная версия БД должна завершаться понятной безопасной ошибкой.
- `NetworkType.CONNECTED` остаётся условием WorkManager, но не доказательством Wi‑Fi. Перед каждой сетью и файлом разрешён только `TRANSPORT_WIFI`; `NET_CAPABILITY_VALIDATED` не требовать.
- Не удалять/перемещать старые remote objects. Новые файлы сохраняют вложенную структуру SAF.
- Периодический WorkManager остаётся не чаще минимальных 15 минут; точную фоновую доставку не обещать.

## Review Focus

1. SAF provider возвращает пустые/неизвестные metadata или URI перестал открываться — ни remote upload, ни receipt не выдаются как успешные.
2. В SAF дереве более 500 элементов, причём первые raw entries не eligible — подборка доходит до 500 eligible, сортирует стабильно и последующие запуски продвигаются за уже записанные receipts.
3. Два одноимённых файла находятся в разных подпапках, либо сегмент пути пустой/`.`/`..`/содержит разделитель — remote paths различны, небезопасный путь отвергнут.
4. Wi‑Fi исчезает между файлами или в середине каждого из WebDAV/SMB/SFTP transfer — следующий файл не открывается, активный transport отменяется, receipt отсутствует.
5. SAF tree или destination меняется после миграции, либо старый receiver нельзя определить — cutoff применяется только к исходной точной паре; другой получатель не наследует cutoff.

---

### Задача 1: Ключи идентичности, Room entities и миграция

**Файлы:**
- Создать: `android/app/src/main/java/com/filebox/app/data/autoupload/AutouploadIdentity.kt`
- Создать: `android/app/src/main/java/com/filebox/app/data/db/AutouploadEntities.kt`
- Создать: `android/app/src/main/java/com/filebox/app/data/db/AutouploadDao.kt`
- Создать: `android/app/src/main/java/com/filebox/app/data/db/AutouploadMigrations.kt`
- Изменить: `android/app/src/main/java/com/filebox/app/data/db/AppDatabase.kt`
- Изменить: `android/app/build.gradle.kts` to configure Room KSP schema export under `android/app/schemas/`.
- Создать и коммитить: Room schema JSONs generated under `android/app/schemas/` for database versions 1 and 2.
- Создать unit tests `android/app/src/test/java/com/filebox/app/data/autoupload/AutouploadIdentityTest.kt`, `android/app/src/test/java/com/filebox/app/data/db/AppDatabaseMigrationTest.kt` (Robolectric + raw SQLite v1 fixture).


**Интерфейсы:**
- Создаёт `AutouploadIdentity.treeKey(treeUri): String`, `documentKey(documentUri): String`, `normalizeDestination(raw): String` (сохраняет текущий trim-`/` и default `Mounvix`, но отклоняет empty interior segment, `.`, `..` и `\\`), `destinationKey(adapter, rootIdentity, accountId, normalizedDestination): String`, `relativePath(segments): String`.
- Room PK для receipts/attempts — `[treeKey, documentKey, destinationKey]`; `AutouploadReceipt(treeKey: String, documentKey: String, destinationKey: String, sizeBytes: Long, modifiedMs: Long, relativePath: String, uploadedAtMs: Long)`; `AutouploadAttempt` использует те же три PK-поля плюс `sizeBytes: Long`, `modifiedMs: Long`, `relativePath: String`, `attemptCount: Int`, `nextRetryMs: Long`, `safeErrorClass: String?`; backoff относится только к точной версии candidate. Для receipt/attempt добавить secondary index `[treeKey, destinationKey, documentKey]` под bounded batch lookup. PK для cutoff/run state — `[treeKey, destinationKey]`; `AutouploadLegacyCutoff(treeKey, destinationKey, cutoffMs)`; `AutouploadRunState(treeKey, destinationKey, outcome, updatedAtMs, uploadedCount, errorCount, safeErrorClass)`.
- DAO exposes exact-key `receipt(...)`/`attempt(...)`, `upsertReceipt(...)`, `upsertAttempt(...)`, `deleteAttempt(...)`, `legacyCutoff(treeKey, destinationKey)`, `insertCutoffIfAbsent(cutoff)`, `observeRunState(treeKey, destinationKey): Flow<AutouploadRunState?>`, and bounded `receiptsForKeys(treeKey, destinationKey, documentKeys <= 500)` / `attemptsForKeys(...)` queries returning only matching rows.

- [ ] **Шаг 1: Написать падающие тесты**

  В `AutouploadIdentityTest` проверить одинаковый нормализованный tree URI → одинаковый digest; разные provider/document IDs → разные digest; сырые IDs/URI не входят в сохранённую entity; destination меняется при смене adapter/root/account/path. `destinationKey` принимает только эти документированные несекретные identity-компоненты — password/token не являются входом. `normalizeDestination` сохраняет legacy default `Mounvix`, trim `/` и отвергает internal empty, `.`, `..`, `\\`; `relativePath` сохраняет Unicode и вложенность и отклоняет пустой сегмент, `.`/`..`, `/` и `\\` внутри сегмента.

  В Robolectric `AppDatabaseMigrationTest` открыть отдельную SQLite file, создать точную v1 schema из текущих `Favorite`/`Recent` entities + unique `storageKey` indices, выставить `user_version=1` и вставить fixture rows. Открыть эту БД через Room с `AutouploadMigrations.MIGRATION_1_2`, затем проверить сохранность rows и создание M4 tables; SQLite/Room валидируют итоговую schema. Тест использует имеющиеся `Robolectric`/`androidx.test:core` test deps, `room-testing` не добавлять. SharedPreferences недоступен из `Room.Migration`; legacy cutoff переносится отдельным bootstrap в задаче 4.

- [ ] **Шаг 2: Проверить, что тесты падают**

  Запускать из `android/`: `gradlew :app:testDebugUnitTest --tests "com.mounvix.app.data.autoupload.AutouploadIdentityTest" --tests "com.mounvix.app.data.db.AppDatabaseMigrationTest"`.
  Ожидается: тесты не компилируются/не проходят до новых API и схемы; никаких миграционных данных не теряется в fixture.

- [ ] **Шаг 3: Реализовать identity, entities, DAO и `Migration(1, 2)`**

  Составные PK должны включать tree/document/destination там, где это задано спецификацией. `Migration(1, 2)` только создаёт M4 tables и сохраняет Favorites/Recents; cutoff не переносить из SharedPreferences внутри SQL migration. Configure KSP with `room.schemaLocation=android/app/schemas`, increase Room version to 2, register the explicit migration, remove `fallbackToDestructiveMigration()`, and commit generated version-1/version-2 schema JSONs.

- [ ] **Шаг 4: Повторно запустить тесты**

  Повторить полный unit command шага 2.
  Ожидается: PASS; Robolectric SQLite fixture подтверждает сохранность Favorites/Recents и наличие M4 таблиц. Отдельные cutoff assertions входят в bootstrap tests задачи 4.

- [ ] **Шаг 5: Локальный commit**

  `git add android/app/src/main/java/com/filebox/app/data/autoupload/AutouploadIdentity.kt android/app/src/main/java/com/filebox/app/data/db/AutouploadEntities.kt android/app/src/main/java/com/filebox/app/data/db/AutouploadDao.kt android/app/src/main/java/com/filebox/app/data/db/AutouploadMigrations.kt android/app/src/main/java/com/filebox/app/data/db/AppDatabase.kt android/app/build.gradle.kts android/app/schemas/ android/app/src/test/java/com/filebox/app/data/autoupload/AutouploadIdentityTest.kt android/app/src/test/java/com/filebox/app/data/db/AppDatabaseMigrationTest.kt && git commit -m "feat(android): add autoupload receipts schema"`

### Задача 2: SAF snapshot, receipt matching и bounded planner

**Файлы:**
- Создать: `android/app/src/main/java/com/filebox/app/data/autoupload/AutouploadCandidate.kt`, `AutouploadSafReader.kt`
- Изменить: `android/app/src/main/java/com/filebox/app/data/autoupload/AutouploadPlanner.kt`
- Изменить: `android/app/src/main/java/com/filebox/app/data/autoupload/AutouploadWorker.kt`
- Изменить: `android/app/src/test/java/com/filebox/app/data/autoupload/AutouploadPlannerTest.kt`.
- Создать: `android/app/src/test/java/com/filebox/app/data/autoupload/AutouploadReceiptMatchingTest.kt` и `android/app/src/test/java/com/filebox/app/data/autoupload/AutouploadSafReaderTest.kt`.

**Интерфейсы:**
- `AutouploadSafReader.listChildren(parentUri): List<SafEntry>` возвращает `SafEntry(documentUri, displayName: String?, mimeType: String?, sizeBytes: Long?, modifiedMs: Long?)`; использует `ContentResolver.query` + `DocumentsContract` columns `DOCUMENT_ID`, `MIME_TYPE`, `DISPLAY_NAME`, `SIZE`, `LAST_MODIFIED`; не открывает content stream. Directory можно обходить без size/mtime; file становится candidate только при непустом безопасном display name и присутствующих size+mtime columns (size 0 допустим); отсутствующие обязательные metadata оставляют файл вне кандидатов.
- `AutouploadCandidate(treeKey, documentKey, destinationKey, name, relativePath, sizeBytes, modifiedMs, sourceUri)` содержит только validated metadata, необходимую Worker; `sourceUri` — in-memory only и не сериализуется в Room.
- `CandidateState(receipt: AutouploadReceipt?, attempt: AutouploadAttempt?)`; `AutouploadStateLookup.loadBatch(treeKey, destinationKey, documentKeys: List<String>): Map<String, CandidateState>` delegates to bounded DAO `IN` queries; `documentKeys.size <= 500`.
- `AutouploadPlanner.selectBatch(entries: Sequence<AutouploadCandidate>, stateLookup, legacyCutoff, nowMs, limit = 500): List<AutouploadCandidate>` filters candidates through batches of ≤500 keys, retains a bounded top-500 heap and returns sorted `(modifiedMs, documentKey)`.
- `AutouploadSafReader.entries(treeUri): Sequence<SafEntry>` does deterministic iterative DFS and calls `listChildren` per directory; planner/reader never opens content streams or performs network I/O.

- [ ] **Шаг 1: Написать failing tests**

  Покрыть exact receipt match; изменение размера/mtime/tree/destination даёт кандидата; cutoff фильтрует только свою пару; `nextRetryMs` применяется только к совпадающим size/mtime/path, изменение metadata сбрасывает stale backoff; истёкший backoff разрешает retry; 600 raw entries с первыми неeligible всё равно дают 500 eligible; после записи receipt для первой партии повторный scan возвращает следующий batch; одинаковые имена в разных папках сохраняют разные relative paths. `AutouploadSafReaderTest` проверяет, что missing display name/size/mtime исключает file без открытия stream, size=0 с присутствующей колонкой допустим, directory без size/mtime всё равно обходится.

- [ ] **Шаг 2: Проверить RED**

  `gradlew :app:testDebugUnitTest --tests "com.mounvix.app.data.autoupload.AutouploadPlannerTest" --tests "com.mounvix.app.data.autoupload.AutouploadReceiptMatchingTest" --tests "com.mounvix.app.data.autoupload.AutouploadSafReaderTest"` из `android/`.
  Ожидается: отсутствующий selector/неверный current behavior выявляет тестовые сбои.

- [ ] **Шаг 3: Реализовать selector и интеграцию с Worker**

  Полностью обходить дерево итеративным deterministic DFS только metadata (size, mtime, provider name, URI), вычислять normalized relative path по SAF parent segments. Для каждого чанка максимум 500 `documentKey` получать receipts/attempts через `AutouploadStateLookup.loadBatch`; применять exact receipt/retry/cutoff filtering и держать bounded top-500 heap плюс текущий directory list, не материализуя всё дерево или все receipts. Не останавливаться на первых 500 raw entries; сортировать `(modifiedMs, documentKey)`, после каждого успешного batch следующий запуск заново сканирует tree за следующими eligible files. Открывать stream только в transfer phase; перед receipt повторно прочитать provider size/mtime/path, изменившийся документ не получает receipt.

- [ ] **Шаг 4: Проверить GREEN**

  Повторить тесты задачи.
  Ожидается: PASS, без чтения файлового содержимого при планировании и без потери прогресса за пределом первой партии.

- [ ] **Шаг 5: Локальный commit**

  `git add android/app/src/main/java/com/filebox/app/data/autoupload/AutouploadCandidate.kt android/app/src/main/java/com/filebox/app/data/autoupload/AutouploadSafReader.kt android/app/src/main/java/com/filebox/app/data/autoupload/AutouploadPlanner.kt android/app/src/main/java/com/filebox/app/data/autoupload/AutouploadWorker.kt android/app/src/test/java/com/filebox/app/data/autoupload/AutouploadPlannerTest.kt android/app/src/test/java/com/filebox/app/data/autoupload/AutouploadReceiptMatchingTest.kt android/app/src/test/java/com/filebox/app/data/autoupload/AutouploadSafReaderTest.kt && git commit -m "feat(android): plan autoupload by receipts"`

### Задача 3: Wi‑Fi guard и отменяемый transfer во всех remote adapters

**Файлы:**
- Создать: `android/app/src/main/java/com/filebox/app/data/autoupload/AutouploadWifiGuard.kt`
- Изменить: `android/app/src/main/java/com/filebox/app/data/source/StorageSource.kt`
- Изменить: `android/app/src/main/java/com/filebox/app/data/source/WebDavStorageSource.kt`, `SmbStorageSource.kt`, `SftpStorageSource.kt`
- Изменить: `android/app/src/main/AndroidManifest.xml`
- Создать тесты: `android/app/src/test/java/com/filebox/app/data/autoupload/AutouploadWifiGuardTest.kt`, `android/app/src/test/java/com/filebox/app/data/source/CancellableUploadTest.kt`

**Интерфейсы:**
- `AutouploadWifiGuard.isWifiConnected(): Boolean` проверяет активный транспорт; Wi‑Fi без `NET_CAPABILITY_VALIDATED` допустим. `monitorDisconnect(signal: CancellationSignal): AutoCloseable` регистрирует `ConnectivityManager.NetworkCallback`, немедленно cancels signal при потере Wi‑Fi/переходе на другой transport и deregister-ит callback при закрытии handle.
- Добавить к `StorageSource` синхронный `ensureParentDirectories(path: String): Boolean` и `uploadCancellable(input: InputStream, contentLength: Long, path: String, signal: CancellationSignal, onProgress: (Long, Long) -> Unit): Unit`; transfer возвращается только после полного успеха, failure бросает `IOException`, cancellation — `OperationCanceledException`. Worker хранит active signal, `onStopped()` отменяет его; cancellation закрывает source stream и текущий remote writer/call, coroutine cancellation повторно выбрасывается после cleanup.
- Автозагрузчик открывает `ContentResolver` stream после Wi‑Fi guard и вызывает новые методы для WebDAV/SMB/SFTP; transfer читает SAF source напрямую, без staging-копии в cache `File`; существующий ручной `upload(File, ...)` остаётся без изменения поведения.

- [ ] **Шаг 1: Написать failing tests**

  Fake connectivity проверяет Wi‑Fi=true, cellular=false, ethernet=false, null/no-network=false. Adapter contract отменяет upload после первого chunk и утверждает: transport получает cancel/close, новых chunks нет, результат не считается успехом.

- [ ] **Шаг 2: Проверить RED**

  `gradlew :app:testDebugUnitTest --tests "com.mounvix.app.data.autoupload.AutouploadWifiGuardTest" --tests "com.mounvix.app.data.source.CancellableUploadTest"`.
  Ожидается: тесты показывают отсутствие Wi‑Fi policy и cancellation hooks.

- [ ] **Шаг 3: Реализовать Wi‑Fi guard и transport cancellation**

  Добавить `ACCESS_NETWORK_STATE`. Для OkHttp зарегистрировать `CancellationSignal` на активный `Call`; для SMBJ закрывать активный stream/file handle; для SSHJ SFTP закрывать текущий remote file/channel и прекращать следующий write. Между каждым chunk проверять отмену; cancellation не перехватывать как обычный успех. Не открывать следующий объект после сетевого callback о потере Wi‑Fi.

- [ ] **Шаг 4: Проверить GREEN**

  Повторить тесты задачи. Дополнительно прогнать имеющиеся adapter tests.
  Ожидается: PASS; WebDAV/SMB/SFTP отменяются во время передачи и не сообщают частичный upload как завершённый.

- [ ] **Шаг 5: Локальный commit**

  `git add android/app/src/main/java/com/filebox/app/data/autoupload/AutouploadWifiGuard.kt android/app/src/main/java/com/filebox/app/data/source/StorageSource.kt android/app/src/main/java/com/filebox/app/data/source/WebDavStorageSource.kt android/app/src/main/java/com/filebox/app/data/source/SmbStorageSource.kt android/app/src/main/java/com/filebox/app/data/source/SftpStorageSource.kt android/app/src/main/AndroidManifest.xml android/app/src/test/java/com/filebox/app/data/autoupload/AutouploadWifiGuardTest.kt android/app/src/test/java/com/filebox/app/data/source/CancellableUploadTest.kt && git commit -m "feat(android): cancel autoupload when wifi is lost"`

### Задача 4: Worker orchestration, retry/backoff и устойчивый run status

**Файлы:**
- Изменить: `android/app/src/main/java/com/filebox/app/data/autoupload/AutouploadWorker.kt`, `AutouploadScheduler.kt`, `RemoteSourceFactory.kt`, `MounvixApp.kt`
- Создать: `android/app/src/main/java/com/filebox/app/data/autoupload/AutouploadRunRepository.kt`, `AutouploadLegacyCutoffBootstrap.kt`
- Создать тесты: `android/app/src/test/java/com/filebox/app/data/autoupload/AutouploadWorkerTest.kt`, `AutouploadSchedulerTest.kt`, `AutouploadLegacyCutoffBootstrapTest.kt`

**Интерфейсы:**
- `RemoteSourceFactory.legacyReceiverIdentity(prefs): LegacyReceiverIdentity?` использует тот же выбор adapter, что `fromPrefs()` (WebDAV → SMB → SFTP), и возвращает adapter/rootId/accountId/destination без network I/O и помещения raw identity в БД; если полный receiver identity не восстанавливается, результат `null`.
- `AutouploadLegacyCutoffBootstrap.migrateOnce(prefs, legacyReceiverIdentity): LegacyCutoffBootstrapResult` читает `autoupload_last_ms`, `autoupload_tree` и `autoupload_dest` после Room open; transactionally записывает только positive watermark с полной однозначной tree+destination identity, затем через `SharedPreferences.commit()` выставляет `autoupload_legacy_cutoff_bootstrapped=true`. Если positive legacy watermark нельзя безопасно scope-ить, сохраняет `autoupload_legacy_cutoff_warning=true` в existing preferences, возвращает `warningCode=LEGACY_CUTOFF_UNSCOPED` и не создаёт cutoff.
- `AutouploadRunRepository.recordSuccess(candidate, postUploadMetadata)` атомарно проверяет неизменность metadata, записывает receipt и удаляет attempt; `recordFailure(candidate, safeErrorClass, nowMs)` persists candidate size/mtime/path with capped exponential retry `1 минута → 24 часа`; planner enforces `nextRetryMs` only while metadata still match; `recordFailure` increments only a matching attempt and otherwise starts at `attemptCount=1` for the changed version. `setRunState(...)` пишет terminal state, `observeRunState(treeKey, destinationKey)` возвращает Room Flow.
- Worker публикует `WorkInfo.progress` и Room terminal summary; `run_now=true` задаёт Run Now семантику backoff.

- [ ] **Шаг 1: Написать тесты состояния**

  Сценарии: нет Wi‑Fi у periodic work → `WAITING_FOR_WIFI`, no network call, `Result.success()` до следующего 15-minute tick; нет Wi‑Fi у Run Now → `WAITING_FOR_WIFI` + `Result.retry()` с exponential backoff; cellular переход между файлами блокирует второй; потеря Wi‑Fi внутри transfer не пишет receipt/failed attempt и не открывает следующий файл; WorkManager stop вызывает `onStopped()`, cancel-ит active signal, закрывает source/remote и не открывает следующий файл; один файл падает, следующий обрабатывается; успешный upload и стабильная post-upload metadata создают receipt; изменение metadata/ошибка/отмена receipt не создают; два одинаковых запуска не создают два transfer. Для вложенного relative path Worker создаёт отсутствующие remote parent dirs до upload; ошибка создания directory не даёт receipt и не блокирует следующий eligible file.

  В `AutouploadLegacyCutoffBootstrapTest` проверить positive cutoff с однозначными старым tree/receiver identity записывается ровно на эту пару; positive watermark при отсутствующем tree/destination/receiver не создаёт cutoff и выставляет `LEGACY_CUTOFF_UNSCOPED` + durable `autoupload_legacy_cutoff_warning=true`; нулевой/отрицательный watermark не создаёт cutoff и warning. Повторный bootstrap после crash между Room commit и preference marker, а также после завершённого marker, не дублирует/перезаписывает cutoff и не переключает его на новый server/destination.

- [ ] **Шаг 2: Проверить RED**

  `gradlew :app:testDebugUnitTest --tests "com.mounvix.app.data.autoupload.AutouploadWorkerTest" --tests "com.mounvix.app.data.autoupload.AutouploadSchedulerTest" --tests "com.mounvix.app.data.autoupload.AutouploadLegacyCutoffBootstrapTest"`.
  Ожидается: текущий worker не удовлетворяет состояниям/receipt contract.

- [ ] **Шаг 3: Реализовать атомарный Worker flow**

  Сохранить уникальные periodic/Run Now work names. `MounvixApp` выполняет `migrateOnce` на IO после открытия Room и до scheduling; Worker повторяет тот же idempotent bootstrap как защиту от process-start race. После успешного bootstrap глобальный `autoupload_last_ms` больше не участвует в planner; при ambiguous identity сохранить `autoupload_legacy_cutoff_warning` в SharedPreferences и показать UI warning, не создавать cutoff для неизвестной пары. Проверять сеть до любой сетевой операции, перед каждым файлом и перед его открытием. Перед transfer вызвать `StorageSource.ensureParentDirectories(destinationPath)`; адаптер создаёт каждый отсутствующий parent path segment и проверяет, что уже существующий segment — directory. `false`/ошибка завершает только этот файл без receipt. Сначала выполнить transfer, повторно прочитать metadata, затем `recordSuccess` атомарно сохранить receipt. Ошибка одной записи сохраняет attempt и не блокирует остальные. На Wi‑Fi loss или `onStopped()` cancel-ить signal, закрыть активный transport, не открывать следующий файл и оставить текущий кандидат без receipt. На Wi‑Fi loss/cancellation не увеличивать per-file error/backoff. `WAITING_FOR_WIFI` записать как run outcome и progress; periodic work вернуть `Result.success()` до следующего 15-minute tick, Run Now — `Result.retry()` с exponential backoff. `onStopped()` cancel-ит active signal; `finally` в `doWork` через `withContext(NonCancellable)` закрывает ресурсы и сохраняет terminal `CANCELLED`; receipts не менять. Не смешивать локальные upload outcomes с server job inbox.

- [ ] **Шаг 4: Проверить GREEN и существующую регрессию**

  Из `android/`: `gradlew :app:testDebugUnitTest && gradlew :app:connectedDebugAndroidTest`.
  Ожидается: все unit и instrumentation tests проходят; ранее существовавшие Favorites/Recents и Memories notification tests не регрессируют; legacy cutoff bootstrap идемпотентен и отделён от Room SQL migration.

- [ ] **Шаг 5: Локальный commit**

  `git add android/app/src/main/java/com/filebox/app/data/autoupload/AutouploadWorker.kt android/app/src/main/java/com/filebox/app/data/autoupload/AutouploadScheduler.kt android/app/src/main/java/com/filebox/app/data/autoupload/RemoteSourceFactory.kt android/app/src/main/java/com/filebox/app/data/autoupload/AutouploadRunRepository.kt android/app/src/main/java/com/filebox/app/data/autoupload/AutouploadLegacyCutoffBootstrap.kt android/app/src/main/java/com/filebox/app/MounvixApp.kt android/app/src/test/java/com/filebox/app/data/autoupload/AutouploadWorkerTest.kt android/app/src/test/java/com/filebox/app/data/autoupload/AutouploadSchedulerTest.kt android/app/src/test/java/com/filebox/app/data/autoupload/AutouploadLegacyCutoffBootstrapTest.kt && git commit -m "feat(android): persist autoupload run outcomes"`

### Задача 5: Живые UI flows и emulator acceptance

**Файлы:**
- Изменить: `android/app/src/main/java/com/filebox/app/ui/WebDavScreen.kt`
- Создать: `android/app/src/main/java/com/filebox/app/ui/AutouploadStatusSection.kt`, `AutouploadStatusViewModel.kt`.
- Создать unit test: `android/app/src/test/java/com/filebox/app/ui/AutouploadStatusViewModelTest.kt`; новые Compose UI test dependencies не добавлять.

**Интерфейсы:**
- `AutouploadUiState(workState, runOutcome, progress, uploadedCount, errorCount, lastUpdatedMs, missingAction, legacyCutoffWarning)` строится ViewModel-ом из `WorkManager.getWorkInfosForUniqueWorkFlow(...)`, `AutouploadDao.observeRunState(treeKey, destinationKey)` и one-time legacy warning preference в `StateFlow`.
- UI показывает queued/running/WAITING_FOR_WIFI/success/error/cancelled, counters, время, конкретное действие при отсутствии дерева/URI grant/receiver и `autoupload_legacy_cutoff_warning`, если миграция не могла связать старый cutoff с получателем.

- [ ] **Шаг 1: Написать state-mapping тесты**

  Проверить переход ENQUEUED→RUNNING→terminal без повторного входа на экран; terminal Room state переживает process recreation; устаревшая preference status не перезаписывает live state; legacy cutoff warning отображается отдельно и не подменяет terminal outcome.

- [ ] **Шаг 2: Проверить RED**

  `gradlew :app:testDebugUnitTest --tests "com.mounvix.app.ui.AutouploadStatusViewModelTest"`.
  Ожидается: новый state API отсутствует.

- [ ] **Шаг 3: Реализовать UI/Flow**

  Собирать flows через lifecycle-aware Compose collection; экран не блокирует main thread и не хранит пароль/URI в saved-state. Ошибки преобразуются в безопасные понятные действия.

- [ ] **Шаг 4: Проверить GREEN и собрать debug APK**

  `gradlew :app:testDebugUnitTest :app:assembleDebug` из `android/`.
  Ожидается: unit tests и APK build проходят; APK остаётся локальным артефактом до отдельного approval на release/install.

- [ ] **Шаг 5: Провести emulator acceptance и сохранить evidence**

  На тестовом Android emulator: выбрать реальное SAF tree, закрыть/перезапустить приложение и подтвердить сохранённый URI grant; запустить upload по Wi‑Fi и проверить удалённый файл; проверить вложенные одинаковые имена, отсутствие Wi‑Fi, переключение Wi‑Fi→cellular между/во время файлов и UI progress/terminal state. Использовать только отдельно авторизованный тестовый сервер/account. **Не использовать CT25061 `.240` как upload destination и не менять его файлы/config/server binary в рамках текущей узкой авторизации; текущая авторизация для этого LXC разрешает только static feed update.**

- [ ] **Шаг 6: Локальный commit**

  `git add android/app/src/main/java/com/filebox/app/ui/WebDavScreen.kt android/app/src/main/java/com/filebox/app/ui/AutouploadStatusSection.kt android/app/src/main/java/com/filebox/app/ui/AutouploadStatusViewModel.kt android/app/src/test/java/com/filebox/app/ui/AutouploadStatusViewModelTest.kt && git commit -m "feat(android): show live autoupload status"`

## Проверка M4 перед handoff

- `cd android && gradlew :app:testDebugUnitTest :app:assembleDebug`.
- Room migration path tested against a real v1 fixture and preserves Favorites/Recents.
- Wi‑Fi loss tests exercise adapter cancellation, not only a mocked boolean.
- Emulator evidence records actual SAF permission persistence and server-side file presence; user-only QA credentials, if needed, are requested only after checking Basic Memory access instructions.
- Никаких product changes не выполняются до отдельного одобрения этого плана; никакой Mounvix source push/deploy не выполняется.
