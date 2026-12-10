# Mounvix Android Advanced Mode and Server Job Inbox Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpower-subagent-driven-development (recommended) or superpower-executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

> Для исполнителей: начать только после отдельного approval этого плана. Работать в текущем feature worktree; никаких Mounvix push/merge/release/deploy. Server contract берётся из M7, а не из Memories API.

**Цель:** сохранить существующий native Compose-клиент по умолчанию и добавить необязательный Advanced Mode, который показывает полноценную панель сервера в безопасном same-origin WebView. В фоне native WorkManager отдельно получает plugin/rclone job outcomes и показывает локальные уведомления.

**Архитектура:** WebView использует обычный same-origin login и собственную HttpOnly cookie session; native API использует тот же существующий server profile, отдельный cookie jar и Keystore-backed пароль. Events API/Room cursor/WorkManager/notification channel отделены от Memories `/api/v1/feeds` и `feed_cursor`. Для Android Advanced Mode нет JavaScript bridge и нет постоянного WebSocket-сервиса.

**Технологии:** Kotlin, Compose, `AndroidView(WebView)`, Android Keystore AES-GCM, Room 2.6.1, WorkManager 2.9.0, OkHttp 4.12.0, SAF Activity Result picker. Новых runtime-зависимостей не добавлять без необходимости.

**Спецификация:** [Android Advanced Mode design](../specs/2026-11-19-mounvix-android-advanced-mode-event-inbox-design.md); server contract — [M7 design](../specs/2026-11-19-mounvix-m7-process-plugins-design.md).

## Глобальные ограничения

- Простая Compose-навигация остаётся режимом по умолчанию и сохраняет Files/Favorites/Recents/Servers/Memories. В Compose не дублировать plugin/rclone/admin screens.
- WebView открывает только точный настроенный origin и server base-path prefix. Не добавлять `addJavascriptInterface`, credential/cookie injection, `file:`/`content:` access или mixed content.
- JavaScript включается только для same-origin trusted Mounvix server UI. Cookies остаются HttpOnly; third-party cookies/debugging выключены, Safe Browsing включён, SSL errors никогда не игнорируются.
- SAF доступен только через системный picker по запросу страницы; передавать только выбранный `content://` URI с минимальным grant.
- Пароль native profile переносится в AES-GCM storage с ключом Android Keystore и файлом в `noBackupFilesDir`; plaintext удаляется только после encrypt + decrypt read-back. При ошибке/утрате ключа ничего не стирать молча, остановить background login и запросить повторную авторизацию.
- Существующий app-wide `usesCleartextTraffic=true` в этом плане не расширять и не ослаблять. Для HTTP показывать явное предупреждение; TLS certificate error не обходить.
- Inbox cursor keyed по несекретной идентичности server URL + username и не смешивается с Memories cursor. Polling — WorkManager минимум 15 минут с `NetworkType.CONNECTED`, но delivery не точная и не гарантированная.
- M4 owns Room `1→2`. Если M4 уже выпущен — добавить cursor миграцией `2→3`; если M4 и Advanced Mode идут в одном APK, объединить схемы в одну `1→2` migration. Никогда не держать две конкурирующие миграции из одной исходной версии.
- Android API tests используют MockWebServer и fake WorkManager state; пока нет M7-compatible staged server, не создавать live data на CT25061 `.240` и не обновлять там server binary/config. Его текущая ограниченная авторизация — static feed update בלבד.

## Review Focus

1. Base URL с path prefix, trailing slash, userinfo/query/fragment или внешним redirect — API/WebView сохраняет prefix, отклоняет запрещённые URL и не отправляет cookies на другой origin.
2. Keystore key отсутствует/потерян, AES-GCM read-back повреждён или миграция прервана — plaintext удаляется только после успешного verify; worker требует login, не маскирует ошибку.
3. Страница содержит duplicate event IDs, курсор меняется при падении внутри batch или при HTTP failure — уведомления идемпотентны, cursor не перескакивает незафиксированную страницу.
4. Сервер отвечает 401/403/404/501/429/5xx или имеет слишком старый API — каждый статус имеет свой documented behavior; 404/501 не превращаются в бесконечный poll.
5. Уведомление нажато при незалогиненном WebView, пользователь уходит в background, запрещает Android notification permission или использует quiet hours — route безопасен, WebSocket закрывается/догоняется REST, старые события не дублируются.

---

### Задача 1: Нормализация profile URL и Keystore migration

**Файлы:**
- Создать: `android/app/src/main/java/com/filebox/app/data/feed/NativeProfileSecretStore.kt`
- Изменить: `android/app/src/main/java/com/filebox/app/data/feed/FeedRepository.kt`, `ui/FeedProfileSection.kt`
- Создать тесты: `android/app/src/test/java/com/filebox/app/data/feed/NativeProfileSecretStoreTest.kt`, `FeedProfileMigrationTest.kt`
- Создать Android instrumentation test: `android/app/src/androidTest/java/com/filebox/app/data/feed/AndroidKeystoreSecretStoreTest.kt`.
- Изменить `android/app/build.gradle.kts`: обеспечить `testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"` и `androidTestImplementation` для `androidx.test:runner:1.5.2`, `androidx.test:core:1.5.0`, `androidx.test.ext:junit:1.1.5`; добавить отсутствующее только если оно не было добавлено планом M4.

**Интерфейсы:**
- `NativeProfileSecretStore.write(profileKey, plaintext): Result<Unit>`, `read(profileKey): Result<String?>`, `delete(profileKey): Result<Unit>` использует AES/GCM/NoPadding, alias в AndroidKeyStore, IV вместе с ciphertext и `noBackupFilesDir` для данных.
- `FeedRepository.loadProfile()` возвращает пароль только после успешной secure read/migration; `saveProfile()` сохраняет URL/username и secure secret, а старый plaintext preference удаляет только после decrypt read-back и успешного `commit`.
- URL normalization принимает только `http`/`https`, запрещает userinfo/query/fragment и сохраняет base path prefix.

- [ ] **Шаг 1: Написать failing tests**

  Тестировать legacy plaintext migration; повторный запуск миграции идемпотентен; secure read-back совпадает; plaintext preference удаляется только после успешной проверки; при ошибке шифрования остаётся неповреждённым и worker profile недоступен; lost/bad key требует повторного входа; password/ciphertext не попадают в logs/Room/backup storage; запрещённые URLs отклоняются, base prefix нормализуется.

- [ ] **Шаг 2: Проверить RED**

  Из `android/`: `gradlew :app:testDebugUnitTest --tests "com.mounvix.app.data.feed.NativeProfileSecretStoreTest" --tests "com.mounvix.app.data.feed.FeedProfileMigrationTest"`.
  Ожидается: secure-store API отсутствует; JVM tests используют injected cipher/secret-store fake, не притворяются проверкой настоящего Android Keystore.

- [ ] **Шаг 3: Реализовать secure store и profile миграцию**

  Android Keystore wrapper создаёт/читает AES key только через AndroidKeyStore. Encrypt/decrypt операции не логируют input. Использовать stable profile key из normalized base URL + username; не хранить URL/username/password в новом ciphertext file name. В `FeedProfileSection` поле пароля не использовать в `rememberSaveable`; очистить его после сохранения/ухода с экрана. Не менять хранение SMB/WebDAV/AI секретов.

- [ ] **Шаг 4: Проверить GREEN и Android Keystore test**

  Повторить unit-команду и `gradlew :app:connectedDebugAndroidTest -Pandroid.testInstrumentationRunnerArguments.class=com.mounvix.app.data.feed.AndroidKeystoreSecretStoreTest` при подключённом emulator.
  Ожидается: JVM migration tests проходят; instrumentation test использует настоящие platform KeyStore APIs и подтверждает encrypt/decrypt/delete.

- [ ] **Шаг 5: Локальный commit**

  `git add android/app/src/main/java/com/filebox/app/data/feed/NativeProfileSecretStore.kt android/app/src/main/java/com/filebox/app/data/feed/FeedRepository.kt android/app/src/main/java/com/filebox/app/ui/FeedProfileSection.kt android/app/src/test/java/com/filebox/app/data/feed/NativeProfileSecretStoreTest.kt android/app/src/test/java/com/filebox/app/data/feed/FeedProfileMigrationTest.kt android/app/src/androidTest/java/com/filebox/app/data/feed/AndroidKeystoreSecretStoreTest.kt android/app/build.gradle.kts && git commit -m "feat(android): encrypt native profile credentials"`

### Задача 2: Server notification API client и base-path correctness

**Файлы:**
- Создать: `android/app/src/main/java/com/filebox/app/data/feed/ServerNotificationModels.kt`
- Изменить: `android/app/src/main/java/com/filebox/app/data/feed/FeedApi.kt`
- Создать тест: `android/app/src/test/java/com/filebox/app/data/feed/ServerNotificationApiTest.kt`

**Интерфейсы:**
- `ServerNotification(eventId, seq, createdAt, kind, summary, targetRoute, isRead)` и `ServerNotificationsPage(items, nextCursor, reset, oldestSeq, latestSeq, unreadCount)` соответствуют M7 response contract.
- `FeedApi.getServerNotifications(after: Long?, limit: Int = 100): ServerNotificationsPage` использует тот же in-memory `FeedCookieJar` и одноразовый 401 re-auth; отдельной native cookie/session не добавлять.
- `serverEndpoint(profile, apiPath)` добавляет API path к normalized base path prefix и используется также существующими login/feed/read/media requests.

- [ ] **Шаг 1: Написать failing MockWebServer contract tests**

  Проверить response shape/types, 1..100 limit validation, `after`/no cursor, `reset`, empty page, error status handling, cookie session, один re-auth на 401 и отказ после второго 401. Для base URL `https://host.example/mounvix/` проверить, что `/api/v1/session`, `/api/v1/feeds`, `/api/v1/feeds/{id}/read`, `/api/v1/file`, `/api/v1/thumbs` и `/api/v1/notifications` вызываются под `/mounvix/`; absolute/cross-origin/`//` target route отвергается.

- [ ] **Шаг 2: Проверить RED**

  `gradlew :app:testDebugUnitTest --tests "com.mounvix.app.data.feed.ServerNotificationApiTest"`.
  Ожидается: отсутствующие методы/схемы и существующее `.encodedPath()` поведение не проходят prefix assertions.

- [ ] **Шаг 3: Реализовать models, parser и endpoint builder**

  Явно валидировать обязательные поля и cursor monotonicity. Native notification `GET` добавляет matching `Origin` header из configured base origin, чтобы server Origin policy согласовывалась с M7. Не добавлять `/api/v1/notifications` в Memories endpoint/model namespace.

- [ ] **Шаг 4: Проверить GREEN и FeedApi regressions**

  Повторить новую команду и `gradlew :app:testDebugUnitTest --tests "com.mounvix.app.data.feed.FeedApiTest"`.
  Ожидается: существующие Memories/session/media tests проходят и URL prefix сохраняется.

- [ ] **Шаг 5: Локальный commit**

  `git add android/app/src/main/java/com/filebox/app/data/feed/FeedApi.kt android/app/src/main/java/com/filebox/app/data/feed/ServerNotificationModels.kt android/app/src/test/java/com/filebox/app/data/feed/ServerNotificationApiTest.kt && git commit -m "feat(android): consume server notification API"`

### Задача 3: Per-profile Room cursor и inbox sync policy

**Файлы:**
- Создать: `android/app/src/main/java/com/filebox/app/data/db/ServerEventCursor.kt`, `ServerEventCursorDao.kt`
- Создать: `android/app/src/main/java/com/filebox/app/data/feed/ServerEventRepository.kt`, `ServerEventSyncPolicy.kt`
- Изменить: `android/app/src/main/java/com/filebox/app/data/db/AppDatabase.kt`, `AutouploadMigrations.kt` (если M4 migration ещё не released), `FeedRepository.kt` только для profile identity reuse.
- Создать тесты: `android/app/src/test/java/com/filebox/app/data/feed/ServerEventRepositoryTest.kt`, `ServerEventSyncPolicyTest.kt`, `android/app/src/test/java/com/filebox/app/data/db/ServerEventCursorMigrationTest.kt`.

**Интерфейсы:**
- `ServerEventCursor(serverKey: String, lastSeq: Long, updatedAtMs: Long)` primary key — SHA-256 от normalized server URL + exact normalized username; password/cookie отсутствуют.
- `ServerEventRepository.loadCursor(profile): Long?`, `initializeBaseline(profile, latestSeq)`, `commitPage(profile, nextCursor)`, `clearProfile(profile)` не изменяют Memories `feed_cursor`.
- `ServerEventSyncPolicy.plan(page, currentCursor, alreadyVisible, quietHours, notificationsAllowed)` возвращает безопасный decision list и новый cursor только после завершённых side effects.

- [ ] **Шаг 1: Написать failing tests**

  Проверить курсор разных URL/account раздельный; baseline первого enable устанавливается на `latestSeq` без исторических alerts; disable/re-enable сохраняет cursor; API reset сообщает gap и устанавливает `latestSeq` без старых notifications; обработанный `isRead=true` cursor продвигает без alert; notification denied/quiet-hours/Advanced Mode foreground подавляют OS alert, но cursor можно коммитить после успешной страницы; network failure/необработанная page cursor не двигает.

  Migration test проходит исходный M4 v1 fixture → актуальную схему, сохраняет `favorites`, `recents`, M4 receipt/cutoff и server cursor.

- [ ] **Шаг 2: Проверить RED**

  `gradlew :app:testDebugUnitTest --tests "com.mounvix.app.data.feed.ServerEventRepositoryTest" --tests "com.mounvix.app.data.feed.ServerEventSyncPolicyTest" --tests "com.mounvix.app.data.db.ServerEventCursorMigrationTest"`.

- [ ] **Шаг 3: Реализовать forward migration и commit policy**

  Если M4 v2 schema уже входит в release baseline — повысить Room до v3 и создать `Migration(2, 3)`. Если обе фичи ещё в одном unreleased APK — объединить entities в одну `Migration(1, 2)` совместно с M4 и не создавать параллельные migration object. Удалить destructive fallback как M4 plan предусматривает. `reset:true` не создаёт OS alerts для пропавшей истории.

- [ ] **Шаг 4: Проверить GREEN**

  Повторить unit-команду и запустить все `data/db` + `data/feed` tests.
  Ожидается: cursor writes синхронны/durable после page side effects; Memories tests не меняют results.

- [ ] **Шаг 5: Локальный commit**

  `git add android/app/src/main/java/com/filebox/app/data/db/ServerEventCursor.kt android/app/src/main/java/com/filebox/app/data/db/ServerEventCursorDao.kt android/app/src/main/java/com/filebox/app/data/db/AppDatabase.kt android/app/src/main/java/com/filebox/app/data/db/AutouploadMigrations.kt android/app/src/main/java/com/filebox/app/data/feed/ServerEventRepository.kt android/app/src/main/java/com/filebox/app/data/feed/ServerEventSyncPolicy.kt android/app/src/main/java/com/filebox/app/data/feed/FeedRepository.kt android/app/src/test/java/com/filebox/app/data/feed/ServerEventRepositoryTest.kt android/app/src/test/java/com/filebox/app/data/feed/ServerEventSyncPolicyTest.kt android/app/src/test/java/com/filebox/app/data/db/ServerEventCursorMigrationTest.kt && git commit -m "feat(android): persist server inbox cursor"`

### Задача 4: WorkManager poller, failure state и native notification channel

**Файлы:**
- Создать: `android/app/src/main/java/com/filebox/app/data/feed/ServerEventWorker.kt`, `ServerEventScheduler.kt`, `ServerEventNotifier.kt`, `ServerEventNotificationIntentRouter.kt`, `ServerEventForegroundState.kt`
- Изменить: `android/app/src/main/java/com/filebox/app/MounvixApp.kt`, `MainActivity.kt`, `AndroidManifest.xml`, `FeedProfileSection.kt`
- Создать тесты: `android/app/src/test/java/com/filebox/app/data/feed/ServerEventWorkerTest.kt`, `ServerEventSchedulerTest.kt`, `ServerEventNotificationTest.kt`.

**Интерфейсы:**
- Unique periodic work runs at 15 minutes with `NetworkType.CONNECTED`, default disabled. Disabling cancels the unique work and preserves Room cursor.
- Worker fetches at most five 100-event pages per run and commits each cursor only after local notification side effects; notification ID derives stably from `event_id`.
- Unsupported/needs-login/forbidden statuses are persisted per profile and stop background polling; 404/501 capability is re-probed only on explicit Check Server or a foreground `/health` version change from the recorded unsupported version. 429/5xx/network failures use WorkManager backoff without cursor advance.
- `ServerEventForegroundState` is process-local, defaults false on process start, and reports only whether Advanced Mode (not merely the app) is currently foreground; Worker reads it immediately before posting each OS notification.

- [ ] **Шаг 1: Написать failing worker/scheduler tests**

  Сценарии: first-enable baseline; 1..5 pages with per-page commit; crash/failure before page commit safely repeats; duplicate event replaces same local notification ID; 401 one re-auth then stop/needs-login; 403 disables plugin inbox only; 404/501 store unsupported version, cancel unique work and do not retry at next period; explicit Check Server always re-probes, a changed `/health` version re-probes once, unchanged/missing version does not retry; 429/5xx retries with cursor unchanged; permission denied/quiet hours/foreground Advanced Mode do not alert but processed cursor advances; Memories worker/cursor remain unaffected.

- [ ] **Шаг 2: Проверить RED**

  `gradlew :app:testDebugUnitTest --tests "com.mounvix.app.data.feed.ServerEventWorkerTest" --tests "com.mounvix.app.data.feed.ServerEventSchedulerTest" --tests "com.mounvix.app.data.feed.ServerEventNotificationTest"`.

- [ ] **Шаг 3: Реализовать background flow**

  Use existing quiet-hours values/helper; no second quiet schedule. `ServerEventNotifier` gets its own channel/action/router and only safe job kind/summary. Notification tap opens a safe server route but native polling never POSTs `/read`. On 404/501 persist the current health version, cancel unique periodic work and require explicit Check Server or a changed `/health.version` to probe again; unchanged/missing version does not create retry work. 403 disables plugin inbox, not Memories. Worker checks `ServerEventForegroundState` immediately before alerting; the process-local flag defaults false and is set only while Advanced Mode is resumed. Use existing notification-permission prompt rather than a second permission flow.

- [ ] **Шаг 4: Проверить GREEN**

  Повторить тесты задачи и все `data/feed` worker tests.
  Ожидается: cursor page commits are crash-safe; no external relay/FCM/permanent service; notification IDs stable.

- [ ] **Шаг 5: Локальный commit**

  `git add android/app/src/main/java/com/filebox/app/data/feed/ServerEventWorker.kt android/app/src/main/java/com/filebox/app/data/feed/ServerEventScheduler.kt android/app/src/main/java/com/filebox/app/data/feed/ServerEventNotifier.kt android/app/src/main/java/com/filebox/app/data/feed/ServerEventNotificationIntentRouter.kt android/app/src/main/java/com/filebox/app/data/feed/ServerEventForegroundState.kt android/app/src/main/java/com/filebox/app/MounvixApp.kt android/app/src/main/java/com/filebox/app/MainActivity.kt android/app/src/main/java/com/filebox/app/ui/FeedProfileSection.kt android/app/src/main/AndroidManifest.xml android/app/src/test/java/com/filebox/app/data/feed/ServerEventWorkerTest.kt android/app/src/test/java/com/filebox/app/data/feed/ServerEventSchedulerTest.kt android/app/src/test/java/com/filebox/app/data/feed/ServerEventNotificationTest.kt && git commit -m "feat(android): poll server job inbox with workmanager"`

### Задача 5: WebView origin policy, safe settings и SAF chooser

**Файлы:**
- Создать: `android/app/src/main/java/com/filebox/app/ui/AdvancedModeUrlPolicy.kt`, `AdvancedModeWebView.kt`
- Создать тесты: `android/app/src/test/java/com/filebox/app/ui/AdvancedModeUrlPolicyTest.kt`, `android/app/src/androidTest/java/com/filebox/app/ui/AdvancedModeWebViewTest.kt`
- Изменить: `android/app/src/main/AndroidManifest.xml` только для необходимого Activity/permission wiring; existing cleartext flag не расширять.

**Интерфейсы:**
- `AdvancedModeUrlPolicy.decide(baseUrl, targetUrl, isRedirect, hasUserGesture): NavigationDecision` допускает только точный configured origin; internal route обязан сохранить base path prefix; redirect на другой origin блокируется, user-click external URL открывается внешним browser.
- `AdvancedModeWebView` создаёт WebView с JS только после origin decision; никогда не устанавливает `JavascriptInterface`.
- `WebChromeClient.onShowFileChooser(...)` запускает `ACTION_OPEN_DOCUMENT`/SAF picker и возвращает только явно выбранный `content://` Uri через `ValueCallback<Uri[]>`.

- [ ] **Шаг 1: Написать failing URL/security tests**

  Pure tests покрывают scheme/host/port equality, prefix containment, `//evil`, userinfo, cross-origin redirect, `file:`, `content:`, `javascript:`, external click и encoded path traversal. Instrumentation test проверяет JavaScript enabled только для same-origin panel, file/content access false, mixed content NEVER, Safe Browsing, third-party cookies false, multiple windows/JavaScript popups disabled, WebView debugging false, SSL error cancellation, file chooser URI-only.

- [ ] **Шаг 2: Проверить RED**

  `gradlew :app:testDebugUnitTest --tests "com.mounvix.app.ui.AdvancedModeUrlPolicyTest"`.
  При emulator: `gradlew :app:connectedDebugAndroidTest -Pandroid.testInstrumentationRunnerArguments.class=com.mounvix.app.ui.AdvancedModeWebViewTest`.

- [ ] **Шаг 3: Реализовать safe WebView wrapper**

  Implement `WebViewClient.shouldOverrideUrlLoading`, block out-of-origin redirects, externalize only user-initiated links; call `handler.cancel()` for TLS failures; release callbacks/WebView safely on disposal. `onPause/onResume` follows Activity lifecycle so page JS `visibilitychange` can close/reopen its WebSocket. For HTTP show: «Незашифрованное HTTP-соединение: пароль и сессия передаются без шифрования. Не используйте в публичной сети.»

- [ ] **Шаг 4: Проверить GREEN**

  Повторить unit/instrumentation tests.
  Ожидается: all disallowed URLs blocked, no JS bridge/credential injection, only SAF picker returns content URI.

- [ ] **Шаг 5: Локальный commit**

  `git add android/app/src/main/java/com/filebox/app/ui/AdvancedModeUrlPolicy.kt android/app/src/main/java/com/filebox/app/ui/AdvancedModeWebView.kt android/app/src/test/java/com/filebox/app/ui/AdvancedModeUrlPolicyTest.kt android/app/src/androidTest/java/com/filebox/app/ui/AdvancedModeWebViewTest.kt android/app/src/main/AndroidManifest.xml && git commit -m "feat(android): add origin-locked server webview"`

### Задача 6: Compose navigation, server profile controls, safe notification tap и emulator acceptance

**Файлы:**
- Создать: `android/app/src/main/java/com/filebox/app/ui/AdvancedModeScreen.kt` как Compose shell вокруг `AdvancedModeWebView` из задачи 5.
- Изменить: `android/app/src/main/java/com/filebox/app/ui/MounvixRoot.kt`, `MainActivity.kt`, `ui/FeedProfileSection.kt`, `data/feed/ServerEventForegroundState.kt`, `MounvixApp.kt`.
- Создать тесты: `android/app/src/test/java/com/filebox/app/data/feed/ServerEventNotificationIntentRouterTest.kt`, `android/app/src/test/java/com/filebox/app/ui/AdvancedModeNavigationTest.kt`.

**Интерфейсы:**
- `ServerEventNotificationIntentRouter.parse(intent, profileBaseUrl): SafeServerRoute?` разрешает только relative same-origin route под configured base path.
- `MounvixRoot` держит режим/route state, оставляет нижнюю Compose navigation в simple mode, показывает Advanced Mode full-screen; `BackHandler` сначала уходит назад в WebView history, затем возвращает Compose. `AdvancedModeScreen` обновляет process-local `ServerEventForegroundState` только пока route resumed; при stop/dispose очищает флаг.
- Profile controls: «Открыть панель сервера», «Проверить сервер», «Задания сервера» (default off), «Отключить профиль». Check делает `/health`, затем notifications capability/admin probe; explicit check всегда повторяет probe, а без кнопки unsupported recheck разрешён только при изменении ранее записанного `/health.version`.

- [ ] **Шаг 1: Написать navigation/intent tests**

  Test notification action enters Advanced Mode on safe route; scheme/host/port/open redirect/path escape reject; valid relative route survives login return; WebView history back before Compose exit; foreground tracker is true only while Advanced Mode is resumed; disable profile cancels worker, removes only matching native secret/cursor and expires only the `mvx` WebView cookie at the configured origin + base-path cookie Path (no global `removeAllCookies`).

- [ ] **Шаг 2: Проверить RED**

  `gradlew :app:testDebugUnitTest --tests "com.mounvix.app.data.feed.ServerEventNotificationIntentRouterTest" --tests "com.mounvix.app.ui.AdvancedModeNavigationTest"`.

- [ ] **Шаг 3: Реализовать Compose integration и lifecycle**

  Default remains current simple UI. WebView loads base URL without injecting native credentials; login remains normal server HTML. Notification opens event detail, and web UI performs idempotent mark-read after explicit tap; native polling does not mark server event read. When Activity stops, `onPause` plus document visibility closes foreground WS; resume reconnects and performs REST catch-up. `MounvixApp` schedules only enabled/profile-ready work. HTTP origin warning remains visible.

- [ ] **Шаг 4: Проверить GREEN и APK build**

  Из `android/`: `gradlew :app:testDebugUnitTest :app:lintDebug :app:assembleDebug`.
  Ожидается: all tests/lint/build pass; APK stays local and is not installed/shared without later release/test approval.

- [ ] **Шаг 5: Emulator acceptance**

  On Android emulator verify first launch still shows simple Compose UI; Advanced Mode login and responsive panel at 320/375 dp, landscape and soft keyboard; same-origin route and path prefix; WebView back stack; background/foreground WS close/reconnect + REST catch-up; SAF chooser; HTTP warning/TLS failure; profile disable; app recreation; first-enable baseline; permission denied/quiet hours; notification tap with and without existing web session; no duplicate alert after repeated event ID; APK update/install path. Use a dedicated M7-compatible test server/account. Do not write to CT25061 `.240` or upgrade its service binary.

- [ ] **Шаг 6: Локальный commit**

  `git add android/app/src/main/java/com/filebox/app/ui/AdvancedModeScreen.kt android/app/src/main/java/com/filebox/app/ui/MounvixRoot.kt android/app/src/main/java/com/filebox/app/MainActivity.kt android/app/src/main/java/com/filebox/app/ui/FeedProfileSection.kt android/app/src/main/java/com/filebox/app/data/feed/ServerEventForegroundState.kt android/app/src/main/java/com/filebox/app/MounvixApp.kt android/app/src/test/java/com/filebox/app/data/feed/ServerEventNotificationIntentRouterTest.kt android/app/src/test/java/com/filebox/app/ui/AdvancedModeNavigationTest.kt android/app/build.gradle.kts && git commit -m "feat(android): add advanced server mode and inbox"`

## Проверка Advanced Mode перед handoff

- `cd android && gradlew :app:testDebugUnitTest :app:lintDebug :app:assembleDebug`; с подключённым emulator — `gradlew :app:connectedDebugAndroidTest`.
- API contract tests confirm exact M7 fields/statuses; live integration deferred until a separately authorized M7-compatible staging server is available.
- Keystore migration is verified by Android instrumentation, and Room migration path preserves M4 + current user data.
- No cookie/credential crosses into JavaScript; no push relay/FCM/foreground socket service is added.
- Не начинать реализацию до отдельного письменного approval плана и выбора execution method.
