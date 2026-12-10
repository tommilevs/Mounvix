# Mounvix M7 Process Plugins and Job Inbox Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpower-subagent-driven-development (recommended) or superpower-executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

> Для исполнителей: задачи выполнять по порядку, TDD. Реализация остаётся локальной на `feat/memories-feed`; не делать Mounvix push/merge/deploy. В особенности не обновлять binary или config CT25061 `.240`: текущая разрешённая операция на нём — только static feed update.

**Цель:** превратить legacy plugin registry в управляемую систему доверенных admin-installed процессных плагинов с подписанным official catalog, JSON-RPC 2.0/Unix-socket runtime, ограниченными заданиями, durable job/hook/inbox журналами, REST/WebSocket API и единой web-панелью.

**Архитектура:** `internal/plugins` владеет валидированными manifests, каталогом, process runtime, bounded job scheduler и отдельными atomic journals. `internal/app` остаётся владельцем auth, HTTP/REST/WebSocket и шаблонов. Успешный job сначала фиксируется в `plugin-jobs.json`, затем идемпотентно публикуется в notification/hook journals. `/api/v1/feeds` не меняется и остаётся Memories-only.

**Технологии:** Go standard library, уже имеющийся `golang.org/x/net/websocket`, `crypto/ed25519`, JSON, Unix domain sockets. Новый runtime, cron parser или journal store не добавляют сторонних зависимостей. Для integration tests используется временный DataDir и реальный `app.New`/HTTP handler; реальные package managers только подменяются fake runner.

**Спецификация:** [M7 design](../specs/2026-11-19-mounvix-m7-process-plugins-design.md).

## Глобальные ограничения

- Mounvix service запускается от root; отдельный plugin process и sandboxed iframe **не являются OS sandbox**. v1 допускает только доверенные admin-installed official packages. В UI показывать предупреждение о полном доступе к правам сервиса. Не объявлять неподтверждённую изоляцию.
- Подпись official catalog проверяется над исходными bytes до JSON parsing; SHA-256 artifact проверяется до `opkg`/`dpkg`. В production нельзя включать установку с placeholder/тестовым ключом. Нужны утверждённые current/next Ed25519 public keys; пока их нет, каталог только read-only.
- Сохранить legacy flat manifests и enabled IDs; versioned state keeps legacy/package enablement separate, packages default disabled, and uninstall cannot silently reveal an enabled legacy fallback. Все package paths проверяются на traversal/symlink escape.
- Для Advanced Mode поддержать явный `public_base_path` (default empty) без доверия к `X-Forwarded-Prefix`: server routes, form/static links, API/WebSocket paths, login redirect и cookie `Path` сохраняют этот prefix. Нормализация/validation запрещает `..`, `//`, backslash и encoded path escape.
- Manifest ≤64 KiB; JSON-RPC message/response ≤1 MiB; socket mode `0600`; connect/handshake 5 s, interactive call 30 s, job 10 min; stdout+stderr ≤1 MiB/run; plugin logs ≤10 × 1 MiB; pending queue ≤100; JobManager and shared process gate allow at most one plugin/rclone/package operation at a time; cancellation gives 5 s graceful termination before forced kill; journal retention ≤1000 events/30 days.
- Никаких произвольных plugin URLs/catalogs, WASM, arbitrary JavaScript pages, plugin OAuth/token manager, external push/FCM или `file.indexed` до отдельного durable media indexer design.
- Job, audit, hook и notification journals — отдельные JSON-файлы; notification inbox содержит только terminal plugin/rclone job outcomes, не `upload.done`/`backup.done`.

## Review Focus

1. Подпись válida только после проверки сырых bytes; whitespace/перестановка полей не должны позволить подменить index, а изменённый artifact блокируется до запуска package manager.
2. Manifest, каталог или `plugin.json` указывает `../`, абсолютный путь или symlink за plugin root — runtime/install отклоняет его без запуска процесса.
3. Процесс падает/сервис перезапускается между durable terminal job record и event append — startup reconciliation восстанавливает недостающий outcome ровно один раз.
4. Незалогиненный/non-admin/CSRF/неподходящий Origin пользователь вызывает plugin mutation, inbox read или WS — операция отклонена; WebSocket не выдаёт event другого origin.
5. Большой/медленный plugin output, queue flood или медленный WebSocket client не блокирует server и не раздувает память/journals; client догоняет пропуск через REST cursor.

---

### Задача 1: Manifest contract, plugin roots и legacy registry

**Файлы:**
- Создать: `server/internal/plugins/manifest.go`, `manifest_test.go`, `audit.go`, `audit_test.go`
- Изменить: `server/internal/plugins/plugins.go`, `server/internal/app/config.go`, `server/internal/app/app.go`
- Изменить существующие tests: `server/internal/plugins/plugins_test.go`, `server/internal/app/app_test.go` (`TestPluginDirDefaults`).

**Интерфейсы:**
- `ParseManifest(r io.Reader) (Manifest, error)` ограничивает вход 64 KiB.
- `func (m Manifest) Validate(appVersion, arch string) error` проверяет ID `[a-z0-9][a-z0-9-]{0,63}`, `api == 1`, обязательные поля, duplicate IDs, capability/page/job/hook/endpoint schemas, timeout/cron bounds и package-relative paths; package manifests reserve builtin ID `rclone` (legacy flat manifests remain loadable for compatibility).
- `Config` добавляет `PluginDir`, `PublicBasePath` и `PublicScheme` (`plugin_dir`, `public_base_path`, `public_scheme`). `NewRegistry(dataDir, pluginRoot string, appVersion, arch string) (*Registry, error)` объединяет legacy `DataDir/plugins/*.json`, package `<pluginRoot>/<id>/plugin.json`, и builtin `rclone`; package precedence/conflict audit applies, while reserved package IDs are rejected; versioned `plugins-state.json` v2 contains `version`, `enabled` (legacy IDs), `package_enabled`, and `builtin_enabled`; old `enabled` IDs migrate in memory by existing source: matching legacy IDs→legacy, otherwise `rclone`→builtin, all unknown IDs→legacy (preserved); rewrite only on mutation. New packages default disabled even if a same-ID legacy entry was enabled. Removing a package that would reveal an enabled legacy entry requires explicit `confirmed_legacy_fallback:true`.
- `type PluginSource string` is `legacy|package|builtin`; `Registry.List() []*Plugin` returns one stable-sorted effective entry per ID with package > legacy > builtin precedence; `Registry.LookupSource(id string, source PluginSource) (*Plugin, bool)` returns source-specific details even when shadowed; `Registry.SetSourceEnabled(id string, source PluginSource, on bool) error` persists only that source and rejects invalid source/ID combinations. Existing `SetEnabled(id string, on bool)` remains a compatibility wrapper for the current effective source used by the legacy handler.
- `PublicBasePath` empty по умолчанию; иначе это canonical slash-prefixed mount path, используемый App route adapter и URL generator.
- `AuditEvent` имеет `seq`, `at`, `actor`, `phase=requested|completed|failed`, `action`, `plugin_id`, optional `source=legacy|package|builtin`, `run_id`, safe `outcome`; `AuditStore.Append(AuditEvent) error` и `Recent(limit int) ([]AuditEvent, error)` пишут `DataDir/plugin-audit.json` атомарно и назначают seq под mutex. Durable `latest_seq` переживает retention/restart. Record не хранит stdout, secret или локальный file path. Любая install/update/enable/disable/remove/run attempt создаёт intent и terminal audit record; run также сохраняется в job journal.

- [ ] **Шаг 1: Написать failing tests**

  Добавить table tests: валидный manifest; oversized JSON; invalid/duplicate ID; unsupported API/arch/min_app; duplicate pages/jobs/endpoints; unsupported `file.indexed`; absolute path, `..`, symlink escape; package manifest precedence without loss of legacy enabled IDs; old state migration preserves unknown IDs and maps existing legacy `rclone` to legacy (otherwise builtin `rclone` state to builtin); packages default disabled even on same-ID conflict, source-specific toggles persist separately, and uninstall requires explicit confirmation before revealing an enabled legacy fallback; `defaultPluginDir` returns exact Entware/Debian/dev paths for those `cfgPath` inputs; explicit override precedence; safe `public_base_path` validation. `AuditStoreTest` проверяет atomic append/reload, bounded retention, monotonic seq after trim/restart и что schema не содержит raw output/token/file path.

- [ ] **Шаг 2: Проверить RED**

  Из `server/` выполнить `go test ./internal/plugins -run 'Test(ParseManifest|ManifestValidate|Registry|AuditStore)' -count=1` и `go test ./internal/app -run TestPluginDirDefaults -count=1`.
  Ожидается: отсутствующие parser/validation APIs и config-path defaults дают compile/test failure.

- [ ] **Шаг 3: Реализовать manifest и root selection**

  Добавить `plugin_dir`, `public_base_path` и `public_scheme` в Config. `defaultPluginDir(configPath, dataDir)` возвращает `/opt/etc/mounvix/plugins` только для Entware config path `/opt/etc/mounvix/config.json`, `/etc/mounvix/plugins` для Debian `/etc/mounvix/config.json`, иначе `DataDir/plugins`; explicit `plugin_dir` всегда имеет приоритет. Существующие `make-ipk.sh` и `make-deb.sh` config paths остаются без изменений. Mutable data и `plugins-state.json` остаются под `DataDir`. `PublicBasePath` валидировать как пустой или canonical mount prefix. Путь к package/plugin binary проверять canonical containment и отсутствие symlink escape. Реализовать `AuditStore` как отдельный atomic journal с retention 1000/30 days. Старый `plugins-state.json` без версии читать без записи; schema v2 `{version,enabled,package_enabled,builtin_enabled}` писать атомарно только при mutation. В legacy list сохранять все unknown IDs; существующий legacy `rclone` остаётся legacy, иначе старый `rclone` ID переносится в `builtin_enabled`; пакетные IDs отдельно и по умолчанию disabled. Package source включается только отдельным `PATCH` после просмотра capabilities. При удалении package, если shadowed legacy ID enabled, требовать `confirmed_legacy_fallback:true`, иначе `409`; audit фиксирует подтверждённый переход.

- [ ] **Шаг 4: Проверить GREEN**

  Повторить команду шага 2 и `go test ./internal/app -run 'Test.*Plugin' -count=1`.
  Ожидается: legacy tests и новые manifest/path tests проходят.

- [ ] **Шаг 5: Локальный commit**

  `git add server/internal/plugins/manifest.go server/internal/plugins/manifest_test.go server/internal/plugins/audit.go server/internal/plugins/audit_test.go server/internal/plugins/plugins.go server/internal/plugins/plugins_test.go server/internal/app/config.go server/internal/app/app.go server/internal/app/app_test.go && git commit -m "feat(plugins): validate manifests and package roots"`

### Задача 2: Подписанный catalog, artifact verifier и фиксированный installer

**Файлы:**
- Создать: `server/internal/plugins/catalog.go`, `catalog_test.go`, `package_manager.go`, `package_manager_test.go`
- Изменить: `server/internal/plugins/plugins.go` только для registry integration.
- Изменить: `server/internal/app/config.go` только при добавлении отображаемого catalog status/config.

**Интерфейсы:**
- `VerifyCatalog(indexBytes, signatureEnvelope []byte, keys []CatalogKey) (Catalog, error)` проверяет detached Ed25519 signature по точным bytes до JSON parsing.
- `FetchVerifiedArtifact(ctx, asset CatalogAsset) (VerifiedArtifact, error)` допускает только HTTPS URL из verified index, проверяет размер/архитектуру и SHA-256.
- Signed catalog `id` is the platform package name by packaging contract and must match the installed manifest ID; validate `[a-z0-9][a-z0-9-]{0,63}`. `PackageInstaller.Install(ctx, verifiedID, artifact)` uses fixed `opkg install <verified-path>` or `dpkg --install <verified-path>`; `Remove(ctx, verifiedID)` uses fixed `opkg remove <verifiedID>` or `dpkg --remove <verifiedID>`. Only validated IDs from verified catalog/installed state reach args; no shell or request string becomes a command.

- [ ] **Шаг 1: Написать failing tests**

  Использовать test-only Ed25519 key pair. Проверить валидную подпись над exact raw bytes, raw whitespace tamper rejection, unknown key ID, invalid base64/signature, malformed JSON после signature check, hash mismatch, unsupported arch/min_app, reserved builtin ID `rclone`, non-HTTPS/URL not in catalog. Fake package manager доказывает, что ни один отрицательный catalog/metadata сценарий не вызывает runner; package ID из verified catalog совпадает с installed manifest ID; install/remove используют только fixed `opkg`/`dpkg` args и валидированный package ID.

- [ ] **Шаг 2: Проверить RED**

  `go test ./internal/plugins -run 'Test(VerifyCatalog|FetchVerifiedArtifact|PackageInstaller)' -count=1`.
  Ожидается: отсутствует verifier/installer contract.

- [ ] **Шаг 3: Реализовать verification и install pipeline**

  Зафиксировать source `https://raw.githubusercontent.com/tommilevs/Mounvix/main/plugins/index.json` и adjacent `.sig` в code allowlist; тесты запрещают иной host/repository/path. Хранить только public keys; не включать private signing key. До реальных current+next public keys и signed index `CatalogStatus` остаётся read-only, install/update отвергаются. Выбирать только `/opt/bin/opkg` для Entware config path `/opt/etc/mounvix/config.json` или `/usr/bin/dpkg` для Debian `/etc/mounvix/config.json`; неизвестная platform disables package mutations. Перед package-manager call проверять control ID/version/arch против signed catalog и валидировать package ID.

- [ ] **Шаг 4: Проверить GREEN**

  Повторить команду шага 2 и `go test ./internal/plugins -count=1`.
  Ожидается: installer вызывается исключительно для verified artifact, все checksum/signature failures блокируют запуск.

- [ ] **Шаг 5: Локальный commit**

  `git add server/internal/plugins/catalog.go server/internal/plugins/catalog_test.go server/internal/plugins/package_manager.go server/internal/plugins/package_manager_test.go server/internal/plugins/plugins.go server/internal/app/config.go && git commit -m "feat(plugins): verify signed catalog artifacts"`

### Задача 3: JSON-RPC runtime и одноразовый process lifecycle

**Файлы:**
- Создать: `server/internal/plugins/runtime.go`, `runtime_test.go`, `jsonrpc.go`, `jsonrpc_test.go`, `process_unix.go`, `process_windows.go`, `logs.go`, `logs_test.go`.
- Изменить: `server/internal/plugins/manifest.go` только для runtime method validation.

**Интерфейсы:**
- `Runtime.Call(ctx context.Context, pluginID, method string, params json.RawMessage) (json.RawMessage, error)` — общий transport для `plugin.invoke`, `plugin.runJob`, `plugin.handleEvent`, `plugin.renderPage`; shared process gate допускает ровно один plugin/rclone/package child operation, interactive call при занятом gate возвращает `ErrRuntimeBusy`, queued jobs ждут в bounded `JobManager`.
- Transport использует NDJSON: один UTF-8 JSON-RPC 2.0 object на строку, mandatory request IDs, ≤1 MiB frame, один host→plugin outstanding request; reverse `host.log` и `host.settings.get` возвращают только safe output/несекретные settings.
- `LogStore.WriteRun(kind, pluginID, runID string, output []byte) error` и `ReadRun(kind, pluginID, runID string) ([]byte, error)` используют только generated run ID + validated plugin ID; сохраняют `DataDir/logs/plugins/<id>` либо `DataDir/logs/rclone`, не сериализуют raw local path в API, ограничивают 1 MiB/run и rotation 10×1 MiB.

- [ ] **Шаг 1: Написать failing protocol/lifecycle tests**

  Тестировать initialize identity/API mismatch, supported method check, bad JSON-RPC version/id, malformed/oversized frame, unknown method, reverse `host.log`/`host.settings.get` request/response ID correlation, timeout, cancellation, stdout/stderr cap, child exit, socket removal, permission mode `0600`, path traversal и unsupported binary. `LogStoreTest` проверяет 1 MiB/run cap, rotation 10×1 MiB, validated-ID containment и redaction известных секретов. ProcessGate test доказывает, что plugin/rclone child и package-manager operation никогда не запускаются одновременно; дополнительный interactive call при занятом gate получает `ErrRuntimeBusy`. Linux integration helper проходит `initialize` → `invoke` → `runJob`; Windows cross-build проверяется отдельно, Unix integration там может быть помечен skip.

- [ ] **Шаг 2: Проверить RED**

  `go test ./internal/plugins -run 'Test(JSONRPC|Runtime)' -count=1`.
  Ожидается: отсутствуют runtime/protocol APIs или новые assertions не проходят.

- [ ] **Шаг 3: Реализовать одноразовый socket и process runner**

  Socket — непредсказуемое имя под `DataDir/run/plugins`, `0600`, cleanup во всех exits. Запускать manifest-allowed absolute executable без shell, передавать только `MOUNVIX_PLUGIN_ID`, `MOUNVIX_API_VERSION`, `MOUNVIX_SOCKET`, `MOUNVIX_DATA_DIR`; не наследовать secret env без необходимости. Лимиты: 5 s handshake, 30 s interactive, 10 min job, 1 MiB frame/output, per-plugin 10×1 MiB rotating log. Timeout/cancel даёт process 5 s graceful termination, затем force-kill; panic child не должен падать в host.

- [ ] **Шаг 4: Проверить GREEN**

  Повторить команду шага 2, затем `go test ./internal/plugins -count=1`.
  Ожидается: echo helper проходит и при malformed/cancel/timeout cleanup завершён.

- [ ] **Шаг 5: Локальный commit**

  `git add server/internal/plugins/runtime.go server/internal/plugins/runtime_test.go server/internal/plugins/jsonrpc.go server/internal/plugins/jsonrpc_test.go server/internal/plugins/process_unix.go server/internal/plugins/process_windows.go server/internal/plugins/logs.go server/internal/plugins/logs_test.go server/internal/plugins/manifest.go && git commit -m "feat(plugins): run process plugins over unix rpc"`

### Задача 4: Persistent job journal, cron scheduler и shutdown

**Файлы:**
- Создать: `server/internal/plugins/jobs.go`, `jobs_test.go`, `schedule.go`, `schedule_test.go`
- Изменить: `server/internal/app/app.go`, `server/cmd/mounvix-server/main.go`

**Интерфейсы:**
- `JobRecord` хранит `seq`, `run_id`, internal `actor_id`, `kind=plugin|rclone|package`, optional `plugin_id`, `job_id`, `operation`, scheduled slot, minimum non-secret execution payload, status, start/finish, safe outcome/summary. Для rclone `job_id=rclone.sync`, `plugin_id` отсутствует; `kind=package` tracks async install/update/remove lifecycle but never produces hook or mobile inbox events. Idempotency key хранится только как hash вместе с request digest; raw key/secret не сохраняется. Durable `latest_seq` переживает restart/retention; enqueue/running/terminal/cancel state update получает новый seq. Enable/disable remain audit-only.
- `JobStore.Enqueue(ctx, request) (JobRecord, error)`, `MarkRunning(ctx, runID) error`, `Finish(ctx, runID, outcome, summary) error`, `Cancel(ctx, runID) error`, `ListAfter(ctx, afterSeq, limit) (JobPage, error)` атомарно меняют `DataDir/plugin-jobs.json` (temp+rename, mode `0600`). Duplicate `(actor_id, idempotencyKeyHash)` + same request digest возвращает существующий run; тот же key с иным digest → conflict. `JobPage` возвращает `items`, `next_cursor`, `reset`, `oldest_seq`, `latest_seq`; list/details/log APIs не возвращают raw execution payload.
- `ParseSchedule(expr string) (Schedule, error)` принимает ровно пять UTC cron fields; каждый field — `*` или одно число, без lists/ranges/steps. Minute 0–59, hour 0–23, DOM 1–31, month 1–12, DOW 0–6; если DOM и DOW оба ограничены, применяются Vixie OR semantics. `(plugin_id, job_id, scheduled_slot)` уникален.
- `JobManager` принимает по одному инжектированному `JobExecutor` для kind `plugin|rclone|package`; `Start(ctx)` запускает bounded queue ≤100 и один process gate/concurrency=1, execution ≤10 min; `Close()` отменяет очередь/child, ждёт до 5 s graceful termination, затем force-kill и закрывает workers.

- [ ] **Шаг 1: Написать failing tests**

  Тестировать расписание на границах и невалидные поля; duplicate schedule slot не запускается повторно; очередь 101-го job отклоняется предсказуемой ошибкой; смешанная plugin/rclone/package очередь никогда не запускает больше одной операции одновременно; state queued переживает restart, interrupted running превращается в terminal; parse-error journal не приводит к пустому новому store; retention ≤1000/30d; concurrent append не теряет записи; `seq` монотонно растёт на enqueue/state transitions, переживает trim/restart, а stale cursor получает `reset` без переиспользования seq; disable блокирует новые/queued jobs, активный child получает cancel, после ровно 5 s force-kill, все затронутые runs получают terminal `cancelled`. `Idempotency-Key` повтор с тем же actor/request возвращает тот же run ID, а повтор ключа с другим digest даёт conflict.

- [ ] **Шаг 2: Проверить RED**

  `go test ./internal/plugins -run 'Test(JobStore|JobManager|Schedule)' -count=1`.

- [ ] **Шаг 3: Реализовать durable job flow**

  Сохранять running state до запуска child process. На завершении сначала атомарно писать terminal run record; потом вызывать outcome publisher из задачи 5. После рестарта queued jobs сохраняются, running помечаются interrupted; startup reconciliation повторно публикует отсутствующие outcomes без дубликатов. Context менеджера передать из App; добавить `App.Close()` и вызвать его из graceful server shutdown path в `main.go`; закрытие запрещает новые jobs, даёт активному process 5 s завершиться и затем force-kill до выхода, не оставляя работающих plugin jobs.

- [ ] **Шаг 4: Проверить GREEN**

  Повторить тесты шага 2 и `go test ./internal/app -run 'Test.*(Shutdown|PluginJob)' -count=1`.
  Ожидается: tests проходят, а закрытие App завершает test worker/process.

- [ ] **Шаг 5: Локальный commit**

  `git add server/internal/plugins/jobs.go server/internal/plugins/jobs_test.go server/internal/plugins/schedule.go server/internal/plugins/schedule_test.go server/internal/app/app.go server/cmd/mounvix-server/main.go && git commit -m "feat(plugins): persist and schedule plugin jobs"`

### Задача 5: Hook journal, WebDAV/backup producers и safe rclone jobs

**Файлы:**
- Создать: `server/internal/plugins/hooks.go`, `hooks_test.go`, `notifications.go`, `notifications_test.go`.
- Изменить: `server/internal/app/dav.go`, `server/internal/app/backup.go`, `server/internal/backup/backup.go`, `server/internal/plugins/plugins.go`, `server/internal/app/plugins.go`, `server/internal/app/config.go` (optional `rclone_source_root`).

**Интерфейсы:**
- `HookStore.Append(event HookEvent, subscriberIDs []string) error`, `Pending(pluginID string) ([]HookDelivery, error)`, `MarkDelivered(eventID, pluginID string) error` сохраняет `DataDir/plugin-hook-events.json` и per-subscriber delivery state; dispatcher отмечает delivery только после успешного `plugin.handleEvent`.
- `NotificationStore.AppendJobOutcome(run JobRecord) (NotificationEvent, error)` создаёт deterministic ID из `(run_id, outcome)` и сохраняет только `kind=plugin|rclone` outcomes в `DataDir/plugin-notifications.json`; package lifecycle outcomes остаются только в audit journal и никогда не создают mobile inbox event; durable `latest_seq` high-watermark хранится отдельно от retained items, поэтому cleanup никогда не переиспользует seq. `ListPage(userID string, after, before *int64, limit int) (NotificationPage, error)` формирует cursor contract; `MarkRead(userID, eventID string) error` durable/idempotently обновляет `read_by`; `Subscribe(buffer int) (<-chan NotificationEvent, func())` выдаёт bounded live stream только после durable append и отключает slow subscriber без блокировки producer.
- Config `rclone_source_root` (empty by default) is an explicit canonical allow-root; empty/missing/non-directory disables new rclone runs. `RcloneJobRequest{source_path, remote_name, destination_path, confirmed}` requires a relative source within that root (resolve symlinks and verify containment), `remote_name` exactly from `rclone listremotes`, and a safe relative target path. `RcloneAdapter.ListRemotes(ctx)` returns names only with a 5 s timeout; `RunSync(ctx, request) (RunResult, error)` invokes `rclone sync` via fixed `exec.CommandContext` arguments, no shell, ≤10 min and ≤1 MiB output; sync requires `confirmed:true`. HTTP handler only validates/enqueues `kind=rclone` in the same `JobManager` (global concurrency=1); runner uses the shared process gate, never runs synchronously.

- [ ] **Шаг 1: Написать failing tests**

  Проверить успешный WebDAV PUT даёт один `upload.done`, failed PUT не даёт его; terminal backup report даёт один `backup.done`; `file.indexed` отклоняется; plugin job outcome не подписывает сам себя; event delivery at-least-once дедуплицируется на plugin по `event_id`; crash после durable run до append исправляется reconciliation; malformed journal сохраняется для диагностики и отключает соответствующий inbox без reset. Notification tests также проверяют duplicate terminal outcome, монотонность `latest_seq` после retention cleanup/restart и корректный reset при gap. Fake-rclone tests: только known remotes, безопасные relative paths, no shell, output cap/secret redaction, timeout, destructive `sync` требует явного confirmation.

- [ ] **Шаг 2: Проверить RED**

  `go test ./internal/plugins ./internal/app -run 'Test(Hook|Notification|Rclone|DAV|Backup)' -count=1`.

- [ ] **Шаг 3: Реализовать durable publishers и producers**

  Журналы сериализуются mutex + atomic temp-file rename, retention 1000/30 days. При hook overflow сначала удалить подтверждённые доставки; если undelivered event необходимо отбросить, увеличить видимый `hook_overflow_count`. Ошибки best-effort `upload.done`/`backup.done` не меняют успешный результат основной операции. Wrap DAV response и публиковать hook только после успешного 2xx PUT. Backup callback вызывать после durable terminal report, вне manager lock. Каждый install/update/enable/disable/remove/run записывает safe audit intent/result в `plugin-audit.json` (actor/action/plugin/run/outcome; без path/output/secrets); job runs дополнительно остаются в `plugin-jobs.json`. Job outcome сначала terminal journal, затем отдельно notifications и hooks; errors оставлять видимыми, но не выдавать неподтверждённые WS события.

- [ ] **Шаг 4: Проверить GREEN**

  Повторить команду шага 2 и `go test -race ./internal/plugins ./internal/backup ./internal/app`.
  Ожидается: event IDs устойчивы через restart; notification journal не содержит upload/backup hooks; rclone не принимает arbitrary remote/path.

- [ ] **Шаг 5: Локальный commit**

  `git add server/internal/plugins/hooks.go server/internal/plugins/hooks_test.go server/internal/plugins/notifications.go server/internal/plugins/notifications_test.go server/internal/plugins/plugins.go server/internal/app/dav.go server/internal/app/backup.go server/internal/app/plugins.go server/internal/app/config.go server/internal/backup/backup.go && git commit -m "feat(plugins): publish durable job and hook events"`

### Задача 6: Admin notification REST API, WebSocket и auth/Origin

**Файлы:**
- Создать: `server/internal/app/notifications.go`, `notifications_test.go`, `server/internal/app/security_origin.go`, `security_origin_test.go`
- Изменить: `server/internal/app/app.go`, `auth.go`, `config.go`, `panel.go` (только route/login integration).
- API contract tests используют: `server/internal/app/app_test.go` test app + временный DataDir.

**Интерфейсы:**
- `GET /api/v1/notifications?after=<seq>&limit=50` (ascending catch-up); `GET ...?before=<seq>&limit=50` (descending history); без cursor — последние по убыванию. `after`/`before` взаимоисключающие, `1 <= limit <= 100`.
- Ответ содержит `items`, `next_cursor`, `before_cursor`, `reset`, `oldest_seq`, `latest_seq`, `unread_count`; item: `event_id`, `seq`, `created_at`, `kind`, safe `summary`, relative `target_route`, per-user `is_read`.
- `POST /api/v1/notifications/{event_id}/read` идемпотентно возвращает 204; unknown event 404. `GET /api/v1/notifications/ws` отправляет только `{type,event_id,seq}`.
- При `PublicBasePath=/mounvix` `App.ServeHTTP` принимает те же routes только под `/mounvix`, strip-ит prefix до `mux`; `a.routePath(path)` генерирует panel links/forms/assets/redirects/WS URLs с prefix, cookie `Path` совпадает с ним. `X-Forwarded-Prefix` не меняет routing.

- [ ] **Шаг 1: Написать API contract tests**

  Через реальный `httptest` app проверить exact required JSON keys/types, `Content-Type`, `Cache-Control: no-store`, pagination/defaults/invalid cursors, reset below retention/above latest, valid/unknown read, login/invalid login/expired session, 401/403 role boundary, same-origin mutation acceptance for legacy `/plugins`/`/api/v1/plugins`, new plugin/rclone/job routes and mark-read, foreign/null/missing Origin rejection для browser mutations/WS и foreign Origin rejection для inbox GET, event isolation per user. Missing Origin на browser GET разрешать только при строгом same-origin `Sec-Fetch-Site`/Referer; native client всегда присылает Origin. При `PublicBasePath=/mounvix` проверить prefixed login/API/WS routes, redirect, cookie `Path`, rejection unprefixed sensitive route и игнорирование подложенного `X-Forwarded-Prefix`. WS client должен получать только ID/seq; slow client отключается, REST catch-up восстанавливает события.

- [ ] **Шаг 2: Проверить RED**

  `go test ./internal/app -run 'Test(NotificationsAPI|NotificationsWebSocket|OriginGuard|LoginReturnRoute)' -count=1`.

- [ ] **Шаг 3: Реализовать handlers и cookie/Origin boundary**

  Все plugin/rclone mutations, включая существующие `/plugins` forms и state-changing `/api/v1/plugins` calls, плюс notification mark-read — admin-only и требуют exact same-origin `Origin`; missing/null/foreign Origin отклоняется, Referer fallback запрещён. WebSocket проверяет exact Origin до upgrade и действующую admin `mvx` session. Inbox GET endpoints admin-only; foreign/null Origin всегда отклоняется, а при отсутствующем Origin требуется строгий same-origin `Sec-Fetch-Site` или Referer; native Android GET добавляет Origin явно. Не включать CORS. Не полагаться на `X-Forwarded-Proto`; `public_scheme=https` явно включает Secure cookie за TLS terminator, иначе `Secure` выставлять только при `r.TLS != nil`. Cookie Path равен `PublicBasePath` (или `/` при пустом). Login `next` принимает только safe relative route под `PublicBasePath`; исключить `//`, backslash, absolute URL и path escape.

  Persist `read_by` per user. Если `after < oldest_seq-1` или `after > latest_seq`, вернуть `reset:true`, пустой `items`, `next_cursor=latest_seq`; если cursor равен latest — пустая страница без reset. Переполненную WS очередь закрывать, не блокировать producer.

- [ ] **Шаг 4: Проверить GREEN**

  Повторить тесты шага 2 и `go test -race ./internal/app`.
  Ожидается: все response shapes/statuses/headers и access boundaries совпадают с contract; WS payload не включает summary/logs/secrets.

- [ ] **Шаг 5: Локальный commit**

  `git add server/internal/app/notifications.go server/internal/app/notifications_test.go server/internal/app/security_origin.go server/internal/app/security_origin_test.go server/internal/app/app.go server/internal/app/auth.go server/internal/app/config.go server/internal/app/panel.go && git commit -m "feat(api): expose admin plugin job inbox"`

### Задача 7: Единая Plugins/Inbox web UI, статические plugin pages и итоговые build gates

**Файлы:**
- Создать: `server/internal/app/plugin_jobs_api.go`, `plugin_jobs_api_test.go`, `plugins_ui_test.go`, `assets/notifications.js`.
- Изменить: `server/internal/app/plugins.go`, `panel.go`, `panel_assets.go`, `app.go` (только routes).
- Изменить существующие тесты: `server/internal/app/panel_assets_test.go`, `app_test.go` для assets, management API и prefixed route contract.

**Интерфейсы:**
- `GET /plugins` и `GET /notifications` показывают admin UI; все handler-ы требуют admin (authenticated non-admin → 403). `GET /api/v1/plugins` сохраняет legacy collection response. Legacy `POST /api/v1/plugins` toggle и `/plugins` forms остаются admin+exact-Origin guarded; `rclone_sync` принимает только relative source внутри `rclone_source_root`, exact listed `remote_name` + safe relative destination, `confirmed:true` и idempotency key; ставит async job, не возвращает process output. Arbitrary path/URL отклоняется.
- Management API: `GET /api/v1/plugin-catalog`; `GET /api/v1/plugin-installations` and `GET /api/v1/plugin-installations/{id}` expose package source/version/state, separate package/legacy enabled state, shadowed legacy fallback status, and pending package operation; idempotent `PATCH /api/v1/plugins/{id}` с `{source:"package"|"legacy"|"builtin", enabled:bool}` меняет source-specific persisted state; package defaults disabled, hidden legacy state stays preserved; `PUT /api/v1/plugin-installations/{id}` с exact `{version, confirmed:true}` и `Idempotency-Key` — 200 no-op если version уже установлена, 202 + existing/new `run_id` если package operation queued/running; same key/body returns same run, key reused with a different digest → 409; тот же desired version во время pending возвращает тот же run, другая версия → 409. `DELETE /api/v1/plugin-installations/{id}` требует `Idempotency-Key` и ставит audited package-remove job (202; повтор с тем же ключом возвращает тот же run; 204 если package отсутствует), 409 пока package enabled/has active job; если удаление откроет previously enabled legacy plugin, require `{confirmed_legacy_fallback:true}` else 409; удаляет только package, никогда plugin data. Installer принимает только подписанную catalog version, arbitrary URL отсутствует; install/update/remove выполняет fixed package-manager args в `kind=package` JobRecord.
- Job/rclone API: `GET /api/v1/jobs?after=<seq>&limit=50` (ascending updates; no cursor → latest page), `GET /api/v1/jobs/{run_id}` (safe metadata; includes package lifecycle status), `GET /api/v1/jobs/{run_id}/logs` (admin-only, bounded/redacted, plugin/rclone only; package jobs return 404 `log_unavailable` and expose only safe summary; never exposes filesystem path), idempotent `POST /api/v1/jobs/{run_id}/cancellations`, `POST /api/v1/plugins/{plugin_id}/jobs/{job_id}/runs` → 202 + run_id, `GET /api/v1/rclone-remotes`, `POST /api/v1/rclone-jobs` → 202 + run_id; plugin job-run and rclone POST require `Idempotency-Key` (same key/request → same run; same key/different digest → 409). `POST /api/v1/rclone-jobs` body is `{source_path: relative, remote_name, destination_path: relative, confirmed:true}`; empty `rclone_source_root` → `409 rclone_disabled`; source/destination resolve inside allowed root/remote namespace, only `listremotes` names accepted. `POST /api/v1/plugins/{plugin_id}/jobs/{job_id}/runs` accepts empty body in v1. `sync` always requires explicit `confirmed:true`. `JobPage` stale cursor returns `reset:true` and current `latest_seq`, without sequence reuse. A catalog-dependent install/update request against an unavailable/untrusted catalog returns `409 catalog_read_only`; disable/remove of an already validated installation remains available.
- Каждая mutation проходит admin+exact-Origin guard и durable AuditStore intent/result; job enqueue/cancel — также JobStore. Новые JSON APIs используют единый error shape `{error:{code,message}}` и `Cache-Control: no-store`: 400 invalid input, 401 unauthenticated, 403 role/Origin, 404 unknown resource, 409 state/idempotency/catalog conflict, 413 oversized body, 503 unavailable/corrupt dependency; messages не раскрывают command, absolute path, stdout/stderr или secrets. Responses/logs bounded; inbox/OS notifications никогда не содержат stdout/stderr/local paths.
- Plugin pages загружаются только после auth в sandbox iframe без `allow-same-origin`, top navigation и доступа к parent DOM; v1 страницы не исполняют plugin JS.

- [ ] **Шаг 1: Написать UI/route tests**

  Проверить admin-only access (не-admin получает 403), package catalog/current states, explicit capability/root warning, install/update confirmation, enabled/running/failed states, source-specific package/legacy/builtin toggle persistence (including built-in rclone), same-ID package defaults disabled while preserving a shadowed legacy enabled ID, confirmed fallback before uninstall, audit intent/result для install/update/enable/disable/remove/run (включая failed attempt), jobs API pagination/reset/cancel/log role boundary, rclone remotes allowlist и destructive confirmation, plugin page iframe attributes, safe relative `target_route`, unread badge/history/reset. `PUT` exact version уже установлен → 200 no-op; повтор того же queued request → тот же run; другая version пока pending → 409; unsigned/unavailable catalog → install/update 409 read-only while disable/remove remain available for validated installations; `DELETE` absent idempotent, enabled/running → 409. POST idempotency same key/request → same run, same key/different digest → 409; legacy `/api/v1/plugins` rejects arbitrary paths/URLs. Inbox item не содержит stdout/stderr/local/absolute path; plugin/rclone logs bounded/redacted; package log endpoint returns 404 with safe summary only.

- [ ] **Шаг 2: Проверить RED**

  `go test ./internal/app -run 'Test(PluginsPage|PluginsManagementAPI|PluginJobsAPI|RcloneJobsAPI|NotificationsPage|PluginIframe|RcloneConfirmation)' -count=1`.

- [ ] **Шаг 3: Реализовать templates/assets и lifecycle routes**

  Не добавлять отдельные Compose/admin UI. Все panel URLs, forms, assets, redirects и WS URL строить через `PublicBasePath`/route helper, не доверять forwarded prefix. Catalog install/update требует видимого имени/publisher/version/architecture/hash/capabilities и явного подтверждения; arbitrary URL field отсутствует. Перед каждой lifecycle mutation durable audit intent обязателен; после действия добавляется terminal result. Если intent не записан, действие не выполнять; если не записан terminal result, вернуть ошибку и оставить intent для диагностики, не показывая ложный успех. Disable немедленно блокирует новые/queued jobs, отменяет активный вызов, ждёт 5 s graceful termination и затем force-kill; каждое затронутое run получает cancelled terminal record/event. Delete допускается только после остановки активного процесса и не очищает plugin data. `/notifications` показывает только безопасные job outcomes и unread badge; Jobs view включает run ID/outcome из persistent journal. JS подключает same-origin WS только пока `document.visibilityState === "visible"`, закрывает его при background/logout и после reconnect делает REST cursor catch-up с bounded backoff.

- [ ] **Шаг 4: Проверить GREEN и сборки**

  Из Bash/WSL в `server/`: `go test ./... && go test -race ./... && go vet ./... && go build ./... && GOOS=linux GOARCH=amd64 go build -o /tmp/mounvix-amd64 ./cmd/mounvix-server && GOOS=linux GOARCH=arm64 go build -o /tmp/mounvix-arm64 ./cmd/mounvix-server`.
  Ожидается: PASS; новые зависимости не добавлены. После проверки удалить только созданные `/tmp/mounvix-amd64` и `/tmp/mounvix-arm64`.

- [ ] **Шаг 5: Локальный commit**

  `git add server/internal/app/plugin_jobs_api.go server/internal/app/plugin_jobs_api_test.go server/internal/app/plugins_ui_test.go server/internal/app/assets/notifications.js server/internal/app/plugins.go server/internal/app/panel.go server/internal/app/panel_assets.go server/internal/app/app.go server/internal/app/panel_assets_test.go server/internal/app/app_test.go && git commit -m "feat(plugins): add admin catalog and job inbox UI"`

## Проверка M7 перед handoff

- `cd server && go test ./... && go test -race ./... && go vet ./... && go build ./...` и Linux amd64/arm64 cross-builds; `gofmt -d` по изменённым Go-файлам пустой; если `golangci-lint` уже доступен, `golangci-lint run ./...` проходит (не добавлять его как product dependency).
- API tests используют настоящий `app.New` с temp DataDir, а не mock самого server/journal; package manager/rclone/third-party processes заменяются только фейковыми runners.
- Проверены raw-byte signature verification, exact path containment, roles/Origin, recovery после crash, retention и bounded memory/queue/output.
- Before production catalog enablement: owner-supplied current+next public key fingerprints проверены; private signing material остаётся только в release secret store.
- Никакой LXC server binary/config update, Mounvix push/merge или external push relay не входят в этот план.
