# plugins/ — плагины Mounvix (этап M7)

Формат: `<id>/plugin.json` (манифест: метаданные, capabilities, menu, settings_schema, pages, jobs, hooks) + статические `pages/*.html` для декларативных плагинов или исполняемый файл для процесс-плагинов (JSON-RPC по unix-сокету). Каталог-реестр: `index.json`. Примеры: hello (декларативный), echo (процесс), rclone-backup.

`system-metrics/` — доверенный процесс-плагин v0.1.0 для Entware `aarch64-3.10`: только read-only CPU/load/RAM snapshot, hourly job. Установка доступна исключительно из подписанного каталога; подпись текущим ключом формируется GitHub Actions после merge в `main`.
