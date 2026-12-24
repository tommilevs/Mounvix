package app

import (
	"net/http"
)

const guardedToolsMaxRoots = 64

type guardedToolsView struct {
	*view
	ToolRoots                  []string
	ZIP, Rename, Usage, Search bool
}

func (a *App) guardedToolsRoots(r *http.Request, cfg Config) []string {
	// The browser UI requires the existing session-bound CSRF token. Native
	// API sessions remain compatible with their existing API contracts only.
	if !cfg.GuardedZIPEnabled && !cfg.GuardedRenamePreviewEnabled && !cfg.GuardedUsageMapEnabled && !cfg.GuardedMetadataSearchEnabled || a.browserCSRFToken(r) == "" {
		return nil
	}
	roots := make([]string, 0, guardedToolsMaxRoots)
	for _, rt := range cfg.Roots {
		if len(roots) >= guardedToolsMaxRoots {
			break
		}
		if rt.VolumeGuard == nil || rt.Path != rt.VolumeGuard.MountPoint || rt.VolumeGuard.Validate() != nil || rt.Name == "" || !validRenameText(rt.Name, 128) {
			continue
		}
		if a.guardedZIPPermission(r, rt.Name) == http.StatusOK {
			roots = append(roots, rt.Name)
		}
	}
	return roots
}
func (a *App) handleGuardedToolsPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", 405)
		return
	}
	cfg := a.configSnapshot()
	roots := a.guardedToolsRoots(r, cfg)
	if len(roots) == 0 {
		http.NotFound(w, r)
		return
	}
	v := &guardedToolsView{view: a.viewFor(r), ToolRoots: roots, ZIP: cfg.GuardedZIPEnabled, Rename: cfg.GuardedRenamePreviewEnabled, Usage: cfg.GuardedUsageMapEnabled, Search: cfg.GuardedMetadataSearchEnabled}
	if v.User == nil || v.CSRF == "" {
		http.NotFound(w, r)
		return
	}
	v.Title = "Guarded file tools"
	if v.Lang == "ru" {
		v.Title = "Безопасные инструменты файлов"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; connect-src 'self'")
	if e := a.tmpl.ExecuteTemplate(w, "guardedTools.html", v); e != nil {
		http.Error(w, "template error", 500)
	}
}
func (a *App) handleGuardedToolsScript(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", 405)
		return
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	servePanelAsset(w, "assets/guarded-tools.js", "text/javascript; charset=utf-8")
}

const guardedToolsHTML = `{{define "guardedTools.html"}}{{template "head.html" .}}
<h1>{{.Title}}</h1>
<p>{{if eq .Lang "ru"}}Только чтение. Выберите доступную защищённую папку и введите относительные пути. Результаты не являются снимком диска.{{else}}Read-only tools. Select an authorized guarded root and enter relative paths. Results are not a filesystem snapshot.{{end}}</p>
<div id="guarded-tools" data-lang="{{.Lang}}">
<label for="tool-root">{{if eq .Lang "ru"}}Защищённая папка{{else}}Guarded root{{end}}</label>
<select id="tool-root" required>{{range .ToolRoots}}<option value="{{.}}">{{.}}</option>{{end}}</select>
<noscript>{{if eq .Lang "ru"}}Для этих форм нужен локальный сценарий страницы.{{else}}These forms require the local page script.{{end}}</noscript>
<section class="card">
<h2>{{if eq .Lang "ru"}}Безопасный текстовый просмотр{{else}}Inert text preview{{end}}</h2>
<p>{{if eq .Lang "ru"}}Только поддерживаемый обычный текст до 64 КиБ. HTML, SVG и PDF не исполняются.{{else}}Supported plain text only, up to 64 KiB. HTML, SVG and PDF are not rendered.{{end}}</p>
<form data-tool="preview" data-endpoint="{{route "/api/v1/preview/text"}}" method="post" action="{{route "/file-tools"}}">
<label>{{if eq .Lang "ru"}}Относительный путь файла{{else}}Relative file path{{end}}<input name="path" maxlength="512" required placeholder="docs/readme.txt"></label>
<button type="submit">{{if eq .Lang "ru"}}Подготовить ссылку{{else}}Prepare link{{end}}</button>
<a data-preview-link hidden target="_blank" rel="noopener noreferrer" referrerpolicy="no-referrer">{{if eq .Lang "ru"}}Открыть текст{{else}}Open text{{end}}</a>
<p data-status role="status" aria-live="polite"></p>
</form>
</section>
{{if .ZIP}}<section class="card"><h2>ZIP (STORE)</h2>
<p>{{if eq .Lang "ru"}}До 32 файлов, один относительный путь на строку. Эта форма создаёт только JSON-запрос, не загружает архив. Для подтверждённой загрузки нужен клиент, проверяющий чистый EOF и HTTP-трейлер X-Mounvix-Archive-Status: complete.{{else}}Up to 32 files, one relative path per line. This form prepares only a JSON request, not an archive download. A confirmed transfer requires a client that checks clean EOF and the HTTP trailer X-Mounvix-Archive-Status: complete.{{end}}</p>
<form data-tool="zip-manifest" method="post" action="{{route "/file-tools"}}">
<p><code>{{route "/api/v1/archive/zip"}}</code></p>
<label>{{if eq .Lang "ru"}}Выбранные файлы{{else}}Selected files{{end}}<textarea name="paths" rows="4" maxlength="16416" required placeholder="docs/a.txt"></textarea></label>
<button type="submit">{{if eq .Lang "ru"}}Подготовить JSON{{else}}Prepare JSON{{end}}</button>
<p data-status role="status" aria-live="polite"></p><pre data-output tabindex="0" aria-label="{{if eq .Lang "ru"}}Результат JSON (точные значения){{else}}JSON result (exact values){{end}}"></pre>
</form></section>{{end}}
{{if .Rename}}<section class="card"><h2>{{if eq .Lang "ru"}}Предпросмотр переименования{{else}}Rename dry-run{{end}}</h2>
<p>{{if eq .Lang "ru"}}До 64 выбранных файлов или каталогов. Никаких изменений.{{else}}Up to 64 selected files or directories. No changes are made.{{end}}</p>
<form data-tool="rename" data-endpoint="{{route "/api/v1/rename/preview"}}" method="post" action="{{route "/file-tools"}}">
<label>{{if eq .Lang "ru"}}Пути{{else}}Paths{{end}}<textarea name="paths" rows="4" maxlength="32832" required></textarea></label>
<label>{{if eq .Lang "ru"}}Правило{{else}}Rule{{end}}<select name="operation"><option value="prefix">{{if eq .Lang "ru"}}Префикс{{else}}Prefix{{end}}</option><option value="suffix">{{if eq .Lang "ru"}}Суффикс{{else}}Suffix{{end}}</option><option value="replace">{{if eq .Lang "ru"}}Заменить текст{{else}}Literal replacement{{end}}</option></select></label>
<label>{{if eq .Lang "ru"}}Текст{{else}}Text{{end}}<input name="text" maxlength="64" required></label>
<label>{{if eq .Lang "ru"}}Замена (только для правила замены){{else}}Replacement (replace only){{end}}<input name="replacement" maxlength="64"></label>
<button type="submit">{{if eq .Lang "ru"}}Предпросмотр{{else}}Preview{{end}}</button>
<p data-status role="status" aria-live="polite"></p><pre data-output tabindex="0" aria-label="{{if eq .Lang "ru"}}Результат JSON (точные значения){{else}}JSON result (exact values){{end}}"></pre>
</form></section>{{end}}
{{if .Usage}}<section class="card"><h2>{{if eq .Lang "ru"}}Использование диска{{else}}Logical usage map{{end}}</h2>
<p>{{if eq .Lang "ru"}}Выбранный подкаталог, не весь диск. Логические байты по путям, не физическое место. Частичный результат не означает нулевой размер.{{else}}Selected subdirectory, not the whole disk. Logical bytes per path, not physical allocation. Partial results do not imply zero size.{{end}}</p>
<form data-tool="usage" data-endpoint="{{route "/api/v1/usage/map"}}" method="post" action="{{route "/file-tools"}}">
<label>{{if eq .Lang "ru"}}Подкаталог{{else}}Subdirectory{{end}}<input name="subtree" maxlength="512" required placeholder="documents"></label>
<button type="submit">{{if eq .Lang "ru"}}Проверить{{else}}Inspect{{end}}</button>
<p data-status role="status" aria-live="polite"></p><pre data-output tabindex="0" aria-label="{{if eq .Lang "ru"}}Результат JSON (точные значения){{else}}JSON result (exact values){{end}}"></pre>
</form></section>{{end}}
{{if .Search}}<section class="card"><h2>{{if eq .Lang "ru"}}Поиск по метаданным{{else}}Metadata search{{end}}</h2>
<p>{{if eq .Lang "ru"}}Только непосредственные элементы выбранного подкаталога. Укажите хотя бы один фильтр; даты RFC3339 с часовым поясом.{{else}}Immediate entries only in the selected subdirectory. Specify at least one filter; dates are RFC3339 with a time zone.{{end}}</p>
<form data-tool="search" data-endpoint="{{route "/api/v1/search/metadata"}}" method="post" action="{{route "/file-tools"}}">
<label>{{if eq .Lang "ru"}}Подкаталог{{else}}Subdirectory{{end}}<input name="subdir" maxlength="512" required placeholder="documents"></label>
<label>{{if eq .Lang "ru"}}Тип{{else}}Type{{end}}<select name="kind"><option value="">{{if eq .Lang "ru"}}Любой{{else}}Any{{end}}</option><option value="file">{{if eq .Lang "ru"}}Файл{{else}}File{{end}}</option><option value="directory">{{if eq .Lang "ru"}}Каталог{{else}}Directory{{end}}</option></select></label>
<label>{{if eq .Lang "ru"}}Расширение без точки{{else}}Extension without dot{{end}}<input name="extension" maxlength="16"></label>
<label>{{if eq .Lang "ru"}}Часть имени{{else}}Name contains{{end}}<input name="name_contains" maxlength="64"></label>
<label>{{if eq .Lang "ru"}}Минимум байт{{else}}Minimum bytes{{end}}<input name="min_bytes" maxlength="16" inputmode="numeric"></label>
<label>{{if eq .Lang "ru"}}Максимум байт{{else}}Maximum bytes{{end}}<input name="max_bytes" maxlength="16" inputmode="numeric"></label>
<label>{{if eq .Lang "ru"}}Изменено с (включительно){{else}}Modified from (inclusive){{end}}<input name="modified_after" maxlength="40" placeholder="2026-01-01T00:00:00Z"></label>
<label>{{if eq .Lang "ru"}}Изменено до (исключая){{else}}Modified before (exclusive){{end}}<input name="modified_before" maxlength="40" placeholder="2026-12-31T00:00:00Z"></label>
<button type="submit">{{if eq .Lang "ru"}}Найти{{else}}Search{{end}}</button>
<p data-status role="status" aria-live="polite"></p><pre data-output tabindex="0" aria-label="{{if eq .Lang "ru"}}Результат JSON (точные значения){{else}}JSON result (exact values){{end}}"></pre>
</form></section>{{end}}
</div><script src="{{route "/guarded-tools.js"}}" defer></script>
{{template "foot.html" .}}{{end}}`
