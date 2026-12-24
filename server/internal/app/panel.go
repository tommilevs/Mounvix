package app

import (
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/version"
)

func stringsRU() map[string]string {
	return map[string]string{
		"login": "Вход", "username": "Логин", "password": "Пароль", "signin": "Войти",
		"nav_overview": "Обзор", "nav_folders": "Доступ к папкам", "nav_users": "Пользователи",
		"nav_shares": "Шары", "nav_media": "Медиа", "nav_backup": "Бэкап", "nav_regs": "Заявки", "nav_plugins": "Плагины", "nav_notifications": "Уведомления", "nav_ai": "AI", "nav_settings": "Настройки", "nav_logs": "Логи", "nav_stats": "Статистика", "logout": "Выход",
		"overview": "Обзор", "version": "Версия", "uptime": "Аптайм", "roots": "Папки",
		"users": "Пользователи", "sessions": "Сессии", "audit": "Аудит",
		"folders": "Доступ к папкам", "name": "Имя", "path": "Путь", "readonly": "Только чтение",
		"your_perm":   "Ваши права",
		"create_user": "Создать пользователя", "new_password": "Новый пароль", "role": "Роль",
		"apply": "Применить", "reset": "Сбросить пароль", "disable": "Отключить", "enable": "Включить",
		"lang": "Язык", "save": "Сохранить", "settings": "Настройки", "logs": "Логи", "time": "Время", "action": "Действие",
		"info": "Информация", "stats": "Статистика", "total_users": "Пользователей",
		"total_roots": "Папок", "total_sessions": "Активных сессий", "audit_events": "Событий аудита",
		"http_long_title": "HTTP за сутки и неделю", "http_long_note": "Запросы и ошибки за полностью наблюдавшиеся минуты работы. Нулевой трафик отличим от пропусков; первый и незавершённый интервалы не включены. Контрольная запись раз в 15 минут.", "http_long_avg": "Среднее за наблюдавшуюся минуту", "http_long_requests": "Запросы", "http_long_errors": "Ошибки 5xx",
		"telemetry_title": "Нагрузка HTTP", "telemetry_requests": "Запросы", "telemetry_active": "Активные запросы", "telemetry_client_errors": "Ответы 4xx", "telemetry_server_errors": "Ошибки 5xx", "telemetry_in": "Прочитано из тел, байт", "telemetry_out": "Записано в тела, байт", "telemetry_runtime_memory": "Память Go (МиБ, не RSS)", "telemetry_goroutines": "Горутины Go", "telemetry_history": "Запросы и ошибки 5xx за последние 60 минут", "telemetry_note": "С начала работы процесса; без WebSocket. Процентили — верхние границы интервалов. История в памяти, сбрасывается при рестарте. Линии: запросы и 5xx.", "telemetry_peak": "Пик запросов в минуту", "telemetry_observed": "Минут наблюдения",
		"host_rollup_title": "Долговременная история CPU и RAM", "host_rollup_note": "Среднее доступных минутных снимков за 15 минут (24 часа) и час (7 дней). Пропуски не заполняются нулём. Контрольная запись раз в 15 минут и при штатном завершении; при внезапном отключении последние снимки могут потеряться.", "host_rollup_day": "24 часа, интервалы 15 минут", "host_rollup_week": "7 дней, интервалы 1 час", "host_rollup_waiting": "Ожидаем запись истории", "host_rollup_saved": "История сохранена", "host_rollup_failed": "Не удалось записать историю", "host_rollup_blocked": "Существующий файл истории недоступен или повреждён; сохранён без изменений", "host_rollup_buckets": "Интервалов с данными", "host_rollup_samples": "Минутных снимков",
		"host_capacity_rollup_title": "История ёмкости локальных дисков", "host_capacity_rollup_note": "Последнее наблюдаемое значение за интервал и минимум доступного места. Пропуски неизвестны; поколения монтирования не объединяются. Новое поколение после пропуска, смены идентификатора или перезапуска. Сохранение раз в 15 минут и при штатном завершении.", "host_capacity_rollup_min": "Минимум доступно, ГиБ", "host_capacity_rollup_exact": "Точные байты (всего / свободно / доступно / минимум доступно)",
		"host_capacity_disabled": "Сбор ёмкости отключён", "host_capacity_title": "Ёмкость локальных дисков", "host_capacity_note": "Только локальные файловые системы, проверка монтирования в фоне. Не суммируется. Доступно — без зарезервированных блоков.", "host_capacity_mount": "Точка монтирования", "host_capacity_fs": "Файловая система", "host_capacity_total": "Всего, ГиБ", "host_capacity_used": "Занято, ГиБ", "host_capacity_free": "Свободно, ГиБ", "host_capacity_available": "Доступно, ГиБ",
		"host_io_title": "Диски и сеть", "host_io_note": "Скорость по изменению счётчиков за фактический интервал между снимками. Без суммирования устройств и интерфейсов: логические и физические счётчики могут пересекаться. Пропуски и сбросы не считаются нулевой скоростью. История 60 минут, в памяти.", "host_io_disk": "Диски (МиБ/с)", "host_io_network": "Сеть (Мбит/с)", "host_io_read": "Чтение", "host_io_write": "Запись", "host_io_rx": "Приём", "host_io_tx": "Передача", "host_io_partial": "Часть счётчиков недоступна или ограничена", "host_io_peak": "Верхняя граница шкалы", "host_io_select": "Выбрать графики",
		"host_io_rollup_title": "Долговременная история дисков и сети", "host_io_rollup_note": "Средняя скорость взвешена по наблюдаемым фактическим интервалам. Пропуски не нули; устройства не суммируются. До восьми серий каждого типа; наблюдаемые пропуски, сбросы, смена идентичности и перезапуски разделяют серии. Сеть учитывается по наблюдаемому ifindex. Контрольная запись раз в 15 минут и при штатном завершении.", "host_io_rollup_current": "Текущая наблюдаемая серия", "host_io_rollup_past": "Историческая серия (не текущая)", "host_io_rollup_last": "Последнее наблюдение", "host_io_rollup_generation": "Серия", "host_io_rollup_seconds": "Наблюдаемых секунд",
		"host_title": "Ресурсы хоста", "host_cpu": "CPU, %", "host_memory": "RAM, %", "host_load": "Load average (1/5/15 мин)", "host_history": "CPU и RAM за последние 60 минут", "host_note": "Снимки /proc раз в минуту; CPU по интервалу 250 мс, пробелы — нет данных. Данные хоста, не только Mounvix; в контейнерах /proc может показывать весь хост. История сбрасывается при рестарте.", "host_waiting": "Ожидаем первый снимок", "host_stale": "Устаревший снимок", "host_unavailable": "Метрики недоступны", "host_available": "Снимок получен", "host_sample": "Время снимка",
		"diag_title": "Диагностика HTTP", "diag_note": "Ограниченный журнал ошибок, медленных запросов и изменений; только обезличенные данные. История сбрасывается при рестарте.", "diag_level": "Уровень", "diag_subsystem": "Подсистема", "diag_id": "ID запроса", "diag_limit": "Лимит", "diag_all": "Все", "diag_bundle": "Скачать обезличенный пакет диагностики", "diag_export": "Экспорт JSON", "diag_retained": "В журнале", "diag_overwritten": "Перезаписано", "diag_method": "Метод", "diag_status": "Статус", "diag_duration": "Время, мс", "diag_inout": "Вход/выход, байт", "diag_code": "Код", "diag_shown_matched": "Показано / совпало среди сохранённых", "diag_truncated": "Остальные совпадения скрыты лимитом",
		"settings_note": "Корни задаются в config.json. Здесь можно сменить язык и настроить ленту «Воспоминания».",
		"feeds_title":   "Воспоминания", "feeds_enable": "Включить автоматические подборки", "feeds_roots": "Корни для сканирования", "feeds_weekdays": "Дни недели", "feeds_times": "Время генерации (ЧЧ:ММ, через запятую)",
		"feeds_quiet_start": "Начало тихих часов", "feeds_quiet_end": "Конец тихих часов", "feeds_period": "Период поиска, дней", "feeds_max_items": "Медиа в карточке (макс. 8)", "feeds_retention": "Хранить карточки, дней",
		"weekday_mon": "Пн", "weekday_tue": "Вт", "weekday_wed": "Ср", "weekday_thu": "Чт", "weekday_fri": "Пт", "weekday_sat": "Сб", "weekday_sun": "Вс",
		"no_access": "Нет доступа", "acl": "Доступ к папкам (чтение/запись)", "create": "Создать",
		"theme": "Тема", "theme_dark": "Тёмная", "theme_light": "Светлая", "theme_system": "Система",
		"menu": "Меню", "nav_label": "Основная навигация", "skip_content": "Перейти к содержимому", "close_menu": "Закрыть меню", "source_code": "Исходный код",
	}
}

func stringsEN() map[string]string {
	return map[string]string{
		"login": "Login", "username": "Username", "password": "Password", "signin": "Sign in",
		"nav_overview": "Overview", "nav_folders": "Folders access", "nav_users": "Users",
		"nav_shares": "Shares", "nav_media": "Media", "nav_backup": "Backup", "nav_regs": "Requests", "nav_plugins": "Plugins", "nav_notifications": "Notifications", "nav_ai": "AI", "nav_settings": "Settings", "nav_logs": "Logs", "nav_stats": "Stats", "logout": "Log out",
		"overview": "Overview", "version": "Version", "uptime": "Uptime", "roots": "Folders",
		"users": "Users", "sessions": "Sessions", "audit": "Audit",
		"folders": "Folders access", "name": "Name", "path": "Path", "readonly": "Read-only",
		"your_perm":   "Your permission",
		"create_user": "Create user", "new_password": "New password", "role": "Role",
		"apply": "Apply", "reset": "Reset password", "disable": "Disable", "enable": "Enable",
		"lang": "Language", "save": "Save", "settings": "Settings", "logs": "Logs", "time": "Time", "action": "Action",
		"info": "Info", "stats": "Stats", "total_users": "Users", "total_roots": "Folders",
		"total_sessions": "Active sessions", "audit_events": "Audit events",
		"http_long_title": "HTTP over 24 hours and 7 days", "http_long_note": "Requests and errors in fully observed process minutes. Zero traffic differs from missing data; startup and incomplete minutes are excluded. Checkpoint every 15 minutes.", "http_long_avg": "Average per observed minute", "http_long_requests": "Requests", "http_long_errors": "5xx errors",
		"telemetry_title": "HTTP workload", "telemetry_requests": "Requests", "telemetry_active": "Active requests", "telemetry_client_errors": "4xx responses", "telemetry_server_errors": "5xx errors", "telemetry_in": "Body bytes read", "telemetry_out": "Body bytes written", "telemetry_runtime_memory": "Go memory (MiB, not RSS)", "telemetry_goroutines": "Go goroutines", "telemetry_history": "Requests and 5xx errors in the last 60 minutes", "telemetry_note": "Since process start; WebSockets excluded. Percentiles are histogram upper bounds. In-memory history resets on restart. Lines: requests and 5xx.", "telemetry_peak": "Peak requests per minute", "telemetry_observed": "Minutes observed",
		"host_rollup_title": "Long-term CPU and RAM history", "host_rollup_note": "Averages of available minute samples in 15-minute (24 hours) and hourly (7 days) bins. Missing data is not zero. Checkpoint every 15 minutes and on graceful shutdown; abrupt shutdown can lose recent samples.", "host_rollup_day": "24 hours, 15-minute intervals", "host_rollup_week": "7 days, hourly intervals", "host_rollup_waiting": "Waiting for history checkpoint", "host_rollup_saved": "History saved", "host_rollup_failed": "Unable to write history", "host_rollup_blocked": "Existing history file unavailable or invalid; preserved unchanged", "host_rollup_buckets": "Intervals with data", "host_rollup_samples": "Minute samples",
		"host_capacity_rollup_title": "Local capacity history", "host_capacity_rollup_note": "Last observed gauge per interval and minimum available space. Missing intervals are unknown; never combine mount generations. New generation after observed gap, identity change or restart. Checkpoint every 15 minutes and on graceful shutdown.", "host_capacity_rollup_min": "Minimum available, GiB", "host_capacity_rollup_exact": "Exact bytes (total / free / available / minimum available)",
		"host_capacity_disabled": "Capacity sampling disabled", "host_capacity_title": "Local filesystem capacity", "host_capacity_note": "Only verified local filesystems, sampled in the background. Never summed. Available excludes reserved blocks.", "host_capacity_mount": "Mount point", "host_capacity_fs": "Filesystem", "host_capacity_total": "Total, GiB", "host_capacity_used": "Used, GiB", "host_capacity_free": "Free, GiB", "host_capacity_available": "Available, GiB",
		"host_io_title": "Disk and network", "host_io_note": "Rates use counter deltas over actual intervals. Devices and interfaces are never summed because physical and logical counters may overlap. Missing and reset counters are not real zero throughput. In-memory 60-minute history.", "host_io_disk": "Disks (MiB/s)", "host_io_network": "Network (Mbit/s)", "host_io_read": "Read", "host_io_write": "Write", "host_io_rx": "Receive", "host_io_tx": "Transmit", "host_io_partial": "Some counters are unavailable or limited", "host_io_peak": "Upper scale bound", "host_io_select": "Select charts",
		"host_io_rollup_title": "Long-term disk and network history", "host_io_rollup_note": "Rates are weighted over observed elapsed intervals. Missing samples are not zero; devices are never summed. Up to eight series per type; observed gaps, resets, identity changes and restarts separate series. Network uses observed ifindex. Checkpoints every 15 minutes and on graceful shutdown.", "host_io_rollup_current": "Current observed series", "host_io_rollup_past": "Historical series (not current)", "host_io_rollup_last": "Last observation", "host_io_rollup_generation": "Series", "host_io_rollup_seconds": "Observed seconds",
		"host_title": "Host resources", "host_cpu": "CPU, %", "host_memory": "RAM, %", "host_load": "Load average (1/5/15 min)", "host_history": "CPU and RAM over the last 60 minutes", "host_note": "Procfs snapshots each minute; CPU over a 250 ms sample, gaps indicate missing data. Host-wide, not Mounvix-only; containers may expose host procfs. History resets on restart.", "host_waiting": "Waiting for first sample", "host_stale": "Stale sample", "host_unavailable": "Metrics unavailable", "host_available": "Sample received", "host_sample": "Sample time",
		"diag_title": "HTTP diagnostics", "diag_note": "Bounded log of errors, slow requests and mutations; no raw request data. History resets on restart.", "diag_level": "Level", "diag_subsystem": "Subsystem", "diag_id": "Request ID", "diag_limit": "Limit", "diag_all": "All", "diag_export": "Export JSON", "diag_bundle": "Download sanitized diagnostic bundle", "diag_retained": "Retained", "diag_overwritten": "Overwritten", "diag_method": "Method", "diag_status": "Status", "diag_duration": "Duration, ms", "diag_inout": "In/out bytes", "diag_code": "Code", "diag_shown_matched": "Shown / matching retained", "diag_truncated": "Additional retained matches omitted by limit",
		"settings_note": "Roots are set in config.json. Here you can change the language and configure Memories.",
		"feeds_title":   "Memories", "feeds_enable": "Enable automatic collections", "feeds_roots": "Roots to scan", "feeds_weekdays": "Weekdays", "feeds_times": "Generation times (HH:MM, comma-separated)",
		"feeds_quiet_start": "Quiet hours start", "feeds_quiet_end": "Quiet hours end", "feeds_period": "Search period, days", "feeds_max_items": "Media per card (max 8)", "feeds_retention": "Keep cards, days",
		"weekday_mon": "Mon", "weekday_tue": "Tue", "weekday_wed": "Wed", "weekday_thu": "Thu", "weekday_fri": "Fri", "weekday_sat": "Sat", "weekday_sun": "Sun",
		"no_access": "No access", "acl": "Folder access (read/write)", "create": "Create",
		"theme": "Theme", "theme_dark": "Dark", "theme_light": "Light", "theme_system": "System",
		"menu": "Menu", "nav_label": "Primary navigation", "skip_content": "Skip to content", "close_menu": "Close menu", "source_code": "Source code",
	}
}

type permRoot struct {
	Name     string
	Path     string
	ReadOnly bool
	Perm     string
}

type view struct {
	GuardedTools     bool
	CSRF             string
	Title            string
	User             *User
	Cfg              Config
	CfgPath          string
	Version          string
	Uptime           string
	Roots            []permRoot
	Users            []*User
	Audit            []AuditEntry
	RootsCount       int
	UsersCount       int
	Sessions         int
	AuditCount       int
	Telemetry        telemetryView
	HTTPLong         httpHistoryView
	HostMetrics      hostMetricView
	HostIO           hostIOView
	HostIOLong       hostIOLongView
	HostCapacity     hostCapacityView
	HostCapacityLong hostCapacityLongView
	HostRollups      hostRollupView
	Diagnostics      diagnosticView
	Lang             string
}

func humanUptime(d time.Duration) string {
	if d < time.Minute {
		return d.Round(time.Second).String()
	}
	if d < time.Hour {
		return d.Round(time.Minute).String()
	}
	return d.Round(time.Minute).String()
}

func (a *App) viewFor(r *http.Request) *view {
	u, _ := a.cookieUser(r)
	cfg := a.configSnapshot()
	return &view{
		User:    u,
		CSRF:    a.browserCSRFToken(r),
		Cfg:     cfg,
		CfgPath: a.cfgPath,
		Version: version.Version,
		Uptime:  humanUptime(time.Since(a.started)),
		Lang:    cfg.Lang,
	}
}

func (a *App) render(w http.ResponseWriter, page string, v *view) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := a.tmpl.ExecuteTemplate(w, page, v); err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
	}
}

func (a *App) handleDashboard(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	v := a.viewFor(r)
	v.Title = a.T("overview")
	cfg := a.configSnapshot()
	if v.User.IsAdmin() {
		v.RootsCount = len(cfg.Roots)
		v.UsersCount = len(a.store.Users())
		v.Sessions = a.store.SessionCount()
		v.AuditCount = a.store.AuditCount()
		v.Audit = a.store.AuditTail(8)
	} else {
		for _, root := range cfg.Roots {
			if a.userPerm(v.User, root.Name) != "" {
				v.RootsCount++
			}
		}
	}
	a.render(w, "dashboard.html", v)
}

func (a *App) handleFolders(w http.ResponseWriter, r *http.Request) {
	v := a.viewFor(r)
	v.Title = a.T("folders")
	cfg := a.configSnapshot()
	for _, rt := range cfg.Roots {
		perm := a.userPerm(v.User, rt.Name)
		if perm == "" && !v.User.IsAdmin() {
			continue
		}
		v.Roots = append(v.Roots, permRoot{Name: rt.Name, Path: rt.Path, ReadOnly: rt.ReadOnly, Perm: perm})
	}
	v.GuardedTools = len(a.guardedToolsRoots(r, cfg)) > 0
	a.render(w, "folders.html", v)
}

func (a *App) handleUsers(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		_ = r.ParseForm()
		admin, _ := a.cookieUser(r)
		switch r.PostFormValue("action") {
		case "create":
			name := r.PostFormValue("username")
			err := a.store.AddUser(name, r.PostFormValue("password"), r.PostFormValue("role"))
			if err != nil {
				a.store.Audit(admin.Name, "user_create_failed", name+": "+err.Error())
			} else {
				a.store.Audit(admin.Name, "user_create", name)
			}
		case "reset":
			name := r.PostFormValue("username")
			if err := a.store.SetPassword(name, r.PostFormValue("newpass")); err == nil {
				a.store.Audit(admin.Name, "user_reset", name)
			}
		case "toggle":
			name := r.PostFormValue("username")
			a.store.ToggleUser(name)
			a.store.Audit(admin.Name, "user_toggle", name)
		case "acl":
			name := r.PostFormValue("username")
			acl := map[string]string{}
			for k, vals := range r.PostForm {
				if !strings.HasPrefix(k, "acl__") || len(vals) == 0 {
					continue
				}
				parts := strings.Split(k, "__")
				if len(parts) != 3 {
					continue
				}
				perm := vals[0]
				if perm == "r" || perm == "rw" {
					acl[parts[2]] = perm
				}
			}
			a.store.SetACL(name, acl)
			a.store.Audit(admin.Name, "user_acl", name)
		}
		http.Redirect(w, r, a.routePath("/users"), http.StatusSeeOther)
		return
	}
	v := a.viewFor(r)
	v.Title = a.T("users")
	v.Users = a.store.Users()
	a.render(w, "users.html", v)
}

func (a *App) handleSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid form", http.StatusBadRequest)
			return
		}
		switch r.PostFormValue("action") {
		case "lang":
			if lang := r.PostFormValue("lang"); lang == "ru" || lang == "en" {
				a.cfgMu.Lock()
				a.cfg.Lang = lang
				saveErr := SaveConfig(a.cfgPath, a.cfg)
				a.cfgMu.Unlock()
				if saveErr != nil {
					a.store.Audit("admin", "settings_save_failed", saveErr.Error())
				}
				if u, ok := a.cookieUser(r); ok {
					a.store.Audit(u.Name, "settings_lang", lang)
				}
			}
		case "feeds":
			u, ok := a.cookieUser(r)
			if !ok || !u.IsAdmin() {
				http.Error(w, "admin required", http.StatusForbidden)
				return
			}
			current := a.configSnapshot()
			cfg, err := parseFeedConfig(r, current.Feeds, current.Roots)
			if err != nil {
				http.Error(w, "invalid memories feed settings: "+err.Error(), http.StatusBadRequest)
				return
			}
			a.cfgMu.Lock()
			next := a.cfg
			next.Feeds = cfg
			saveErr := SaveConfig(a.cfgPath, next)
			if saveErr == nil {
				a.cfg.Feeds = cfg
			}
			a.cfgMu.Unlock()
			if saveErr != nil {
				a.store.Audit(u.Name, "feed_settings_save_failed", saveErr.Error())
				http.Error(w, "could not save settings", http.StatusInternalServerError)
				return
			}
			a.feeds.SetConfig(cfg)
			a.store.Audit(u.Name, "feed_settings", "updated")
		}
		http.Redirect(w, r, a.routePath("/settings"), http.StatusSeeOther)
		return
	}
	v := a.viewFor(r)
	v.Title = a.T("settings")
	a.render(w, "settings.html", v)
}

func (a *App) handleLogs(w http.ResponseWriter, r *http.Request) {
	v := a.viewFor(r)
	v.Title = a.T("logs")
	v.Audit = a.store.AuditTail(200)
	w.Header().Set("Cache-Control", "no-store")
	var err error
	v.Diagnostics, err = a.diagnosticSnapshot(r)
	if err != nil {
		http.Error(w, "invalid diagnostic filter", http.StatusBadRequest)
		return
	}
	a.render(w, "logs.html", v)
}

func (a *App) handleStats(w http.ResponseWriter, r *http.Request) {
	v := a.viewFor(r)
	v.Title = a.T("stats")
	cfg := a.configSnapshot()
	v.RootsCount = len(cfg.Roots)
	v.UsersCount = len(a.store.Users())
	v.Sessions = a.store.SessionCount()
	v.AuditCount = a.store.AuditCount()
	now := time.Now()
	v.Telemetry = a.telemetry.snapshot(now, a.started)
	v.HTTPLong = a.telemetry.history.snapshot(now)
	v.HostMetrics = a.hostMetrics.snapshot(now)
	v.HostRollups = a.hostMetrics.rollups.snapshot(now)
	v.HostIO = a.hostMetrics.io.snapshot(now, r.URL.Query().Get("disk"), r.URL.Query().Get("network"))
	v.HostIOLong = hostIOLongSnapshot(a.hostMetrics.ioLong.Load(), now, v.HostIO.Disk.Selected, v.HostIO.Network.Selected, r.URL.Query().Get("disk_history"), r.URL.Query().Get("network_history"))
	v.HostCapacity = a.hostMetrics.capacity.snapshot(now)
	v.HostCapacityLong = a.hostMetrics.capacity.longSnapshot(now, r.URL.Query().Get("capacity_history"))
	w.Header().Set("Cache-Control", "no-store")
	a.render(w, "stats.html", v)
}

func hasInt(values []int, want int) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func hasString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func mustTemplates(a *App) *template.Template {
	t := template.New("root").Funcs(template.FuncMap{
		"T":         func(k string) string { return a.T(k) },
		"route":     a.routePath,
		"hasInt":    hasInt,
		"hasString": hasString,
		"join":      strings.Join,
		"unreadCount": func(user *User) int {
			if user == nil || a.notifications == nil {
				return 0
			}
			page, err := a.notifications.ListPage(user.Name, nil, nil, 1)
			if err != nil {
				return 0
			}
			return page.UnreadCount
		},
		"fmtTime": func(t time.Time) string {
			return t.Format("02.01 15:04:05")
		},
	})
	return template.Must(t.Parse(panelHTML + loginHTML + guardedToolsHTML))
}

const panelHTML = `{{define "themeControl.html"}}<label class="theme-control" for="theme-select">
<span>{{T "theme"}}</span>
<select id="theme-select" aria-label="{{T "theme"}}">
<option value="dark" selected>{{T "theme_dark"}}</option>
<option value="light">{{T "theme_light"}}</option>
<option value="system">{{T "theme_system"}}</option>
</select></label>{{end}}

{{define "head.html"}}<!doctype html>
<html lang="{{.Lang}}" data-theme="dark"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
{{if .CSRF}}<meta name="mounvix-csrf" content="{{.CSRF}}">{{end}}<title>Mounvix — {{.Title}}</title><script src="{{route "/theme.js"}}"></script><link rel="stylesheet" href="{{route "/style.css"}}"></head><body class="panel-page">
<a class="skip-link" href="#main-content">{{T "skip_content"}}</a>
<div class="app-shell">
{{if .User}}<aside class="sidebar" id="sidebar" data-open="false">
<div class="sidebar-header">
<a class="brand" href="{{route "/"}}" aria-label="Mounvix — {{T "nav_overview"}}">Mounvix<span class="brand-subtitle">SERVER</span></a>
<button class="sidebar-close" id="nav-close" type="button" aria-label="{{T "close_menu"}}"><span aria-hidden="true">×</span></button>
</div>
<nav class="primary-nav" id="primary-nav" aria-label="{{T "nav_label"}}">
<a class="nav-link" data-nav-link href="{{route "/"}}">{{T "nav_overview"}}</a><a class="nav-link" data-nav-link href="{{route "/folders"}}">{{T "nav_folders"}}</a>{{if .User.IsAdmin}}<a class="nav-link" data-nav-link href="{{route "/users"}}">{{T "nav_users"}}</a>{{end}}
<a class="nav-link" data-nav-link href="{{route "/shares"}}">{{T "nav_shares"}}</a><a class="nav-link" data-nav-link href="{{route "/media"}}">{{T "nav_media"}}</a>{{if .User.IsAdmin}}<a class="nav-link" data-nav-link href="{{route "/backup"}}">{{T "nav_backup"}}</a>{{end}}<a class="nav-link" data-nav-link href="{{route "/registrations"}}">{{T "nav_regs"}}</a>{{if .User.IsAdmin}}<a class="nav-link" data-nav-link href="{{route "/plugins"}}">{{T "nav_plugins"}}</a><a class="nav-link" data-nav-link href="{{route "/notifications"}}" data-notifications-api="{{route "/api/v1/notifications"}}" data-notifications-ws="{{route "/api/v1/notifications/ws"}}">{{T "nav_notifications"}}{{if gt (unreadCount .User) 0}} <span class="unread-badge" aria-label="{{unreadCount .User}} unread">{{unreadCount .User}}</span>{{end}}</a>{{end}}<a class="nav-link" data-nav-link href="{{route "/ai"}}">{{T "nav_ai"}}</a><a class="nav-link" data-nav-link href="{{route "/settings"}}">{{T "nav_settings"}}</a>{{if .User.IsAdmin}}<a class="nav-link" data-nav-link href="{{route "/logs"}}">{{T "nav_logs"}}</a>{{end}}{{if .User.IsAdmin}}<a class="nav-link" data-nav-link href="{{route "/stats"}}">{{T "nav_stats"}}</a>{{end}}
</nav>
<div class="sidebar-footer"><form method="post" action="{{route "/logout"}}"><input type="hidden" name="_csrf" value="{{$.CSRF}}"><button>{{T "logout"}}</button></form></div>
</aside>{{end}}
<div class="main-shell{{if not .User}} main-shell--public{{end}}">
<header class="topbar">
{{if .User}}<button class="menu-toggle" id="nav-toggle" type="button" aria-controls="sidebar" aria-expanded="false"><span aria-hidden="true">☰</span><span>{{T "menu"}}</span></button><span class="mobile-brand">Mounvix</span>{{else}}<a class="mobile-brand" href="{{route "/"}}">Mounvix</a>{{end}}
{{template "themeControl.html" .}}
</header>
<main id="main-content" tabindex="-1">
{{end}}
{{define "foot.html"}}</main><footer class="site-footer">Mounvix {{.Version}} · <a href="https://github.com/tommilevs/Mounvix">{{T "source_code"}}</a> · AGPL-3.0-only</footer></div></div>{{if and .User .User.IsAdmin}}<script src="{{route "/notifications.js"}}" defer></script>{{end}}</body></html>{{end}}

{{define "dashboard.html"}}{{template "head.html" .}}
<h1>{{T "overview"}}</h1>
<div class="grid">
<div class="card"><div class="muted">{{T "version"}}</div><div class="big">{{.Version}}</div></div>
<div class="card"><div class="muted">{{T "uptime"}}</div><div class="big">{{.Uptime}}</div></div>
<div class="card"><div class="muted">{{T "roots"}}</div><div class="big">{{.RootsCount}}</div></div>
{{if .User.IsAdmin}}<div class="card"><div class="muted">{{T "users"}}</div><div class="big">{{.UsersCount}}</div></div>
<div class="card"><div class="muted">{{T "sessions"}}</div><div class="big">{{.Sessions}}</div></div>{{end}}
</div>
{{if .User.IsAdmin}}<h2>{{T "audit"}}</h2>
<div class="table-wrap"><table><tr><th>{{T "time"}}</th><th>{{T "username"}}</th><th>{{T "action"}}</th><th>{{T "info"}}</th></tr>
{{range .Audit}}<tr><td>{{fmtTime .At}}</td><td>{{.User}}</td><td>{{.Act}}</td><td>{{.Info}}</td></tr>{{end}}</table></div>{{end}}
{{template "foot.html" .}}{{end}}

{{define "folders.html"}}{{template "head.html" .}}
<h1>{{T "folders"}}</h1>
{{if .GuardedTools}}<p><a class="button" href="{{route "/file-tools"}}">{{if eq .Lang "ru"}}Безопасные инструменты файлов{{else}}Guarded file tools{{end}}</a></p>{{end}}
<div class="table-wrap"><table><tr><th>{{T "name"}}</th><th>{{T "path"}}</th><th>{{T "readonly"}}</th><th>{{T "your_perm"}}</th></tr>
{{range .Roots}}<tr><td>{{.Name}}</td><td>{{.Path}}</td><td>{{if .ReadOnly}}yes{{else}}no{{end}}</td><td>{{if .Perm}}{{.Perm}}{{else}}—{{end}}</td></tr>{{end}}</table></div>
{{template "foot.html" .}}{{end}}

{{define "users.html"}}{{template "head.html" .}}
<h1>{{T "users"}}</h1>
<form method="post" action="{{route "/users"}}" class="row"><input type="hidden" name="_csrf" value="{{$.CSRF}}">
<input type="hidden" name="action" value="create">
<input name="username" placeholder="{{T "username"}}">
<input type="password" name="password" placeholder="{{T "password"}}">
<select name="role"><option value="user">user</option><option value="admin">admin</option></select>
<button>{{T "create_user"}}</button>
</form>
{{range $u := .Users}}
<section class="card">
<h3>{{$u.Name}} <span class="muted">{{$u.Role}}{{if $u.Disabled}} · disabled{{end}}</span></h3>
<form method="post" action="{{route "/users"}}" class="row"><input type="hidden" name="_csrf" value="{{$.CSRF}}"><input type="hidden" name="action" value="reset">
<input type="hidden" name="username" value="{{$u.Name}}">
<input type="password" name="newpass" placeholder="{{T "new_password"}}"><button>{{T "reset"}}</button></form>
<form method="post" action="{{route "/users"}}" class="row"><input type="hidden" name="_csrf" value="{{$.CSRF}}"><input type="hidden" name="action" value="toggle">
<input type="hidden" name="username" value="{{$u.Name}}"><button>{{T "disable"}}</button></form>
<form method="post" action="{{route "/users"}}" class="row"><input type="hidden" name="_csrf" value="{{$.CSRF}}"><input type="hidden" name="action" value="acl">
<input type="hidden" name="username" value="{{$u.Name}}">
{{range $root := $.Cfg.Roots}}<label>{{$root.Name}}
<select name="acl__{{$u.Name}}__{{$root.Name}}">
<option value="">—</option>
<option value="r" {{if eq (index $u.ACL $root.Name) "r"}}selected{{end}}>r</option>
<option value="rw" {{if eq (index $u.ACL $root.Name) "rw"}}selected{{end}}>rw</option>
</select></label>{{end}}
<button>{{T "apply"}}</button>
</form>
</section>
{{end}}
{{template "foot.html" .}}{{end}}

{{define "settings.html"}}{{template "head.html" .}}
<h1>{{T "settings"}}</h1>
{{if .User.IsAdmin}}<p class="muted">{{T "settings_note"}}</p>{{end}}
<form method="post" action="{{route "/settings"}}" class="row"><input type="hidden" name="_csrf" value="{{$.CSRF}}">
<input type="hidden" name="action" value="lang">
<label>{{T "lang"}}
<select name="lang"><option value="ru" {{if eq .Lang "ru"}}selected{{end}}>Русский</option>
<option value="en" {{if eq .Lang "en"}}selected{{end}}>English</option></select></label>
<button>{{T "save"}}</button>
</form>
{{if .User.IsAdmin}}
<section class="card">
<h2>{{T "feeds_title"}}</h2>
<form method="post" action="{{route "/settings"}}"><input type="hidden" name="_csrf" value="{{$.CSRF}}">
<input type="hidden" name="action" value="feeds">
<label><input type="checkbox" name="feeds_enabled" value="true" {{if .Cfg.Feeds.Enabled}}checked{{end}}> {{T "feeds_enable"}}</label>
<div class="row"><label>{{T "feeds_roots"}}
<select name="feeds_roots" multiple size="4">{{range .Cfg.Roots}}<option value="{{.Name}}" {{if hasString $.Cfg.Feeds.RootNames .Name}}selected{{end}}>{{.Name}}</option>{{end}}</select></label></div>
<div class="row"><span>{{T "feeds_weekdays"}}:</span>
<label><input type="checkbox" name="feeds_weekdays" value="1" {{if hasInt .Cfg.Feeds.Weekdays 1}}checked{{end}}>{{T "weekday_mon"}}</label>
<label><input type="checkbox" name="feeds_weekdays" value="2" {{if hasInt .Cfg.Feeds.Weekdays 2}}checked{{end}}>{{T "weekday_tue"}}</label>
<label><input type="checkbox" name="feeds_weekdays" value="3" {{if hasInt .Cfg.Feeds.Weekdays 3}}checked{{end}}>{{T "weekday_wed"}}</label>
<label><input type="checkbox" name="feeds_weekdays" value="4" {{if hasInt .Cfg.Feeds.Weekdays 4}}checked{{end}}>{{T "weekday_thu"}}</label>
<label><input type="checkbox" name="feeds_weekdays" value="5" {{if hasInt .Cfg.Feeds.Weekdays 5}}checked{{end}}>{{T "weekday_fri"}}</label>
<label><input type="checkbox" name="feeds_weekdays" value="6" {{if hasInt .Cfg.Feeds.Weekdays 6}}checked{{end}}>{{T "weekday_sat"}}</label>
<label><input type="checkbox" name="feeds_weekdays" value="7" {{if hasInt .Cfg.Feeds.Weekdays 7}}checked{{end}}>{{T "weekday_sun"}}</label></div>
<div class="row"><label>{{T "feeds_times"}} <input name="feeds_times" value="{{join .Cfg.Feeds.Times ","}}" placeholder="09:00,18:00"></label></div>
<div class="row"><label>{{T "feeds_quiet_start"}} <input type="time" name="feeds_quiet_start" value="{{.Cfg.Feeds.QuietHoursStart}}"></label>
<label>{{T "feeds_quiet_end"}} <input type="time" name="feeds_quiet_end" value="{{.Cfg.Feeds.QuietHoursEnd}}"></label></div>
<div class="row"><label>{{T "feeds_period"}} <input type="number" min="1" max="365" name="feeds_period_days" value="{{.Cfg.Feeds.PeriodDays}}"></label>
<label>{{T "feeds_max_items"}} <input type="number" min="1" max="8" name="feeds_max_items" value="{{.Cfg.Feeds.MaxItems}}"></label>
<label>{{T "feeds_retention"}} <input type="number" min="1" max="365" name="feeds_retention_days" value="{{.Cfg.Feeds.RetentionDays}}"></label></div>
<button>{{T "save"}}</button>
</form>
</section>
<div class="table-wrap"><table><tr><th>{{T "name"}}</th><th>{{T "path"}}</th><th>{{T "readonly"}}</th></tr>
{{range .Cfg.Roots}}<tr><td>{{.Name}}</td><td>{{.Path}}</td><td>{{if .ReadOnly}}yes{{else}}no{{end}}</td></tr>{{end}}</table></div>
<p class="muted">config: {{.CfgPath}}</p>{{end}}
{{template "foot.html" .}}{{end}}

{{define "logs.html"}}{{template "head.html" .}}
<h1>{{T "logs"}}</h1>
<section id="http-diagnostics" class="card">
<h2>{{T "diag_title"}}</h2>
<p class="muted">{{T "diag_note"}}</p>
<p class="muted">{{T "diag_retained"}}: {{.Diagnostics.Retained}} / {{.Diagnostics.Capacity}} · {{T "diag_overwritten"}}: {{.Diagnostics.Overwritten}}</p>
<form method="get" action="{{route "/logs"}}" class="row">
<label>{{T "diag_level"}} <select name="level"><option value="">{{T "diag_all"}}</option>{{range .Diagnostics.Levels}}<option value="{{.}}"{{if eq . $.Diagnostics.Filter.Level}} selected{{end}}>{{.}}</option>{{end}}</select></label>
<label>{{T "diag_subsystem"}} <select name="subsystem"><option value="">{{T "diag_all"}}</option>{{range .Diagnostics.Subsystems}}<option value="{{.}}"{{if eq . $.Diagnostics.Filter.Subsystem}} selected{{end}}>{{.}}</option>{{end}}</select></label>
<label>{{T "diag_code"}} <select name="code"><option value="">{{T "diag_all"}}</option>{{range .Diagnostics.Codes}}<option value="{{.}}"{{if eq . $.Diagnostics.Filter.Code}} selected{{end}}>{{.}}</option>{{end}}</select></label>
<label>{{T "diag_id"}} <input name="request_id" value="{{.Diagnostics.Filter.RequestID}}" maxlength="64"></label>
<label>{{T "diag_limit"}} <input name="limit" type="number" min="1" max="256" value="{{.Diagnostics.Filter.Limit}}"></label>
<button>{{T "apply"}}</button><a href="{{.Diagnostics.ExportURL}}">{{T "diag_export"}}</a>
</form>
<p class="muted" id="diag-match-summary">{{T "diag_shown_matched"}}: {{.Diagnostics.Shown}} / {{.Diagnostics.MatchedRetained}}{{if .Diagnostics.Truncated}} · {{T "diag_truncated"}}{{end}}</p>
<div class="table-wrap"><table><tr><th>{{T "time"}}</th><th>{{T "diag_id"}}</th><th>{{T "diag_subsystem"}}</th><th>{{T "diag_method"}}</th><th>{{T "diag_level"}}</th><th>{{T "diag_code"}}</th><th>{{T "diag_status"}}</th><th>{{T "diag_duration"}}</th><th>{{T "diag_inout"}}</th></tr>
{{range .Diagnostics.Entries}}<tr><td>{{fmtTime .At}}</td><td><code>{{.RequestID}}</code></td><td>{{.Subsystem}}</td><td>{{.Method}}</td><td class="diag-{{.Level}}">{{.Level}}</td><td>{{.Code}}</td><td>{{.Status}}</td><td>{{.DurationMS}}</td><td>{{.InBytes}} / {{.OutBytes}}</td></tr>{{end}}
</table></div></section>
<h2>{{T "audit"}}</h2>
<div class="table-wrap"><table><tr><th>{{T "time"}}</th><th>{{T "username"}}</th><th>{{T "action"}}</th><th>{{T "info"}}</th></tr>
{{range .Audit}}<tr><td>{{fmtTime .At}}</td><td>{{.User}}</td><td>{{.Act}}</td><td>{{.Info}}</td></tr>{{end}}</table></div>
{{template "foot.html" .}}{{end}}

{{define "host-capacity-long-chart"}}
<div class="card telemetry-chart">
<h3>{{T .Title}}</h3>
<div>{{T "host_rollup_buckets"}}: {{.Observed}}/{{.Slots}} · {{T "host_rollup_samples"}}: {{.Samples}} · {{T "host_io_peak"}}: {{.Max}} GiB</div>
<svg viewBox="0 0 600 110" class="telemetry-svg" role="img" aria-label="{{T .Title}}">
{{range .FreeLines}}<polyline fill="none" stroke="#64748b" stroke-width="2" points="{{.}}"></polyline>{{end}}
{{range .AvailLines}}<polyline fill="none" stroke="#0d9488" stroke-width="2" points="{{.}}"></polyline>{{end}}
{{range .MinLines}}<polyline fill="none" stroke="#c97919" stroke-width="2" points="{{.}}"></polyline>{{end}}
{{range .Points}}
<g><title>{{.At}} | {{T "host_capacity_rollup_exact"}}: {{.Total}} / {{.Free}} / {{.Avail}} / {{.Min}} | {{T "host_rollup_samples"}}: {{.Samples}}</title>
<circle fill="#64748b" cx="{{.FreePoint.X}}" cy="{{.FreePoint.Y}}" r="2"></circle>
<circle fill="#0d9488" cx="{{.AvailPoint.X}}" cy="{{.AvailPoint.Y}}" r="2"></circle>
<circle fill="#c97919" cx="{{.MinPoint.X}}" cy="{{.MinPoint.Y}}" r="2"></circle></g>{{end}}
</svg>
<div class="telemetry-legend"><span>{{.Start}}</span><span>{{T "host_capacity_free"}} (gray)</span><span>{{T "host_capacity_available"}} (teal)</span><span>{{T "host_capacity_rollup_min"}} (orange)</span><span>0</span></div>
</div>
{{end}}
{{define "host-io-long-chart"}}
<div class="card telemetry-chart">
<h4>{{T .Title}}</h4>
<p class="muted">{{T "host_rollup_buckets"}}: {{.Observed}} / {{.Slots}} · {{T "host_rollup_samples"}}: {{.Samples}} · {{T "host_io_rollup_seconds"}}: {{.Seconds}} · {{T "host_io_peak"}}: {{.Max}}</p>
<svg viewBox="0 0 600 110" role="img" aria-label="{{T .Unit}} {{T .Title}}" preserveAspectRatio="xMidYMid meet">
<path class="telemetry-grid" d="M0 100H600 M0 52.5H600 M0 5H600"></path>
{{range .InLines}}<polyline fill="none" stroke="#0d9488" stroke-width="2" points="{{.}}"></polyline>{{end}}
{{range .OutLines}}<polyline fill="none" stroke="#c97919" stroke-width="2" points="{{.}}"></polyline>{{end}}
{{range .InPoints}}<circle fill="#0d9488" cx="{{.X}}" cy="{{.Y}}" r="1.5"></circle>{{end}}
{{range .OutPoints}}<circle fill="#c97919" cx="{{.X}}" cy="{{.Y}}" r="1.5"></circle>{{end}}
</svg>
<div class="telemetry-legend"><span>{{.Start}}</span><span>{{T .InLabel}} (teal)</span><span>{{T .OutLabel}} (orange)</span><span>0</span></div>
</div>
{{end}}
{{define "stats.html"}}{{template "head.html" .}}
<h1>{{T "stats"}}</h1>
<div class="grid">
<div class="card"><div class="muted">{{T "total_users"}}</div><div class="big">{{.UsersCount}}</div></div>
<div class="card"><div class="muted">{{T "total_roots"}}</div><div class="big">{{.RootsCount}}</div></div>
<div class="card"><div class="muted">{{T "total_sessions"}}</div><div class="big">{{.Sessions}}</div></div>
<div class="card"><div class="muted">{{T "audit_events"}}</div><div class="big">{{.AuditCount}}</div></div>
</div>
<section class="telemetry-panel" id="host-metrics">
<h2>{{T "host_title"}}</h2>
<p class="muted">{{T "host_note"}}</p>
<p>{{T .HostMetrics.State}} · {{T "host_sample"}}: {{.HostMetrics.At}}</p>
<div class="grid">
<div class="card"><div class="muted">{{T "host_cpu"}}</div><div class="big">{{.HostMetrics.CPU}}</div></div>
<div class="card"><div class="muted">{{T "host_memory"}}</div><div class="big">{{.HostMetrics.Memory}}</div></div>
<div class="card"><div class="muted">{{T "host_load"}}</div><div class="big">{{.HostMetrics.Load}}</div></div>
</div>
<div class="card telemetry-chart">
<h3>{{T "host_history"}}</h3>
<p class="muted">{{T "telemetry_observed"}}: {{.HostMetrics.Observed}} / 60</p>
<svg viewBox="0 0 600 110" role="img" aria-label="{{T "host_history"}}" preserveAspectRatio="xMidYMid meet">
<path class="telemetry-grid" d="M0 100H600 M0 52.5H600 M0 5H600"></path>
{{range .HostMetrics.CPULines}}<polyline fill="none" stroke="#0d9488" stroke-width="2" points="{{.}}"></polyline>{{end}}
{{range .HostMetrics.MemoryLines}}<polyline fill="none" stroke="#c97919" stroke-width="2" points="{{.}}"></polyline>{{end}}
{{range .HostMetrics.CPUPoints}}<circle fill="#0d9488" cx="{{.X}}" cy="{{.Y}}" r="2"></circle>{{end}}
{{range .HostMetrics.MemoryPoints}}<circle fill="#c97919" cx="{{.X}}" cy="{{.Y}}" r="2"></circle>{{end}}
</svg>
<div class="telemetry-legend"><span>−59m</span><span>{{T "host_cpu"}} (teal)</span><span>{{T "host_memory"}} (orange)</span><span>0m</span></div>
</div>
</section>
<section class="telemetry-panel" id="host-rollups">
<h2>{{T "host_rollup_title"}}</h2>
<p class="muted">{{T "host_rollup_note"}}</p>
<p>{{T .HostRollups.State}}</p>
<div class="card telemetry-chart">
<h3>{{T "host_rollup_day"}}</h3>
<p class="muted">{{T "host_rollup_buckets"}}: {{.HostRollups.Day.Observed}} / {{.HostRollups.Day.Slots}} · {{T "host_rollup_samples"}}: {{.HostRollups.Day.Samples}}</p>
<svg viewBox="0 0 600 110" role="img" aria-label="{{T "host_rollup_day"}}" preserveAspectRatio="xMidYMid meet">
<path class="telemetry-grid" d="M0 100H600 M0 52.5H600 M0 5H600"></path>
{{range .HostRollups.Day.CPULines}}<polyline fill="none" stroke="#0d9488" stroke-width="2" points="{{.}}"></polyline>{{end}}
{{range .HostRollups.Day.MemoryLines}}<polyline fill="none" stroke="#c97919" stroke-width="2" points="{{.}}"></polyline>{{end}}
{{range .HostRollups.Day.CPUPoints}}<circle fill="#0d9488" cx="{{.X}}" cy="{{.Y}}" r="1.5"></circle>{{end}}
{{range .HostRollups.Day.MemoryPoints}}<circle fill="#c97919" cx="{{.X}}" cy="{{.Y}}" r="1.5"></circle>{{end}}
</svg>
<div class="telemetry-legend"><span>−24h</span><span>{{T "host_cpu"}}</span><span>{{T "host_memory"}}</span><span>0</span></div>
</div>
<div class="card telemetry-chart">
<h3>{{T "host_rollup_week"}}</h3>
<p class="muted">{{T "host_rollup_buckets"}}: {{.HostRollups.Week.Observed}} / {{.HostRollups.Week.Slots}} · {{T "host_rollup_samples"}}: {{.HostRollups.Week.Samples}}</p>
<svg viewBox="0 0 600 110" role="img" aria-label="{{T "host_rollup_week"}}" preserveAspectRatio="xMidYMid meet">
<path class="telemetry-grid" d="M0 100H600 M0 52.5H600 M0 5H600"></path>
{{range .HostRollups.Week.CPULines}}<polyline fill="none" stroke="#0d9488" stroke-width="2" points="{{.}}"></polyline>{{end}}
{{range .HostRollups.Week.MemoryLines}}<polyline fill="none" stroke="#c97919" stroke-width="2" points="{{.}}"></polyline>{{end}}
{{range .HostRollups.Week.CPUPoints}}<circle fill="#0d9488" cx="{{.X}}" cy="{{.Y}}" r="1.5"></circle>{{end}}
{{range .HostRollups.Week.MemoryPoints}}<circle fill="#c97919" cx="{{.X}}" cy="{{.Y}}" r="1.5"></circle>{{end}}
</svg>
<div class="telemetry-legend"><span>−7d</span><span>{{T "host_cpu"}}</span><span>{{T "host_memory"}}</span><span>0</span></div>
</div>
</section>
<section class="telemetry-panel" id="host-io">
<h2>{{T "host_io_title"}}</h2>
<p class="muted">{{T "host_io_note"}}</p>
<form action="{{route "/stats"}}" method="get" class="row"><label>{{T "host_io_disk"}} <select name="disk">{{range .HostIO.Disk.Rows}}<option value="{{.Name}}"{{if .Selected}} selected{{end}}>{{.Name}}</option>{{end}}</select></label>
<label>{{T "host_io_network"}} <select name="network">{{range .HostIO.Network.Rows}}<option value="{{.Name}}"{{if .Selected}} selected{{end}}>{{.Name}}</option>{{end}}</select></label>
<button type="submit">{{T "host_io_select"}}</button></form>
<div class="card telemetry-chart">
<h3>{{T "host_io_disk"}} {{.HostIO.Disk.Selected}}</h3>
<p>{{T .HostIO.Disk.State}}{{if .HostIO.Disk.Partial}} · {{T "host_io_partial"}}{{end}}</p>
<p class="muted">{{T "telemetry_observed"}}: {{.HostIO.Disk.Observed}} / 60 · {{T "host_io_peak"}}: {{.HostIO.Disk.Max}}</p>
<svg viewBox="0 0 600 110" role="img" aria-label="{{T "host_io_disk"}}" preserveAspectRatio="xMidYMid meet">
<path class="telemetry-grid" d="M0 100H600 M0 52.5H600 M0 5H600"></path>
{{range .HostIO.Disk.InLines}}<polyline fill="none" stroke="#0d9488" stroke-width="2" points="{{.}}"></polyline>{{end}}
{{range .HostIO.Disk.OutLines}}<polyline fill="none" stroke="#c97919" stroke-width="2" points="{{.}}"></polyline>{{end}}
{{range .HostIO.Disk.InPoints}}<circle fill="#0d9488" cx="{{.X}}" cy="{{.Y}}" r="2"></circle>{{end}}
{{range .HostIO.Disk.OutPoints}}<circle fill="#c97919" cx="{{.X}}" cy="{{.Y}}" r="2"></circle>{{end}}
</svg>
<div class="telemetry-legend"><span>−59m</span><span>{{T "host_io_read"}} (teal)</span><span>{{T "host_io_write"}} (orange)</span><span>0m</span></div>
<div class="table-wrap"><table><tr><th>{{T "name"}}</th><th>{{T "host_io_read"}}</th><th>{{T "host_io_write"}}</th></tr>
{{range .HostIO.Disk.Rows}}<tr><td>{{.Name}}</td><td>{{.In}}</td><td>{{.Out}}</td></tr>{{end}}</table></div>
</div>
<div class="card telemetry-chart">
<h3>{{T "host_io_network"}} {{.HostIO.Network.Selected}}</h3>
<p>{{T .HostIO.Network.State}}{{if .HostIO.Network.Partial}} · {{T "host_io_partial"}}{{end}}</p>
<p class="muted">{{T "telemetry_observed"}}: {{.HostIO.Network.Observed}} / 60 · {{T "host_io_peak"}}: {{.HostIO.Network.Max}}</p>
<svg viewBox="0 0 600 110" role="img" aria-label="{{T "host_io_network"}}" preserveAspectRatio="xMidYMid meet">
<path class="telemetry-grid" d="M0 100H600 M0 52.5H600 M0 5H600"></path>
{{range .HostIO.Network.InLines}}<polyline fill="none" stroke="#0d9488" stroke-width="2" points="{{.}}"></polyline>{{end}}
{{range .HostIO.Network.OutLines}}<polyline fill="none" stroke="#c97919" stroke-width="2" points="{{.}}"></polyline>{{end}}
{{range .HostIO.Network.InPoints}}<circle fill="#0d9488" cx="{{.X}}" cy="{{.Y}}" r="2"></circle>{{end}}
{{range .HostIO.Network.OutPoints}}<circle fill="#c97919" cx="{{.X}}" cy="{{.Y}}" r="2"></circle>{{end}}
</svg>
<div class="telemetry-legend"><span>−59m</span><span>{{T "host_io_rx"}} (teal)</span><span>{{T "host_io_tx"}} (orange)</span><span>0m</span></div>
<div class="table-wrap"><table><tr><th>{{T "name"}}</th><th>{{T "host_io_rx"}}</th><th>{{T "host_io_tx"}}</th></tr>
{{range .HostIO.Network.Rows}}<tr><td>{{.Name}}</td><td>{{.In}}</td><td>{{.Out}}</td></tr>{{end}}</table></div>
</div>
</section>
<section class="telemetry-panel" id="host-io-rollups">
<h2>{{T "host_io_rollup_title"}}</h2>
<p class="muted">{{T "host_io_rollup_note"}}</p>
<p>{{T .HostIOLong.State}}</p>
<form action="{{route "/stats"}}" method="get" class="row">
{{if .HostCapacityLong.Selected}}<input type="hidden" name="capacity_history" value="{{.HostCapacityLong.Selected}}">{{end}}
{{if .HostIO.Disk.Selected}}<input type="hidden" name="disk" value="{{.HostIO.Disk.Selected}}">{{end}}
{{if .HostIO.Network.Selected}}<input type="hidden" name="network" value="{{.HostIO.Network.Selected}}">{{end}}
<label>{{T "host_io_disk"}} <select name="disk_history">{{range .HostIOLong.Disk.Options}}<option value="{{.Value}}"{{if .Selected}} selected{{end}}>{{.Name}} · {{.Identity}} · {{T "host_io_rollup_generation"}} {{.Value}} · {{.Last}}</option>{{end}}</select></label>
<label>{{T "host_io_network"}} <select name="network_history">{{range .HostIOLong.Network.Options}}<option value="{{.Value}}"{{if .Selected}} selected{{end}}>{{.Name}} · {{.Identity}} · {{T "host_io_rollup_generation"}} {{.Value}} · {{.Last}}</option>{{end}}</select></label>
<button type="submit">{{T "host_io_select"}}</button></form>
<div id="host-io-rollups-disk">
<h3>{{T "host_io_disk"}} {{.HostIOLong.Disk.Name}} {{.HostIOLong.Disk.Identity}}{{if .HostIOLong.Disk.Selected}} · {{T "host_io_rollup_generation"}} {{.HostIOLong.Disk.Selected}}{{end}}</h3>
<p>{{T .HostIOLong.Disk.State}} · {{T "host_io_rollup_last"}}: {{.HostIOLong.Disk.Last}}</p>
{{template "host-io-long-chart" .HostIOLong.Disk.Day}}
{{template "host-io-long-chart" .HostIOLong.Disk.Week}}
</div>
<div id="host-io-rollups-network">
<h3>{{T "host_io_network"}} {{.HostIOLong.Network.Name}} {{.HostIOLong.Network.Identity}}{{if .HostIOLong.Network.Selected}} · {{T "host_io_rollup_generation"}} {{.HostIOLong.Network.Selected}}{{end}}</h3>
<p>{{T .HostIOLong.Network.State}} · {{T "host_io_rollup_last"}}: {{.HostIOLong.Network.Last}}</p>
{{template "host-io-long-chart" .HostIOLong.Network.Day}}
{{template "host-io-long-chart" .HostIOLong.Network.Week}}
</div>
</section>
<section class="telemetry-panel" id="host-capacity">
<h2>{{T "host_capacity_title"}}</h2>
{{if ne .HostCapacity.State "host_capacity_disabled"}}<p class="muted">{{T "host_capacity_note"}}</p>{{end}}
<p>{{T .HostCapacity.State}}{{if .HostCapacity.Partial}} · {{T "host_io_partial"}}{{end}} {{.HostCapacity.At}}</p>
{{if .HostCapacity.Rows}}<div class="table-wrap"><table><tr><th>{{T "host_capacity_mount"}}</th><th>{{T "host_capacity_fs"}}</th><th>{{T "host_capacity_total"}}</th><th>{{T "host_capacity_used"}}</th><th>{{T "host_capacity_free"}}</th><th>{{T "host_capacity_available"}}</th></tr>
{{range .HostCapacity.Rows}}<tr><td>{{.Mount}}</td><td>{{.FS}}</td><td>{{.Total}}</td><td>{{.Used}}</td><td>{{.Free}}</td><td>{{.Available}}</td></tr>{{end}}
</table></div>{{end}}</section>
<section class="telemetry-panel" id="host-capacity-rollups">
<h2>{{T "host_capacity_rollup_title"}}</h2>
{{if ne .HostCapacityLong.State "host_capacity_disabled"}}<p class="muted">{{T "host_capacity_rollup_note"}}</p>{{end}}
<p>{{T .HostCapacityLong.Persistence}}</p>
{{if ne .HostCapacityLong.State "host_capacity_disabled"}}
<form action="{{route "/stats"}}" method="get" class="row">
{{if .HostIO.Disk.Selected}}<input type="hidden" name="disk" value="{{.HostIO.Disk.Selected}}">{{end}}
{{if .HostIO.Network.Selected}}<input type="hidden" name="network" value="{{.HostIO.Network.Selected}}">{{end}}
{{if .HostIOLong.Disk.Selected}}<input type="hidden" name="disk_history" value="{{.HostIOLong.Disk.Selected}}">{{end}}
{{if .HostIOLong.Network.Selected}}<input type="hidden" name="network_history" value="{{.HostIOLong.Network.Selected}}">{{end}}
<label>{{T "host_capacity_mount"}} <select name="capacity_history">{{range .HostCapacityLong.Options}}<option value="{{.Value}}"{{if .Selected}} selected{{end}}>{{.Name}} · {{.Identity}} · {{T "host_io_rollup_generation"}} {{.Value}} · {{.Last}}</option>{{end}}</select></label>
<button type="submit">{{T "host_io_select"}}</button></form>
<h3>{{.HostCapacityLong.Name}} {{.HostCapacityLong.Identity}} {{if .HostCapacityLong.Selected}}· {{T "host_io_rollup_generation"}} {{.HostCapacityLong.Selected}}{{end}}</h3>
<p>{{T .HostCapacityLong.State}} · {{T "host_io_rollup_last"}}: {{.HostCapacityLong.Last}}</p>
{{template "host-capacity-long-chart" .HostCapacityLong.Day}}
{{template "host-capacity-long-chart" .HostCapacityLong.Week}}
{{end}}
</section>
<section class="telemetry-panel" id="http-long-history">
<h2>{{T "http_long_title"}}</h2>
<p class="muted">{{T "http_long_note"}}</p><p>{{T .HTTPLong.State}}</p>
<h3>{{T "host_rollup_day"}}</h3>
<p>{{T "host_rollup_buckets"}}: {{.HTTPLong.Day.Observed}} / 96 · {{T "host_rollup_samples"}}: {{.HTTPLong.Day.Minutes}} · {{T "http_long_requests"}}: {{.HTTPLong.Day.Requests}} · {{T "http_long_errors"}}: {{.HTTPLong.Day.Errors}} · P95 {{.HTTPLong.Day.P95}} · {{T "http_long_avg"}} / {{T "host_io_peak"}}: {{.HTTPLong.Day.Max}}</p>
<svg viewBox="0 0 600 110" role="img" aria-label="{{T "host_rollup_day"}}"><path class="telemetry-grid" d="M0 100H600 M0 52.5H600 M0 5H600"></path>
{{range .HTTPLong.Day.RequestLines}}<polyline fill="none" stroke="#0d9488" stroke-width="2" points="{{.}}"></polyline>{{end}}
{{range .HTTPLong.Day.ErrorLines}}<polyline fill="none" stroke="#c97919" stroke-width="2" points="{{.}}"></polyline>{{end}}
{{range .HTTPLong.Day.RequestPoints}}<circle fill="#0d9488" cx="{{.X}}" cy="{{.Y}}" r="1.5"></circle>{{end}}
{{range .HTTPLong.Day.ErrorPoints}}<circle fill="#c97919" cx="{{.X}}" cy="{{.Y}}" r="1.5"></circle>{{end}}</svg>
<div class="telemetry-legend"><span>−24h</span><span>{{T "http_long_requests"}} (teal)</span><span>{{T "http_long_errors"}} (orange)</span><span>0h</span></div>
<h3>{{T "host_rollup_week"}}</h3>
<p>{{T "host_rollup_buckets"}}: {{.HTTPLong.Week.Observed}} / 168 · {{T "host_rollup_samples"}}: {{.HTTPLong.Week.Minutes}} · {{T "http_long_requests"}}: {{.HTTPLong.Week.Requests}} · {{T "http_long_errors"}}: {{.HTTPLong.Week.Errors}} · P95 {{.HTTPLong.Week.P95}} · {{T "http_long_avg"}} / {{T "host_io_peak"}}: {{.HTTPLong.Week.Max}}</p>
<svg viewBox="0 0 600 110" role="img" aria-label="{{T "host_rollup_week"}}"><path class="telemetry-grid" d="M0 100H600 M0 52.5H600 M0 5H600"></path>
{{range .HTTPLong.Week.RequestLines}}<polyline fill="none" stroke="#0d9488" stroke-width="2" points="{{.}}"></polyline>{{end}}
{{range .HTTPLong.Week.ErrorLines}}<polyline fill="none" stroke="#c97919" stroke-width="2" points="{{.}}"></polyline>{{end}}
{{range .HTTPLong.Week.RequestPoints}}<circle fill="#0d9488" cx="{{.X}}" cy="{{.Y}}" r="1.5"></circle>{{end}}
{{range .HTTPLong.Week.ErrorPoints}}<circle fill="#c97919" cx="{{.X}}" cy="{{.Y}}" r="1.5"></circle>{{end}}</svg>
<div class="telemetry-legend"><span>−7d</span><span>{{T "http_long_requests"}} (teal)</span><span>{{T "http_long_errors"}} (orange)</span><span>0d</span></div>
</section>
<section class="telemetry-panel" id="http-telemetry">
<h2>{{T "telemetry_title"}}</h2>
<p><a href="{{route "/api/v1/diagnostics/bundle"}}">{{T "diag_bundle"}}</a></p>
<p class="muted">{{T "telemetry_note"}}</p>
<div class="grid">
<div class="card"><div class="muted">{{T "telemetry_requests"}}</div><div class="big">{{.Telemetry.Total.Requests}}</div></div>
<div class="card"><div class="muted">{{T "telemetry_active"}}</div><div class="big">{{.Telemetry.Active}}</div></div>
<div class="card"><div class="muted">{{T "telemetry_client_errors"}}</div><div class="big">{{.Telemetry.Total.ClientErrors}}</div></div>
<div class="card"><div class="muted">{{T "telemetry_server_errors"}}</div><div class="big">{{.Telemetry.Total.ServerErrors}}</div></div>
<div class="card"><div class="muted">{{T "telemetry_in"}}</div><div class="big">{{.Telemetry.Total.InBytes}}</div></div>
<div class="card"><div class="muted">{{T "telemetry_out"}}</div><div class="big">{{.Telemetry.Total.OutBytes}}</div></div>
<div class="card"><div class="muted">p50 / p95 / p99</div><div>{{.Telemetry.P50}} / {{.Telemetry.P95}} / {{.Telemetry.P99}}</div></div>
<div class="card"><div class="muted">{{T "telemetry_runtime_memory"}}</div><div class="big">{{.Telemetry.RuntimeMiB}}</div></div>
<div class="card"><div class="muted">{{T "telemetry_goroutines"}}</div><div class="big">{{.Telemetry.Goroutines}}</div></div>
</div>
<div class="card telemetry-chart">
<h3>{{T "telemetry_history"}}</h3>
<p class="muted">{{T "telemetry_observed"}}: {{.Telemetry.ObservedMinutes}} · {{T "telemetry_peak"}}: {{.Telemetry.PeakRequests}}</p>
<svg viewBox="0 0 600 110" role="img" aria-label="{{T "telemetry_history"}}" preserveAspectRatio="xMidYMid meet">
<path class="telemetry-grid" d="M0 100H600 M0 50H600 M0 5H600"></path>
<polyline class="telemetry-requests" points="{{.Telemetry.RequestPoints}}"></polyline>
<polyline class="telemetry-errors" points="{{.Telemetry.ErrorPoints}}"></polyline>
</svg>
<div class="telemetry-legend"><span>−59m</span><span class="telemetry-requests-label">{{T "telemetry_requests"}}</span><span class="telemetry-errors-label">5xx</span><span>0m</span></div>
</div>
</section>
{{template "foot.html" .}}{{end}}

{{define "shares.html"}}{{template "head.html" .}}
<h1>Шары</h1>
<form method="post" action="{{route "/shares"}}" class="row"><input type="hidden" name="_csrf" value="{{$.CSRF}}">
<input type="hidden" name="action" value="create">
<select name="root">{{range .Roots}}<option value="{{.Name}}">{{.Name}} ({{.Path}})</option>{{end}}</select>
<input name="path" placeholder="путь (например, Photos)" style="min-width:220px">
<input name="hours" value="24" style="width:70px" title="часы">
<input name="password" placeholder="пароль (не обяз.)" style="width:150px">
<label><input type="checkbox" name="allow_upload"> загрузка</label>
<button>Создать ссылку</button>
</form>
<div class="table-wrap"><table><tr><th>Ссылка</th><th>Путь</th><th>Истекает</th><th>Пароль</th><th></th></tr>
{{range .Shares}}<tr><td><a href="{{route "/s"}}/{{.Token}}" target="_blank">{{route "/s"}}/{{.Token}}</a></td>
<td>{{.Root}}/{{.Path}}</td><td>{{fmtTime .ExpiresAt}}</td><td>{{if .PasswordHash}}да{{else}}нет{{end}}</td>
<td><form method="post" action="{{route "/shares"}}"><input type="hidden" name="_csrf" value="{{$.CSRF}}"><input type="hidden" name="action" value="revoke"><input type="hidden" name="token" value="{{.Token}}"><button>Отозвать</button></form></td></tr>
{{end}}</table></div>
{{template "foot.html" .}}{{end}}

{{define "media.html"}}{{template "head.html" .}}
<h1>Медиа</h1>
<form method="get" action="{{route "/media"}}" class="row">
<label>Папка: <select name="root">{{range .Cfg.Roots}}<option value="{{.Name}}" {{if eq .Name $.Root}}selected{{end}}>{{.Name}} ({{.Path}})</option>{{end}}</select></label>
<input name="path" value="{{.Path}}" placeholder="путь внутри (необязательно)" style="min-width:220px">
<button>Открыть</button>
</form>
{{if .Entries}}
<div class="gallery">
{{range .Entries}}
<a class="item" href="{{.FileURL}}" target="_blank">
{{if and .IsVideo .ThumbURL}}<img class="thumb" src="{{.ThumbURL}}" loading="lazy" alt="{{.Name}}">{{else if .IsVideo}}<div class="thumb vid">🎬</div>{{else}}<img class="thumb" src="{{.ThumbURL}}" loading="lazy" alt="{{.Name}}">{{end}}
<div class="cap"><span>{{.Name}}</span></div>
</a>{{end}}
</div>
{{else}}
<p class="muted">В этой папке нет фотографий или видео.</p>
{{end}}
{{template "foot.html" .}}{{end}}

{{define "backup.html"}}{{template "head.html" .}}
<h1>Бэкап</h1>
<form method="post" action="{{route "/backup"}}" class="row"><input type="hidden" name="_csrf" value="{{$.CSRF}}">
<input type="hidden" name="action" value="create">
<input name="name" placeholder="Название" required>
<input name="source" placeholder="Исходная папка (сервер)" required style="min-width:240px">
<input name="local_path" placeholder="Локальная папка/USB" style="min-width:180px">
<input name="webdav_url" placeholder="WebDAV URL (необяз.)" style="min-width:200px">
<input name="webdav_user" placeholder="WebDAV логин" style="width:130px">
<input type="password" name="webdav_pass" placeholder="WebDAV пароль" autocomplete="new-password" style="width:130px">
<input name="interval_hours" placeholder="интервал, ч (0=вручную)" style="width:180px">
<button>Создать задание</button>
</form>
<div class="table-wrap"><table><tr><th>Задание</th><th>Источник</th><th>Цели</th><th>Расписание</th><th>Последний запуск</th><th></th></tr>
{{range .Jobs}}<tr>
<td>{{.Name}}</td><td class="muted">{{.Source}}</td>
<td>{{range .Targets}}{{.Type}}: {{if eq .Type "local"}}{{.Path}}{{else}}{{.URL}}{{if .URLRedacted}} <span class="muted">(скрыты путь и параметры)</span>{{end}}{{if .PasswordSet}} <span class="muted">(пароль задан)</span>{{end}}{{end}}<br>{{end}}</td>
<td>{{if .IntervalHours}}каждые {{.IntervalHours}} ч{{else}}вручную{{end}}</td>
<td>{{if .LastRun.IsZero}}—{{else}}{{fmtTime .LastRun}}{{end}}
{{with index $.Reports .ID}}<br><span class="muted">{{if eq .Outcome "failed"}}Запуск завершился ошибкой{{else if eq .Outcome "incomplete"}}Неполный запуск{{else if eq .Outcome "completed_unverified"}}Запуск без зарегистрированных ошибок (покрытие не проверено){{else}}Статус запуска неизвестен{{end}}; файлов: {{.Files}}, байт: {{.Bytes}}, пропущено: {{.Skipped}}, ошибок: {{.ErrorCount}}</span>{{end}}
{{with index $.RestoreReports .ID}}<br><span class="muted">{{if eq .Outcome "failed"}}Восстановление завершилось ошибкой{{else if eq .Outcome "incomplete"}}Неполное восстановление{{else if eq .Outcome "completed_unverified"}}Восстановление без зарегистрированных ошибок (покрытие не проверено){{else}}Статус восстановления неизвестен{{end}}; файлов: {{.Files}}, ошибок: {{.ErrorCount}}</span>{{end}}</td>
<td>
<form method="post" action="{{route "/backup"}}" style="display:inline"><input type="hidden" name="_csrf" value="{{$.CSRF}}"><input type="hidden" name="action" value="run"><input type="hidden" name="id" value="{{.ID}}"><button>Запустить</button></form>
<form method="post" action="{{route "/backup"}}" style="display:inline"><input type="hidden" name="_csrf" value="{{$.CSRF}}"><input type="hidden" name="action" value="delete"><input type="hidden" name="id" value="{{.ID}}"><button>Удалить</button></form>
<form method="post" action="{{route "/backup"}}" style="display:inline"><input type="hidden" name="_csrf" value="{{$.CSRF}}"><input type="hidden" name="action" value="restore"><input type="hidden" name="id" value="{{.ID}}"><input name="dest" placeholder="куда восстановить" style="width:150px"><button>Восстановить</button></form>
</td></tr>{{end}}</table></div>
{{template "foot.html" .}}{{end}}

{{define "register.html"}}{{template "head.html" .}}
<h1>Регистрация</h1>
{{if .Msg}}<p>{{.Msg}}</p>{{end}}
{{if .Err}}<p class="err">{{.Err}}</p>{{end}}
<form method="post" action="{{route "/register"}}">
<label>Логин<br><input name="username" required minlength="3" maxlength="32"></label><br>
<label>Пароль (минимум 8 символов)<br><input type="password" name="password" required minlength="8"></label><br>
<button>Отправить заявку</button>
</form>
<p class="muted">После подтверждения администратором вы сможете войти.</p>
{{template "foot.html" .}}{{end}}

{{define "registrations.html"}}{{template "head.html" .}}
<h1>Заявки на регистрацию</h1>
{{if .Msg}}<p>{{.Msg}}</p>{{end}}
{{if .Pending}}
<div class="table-wrap"><table><tr><th>Логин</th><th>Создана</th><th></th></tr>
{{range .Pending}}<tr><td>{{.Name}}</td><td>{{fmtTime .CreatedAt}}</td><td>
<form method="post" action="{{route "/registrations"}}" style="display:inline"><input type="hidden" name="_csrf" value="{{$.CSRF}}"><input type="hidden" name="action" value="approve"><input type="hidden" name="id" value="{{.ID}}"><button>Принять</button></form>
<form method="post" action="{{route "/registrations"}}" style="display:inline"><input type="hidden" name="_csrf" value="{{$.CSRF}}"><input type="hidden" name="action" value="reject"><input type="hidden" name="id" value="{{.ID}}"><button>Отклонить</button></form>
</td></tr>{{end}}</table></div>
{{else}}<p class="muted">Заявок нет.</p>{{end}}
{{template "foot.html" .}}{{end}}

{{define "plugins.html"}}{{template "head.html" .}}
<h1>Плагины и задания</h1>
{{if .Msg}}<p class="status-note">{{.Msg}}</p>{{end}}
{{if .Err}}<p class="err">{{.Err}}</p>{{end}}
<section class="card" aria-labelledby="catalog-heading">
<h2 id="catalog-heading">Каталог плагинов</h2>
{{if .Catalog.ReadOnly}}<p class="status-note">Каталог только для чтения: {{.Catalog.Reason}}</p>{{else}}<p>Каталог доступен.</p>{{end}}
<p>Пакеты принимаются только из подписанного каталога. Произвольные URL установки отсутствуют.</p>
<p class="warning-note">Пакетные плагины выполняются с полномочиями процесса Mounvix и не являются изолированной песочницей. Учитывайте объявленные издателем возможности до установки.</p>
<div id="plugin-installations" data-api-url="{{route "/api/v1/plugin-installations"}}" data-source-api="{{route "/api/v1/plugins"}}" aria-live="polite"><p class="muted">Загрузка установленных пакетов…</p></div>
</section>
<section class="card" aria-labelledby="installed-heading">
<h2 id="installed-heading">Источники и включение</h2>
<div class="table-wrap"><table><tr><th>Плагин</th><th>Версия</th><th>Источник</th><th>Доступен</th><th>Включён</th><th>Действие</th></tr>
{{range .Plugins}}<tr><td>{{.Name}}<br><span class="muted">{{.Description}}</span></td><td>{{.Version}}</td><td>{{.Source}}</td>
<td>{{if .Available}}да{{else}}нет{{end}}</td><td>{{if .Enabled}}да{{else}}нет{{end}}</td>
<td>{{if .Available}}<form method="post" action="{{route "/plugins"}}"><input type="hidden" name="_csrf" value="{{$.CSRF}}"><input type="hidden" name="id" value="{{.ID}}"><input type="hidden" name="enabled" value="{{if .Enabled}}0{{else}}1{{end}}"><button>{{if .Enabled}}Выключить{{else}}Включить{{end}}</button></form>{{end}}</td></tr>{{end}}</table></div>
</section>
<section class="card" aria-labelledby="pages-heading"><h2 id="pages-heading">Страницы плагинов</h2>
{{range .PageLinks}}<div class="plugin-page-card"><h3>{{.PluginName}} · {{.PageName}}</h3><iframe class="plugin-page-frame" title="{{.PluginName}} — {{.PageName}}" src="{{.URL}}" sandbox loading="lazy" referrerpolicy="no-referrer"></iframe></div>{{else}}<p class="muted">У включённых пакетных плагинов нет статических страниц.</p>{{end}}
</section>
<section class="card" aria-labelledby="jobs-heading"><h2 id="jobs-heading">Журнал заданий</h2>
<div id="plugin-jobs" data-api-url="{{route "/api/v1/jobs"}}" aria-live="polite"><p class="muted">Загрузка последних заданий…</p></div>
</section>
<section class="card" aria-labelledby="rclone-heading"><h2 id="rclone-heading">rclone</h2>
{{if .Rclone.Installed}}
<p>Версия: {{.Rclone.Version}}</p>
{{if .RcloneSourceConfigured}}
<form id="rclone-sync-form" class="row" data-api-url="{{route "/api/v1/rclone-jobs"}}">
<label>Источник в разрешённом корне <input name="source_path" required placeholder="папка/файлы"></label>
<label>Удалённое хранилище <select name="remote_name" required data-remotes-url="{{route "/api/v1/rclone-remotes"}}"><option value="">Загрузка списка…</option></select></label>
<label>Путь назначения <input name="destination_path" required placeholder="backup/папка"></label>
<label><input type="checkbox" name="confirmed" required> Я подтверждаю направление синхронизации и возможное удаление файлов на стороне назначения</label>
<button type="submit">Запустить синхронизацию</button><p class="muted" data-form-status role="status"></p></form>
{{else}}<p class="warning-note">Разрешённый корень источника rclone не настроен; синхронизация отключена. Произвольные локальные пути не принимаются.</p>{{end}}
{{else}}<p class="muted">rclone не установлен; встроенная синхронизация недоступна.</p>{{end}}
</section>
<script src="{{route "/plugins.js"}}" defer></script>
{{template "foot.html" .}}{{end}}

{{define "notifications.html"}}{{template "head.html" .}}
<h1>Уведомления</h1>
{{if .Err}}<p class="err">{{.Err}}</p>{{end}}
<div id="notifications" data-api-url="{{route "/api/v1/notifications"}}" data-ws-url="{{route "/api/v1/notifications/ws"}}" data-latest-seq="{{.LatestSeq}}" data-oldest-seq="{{.OldestSeq}}" data-reset="{{.Reset}}" aria-live="polite">
{{if .Reset}}<p class="status-note">Часть старой истории больше не хранится; ниже показаны доступные события.</p>{{end}}
<p>Непрочитано: <strong id="notification-unread-count">{{.UnreadCount}}</strong></p>
<ol id="notification-list">{{range .Events}}<li class="notification-item" data-event-id="{{.EventID}}" data-seq="{{.Seq}}"><span>{{.Summary}}</span> <time>{{fmtTime .CreatedAt}}</time> <a href="{{.TargetRoute}}">Открыть</a> {{if not .IsRead}}<button type="button" data-read-event="{{.EventID}}">Отметить прочитанным</button>{{end}}</li>{{else}}<li class="muted" data-empty-state>Новых уведомлений пока нет.</li>{{end}}</ol>
<button id="notification-load-older" type="button">Загрузить более старые</button><p id="notification-status" role="status"></p>
</div>
{{template "foot.html" .}}{{end}}

{{define "ai.html"}}{{template "head.html" .}}
<h1>AI-распознавание</h1>
{{if .Msg}}<p>{{.Msg}}</p>{{end}}
{{if .Err}}<p class="err">{{.Err}}</p>{{end}}
<h2>Бэкенд (OpenAI-совместимый)</h2>
<form method="post" action="{{route "/ai"}}" class="row"><input type="hidden" name="_csrf" value="{{$.CSRF}}">
<input type="hidden" name="action" value="save">
<input name="base_url" value="{{.Cfg.AIBaseURL}}" placeholder="http://host:8080" style="min-width:240px">
<input name="model" value="{{.Cfg.AIModel}}" placeholder="model id" style="min-width:220px">
<input name="key" value="{{.Cfg.AIKey}}" placeholder="API key (необяз.)" style="width:180px">
<button>Сохранить</button>
</form>
<p class="muted">Ключ хранится в config.json; пусто — без авторизации.</p>
<h2>Распознать изображение</h2>
<form method="post" action="{{route "/ai"}}" class="row"><input type="hidden" name="_csrf" value="{{$.CSRF}}">
<input type="hidden" name="action" value="describe">
<select name="root">{{range .Cfg.Roots}}<option value="{{.Name}}">{{.Name}}</option>{{end}}</select>
<input name="path" placeholder="путь к файлу (например, test.png)" style="min-width:260px">
<input name="prompt" placeholder="вопрос (необяз.)" style="min-width:220px">
<button>Распознать</button>
</form>
{{if .Result}}<h3>Ответ</h3><pre style="white-space:pre-wrap">{{.Result}}</pre>{{end}}
{{template "foot.html" .}}{{end}}
`

const loginHTML = `{{define "login.html"}}<!doctype html>
<html lang="{{.Lang}}" data-theme="dark"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Mounvix — {{T "login"}}</title><script src="{{.ThemePath}}"></script><link rel="stylesheet" href="{{.StylePath}}"></head>
<body class="auth-page"><a class="skip-link" href="#main-content">{{T "skip_content"}}</a>
<header class="auth-toolbar"><a class="brand" href="{{.HomePath}}">Mounvix</a>{{template "themeControl.html" .}}</header>
<main class="auth-main" id="main-content" tabindex="-1"><section class="auth-card" aria-labelledby="auth-title">
<h1 id="auth-title">Mounvix</h1>
{{if .Err}}<p class="err">{{.Err}}</p>{{end}}
<p><a href="{{.RegisterPath}}">Регистрация</a></p>
<form method="post" action="{{.LoginPath}}">
<input type="hidden" name="next" value="{{.Next}}">
<label>{{T "username"}}<br><input name="username" autofocus required></label><br>
<label>{{T "password"}}<br><input type="password" name="password" required></label><br>
<button>{{T "signin"}}</button>
</form>
<p class="muted">Mounvix server</p><p class="muted"><a href="https://github.com/tommilevs/Mounvix">{{T "source_code"}}</a> · AGPL-3.0-only</p>
</section></main></body></html>{{end}}`
