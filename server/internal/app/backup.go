package app

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/backup"
	"github.com/tommilevs/Mounvix/server/internal/version"
)

type backupView struct {
	CSRF           string
	Title          string
	Lang           string
	User           *User
	Cfg            Config
	Version        string
	Jobs           []backupPublicJob
	Reports        map[string]backupPublicReport
	RestoreReports map[string]backupPublicReport
}

func (a *App) backupAuth(w http.ResponseWriter, r *http.Request) (*User, bool) {
	u, ok := a.cookieUser(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return nil, false
	}
	if !u.IsAdmin() {
		http.Error(w, "admin required", http.StatusForbidden)
		return nil, false
	}
	return u, true
}

func (a *App) handleBackupPage(w http.ResponseWriter, r *http.Request) {
	u, ok := a.cookieUser(r)
	if !ok {
		http.Redirect(w, r, a.routePath("/login"), http.StatusSeeOther)
		return
	}
	if !a.legacyBackupAllowed(w) {
		return
	}
	if r.Method == http.MethodPost {
		_ = r.ParseForm()
		switch r.PostFormValue("action") {
		case "create":
			src := strings.TrimSpace(r.PostFormValue("source"))
			targets := make([]backup.Target, 0, 2)
			if p := strings.TrimSpace(r.PostFormValue("local_path")); p != "" {
				targets = append(targets, backup.Target{Type: "local", Path: p})
			}
			if u := strings.TrimSpace(r.PostFormValue("webdav_url")); u != "" {
				targets = append(targets, backup.Target{
					Type: "webdav", URL: u,
					User: r.PostFormValue("webdav_user"), Password: r.PostFormValue("webdav_pass"),
				})
			}
			name := strings.TrimSpace(r.PostFormValue("name"))
			interval, _ := strconv.Atoi(r.PostFormValue("interval_hours"))
			if job, err := a.backups.Create(name, src, targets, interval); err != nil {
				a.store.Audit(u.Name, "backup_create_failed", "backup creation failed")
			} else {
				a.store.Audit(u.Name, "backup_create", backupAuditJobID(job.ID))
			}
		case "run":
			id := r.PostFormValue("id")
			rep, err := a.backups.Run(r.Context(), id)
			a.auditBackupAttempt(u.Name, "run", rep, err)
		case "restore":
			id := r.PostFormValue("id")
			dest := strings.TrimSpace(r.PostFormValue("dest"))
			rep, err := a.backups.Restore(r.Context(), id, dest)
			a.auditBackupAttempt(u.Name, "restore", rep, err)
		case "delete":
			if a.backups.Delete(r.PostFormValue("id")) {
				a.store.Audit(u.Name, "backup_delete", backupAuditJobID(r.PostFormValue("id")))
			}
		}
		http.Redirect(w, r, a.routePath("/backup"), http.StatusSeeOther)
		return
	}
	jobs := publicBackupJobs(a.backups.List())
	reports := map[string]backupPublicReport{}
	restoreReports := map[string]backupPublicReport{}
	for _, j := range jobs {
		if rep, ok := a.backups.LastReport(j.ID); ok {
			reports[j.ID] = publicBackupReport(rep, nil)
		}
		if rep, ok := a.backups.LastReport(j.ID + "-restore"); ok {
			restoreReports[j.ID] = publicBackupReport(rep, nil)
		}
	}
	cfg := a.configSnapshot()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = a.tmpl.ExecuteTemplate(w, "backup.html", &backupView{
		Title: "Бэкап", Lang: cfg.Lang, Version: version.Version,
		User: u, CSRF: a.browserCSRFToken(r), Cfg: cfg, Jobs: jobs, Reports: reports, RestoreReports: restoreReports,
	})
}

type backupCreateRequest struct {
	Name          string          `json:"name"`
	Source        string          `json:"source"`
	Targets       []backup.Target `json:"targets"`
	IntervalHours int             `json:"interval_hours"`
}

func (a *App) handleBackupJobsAPI(w http.ResponseWriter, r *http.Request) {
	u, ok := a.backupAuth(w, r)
	if !ok {
		return
	}
	if !a.legacyBackupAllowed(w) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, map[string]any{"jobs": publicBackupJobs(a.backups.List())})
	case http.MethodPost:
		var req backupCreateRequest
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&req); err != nil {
			http.Error(w, "invalid backup create request", http.StatusBadRequest)
			return
		}
		var extra any
		if err := decoder.Decode(&extra); err != io.EOF {
			http.Error(w, "invalid backup create request", http.StatusBadRequest)
			return
		}
		job, err := a.backups.Create(req.Name, req.Source, req.Targets, req.IntervalHours)
		if err != nil {
			a.store.Audit(u.Name, "backup_create_failed", "backup creation failed")
			http.Error(w, "backup creation failed", http.StatusBadRequest)
			return
		}
		a.store.Audit(u.Name, "backup_create", backupAuditJobID(job.ID))
		writeJSON(w, map[string]any{"job": publicBackupJob(job)})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (a *App) handleBackupRunAPI(w http.ResponseWriter, r *http.Request) {
	u, ok := a.backupAuth(w, r)
	if !ok {
		return
	}
	if !a.legacyBackupAllowed(w) {
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	id := r.URL.Query().Get("id")
	if id == "" {
		_ = r.ParseForm()
		id = r.PostFormValue("id")
	}
	if id == "" {
		http.Error(w, "id required", http.StatusBadRequest)
		return
	}
	started := time.Now()
	rep, err := a.backups.Run(r.Context(), id)
	a.auditBackupAttempt(u.Name, "run", rep, err)
	w.Header().Set("Cache-Control", "no-store")
	if err != nil {
		http.Error(w, "backup operation failed", http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]any{"report": publicBackupReport(rep, nil), "elapsed_ms": time.Since(started).Milliseconds()})
}

func (a *App) handleBackupReportAPI(w http.ResponseWriter, r *http.Request) {
	_, ok := a.backupAuth(w, r)
	if !ok {
		return
	}
	if !a.legacyBackupAllowed(w) {
		return
	}
	id := r.URL.Query().Get("id")
	rep, found := a.backups.LastReport(id)
	if !found {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, publicBackupReport(rep, nil))
}
