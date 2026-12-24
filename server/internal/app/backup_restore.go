package app

import "net/http"

// handleBackupRestoreAPI — восстановление из локальной цели бэкапа в dest.
func (a *App) handleBackupRestoreAPI(w http.ResponseWriter, r *http.Request) {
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
	dest := r.URL.Query().Get("dest")
	if id == "" || dest == "" {
		_ = r.ParseForm()
		if id == "" {
			id = r.PostFormValue("id")
		}
		if dest == "" {
			dest = r.PostFormValue("dest")
		}
	}
	if id == "" || dest == "" {
		http.Error(w, "id and dest required", http.StatusBadRequest)
		return
	}
	rep, err := a.backups.Restore(r.Context(), id, dest)
	a.auditBackupAttempt(u.Name, "restore", rep, err)
	w.Header().Set("Cache-Control", "no-store")
	if err != nil {
		http.Error(w, "backup operation failed", http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]any{"report": publicBackupReport(rep, nil)})
}
