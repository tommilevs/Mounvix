package app

import "net/http"

// Legacy ambient backup/restore and arbitrary plugin executors are not
// compatible with a guarded volume or its private staging directories.
// Keep their routes separate from future explicitly guarded read-only
// verification and positively admitted workers.
func (a *App) legacyBackupAllowed(w http.ResponseWriter) bool {
	if a.backups.Disabled() || guardedRootsPresent(a.configSnapshot().Roots) {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "legacy backup unavailable for guarded storage", http.StatusServiceUnavailable)
		return false
	}
	return true
}

func (a *App) guardLegacyPluginRoute(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !guardedRootsPresent(a.configSnapshot().Roots) {
			next(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		if _, ok := a.cookieUser(r); !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		http.Error(w, "legacy plugin operations unavailable for guarded storage", http.StatusServiceUnavailable)
	}
}
