package app

import (
	"github.com/tommilevs/Mounvix/server/internal/promsnapshot"
	"net/http"
	"strconv"
	"time"
)

func (a *App) prometheusSnapshot(now time.Time) promsnapshot.Input {
	// Existing cached current gauges and counters only; no new probe, IO,
	// diagnostic ring traversal or graph construction.
	a.telemetry.mu.Lock()
	total, active := a.telemetry.total, a.telemetry.active
	a.telemetry.mu.Unlock()
	disk, net := a.hostMetrics.io.supportIO(now)
	return promsnapshot.Input{HTTP: supportCounts(total), Active: active, Host: a.hostMetrics.supportHost(now), Capacity: a.hostMetrics.capacity.supportCapacity(now), Disk: disk, Network: net}
}
func (a *App) handlePrometheusSnapshot(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if !a.configSnapshot().MetricsPrometheusEnabled {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	u, ok := a.cookieUser(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !u.IsAdmin() {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.URL.RawQuery != "" {
		http.Error(w, "unexpected metrics query", http.StatusBadRequest)
		return
	}
	body, e := promsnapshot.Render(a.prometheusSnapshot(time.Now()))
	if e != nil {
		http.Error(w, "unable to render metrics", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", promsnapshot.ContentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	_, _ = w.Write(body)
}
