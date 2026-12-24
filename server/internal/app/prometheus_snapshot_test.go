package app

import (
	"github.com/tommilevs/Mounvix/server/internal/promsnapshot"
	"github.com/tommilevs/Mounvix/server/internal/syscapacity"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPrometheusSnapshotOptInAndAdminOnly(t *testing.T) {
	a, _ := newTestApp(t)
	defer a.Close()
	if e := a.store.AddUser("private-metrics-user", "fixture-only-password", "user"); e != nil {
		t.Fatal(e)
	}
	admin := a.store.CreateSession("admin")
	reader := a.store.CreateSession("private-metrics-user")
	path := "/api/v1/metrics/prometheus"
	call := func(path, session string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		if session != "" {
			r.AddCookie(&http.Cookie{Name: cookieName, Value: session})
		}
		r.Header.Set("X-Forwarded-For", "127.0.0.1")
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	if w := call(path, admin); w.Code != 404 || strings.Contains(w.Body.String(), "mounvix_http") {
		t.Fatal("enabled by default")
	}
	a.cfgMu.Lock()
	a.cfg.MetricsPrometheusEnabled = true
	a.cfgMu.Unlock()
	if w := call(path, ""); w.Code != 401 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("forwarded local header bypass")
	}
	if w := call(path, reader); w.Code != 403 {
		t.Fatal("regular user scrape")
	}
	if w := call(path+"?private-query", admin); w.Code != 400 || strings.Contains(w.Body.String(), "private-query") {
		t.Fatal("query accepted/reflected")
	}
	req := httptest.NewRequest(http.MethodPost, path, nil)
	r := httptest.NewRecorder()
	a.handlePrometheusSnapshot(r, req)
	if r.Code != 405 || r.Header().Get("Allow") != "GET" {
		t.Fatal("unsupported method")
	}
	a.hostMetrics.capacity.record(time.Now(), syscapacity.Snapshot{Available: true, Filesystems: []syscapacity.Filesystem{{MountPoint: "/private-metrics-path", FileSystem: "ext4", Device: "7:3", TotalBytes: 100, FreeBytes: 50, AvailableBytes: 25, UsedBytes: 50}}})
	w := call(path, admin)
	s := w.Body.String()
	if w.Code != 200 || w.Header().Get("Content-Type") != promsnapshot.ContentType || w.Header().Get("Cache-Control") != "no-store" || len(s) > promsnapshot.MaxBytes || !strings.Contains(s, "mounvix_local_capacity_min_available_ratio 0.25\n") {
		t.Fatalf("admin scrape status=%d size=%d", w.Code, len(s))
	}
	for _, secret := range []string{"/private-metrics-path", "private-metrics-user", "private-query", "7:3", "ext4", admin, reader, "{"} {
		if strings.Contains(s, secret) {
			t.Fatalf("unexpected private material %q", secret)
		}
	}
	a.cfgMu.Lock()
	a.cfg.MetricsPrometheusEnabled = false
	a.cfgMu.Unlock()
	if w := call(path, admin); w.Code != 404 {
		t.Fatal("disabled route still available")
	}
}
func TestPrometheusSnapshotConfigPersistence(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.MetricsPrometheusEnabled {
		t.Fatal("default enabled")
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if e := SaveConfig(path, cfg); e != nil {
		t.Fatal(e)
	}
	c, _, e := LoadConfig(path)
	if e != nil || c.MetricsPrometheusEnabled {
		t.Fatal("legacy/default changed")
	}
	cfg.MetricsPrometheusEnabled = true
	if e = SaveConfig(path, cfg); e != nil {
		t.Fatal(e)
	}
	c, _, e = LoadConfig(path)
	if e != nil || !c.MetricsPrometheusEnabled {
		t.Fatal("explicit opt-in not persisted")
	}
}
