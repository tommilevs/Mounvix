package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/diagnosticbundle"
	"github.com/tommilevs/Mounvix/server/internal/syscapacity"
	"github.com/tommilevs/Mounvix/server/internal/sysmetrics"
)

func TestDiagnosticBundleObservedUnknownAndNoAggregation(t *testing.T) {
	now := time.Now()
	var h hostMetrics
	if h.supportHost(now).Current != nil || h.capacity.supportCapacity(now).Current != nil {
		t.Fatal("unobserved metric not unknown")
	}
	s := sysmetrics.Snapshot{CPUPercent: 0, Memory: sysmetrics.MemorySnapshot{TotalBytes: 100, AvailableBytes: 100, UsedBytes: 0, UsedPercent: 0}}
	h.record(now, s, nil)
	if v := h.supportHost(now); v.State != diagnosticbundle.Available || v.Current == nil || v.Current.CPUPercent != 0 {
		t.Fatal("real zero was not observed")
	}
	h.record(now.Add(time.Minute), sysmetrics.Snapshot{}, nil)
	if v := h.supportHost(now.Add(time.Minute)); v.State != diagnosticbundle.Unavailable || v.Current != nil {
		t.Fatal("new missing sample concealed")
	}
	h.capacity.record(now, syscapacity.Snapshot{Available: true, Filesystems: []syscapacity.Filesystem{{MountPoint: "/private/a", FileSystem: "ext4", TotalBytes: 100, FreeBytes: 50, AvailableBytes: 0, UsedBytes: 50}, {MountPoint: "/private/b", FileSystem: "ext4", TotalBytes: 100, FreeBytes: 100, AvailableBytes: 100, UsedBytes: 0}}})
	if v := h.capacity.supportCapacity(now); v.Current == nil || v.Current.ObservedFilesystems != 2 || v.Current.LowestAvailablePercent != 0 {
		t.Fatal("capacity not anonymous min")
	}
	if v := h.capacity.supportCapacity(now.Add(3 * time.Minute)); v.State != diagnosticbundle.Stale || v.Current != nil {
		t.Fatal("stale capacity disclosed as current")
	}
	io := supportIOSet(hostIORateSet{Available: true, Rates: map[string]hostIORate{"private-a": {2, 5}, "private-b": {3, 4}}}, true, true)
	if io.Current == nil || io.Current.ObservedSources != 2 || io.Current.MaxInBytesPerSecond != 3 || io.Current.MaxOutBytesPerSecond != 5 {
		t.Fatal("rates summed or unknown")
	}
}
func TestDiagnosticBundleAdminRedactionBoundAndLink(t *testing.T) {
	a, _ := newTestApp(t)
	defer a.Close()
	if e := a.store.AddUser("bundle-private-user", "fixture-only-password", "user"); e != nil {
		t.Fatal(e)
	}
	admin := a.store.CreateSession("admin")
	reader := a.store.CreateSession("bundle-private-user")
	at := time.Now()
	a.diagnostics.record(at, "private-request-id", "private-subsystem", "private-method", 503, time.Second, 5, 7)
	a.hostMetrics.capacity.record(at, syscapacity.Snapshot{Available: true, Filesystems: []syscapacity.Filesystem{{MountID: 5, Device: "8:1", MountPoint: "/private-fixture-mount", FileSystem: "ext4", TotalBytes: 100, FreeBytes: 50, UsedBytes: 50, AvailableBytes: 40}}})
	call := func(method, path, session string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, nil)
		if session != "" {
			r.AddCookie(&http.Cookie{Name: cookieName, Value: session})
		}
		r.Header.Set("X-Untrusted", "private-fixture-header")
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	path := "/api/v1/diagnostics/bundle"
	if w := call("GET", path, ""); w.Code != 401 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("anonymous export")
	}
	if w := call("GET", path, reader); w.Code != 403 {
		t.Fatal("regular user export")
	}
	if w := call("GET", path+"?private-fixture-query", admin); w.Code != 400 || strings.Contains(w.Body.String(), "private-fixture-query") {
		t.Fatal("query reflected or accepted")
	}
	// The route itself must also reject non-GET before any data access; global
	// CSRF middleware may reject a real mutation even earlier.
	req := httptest.NewRequest("POST", path, nil)
	r := httptest.NewRecorder()
	a.handleDiagnosticBundle(r, req)
	if r.Code != 405 || r.Header().Get("Allow") != "GET" {
		t.Fatal("non-GET export")
	}
	w := call("GET", path, admin)
	b := w.Body.Bytes()
	if w.Code != 200 || len(b) > diagnosticbundle.MaxBytes || !json.Valid(b) || w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Header().Get("Content-Disposition"), "mounvix-diagnostic-bundle.json") {
		t.Fatalf("bad admin export status=%d bytes=%d", w.Code, len(b))
	}
	for _, secret := range []string{"private-request-id", "private-subsystem", "private-method", "private-fixture-mount", "private-fixture-header", "private-fixture-query", "bundle-private-user", admin, reader, "request_id", "mount_point", "boot_id", "8:1", "ext4"} {
		if strings.Contains(string(b), secret) {
			t.Fatalf("forbidden material leaked: %q", secret)
		}
	}
	if !strings.Contains(string(b), `"http_5xx":1`) || !strings.Contains(string(b), `"lowest_available_percent":40`) {
		t.Fatal("typed diagnostic values missing")
	}
	w = call("GET", "/stats", admin)
	if w.Code != 200 || !strings.Contains(w.Body.String(), path) {
		t.Fatal("admin download link absent")
	}
}
