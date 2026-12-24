//go:build linux

package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/backup"
	"github.com/tommilevs/Mounvix/server/internal/plugins"
)

func TestGuardedLegacyWritersRejectDuplicateUUIDBeforeStartup(t *testing.T) {
	cfg, p, volume := guardedFixtureConfig(t)
	alias := filepath.Join(filepath.Dir(volume), "another-mount")
	if e := os.Mkdir(alias, 0700); e != nil {
		t.Fatal(e)
	}
	id := *cfg.Roots[0].VolumeGuard
	id.MountPoint = alias
	cfg.Roots = append(cfg.Roots, Root{Name: "another-acl-root", Path: alias, VolumeGuard: &id})
	if a, e := New(cfg, p); e == nil {
		a.Close()
		t.Fatal("same configured UUID admitted through distinct root ACL")
	}
	if _, e := os.Stat(cfg.DataDir); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("unsafe config created state before rejection")
	}
}

func TestGuardedLegacyWritersPausePersistedJobsAndRoutes(t *testing.T) {
	cfg, p, volume := guardedFixtureConfig(t)
	seedTestAdmin(t, cfg.DataDir)
	if e := os.WriteFile(filepath.Join(volume, "source"), []byte("preserve"), 0600); e != nil {
		t.Fatal(e)
	}
	target := t.TempDir()
	due := backup.Job{ID: "fixture-due", Name: "fixture", Source: volume, Targets: []backup.Target{{Type: "local", Path: target}}, IntervalHours: 1, LastRun: time.Now().Add(-24 * time.Hour)}
	backupJournal, e := json.Marshal([]backup.Job{due})
	if e != nil {
		t.Fatal(e)
	}
	// Running record would be reconciled/rewritten by NewJobStore; queued
	// nonexistent fixture plugin would alter journal if worker started.
	pluginJournal := []byte(`{"version":1,"latest_seq":2,"records":[{"record":{"seq":1,"run_id":"fixture-queued","kind":"plugin","plugin_id":"never-installed-fixture","job_id":"noop","status":"queued","created_at":"2026-01-01T00:00:00Z"},"actor_id":"admin","payload":{"method":"plugin.runJob","params":{}}},{"record":{"seq":2,"run_id":"fixture-running","kind":"plugin","plugin_id":"never-installed-fixture","job_id":"noop","status":"running","created_at":"2026-01-01T00:00:00Z"},"actor_id":"admin","payload":{"method":"plugin.runJob","params":{}}}]}`)
	// Opaque old report/hook journal bytes must not be loaded or altered.
	originals := map[string][]byte{"backup-jobs.json": backupJournal, "backup-reports.json": []byte("legacy report sentinel"), "plugin-jobs.json": pluginJournal, "plugin-hooks.json": []byte("hook sentinel")}
	for n, b := range originals {
		if e := os.WriteFile(filepath.Join(cfg.DataDir, n), b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	a, e := newAdmittedGuardedFixtureApp(t, cfg, p)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	if !a.backups.Disabled() {
		t.Fatal("legacy backup worker admitted")
	}
	if len(a.backups.List()) != 0 || len(a.backups.RunDue(context.Background(), time.Now())) != 0 {
		t.Fatal("persisted jobs loaded or run")
	}
	if _, e := a.backups.Run(context.Background(), due.ID); !errors.Is(e, backup.ErrGuardedLegacyDisabled) {
		t.Fatal("manual backup admitted")
	}
	if _, e := a.backups.Restore(context.Background(), due.ID, target); !errors.Is(e, backup.ErrGuardedLegacyDisabled) {
		t.Fatal("manual restore admitted")
	}
	if _, e := a.backups.Create("blocked", volume, due.Targets, 1); !errors.Is(e, backup.ErrGuardedLegacyDisabled) {
		t.Fatal("legacy create admitted")
	}
	if a.backups.Delete(due.ID) {
		t.Fatal("legacy delete admitted")
	}
	if _, e := a.jobManager.Enqueue(context.Background(), plugins.JobRequest{ActorID: "admin", Kind: "plugin", PluginID: "never-installed-fixture", JobID: "noop"}); e == nil {
		t.Fatal("plugin worker started")
	}
	if e := a.runPluginSchedulerOnce(context.Background(), time.Now()); e != nil {
		t.Fatal(e)
	}
	page, e := a.jobStore.ListAfter(context.Background(), 0, 10)
	if e != nil || len(page.Items) != 0 {
		t.Fatal("paused store loaded jobs")
	}
	if a.hookStore != nil {
		t.Fatal("legacy hook processing enabled")
	}
	a.publishHook(plugins.HookEvent{EventID: "fixture-event", Kind: "backup.done"})
	admin := a.store.CreateBrowserSession("admin")
	for _, tc := range []struct{ method, path string }{
		{"GET", "/backup"}, {"GET", "/api/v1/backup/jobs"}, {"GET", "/api/v1/backup/report?id=fixture-due"},
		{"POST", "/backup"}, {"POST", "/api/v1/backup/jobs"}, {"POST", "/api/v1/backup/run?id=fixture-due"}, {"POST", "/api/v1/backup/restore?id=fixture-due"},
		{"GET", "/plugins"}, {"GET", "/plugins/never-installed-fixture"}, {"GET", "/api/v1/plugins"}, {"POST", "/api/v1/plugins"},
		{"GET", "/api/v1/rclone-remotes"}, {"POST", "/api/v1/rclone-jobs"}, {"GET", "/api/v1/plugin-catalog"},
		{"POST", "/api/v1/plugin-installations"}, {"GET", "/api/v1/jobs"}, {"POST", "/api/v1/jobs/fixture-queued"},
	} {
		r := httptest.NewRequest(tc.method, "http://example.test"+tc.path, strings.NewReader(""))
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("X-CSRF-Token", sessionCSRFToken(admin))
		r.AddCookie(&http.Cookie{Name: cookieName, Value: admin})
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		if w.Code != http.StatusServiceUnavailable {
			t.Errorf("%s %s => %d", tc.method, tc.path, w.Code)
		}
	}
	// No saved job/report/hook content or guarded fallback was modified.
	for n, want := range originals {
		actual, e := os.ReadFile(filepath.Join(cfg.DataDir, n))
		if e != nil || !bytes.Equal(actual, want) {
			t.Fatalf("persisted journal changed %s %v", n, e)
		}
	}
	names, e := os.ReadDir(target)
	if e != nil || len(names) != 0 {
		t.Fatal("legacy job wrote target")
	}
	actual, e := os.ReadFile(filepath.Join(volume, "source"))
	if e != nil || string(actual) != "preserve" {
		t.Fatal("guarded fallback changed")
	}
}
