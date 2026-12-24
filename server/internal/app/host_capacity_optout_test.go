package app

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/capacityrollup"
	"github.com/tommilevs/Mounvix/server/internal/diagnosticbundle"
	"github.com/tommilevs/Mounvix/server/internal/syscapacity"
)

const capacityOptOutKey = "host_capacity_sampling_disabled"

func capacityOptOutFixture(t *testing.T, disabled bool) (*App, string, []byte, Config) {
	t.Helper()
	base := t.TempDir()
	cfg := DefaultConfig()
	cfg.DataDir = filepath.Join(base, "data")
	cfg.Lang = "en"
	cfg.Roots = []Root{{Name: "fixture", Path: filepath.Join(base, "root"), ReadOnly: true}}
	if err := os.MkdirAll(cfg.Roots[0].Path, 0700); err != nil {
		t.Fatal(err)
	}
	seedTestAdmin(t, cfg.DataDir)
	path := filepath.Join(cfg.DataDir, "config.json")
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err = json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	if _, ok := fields[capacityOptOutKey]; ok {
		t.Fatal("default JSON must omit opt-out")
	}
	if disabled {
		fields[capacityOptOutKey] = json.RawMessage("true")
	}
	raw, err = json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err = LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = SaveConfig(path, cfg); err != nil {
		t.Fatal(err)
	}
	raw, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), capacityOptOutKey) != disabled {
		t.Error("configuration round trip lost or added opt-out")
	}
	historyPath := filepath.Join(cfg.DataDir, "host-capacity-rollup.json")
	h := capacityrollup.Open(historyPath, time.Now())
	h.Record(time.Now().Add(-time.Minute), "12345678-1234-1234-1234-123456789abc", syscapacity.Snapshot{Available: true, Filesystems: []syscapacity.Filesystem{{MountID: 7, Device: "8:2", MountPoint: "/private-capacity-optout-fixture", FileSystem: "ext4", TotalBytes: 100, UsedBytes: 60, FreeBytes: 40, AvailableBytes: 30}}})
	if err = h.Persist(time.Now(), true); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(historyPath)
	if err != nil {
		t.Fatal(err)
	}
	a, err := New(cfg, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	return a, historyPath, before, cfg
}

func TestHostCapacityOptOutAppStartup(t *testing.T) {
	t.Run("explicit disabled skips load and save", func(t *testing.T) {
		a, path, before, _ := capacityOptOutFixture(t, true)
		// HTTP uses actual authenticated handler/template, not a browser claim.
		req := httptest.NewRequest(http.MethodGet, "/stats", nil)
		req.AddCookie(&http.Cookie{Name: cookieName, Value: a.store.CreateSession("admin")})
		w := httptest.NewRecorder()
		a.ServeHTTP(w, req)
		if w.Code != 200 || !strings.Contains(w.Body.String(), "Capacity sampling disabled") || strings.Contains(w.Body.String(), "/private-capacity-optout-fixture") || strings.Contains(w.Body.String(), "name=\"capacity_history\"") {
			t.Error("disabled capacity status not rendered or stale history exposed")
		}
		req = httptest.NewRequest(http.MethodGet, "/api/v1/diagnostics/bundle", nil)
		req.AddCookie(&http.Cookie{Name: cookieName, Value: a.store.CreateSession("admin")})
		w = httptest.NewRecorder()
		a.ServeHTTP(w, req)
		var body struct {
			Capacity struct {
				State   string
				Current *json.RawMessage
			}
			Checkpoints map[string]string
		}
		var exported map[string]json.RawMessage
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &exported) != nil || json.Unmarshal(exported["local_capacity"], &body.Capacity) != nil || json.Unmarshal(exported["checkpoint_state"], &body.Checkpoints) != nil || body.Capacity.State != "unavailable" || body.Capacity.Current != nil || body.Checkpoints["capacity"] != "unavailable" {
			t.Errorf("disabled diagnostic response: HTTP%d capacity=%+v checkpoint=%v", w.Code, body.Capacity, body.Checkpoints["capacity"])
		}
		if v := a.hostMetrics.capacity.supportCapacity(time.Now()); v.State != diagnosticbundle.Unavailable || v.Current != nil {
			t.Error("disabled capacity not unavailable")
		}
		if v := a.hostMetrics.capacity.latestPressureCapacity(time.Now()); v.Snapshot.Available || !v.ObservedAt.IsZero() {
			t.Error("disabled capacity is pressure eligible")
		}
		if err := a.Close(); err != nil {
			t.Fatal(err)
		}
		if a.hostMetrics.capacity.history.Load() != nil {
			t.Error("disabled app opened capacity history")
		}
		after, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(before, after) {
			t.Fatalf("disabled history changed: %v", err)
		}
	})
	t.Run("omitted default still loads history", func(t *testing.T) {
		a, _, _, _ := capacityOptOutFixture(t, false)
		if err := a.Close(); err != nil {
			t.Fatal(err)
		}
		h := a.hostMetrics.capacity.history.Load()
		if h == nil || len(h.Series()) != 1 || h.Status() != capacityrollup.Saved {
			t.Fatal("default capacity history did not load")
		}
	})
}

func TestHostCapacityOptOutStartupRunner(t *testing.T) {
	for _, tc := range []struct {
		name     string
		disabled bool
		want     int32
	}{{"default", false, 1}, {"disabled", true, 0}} {
		t.Run(tc.name, func(t *testing.T) {
			a := &App{}
			h := &a.hostMetrics.capacity
			h.disabled = tc.disabled
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			var runs, probes, observed atomic.Int32
			a.startHostCapacitySampler(ctx, "synthetic-only", func(c context.Context, dir string) {
				runs.Add(1)
				if dir != "synthetic-only" {
					t.Error("runner directory mismatch")
				}
				h.runSamplerObserved(c, time.Millisecond, func(context.Context) syscapacity.Snapshot {
					probes.Add(1)
					return syscapacity.Snapshot{Available: true, Filesystems: []syscapacity.Filesystem{{MountID: 7, Device: "8:2", MountPoint: "/fixture", FileSystem: "ext4", TotalBytes: 100, UsedBytes: 60, FreeBytes: 40, AvailableBytes: 30}}}
				}, func(time.Time, syscapacity.Snapshot) { observed.Add(1); cancel() })
			})
			a.background.Wait()
			if runs.Load() != tc.want || probes.Load() != tc.want || observed.Load() != tc.want {
				t.Fatalf("runs=%d probes=%d observed=%d want=%d", runs.Load(), probes.Load(), observed.Load(), tc.want)
			}
			if tc.disabled {
				h.runSamplerObserved(ctx, time.Millisecond, func(context.Context) syscapacity.Snapshot {
					t.Error("disabled direct sampler called")
					return syscapacity.Snapshot{}
				}, nil)
				h.recordWindow(time.Now().Add(-time.Second), time.Now(), syscapacity.Snapshot{Available: true, Filesystems: []syscapacity.Filesystem{{MountPoint: "/fixture", FileSystem: "ext4", TotalBytes: 100, UsedBytes: 60, FreeBytes: 40, AvailableBytes: 30}}})
				if h.snapshot(time.Now()).State != "host_capacity_disabled" || h.supportCapacity(time.Now()).Current != nil || h.latestPressureCapacity(time.Now()).Snapshot.Available {
					t.Fatal("disabled data presented as current or eligible")
				}
			} else if h.snapshot(time.Now()).State != "host_available" {
				t.Fatal("default sampler did not record")
			}
		})
	}
}
