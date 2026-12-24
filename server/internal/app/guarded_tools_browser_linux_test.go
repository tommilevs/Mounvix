//go:build linux

package app

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

// Opt-in disposable browser fixture only. No production config, startup,
// guard or route implementation changes; actual App.ServeHTTP still handles
// authentication, origin and browser CSRF before the injected test opens.
func TestGuardedToolsBrowserFixture(t *testing.T) {
	if os.Getenv("MOUNVIX_BROWSER_FIXTURE") != "1" {
		t.Skip("explicit disposable browser fixture required")
	}
	ready, result := os.Getenv("MOUNVIX_BROWSER_READY"), os.Getenv("MOUNVIX_BROWSER_RESULT")
	if ready == "" || result == "" || filepath.Dir(ready) != filepath.Dir(result) {
		t.Fatal("unique fixture coordination paths required")
	}
	if _, e := os.Stat(ready); !os.IsNotExist(e) {
		t.Fatal("ready path already exists or inaccessible")
	}
	if _, e := os.Stat(result); !os.IsNotExist(e) {
		t.Fatal("result path already exists or inaccessible")
	}
	f := newZIPPinFixture(t)
	hostile := "<script>window.mounvixFixtureExecuted=true</script>\n"
	if e := os.WriteFile(filepath.Join(f.dir, "docs", "hostile.txt"), []byte(hostile), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink("a.txt", filepath.Join(f.dir, "docs", "partial-link.txt")); e != nil {
		t.Fatal(e)
	}
	f.a.cfgMu.Lock()
	f.a.cfg.GuardedRenamePreviewEnabled = true
	f.a.cfg.GuardedUsageMapEnabled = true
	f.a.cfg.GuardedMetadataSearchEnabled = true
	f.a.cfg.PublicBasePath = "/mounvix"
	f.a.cfg.Lang = "en"
	private := f.a.cfg.Roots[0]
	private.Name = "fixture-private-no-grant"
	ambient := private
	ambient.Name = "fixture-ambient"
	ambient.VolumeGuard = nil
	f.a.cfg.Roots = append(f.a.cfg.Roots, private, ambient)
	f.a.cfgMu.Unlock()
	f.a.store.SetACL("zip-reader", map[string]string{"share": "r", "fixture-ambient": "r"})
	original := f.a.mux
	testMux := http.NewServeMux()
	testMux.Handle("/", original)
	var loginRequests atomic.Int32
	testMux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		loginRequests.Add(1)
		status := &browserFixtureStatus{ResponseWriter: w, code: 200}
		original.ServeHTTP(status, r)
		t.Logf("FIXTURE_LOGIN method=%s status=%d", r.Method, status.code)
	})
	defer func() { t.Logf("FIXTURE_LOGIN_REQUESTS=%d", loginRequests.Load()) }()
	// Test-only byte proof; bounded echo over the disposable relay.
	testMux.HandleFunc("/__fixture/relay-proof", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method", 405)
			return
		}
		b, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		if e != nil {
			http.Error(w, "limit", 413)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write(b)
	})
	testMux.HandleFunc("/api/v1/rename/preview", func(w http.ResponseWriter, r *http.Request) { f.a.serveGuardedRenamePreview(w, r, f.open) })
	testMux.HandleFunc("/api/v1/usage/map", func(w http.ResponseWriter, r *http.Request) { f.a.serveGuardedUsageMap(w, r, f.open, nil) })
	testMux.HandleFunc("/api/v1/search/metadata", func(w http.ResponseWriter, r *http.Request) { f.a.serveGuardedMetadataSearch(w, r, f.open, nil) })
	testMux.HandleFunc("/api/v1/preview/text", func(w http.ResponseWriter, r *http.Request) { f.a.serveTextPreview(w, r, f.open) })
	var zipRequests atomic.Int32
	testMux.HandleFunc("/api/v1/archive/zip", func(w http.ResponseWriter, r *http.Request) {
		zipRequests.Add(1)
		http.Error(w, "fixture forbids ZIP transfer", 503)
	})
	f.a.mux = testMux
	server := httptest.NewServer(f.a)
	defer server.Close()
	if !strings.HasPrefix(server.URL, "http://127.0.0.1:") {
		t.Fatal("fixture is not IPv4 loopback")
	}
	// This file only contains the disposable loopback URL, no credentials.
	temp := ready + ".tmp"
	if e := os.WriteFile(temp, []byte(server.URL+"\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Rename(temp, ready); e != nil {
		t.Fatal(e)
	}
	t.Log("BROWSER_FIXTURE_READY_LOOPBACK")
	deadline := time.Now().Add(80 * time.Second)
	for time.Now().Before(deadline) {
		marker, e := os.ReadFile(result)
		if e == nil {
			if strings.TrimSpace(string(marker)) != "PASS" {
				t.Fatal("isolated browser fixture rejected or stopped")
			}
			if zipRequests.Load() != 0 {
				t.Fatal("browser attempted ZIP transfer")
			}
			if _, e = os.Stat(filepath.Join(f.dir, "docs", "preview-a.txt")); !os.IsNotExist(e) {
				t.Fatal("dry run mutated fixture")
			}
			data, e := os.ReadFile(filepath.Join(f.dir, "docs", "hostile.txt"))
			if e != nil || string(data) != hostile {
				t.Fatal("text preview mutated fixture")
			}
			t.Log("BROWSER_FIXTURE_VERIFIED_NO_MUTATION_OR_ZIP_TRANSFER")
			return
		}
		if !os.IsNotExist(e) {
			t.Fatal("browser marker unavailable")
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("isolated browser fixture deadline")
}

// Compile-time check that the synthetic opener uses the unchanged guard type.
var _ func(volumeguard.Identity) (*volumeguard.PinnedRoot, error) = (&zipPinnedFixture{}).open

type browserFixtureStatus struct {
	http.ResponseWriter
	code int
}

func (w *browserFixtureStatus) WriteHeader(code int) {
	w.code = code
	w.ResponseWriter.WriteHeader(code)
}
func (w *browserFixtureStatus) Unwrap() http.ResponseWriter { return w.ResponseWriter }
