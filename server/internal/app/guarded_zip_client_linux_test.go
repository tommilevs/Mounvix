//go:build linux

package app

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"hash/crc32"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

var errFixtureZIPUncertified = errors.New("archive is not certified complete")

// Test-only consumer model. A local partial file is promoted only after
// status/type, bounded clean EOF, the single completion trailer, full ZIP
// entry CRC readback, STORE method and exact known fixture SHA all agree.
// This is neither a production client nor a router-side archive cache.
func certifyFixtureZIP(res *http.Response, destination string, maxArchive int64, expected map[string][]byte) error {
	if res == nil || res.Body == nil {
		return errFixtureZIPUncertified
	}
	defer res.Body.Close()
	typ, _, e := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if e != nil || typ != "application/zip" || res.StatusCode != http.StatusOK || maxArchive < 1 || maxArchive > 4<<20 {
		return errFixtureZIPUncertified
	}
	partial, e := os.CreateTemp(filepath.Dir(destination), ".partial-zip-")
	if e != nil {
		return e
	}
	name := partial.Name()
	defer func() { partial.Close(); os.Remove(name) }()
	n, e := io.Copy(partial, &io.LimitedReader{R: res.Body, N: maxArchive + 1})
	if e != nil || n > maxArchive {
		return errFixtureZIPUncertified
	}
	if values := res.Trailer.Values(guardedZIPTrailer); len(values) != 1 || values[0] != "complete" {
		return errFixtureZIPUncertified
	}
	archive, e := zip.NewReader(partial, n)
	if e != nil || len(archive.File) != len(expected) {
		return errFixtureZIPUncertified
	}
	seen := make(map[string]bool, len(expected))
	for _, entry := range archive.File {
		want, ok := expected[entry.Name]
		if !ok || seen[entry.Name] || entry.Method != zip.Store || entry.UncompressedSize64 != uint64(len(want)) || entry.CompressedSize64 != uint64(len(want)) || entry.CRC32 != crc32.ChecksumIEEE(want) {
			return errFixtureZIPUncertified
		}
		seen[entry.Name] = true
		rc, e := entry.Open()
		if e != nil {
			return errFixtureZIPUncertified
		}
		hash := sha256.New()
		got, e := io.Copy(hash, &io.LimitedReader{R: rc, N: int64(len(want)) + 1})
		closeErr := rc.Close()
		// Reading through actual EOF exercises archive/zip's CRC validation; the
		// additional byte of budget prevents a size-limited false clean read.
		wantHash := sha256.Sum256(want)
		if e != nil || closeErr != nil || got != int64(len(want)) || !bytes.Equal(hash.Sum(nil), wantHash[:]) {
			return errFixtureZIPUncertified
		}
	}
	if e = partial.Close(); e != nil {
		return e
	}
	// Test destination must not exist; production publish semantics are
	// intentionally outside this fixture.
	if _, e = os.Stat(destination); !os.IsNotExist(e) {
		return errFixtureZIPUncertified
	}
	return os.Rename(name, destination)
}

// A real transport is flushed at the first archive bytes and held until
// the trailer-aware client's context is cancelled. This deterministic
// fixture avoids pretending that a fast, already-completed transfer was
// actually cancelled during server output.
type fixtureCancelZIPWriter struct {
	http.ResponseWriter
	ctx      context.Context
	observed chan<- bool
	first    bool
}

func (w *fixtureCancelZIPWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *fixtureCancelZIPWriter) Write(p []byte) (int, error) {
	n, e := w.ResponseWriter.Write(p)
	if e != nil || n == 0 || w.first {
		return n, e
	}
	w.first = true
	if e = http.NewResponseController(w.ResponseWriter).Flush(); e != nil {
		return n, e
	}
	select {
	case <-w.ctx.Done():
		w.observed <- true
		return n, w.ctx.Err()
	case <-time.After(4 * time.Second):
		w.observed <- false
		return n, errFixtureZIPUncertified
	}
}

type cancelOnZIPRead struct {
	io.ReadCloser
	cancel context.CancelFunc
	once   sync.Once
}

func (r *cancelOnZIPRead) Read(p []byte) (int, error) {
	n, e := r.ReadCloser.Read(p)
	if n > 0 {
		r.once.Do(r.cancel)
	}
	return n, e
}

func TestGuardedZIPTrailerAwareClientE2E(t *testing.T) {
	f := newZIPPinFixture(t)
	f.a.cfgMu.Lock()
	f.a.cfg.PublicBasePath = "/mounvix"
	f.a.cfgMu.Unlock()
	browser := f.a.store.CreateBrowserSession("zip-reader")
	original := f.a.mux
	mux := http.NewServeMux()
	mux.Handle("/", original)
	observed := make(chan bool, 1)
	cancelDone := make(chan struct{}, 1)
	var opens atomic.Int32
	opener := func(id volumeguard.Identity) (*volumeguard.PinnedRoot, error) { opens.Add(1); return f.open(id) }
	mux.HandleFunc("/api/v1/archive/zip", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Fixture-Cancel") == "1" {
			defer func() { cancelDone <- struct{}{} }()
			f.a.serveGuardedZIP(&fixtureCancelZIPWriter{ResponseWriter: w, ctx: r.Context(), observed: observed}, r, opener)
			return
		}
		f.a.serveGuardedZIP(w, r, opener)
	})
	f.a.mux = mux
	srv := httptest.NewServer(f.a)
	defer srv.Close()
	if !strings.HasPrefix(srv.URL, "http://127.0.0.1:") {
		t.Fatal("fixture not IPv4 loopback")
	}
	client := srv.Client()
	client.Timeout = 8 * time.Second
	send := func(ctx context.Context, body string, csrf, origin string, cancelCase bool) (*http.Response, error) {
		r, e := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/mounvix/api/v1/archive/zip", strings.NewReader(body))
		if e != nil {
			return nil, e
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		if csrf != "" {
			r.Header.Set("X-CSRF-Token", csrf)
		}
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		if cancelCase {
			r.Header.Set("X-Fixture-Cancel", "1")
		}
		r.AddCookie(&http.Cookie{Name: cookieName, Value: browser})
		return client.Do(r)
	}
	csrf := sessionCSRFToken(browser)
	body := `{"root":"share","paths":["docs/a.txt","b.bin"]}`
	ctx := context.Background()
	reject := func(b, token, origin string, status int) {
		res, e := send(ctx, b, token, origin, false)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		if res.StatusCode != status {
			t.Fatalf("expected status %d got %d", status, res.StatusCode)
		}
		if res.Trailer.Get(guardedZIPTrailer) == "complete" {
			t.Fatal("rejected request certified")
		}
	}
	before := opens.Load()
	reject(body, "", srv.URL, 403)
	reject(body, csrf, "http://untrusted.invalid", 403)
	reject(strings.Repeat("x", guardedZIPBodyCap+1), csrf, srv.URL, 413)
	selections := make([]string, guardedZIPLimits().MaxSelections+1)
	for i := range selections {
		selections[i] = "x"
	}
	b, _ := json.Marshal(map[string]any{"root": "share", "paths": selections})
	reject(string(b), csrf, srv.URL, 400)
	if opens.Load() != before {
		t.Fatal("rejected request reached guarded opener")
	}
	out := t.TempDir()
	dest := filepath.Join(out, "complete.zip")
	expected := map[string][]byte{"docs/a.txt": []byte("fixture text\n"), "b.bin": {0, 1, 2, 255}}
	res, e := send(ctx, body, csrf, srv.URL, false)
	if e != nil {
		t.Fatal(e)
	}
	if e = certifyFixtureZIP(res, dest, 64<<10, expected); e != nil {
		t.Fatal("verified transfer rejected", e)
	}
	actual, e := os.ReadFile(dest)
	if e != nil || len(actual) == 0 {
		t.Fatal("no certified local fixture archive")
	}
	t.Logf("ZIP_CLIENT_CERTIFIED entries=%d archive_bytes=%d SHA_CRC_STORE_TRAILER_OK", len(expected), len(actual))

	// A valid-looking complete ZIP from an unaware proxy is insufficient.
	unaware := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/zip")
		w.Write(actual)
	}))
	defer unaware.Close()
	stripped, e := unaware.Client().Get(unaware.URL)
	if e != nil {
		t.Fatal(e)
	}
	absent := filepath.Join(out, "missing-trailer.zip")
	if e = certifyFixtureZIP(stripped, absent, 64<<10, expected); !errors.Is(e, errFixtureZIPUncertified) {
		t.Fatal("valid-looking ZIP without trailer accepted", e)
	}
	if _, e = os.Stat(absent); !os.IsNotExist(e) {
		t.Fatal("missing-trailer archive promoted")
	}

	// The consumer's cap is independent of the server payload cap.
	capped, e := send(ctx, body, csrf, srv.URL, false)
	if e != nil {
		t.Fatal(e)
	}
	absent = filepath.Join(out, "over-cap.zip")
	if e = certifyFixtureZIP(capped, absent, 1, expected); !errors.Is(e, errFixtureZIPUncertified) {
		t.Fatal("client cap not enforced", e)
	}
	if _, e = os.Stat(absent); !os.IsNotExist(e) {
		t.Fatal("oversize archive promoted")
	}

	cancelCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	res, e = send(cancelCtx, `{"root":"share","paths":["big.bin"]}`, csrf, srv.URL, true)
	if e != nil {
		t.Fatal("cancel fixture did not admit before cancellation", e)
	}
	res.Body = &cancelOnZIPRead{ReadCloser: res.Body, cancel: cancel}
	cancelled := filepath.Join(out, "cancelled.zip")
	expectedBig := map[string][]byte{"big.bin": bytes.Repeat([]byte{7}, 2<<20)}
	if e = certifyFixtureZIP(res, cancelled, 3<<20, expectedBig); !errors.Is(e, errFixtureZIPUncertified) {
		t.Fatal("cancelled archive accepted", e)
	}
	if _, e = os.Stat(cancelled); !os.IsNotExist(e) {
		t.Fatal("cancelled archive promoted")
	}
	select {
	case seen := <-observed:
		if !seen {
			t.Fatal("server did not observe actual cancellation")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancellation observation timed out")
	}
	select {
	case <-cancelDone:
	case <-time.After(5 * time.Second):
		t.Fatal("cancelled request did not release fixture")
	}
	// A new small request succeeds; no leaked admission slot.
	retry, e := send(ctx, body, csrf, srv.URL, false)
	if e != nil {
		t.Fatal(e)
	}
	if e = certifyFixtureZIP(retry, filepath.Join(out, "after-cancel.zip"), 64<<10, expected); e != nil {
		t.Fatal("admission not recovered after cancellation", e)
	}
	entries, e := os.ReadDir(out)
	if e != nil {
		t.Fatal(e)
	}
	if len(entries) != 2 {
		t.Fatal("failed archive left partial or extra local destination")
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".partial-zip-") {
			t.Fatal("partial archive leaked")
		}
	}
	t.Log("ZIP_CLIENT_REJECTION_LIMIT_CANCELLATION_AND_ADMISSION_RECOVERY_OK")
}
