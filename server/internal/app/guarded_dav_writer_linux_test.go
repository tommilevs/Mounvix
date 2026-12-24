//go:build linux

package app

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"github.com/tommilevs/Mounvix/server/internal/volumewriter"
)

// Test-only typed claim; no ambient paths or external fence are authorized
// by this fixture. Actual mount fixture uses only its disposable image.
type fixtureDAVLease struct {
	mu                        sync.Mutex
	identity                  volumeguard.Identity
	claimed, drained, revoked bool
	checks, closes            int
}

func (l *fixtureDAVLease) ClaimFeature(id volumeguard.Identity, f volumewriter.Feature) (volumewriter.FeatureClaim, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.claimed {
		return nil, volumewriter.ErrBusy
	}
	if id != l.identity || f != volumewriter.DAV {
		return nil, volumewriter.ErrUnavailable
	}
	l.claimed = true
	return l, nil
}
func (l *fixtureDAVLease) VerifyFeature(id volumeguard.Identity, f volumewriter.Feature) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.checks++
	if !l.claimed || l.drained || l.revoked || id != l.identity || f != volumewriter.DAV {
		return volumewriter.ErrUnavailable
	}
	return nil
}
func (l *fixtureDAVLease) CloseAfterDrain(e error) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.drained = true
	l.closes++
	return e
}

func TestGuardedDAVDefaultDenyWriterRoutesAndPrimitives(t *testing.T) {
	cfg, p, volume := guardedFixtureConfig(t)
	seedTestAdmin(t, cfg.DataDir)
	if e := os.WriteFile(filepath.Join(volume, volumeguard.MarkerName), []byte(cfg.Roots[0].VolumeGuard.Marker), 0600); e != nil {
		t.Fatal(e)
	}
	target := filepath.Join(volume, "keep")
	if e := os.WriteFile(target, []byte("preserve"), 0600); e != nil {
		t.Fatal(e)
	}
	a, e := newAdmittedGuardedFixtureApp(t, cfg, p)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	for _, method := range []string{"PUT", "MKCOL", "MOVE", "DELETE", "LOCK", "UNLOCK", "PROPPATCH", "COPY"} {
		req := httptest.NewRequest(method, "http://example.test/dav/share/keep", strings.NewReader("wrong"))
		req.SetBasicAuth("admin", testAdminPassword)
		req.Header.Set("Destination", "http://example.test/dav/share/moved")
		w := httptest.NewRecorder()
		a.ServeHTTP(w, req)
		if w.Code != 503 && w.Code != 403 {
			t.Fatalf("default %s status=%d", method, w.Code)
		}
	}
	b, _ := os.ReadFile(target)
	if string(b) != "preserve" {
		t.Fatal("default route mutated fallback")
	}
	f, e := os.Open(volume)
	if e != nil {
		t.Fatal(e)
	}
	pin, e := volumeguard.PinDirectory(f, cfg.Roots[0].VolumeGuard.Marker)
	if e != nil {
		f.Close()
		t.Fatal(e)
	}
	defer pin.Close()
	fs, e := newGuardedWebDAVFS(pin)
	if e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	if f, e := fs.OpenFile(ctx, "keep", os.O_RDWR|os.O_TRUNC, 0600); e == nil {
		f.Close()
		t.Fatal("default primitive truncated")
	}
	if e := fs.Mkdir(ctx, "new", 0700); !errors.Is(e, os.ErrPermission) {
		t.Fatal("default primitive mkdir admitted")
	}
	if e := fs.RemoveAll(ctx, "keep"); !errors.Is(e, os.ErrPermission) {
		t.Fatal("default primitive remove admitted")
	}
	if e := fs.Rename(ctx, "keep", "moved"); !errors.Is(e, os.ErrPermission) {
		t.Fatal("default primitive rename admitted")
	}
	read, e := fs.OpenFile(ctx, "keep", os.O_RDONLY, 0)
	if e != nil {
		t.Fatal(e)
	}
	data, e := io.ReadAll(read)
	read.Close()
	if e != nil || string(data) != "preserve" {
		t.Fatal("default primitive read failed")
	}
	// Explicit synthetic claim for a private fixture primitive, revoked after
	// open. No promoted ReaderFrom/WriteAt/Truncate can escape write admission.
	id := *cfg.Roots[0].VolumeGuard
	lease := &fixtureDAVLease{identity: id}
	claim, e := lease.ClaimFeature(id, volumewriter.DAV)
	if e != nil {
		t.Fatal(e)
	}
	fs.writeCheck = func(context.Context) error { return claim.VerifyFeature(id, volumewriter.DAV) }
	write, e := fs.OpenFile(ctx, "keep", os.O_WRONLY, 0)
	if e != nil {
		t.Fatal(e)
	}
	if _, ok := write.(io.ReaderFrom); ok {
		t.Fatal("promoted ReaderFrom bypass")
	}
	lease.mu.Lock()
	lease.revoked = true
	lease.mu.Unlock()
	if _, e := io.Copy(write, strings.NewReader("bad")); e == nil {
		t.Fatal("revoked open descriptor accepted write")
	}
	write.Close()
	b, _ = os.ReadFile(target)
	if string(b) != "preserve" {
		t.Fatal("revoked write modified file")
	}
	if e := claim.CloseAfterDrain(nil); e != nil {
		t.Fatal(e)
	}
}

func TestGuardedDAVDedicatedClaimLifetimeBusyAndStale(t *testing.T) {
	cfg, p, _ := guardedFixtureConfig(t)
	seedTestAdmin(t, cfg.DataDir)
	a, e := newAdmittedGuardedFixtureApp(t, cfg, p)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	id := *cfg.Roots[0].VolumeGuard
	lease := &fixtureDAVLease{identity: id}
	writer, e := a.newGuardedDAVWriter("share", lease)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := a.newGuardedDAVWriter("share", lease); !errors.Is(e, volumewriter.ErrBusy) {
		t.Fatal("same lease reused")
	}
	if _, e := a.newGuardedDAVWriter("unknown", &fixtureDAVLease{identity: id}); e == nil {
		t.Fatal("wrong root claimed")
	}
	// Test-only handler verifies the private active token and blocks so Close
	// must return Busy without draining the claim. It never writes any file.
	started, release := make(chan struct{}), make(chan struct{})
	tokenOut := make(chan *http.Request, 1)
	a.mux.HandleFunc("/dav/share/hold", func(w http.ResponseWriter, r *http.Request) {
		if _, e := a.guardedDAVWriterToken(r, cfg.Roots[0]); e != nil {
			t.Error(e)
		}
		tokenOut <- r
		close(started)
		<-release
		w.WriteHeader(204)
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		writer.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "http://example.test/dav/share/hold", nil))
	}()
	<-started
	if e := writer.Close(); !errors.Is(e, volumewriter.ErrBusy) {
		t.Fatal("closed active writer")
	}
	lease.mu.Lock()
	closes := lease.closes
	lease.mu.Unlock()
	if closes != 0 {
		t.Fatal("claim drained before handler returned")
	}
	w := httptest.NewRecorder()
	writer.ServeHTTP(w, httptest.NewRequest("GET", "http://example.test/dav/share/hold", nil))
	if w.Code != 503 {
		t.Fatal("closing writer accepted request")
	}
	close(release)
	<-done
	stale := <-tokenOut
	if _, e := a.guardedDAVWriterToken(stale, cfg.Roots[0]); e == nil {
		t.Fatal("stale request token accepted")
	}
	if e := writer.Close(); e != nil {
		t.Fatal(e)
	}
	if e := writer.Close(); e != nil {
		t.Fatal(e)
	}
	lease.mu.Lock()
	closes = lease.closes
	lease.mu.Unlock()
	if closes != 1 {
		t.Fatal("claim drain not exact")
	}
}

func TestGuardedDAVWriterCloseUncertaintyAndBoundedPut(t *testing.T) {
	cfg, p, _ := guardedFixtureConfig(t)
	seedTestAdmin(t, cfg.DataDir)
	a, e := newAdmittedGuardedFixtureApp(t, cfg, p)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	lease := &fixtureDAVLease{identity: *cfg.Roots[0].VolumeGuard}
	writer, e := a.newGuardedDAVWriter("share", lease)
	if e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct {
		length int64
		code   int
	}{{-1, 411}, {maxGuardedDAVPutBytes + 1, 413}} {
		r := httptest.NewRequest("PUT", "http://example.test/dav/share/keep", strings.NewReader("x"))
		r.ContentLength = tc.length
		w := httptest.NewRecorder()
		writer.ServeHTTP(w, r)
		if w.Code != tc.code {
			t.Fatal("unbounded PUT admitted")
		}
	}
	writer.noteCloseError(errors.New("synthetic close error"))
	if e := writer.Close(); e == nil {
		t.Fatal("uncertain close cleared")
	}
	if e := writer.Close(); e == nil {
		t.Fatal("uncertain close not sticky")
	}
	lease.mu.Lock()
	closes := lease.closes
	lease.mu.Unlock()
	if closes != 1 {
		t.Fatal("claim drained repeatedly")
	}
}
