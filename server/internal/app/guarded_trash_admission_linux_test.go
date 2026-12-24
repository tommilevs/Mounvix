//go:build linux && (amd64 || arm64)

package app

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/trash"
	"github.com/tommilevs/Mounvix/server/internal/volumewriter"
)

// Synthetic backend never writes a file. The real App policy/session and HTTP
// handler are exercised, with deterministic barriers around work and drain.
type trashAdmissionFixture struct {
	entered, release, closeEntered, closeRelease chan struct{}
	history, moves, closes                       atomic.Int32
}

func (f *trashAdmissionFixture) Move(context.Context, string, string) (trash.Record, error) {
	f.moves.Add(1)
	return trash.Record{}, errors.Join(trash.ErrUnavailable, volumewriter.ErrCleanupUncertain)
}
func (f *trashAdmissionFixture) Restore(context.Context, string, string, string) (trash.Record, error) {
	return trash.Record{}, trash.ErrUnavailable
}
func (f *trashAdmissionFixture) Resume(context.Context, string, string) (trash.Record, error) {
	return trash.Record{}, trash.ErrUnavailable
}
func (f *trashAdmissionFixture) DryRun(ctx context.Context, _ string) (trash.Plan, error) {
	if f.history.Add(1) != 1 {
		return trash.Plan{}, trash.ErrUnavailable
	}
	close(f.entered)
	select {
	case <-f.release:
		return trash.Plan{}, nil
	case <-ctx.Done():
		return trash.Plan{}, ctx.Err()
	}
}
func (f *trashAdmissionFixture) Close() error {
	f.closes.Add(1)
	close(f.closeEntered)
	<-f.closeRelease
	return volumewriter.ErrCleanupUncertain
}

type trashAdmissionCountingBody struct {
	io.ReadCloser
	reads *atomic.Int32
}

func (b *trashAdmissionCountingBody) Read(p []byte) (int, error) {
	b.reads.Add(1)
	return b.ReadCloser.Read(p)
}

func TestTrashAppSingleRequestAdmissionRetryAndDrain(t *testing.T) {
	cfg, p, _ := guardedFixtureConfig(t)
	seedTestAdmin(t, cfg.DataDir)
	a, e := newAdmittedGuardedFixtureApp(t, cfg, p)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	policy, e := a.trashPolicy("share")
	if e != nil {
		t.Fatal(e)
	}
	session := a.store.CreateSession("admin")
	f := &trashAdmissionFixture{
		entered: make(chan struct{}), release: make(chan struct{}),
		closeEntered: make(chan struct{}), closeRelease: make(chan struct{}),
	}
	route := &appGuardedTrashRoute{policy: policy, backend: f, bodyTimeout: time.Second}
	var reads atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			r.Body = &trashAdmissionCountingBody{ReadCloser: r.Body, reads: &reads}
		}
		route.ServeHTTP(w, r)
	}))
	var releaseOnce, closeOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(f.release) }) }
	releaseClose := func() { closeOnce.Do(func() { close(f.closeRelease) }) }
	defer func() {
		release()
		releaseClose()
		srv.Close()
		_ = route.Close()
	}()
	type response struct {
		status       int
		retry, cache string
		err          error
	}
	call := func(client *http.Client, method, suffix, cookie, body string) response {
		r, err := http.NewRequest(method, srv.URL+policy.base+suffix, strings.NewReader(body))
		if err != nil {
			return response{err: err}
		}
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: cookieName, Value: cookie})
		}
		if method == http.MethodPost {
			r.Header.Set("Content-Type", "application/json")
		}
		res, err := client.Do(r)
		if err != nil {
			return response{err: err}
		}
		defer res.Body.Close()
		_, err = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
		return response{res.StatusCode, res.Header.Get("Retry-After"), res.Header.Get("Cache-Control"), err}
	}
	check := func(label string, got response, status int, retry string) {
		t.Helper()
		if got.err != nil || got.status != status || got.retry != retry || got.cache != "no-store" {
			t.Errorf("%s: status=%d retry=%q cache=%q err=%v; want status=%d retry=%q no-store", label, got.status, got.retry, got.cache, got.err, status, retry)
		}
	}
	wait := func(label string, ch <-chan struct{}) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(3 * time.Second):
			t.Fatalf("%s timeout", label)
		}
	}
	fast := &http.Client{Timeout: time.Second}
	slow := &http.Client{Timeout: 10 * time.Second}
	defer fast.CloseIdleConnections()
	defer slow.CloseIdleConnections()
	const body = "{\"name\":\"synthetic.bin\"}"
	// A possibly admitted mutation is not safe to retry automatically on 503.
	check("generic admitted uncertain", call(fast, "POST", "/move", session, body), 503, "")
	if f.moves.Load() != 1 || reads.Load() == 0 {
		t.Fatal("generic fixture did not actually reach backend after body read")
	}
	before := reads.Load()
	first := make(chan response, 1)
	go func() { first <- call(slow, "GET", "/history", session, "") }()
	wait("history admitted", f.entered)
	// Invalid auth or even valid mutation bodies cannot reach any callback
	// while one request has admission. Only this known unadmitted request
	// receives a bounded retry hint.
	check("busy before auth", call(fast, "GET", "/history", "", ""), 503, "1")
	check("busy before body", call(fast, "POST", "/move", session, body), 503, "1")
	if f.history.Load() != 1 || f.moves.Load() != 1 || reads.Load() != before {
		t.Errorf("busy request reached backend/body: history=%d moves=%d reads=%d before=%d", f.history.Load(), f.moves.Load(), reads.Load(), before)
	}
	closed := make(chan error, 1)
	go func() { closed <- route.Close() }()
	// Observe the pending lifecycle writer deterministically rather than just
	// sleeping and assuming close has contended. It must not reach backend yet.
	deadline := time.Now().Add(3 * time.Second)
	for route.mu.TryRLock() {
		route.mu.RUnlock()
		if time.Now().After(deadline) {
			t.Fatal("close did not queue behind admitted work")
		}
		time.Sleep(time.Millisecond)
	}
	if f.closes.Load() != 0 {
		t.Fatal("backend close began before admitted request drained")
	}
	release()
	select {
	case got := <-first:
		check("first admitted history", got, 200, "")
	case <-time.After(3 * time.Second):
		t.Fatal("admitted history did not finish")
	}
	wait("close reached backend", f.closeEntered)
	// No request is active now but the lifecycle lock is held for drain. Do
	// not wait on it and do not give a retry hint for uncertain closure.
	check("close in progress", call(fast, "GET", "/history", session, ""), 503, "")
	releaseClose()
	select {
	case err := <-closed:
		if !errors.Is(err, volumewriter.ErrCleanupUncertain) {
			t.Fatal("close uncertainty lost", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("close did not complete")
	}
	check("closed uncertain", call(fast, "GET", "/history", session, ""), 503, "")
	if err := route.Close(); !errors.Is(err, volumewriter.ErrCleanupUncertain) || f.closes.Load() != 1 || f.history.Load() != 1 {
		t.Fatalf("close retried or lost uncertainty: %v closes=%d history=%d", err, f.closes.Load(), f.history.Load())
	}
}
