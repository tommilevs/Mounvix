//go:build linux && (amd64 || arm64)

package fileversions

import (
	"context"
	"encoding/json"
	"errors"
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

type httpRestoreFixtureAuthority struct {
	source, storage          volumeguard.Identity
	allowed, active, claimed atomic.Bool
}

func (a *httpRestoreFixtureAuthority) ClaimVersionRestore(s, d volumeguard.Identity) (RestoreClaim, error) {
	if !a.allowed.Load() || s != a.source || d != a.storage || !a.claimed.CompareAndSwap(false, true) {
		return nil, ErrUnavailable
	}
	a.active.Store(true)
	return a, nil
}
func (a *httpRestoreFixtureAuthority) VerifyVersionRestore(s, d volumeguard.Identity) error {
	if !a.allowed.Load() || !a.active.Load() || s != a.source || d != a.storage {
		return ErrUnavailable
	}
	return nil
}
func (a *httpRestoreFixtureAuthority) CloseAfterDrain(e error) error { a.active.Store(false); return e }

func TestUnregisteredRestoreHTTPActualIndexAndExecutor(t *testing.T) {
	c := context.Background()
	f := newProviderFixture(t)
	snapReq := fixtureSource(t, f, "folder/file.txt", "hello")
	snap, e := f.p.Snapshot(c, snapReq)
	if e != nil {
		t.Fatal(e)
	}
	stateDir := t.TempDir()
	if e = os.Chmod(stateDir, 0700); e != nil {
		t.Fatal(e)
	}
	state, e := os.OpenRoot(stateDir)
	if e != nil {
		t.Fatal(e)
	}
	defer state.Close()
	pin := pinProviderFixture(t, f.sourceDir, markerFixture)
	var setup, allowed, lateDenied, held atomic.Bool
	setup.Store(true)
	allowed.Store(true)
	var plan RestorePlan
	index, e := openPinned(c, f.sourceID, pin, state, pin.VerifyMarker, Options{
		Limits:   Limits{MaxRecords: 4, MaxPerFile: 2, KeepLatest: 1, MaxFileBytes: 64, MaxTotalBytes: 128, MaxOwnerBytes: 128, MaxAge: time.Hour},
		Isolated: func(*volumeguard.PinnedRoot) bool { return true },
		Authorize: func(ctx context.Context, a Access) error {
			if setup.Load() {
				return nil
			}
			s, ok := ctx.Value(restoreHTTPKey{}).(restoreHTTPScope)
			if !ok || !allowed.Load() || held.Load() || a.Operation != OpList || a.Owner != s.owner || a.Owner != "alice" || a.Path != s.command.Original || a.VersionID != "" && a.VersionID != s.command.VersionID {
				return ErrForbidden
			}
			return nil
		},
		RecordGrant: func(context.Context, Access) (func(), error) {
			if !setup.Load() {
				return nil, ErrForbidden
			}
			return func() {}, nil
		},
		VerifyObject: f.p.VerifyObject, ProofTimeout: 3 * time.Second,
	}, false)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { index.Close() })
	req, e := snap.IndexRequest(snapReq.RequestKey)
	if e != nil {
		t.Fatal(e)
	}
	receipt, e := index.Record(c, req)
	if e != nil {
		t.Fatal(e)
	}
	plan, e = index.PrepareRestore(c, "alice", receipt.ID, "folder/restored.txt")
	if e != nil || plan.Receipt != receipt || !plan.RequiresNoReplace {
		t.Fatal(plan, e)
	}
	if e = f.p.Close(); e != nil {
		t.Fatal(e)
	}
	// Snapshot lease is drained. Index remains open for its read-only immutable
	// historical receipt lookup only; no VerifyObject/Record/PrepareRestore
	// under the restore claim or for an already-successful retry.
	setup.Store(false)
	src := pinProviderFixture(t, f.sourceDir, markerFixture)
	storage := pinProviderFixture(t, f.dstDir, storageFixtureMarker)
	authority := &httpRestoreFixtureAuthority{source: f.sourceID, storage: f.dstID}
	authority.allowed.Store(true)
	r, e := newRestorePinned(src, storage, f.sourceID, f.dstID, func() error {
		if src.VerifyMarker() != nil || storage.VerifyMarker() != nil {
			return ErrUnavailable
		}
		return nil
	}, RestoreOptions{Authority: authority, Isolated: func(*volumeguard.PinnedRoot, *volumeguard.PinnedRoot) bool { return true },
		ConfirmGrant: func(ctx context.Context, q RestoreRequest) (Receipt, func(), error) {
			s, ok := ctx.Value(restoreHTTPKey{}).(restoreHTTPScope)
			// Resolve the actual trusted index receipt AGAIN, before taking the
			// fixture's stable current ACL grant. Never recursively verify object
			// under the closed snapshot claim. Exact plan and owner stay bound.
			if !ok || !allowed.Load() || lateDenied.Load() || s.owner != q.Owner || s.command.Target != q.Target || s.command.RequestKey != q.RequestKey || q.Target != plan.Target || q.Confirmed != plan.Receipt {
				return Receipt{}, nil, ErrForbidden
			}
			current, e := lookupRestoreHTTPReceipt(ctx, index, s)
			if e != nil || current != q.Confirmed || !held.CompareAndSwap(false, true) {
				return Receipt{}, nil, ErrForbidden
			}
			if !allowed.Load() || lateDenied.Load() {
				held.Store(false)
				return Receipt{}, nil, ErrForbidden
			}
			return current, func() { held.Store(false) }, nil
		},
		PermitMetadata: func(_ context.Context, q RestoreRequest, m FileMetadata) error {
			if !held.Load() || m != receipt.Metadata || q.Confirmed != receipt {
				return ErrForbidden
			}
			return nil
		},
		MaxReceipts: 4, ReserveBytes: 4096, WorkTimeout: 5 * time.Second,
	})
	if e != nil {
		t.Fatal(e)
	}
	var authCount atomic.Int64
	var blockAuth, deadlineAuth atomic.Bool
	started, releaseAuth := make(chan struct{}, 1), make(chan struct{})
	sticky := false
	opts := restoreHTTPOptions{BodyTimeout: time.Second, ControlTimeout: 2 * time.Second,
		// Explicit synthetic auth only, not a production identity mechanism.
		Authenticate: func(r *http.Request) (string, error) {
			authCount.Add(1)
			if blockAuth.Load() {
				select {
				case started <- struct{}{}:
				default:
				}
				select {
				case <-releaseAuth:
					return "", errRestoreHTTPAuth
				case <-r.Context().Done():
					return "", r.Context().Err()
				}
			}
			if deadlineAuth.Load() {
				<-r.Context().Done()
				// Deliberate late successful callback must not be accepted.
				return "alice", nil
			}
			v := r.Header.Get("X-Fixture-Owner")
			if v != "alice" && v != "bob" {
				return "", errRestoreHTTPAuth
			}
			return v, nil
		},
		Authorize: func(_ *http.Request, s restoreHTTPScope) error {
			if !allowed.Load() || s.owner != "alice" || s.command.Original != receipt.Path || s.command.Target != plan.Target {
				return ErrForbidden
			}
			return nil
		},
	}
	h, e := newRestoreHTTP(index, r, opts)
	if e != nil {
		t.Fatal(e)
	}
	if another, e := newRestoreHTTP(index, r, opts); e == nil || another != nil {
		t.Fatal("executor reused by another route")
	}
	srv := httptest.NewServer(h)
	t.Cleanup(func() {
		srv.Close()
		if e := h.Close(); e != nil && !(sticky && errors.Is(e, ErrProviderCleanupUncertain)) {
			t.Error(e)
		}
	})
	cmd := map[string]any{"version_id": receipt.ID, "original": receipt.Path, "target": plan.Target, "request_key": "http-restore-key", "confirm": true}
	b, e := json.Marshal(cmd)
	if e != nil {
		t.Fatal(e)
	}
	send := func(method, path, owner, body string, want int) string {
		t.Helper()
		r, e := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		if e != nil {
			t.Fatal(e)
		}
		r.Header.Set("Content-Type", "application/json")
		if owner != "" {
			r.Header.Set("X-Fixture-Owner", owner)
		}
		result, e := srv.Client().Do(r)
		if e != nil {
			t.Fatal(e)
		}
		data, e := io.ReadAll(result.Body)
		result.Body.Close()
		if e != nil || result.StatusCode != want || result.Header.Get("Cache-Control") != "no-store" {
			t.Fatal(result.StatusCode, string(data), e)
		}
		if result.Header.Get("Retry-After") != "" {
			t.Fatal("unexpected retry hint", result.StatusCode, result.Header.Get("Retry-After"))
		}
		if strings.Contains(string(data), f.sourceDir) || strings.Contains(string(data), f.dstDir) || strings.Contains(string(data), "http-restore-key") {
			t.Fatal("private detail leaked")
		}
		return string(data)
	}
	target := filepath.Join(f.sourceDir, plan.Target)
	// First request occupies gate while blocked inside cooperative auth;
	// a second receives the only explicit retry hint, before any auth/body.
	type gateResult struct {
		code  int
		retry string
		err   error
	}
	request := func() gateResult {
		u, e := http.NewRequest(http.MethodPost, srv.URL+restoreHTTPPath, strings.NewReader(string(b)))
		if e != nil {
			return gateResult{err: e}
		}
		u.Header.Set("Content-Type", "application/json")
		u.Header.Set("X-Fixture-Owner", "alice")
		resp, e := srv.Client().Do(u)
		if e != nil {
			return gateResult{err: e}
		}
		_, e = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return gateResult{resp.StatusCode, resp.Header.Get("Retry-After"), e}
	}
	blockAuth.Store(true)
	done := make(chan gateResult, 1)
	go func() { done <- request() }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("auth gate not entered")
	}
	count := authCount.Load()
	second := request()
	if second.err != nil || second.code != 503 || second.retry != "1" || authCount.Load() != count {
		t.Fatal("busy gate admitted callback", second, authCount.Load(), count)
	}
	close(releaseAuth)
	blockAuth.Store(false)
	select {
	case first := <-done:
		if first.err != nil || first.code != 401 || first.retry != "" {
			t.Fatal("blocked auth result", first)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("blocked request not drained")
	}
	deadlineAuth.Store(true)
	send(http.MethodPost, restoreHTTPPath, "alice", string(b), 503)
	deadlineAuth.Store(false)
	if _, e = os.Stat(filepath.Join(f.sourceDir, volumeguard.VersionObjectsName)); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("expired callback created stage", e)
	}
	send(http.MethodGet, restoreHTTPPath, "alice", "", 405)
	send(http.MethodPost, restoreHTTPPath, "", string(b), 401)
	send(http.MethodPost, restoreHTTPPath, "bob", string(b), 403)
	send(http.MethodPost, restoreHTTPPath+"?x=1", "alice", string(b), 400)
	send(http.MethodPost, restoreHTTPPath, "alice", strings.TrimSuffix(string(b), "}")+`,"owner":"alice"}`, 400)
	send(http.MethodPost, restoreHTTPPath, "alice", strings.TrimSuffix(string(b), "}")+`,"confirm":true}`, 400)
	send(http.MethodPost, restoreHTTPPath, "alice", strings.Replace(string(b), `"confirm":true`, `"confirm":false`, 1), 400)
	lateDenied.Store(true)
	send(http.MethodPost, restoreHTTPPath, "alice", string(b), 403)
	if _, e = os.Stat(filepath.Join(f.sourceDir, volumeguard.VersionObjectsName)); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("denied created stage", e)
	}
	lateDenied.Store(false)
	if e = os.WriteFile(target, []byte("existing"), 0600); e != nil {
		t.Fatal(e)
	}
	send(http.MethodPost, restoreHTTPPath, "alice", string(b), 409)
	if got, e := os.ReadFile(target); e != nil || string(got) != "existing" {
		t.Fatal("collision modified", e)
	}
	if e = os.Remove(target); e != nil {
		t.Fatal(e)
	} // disposable fixture target
	if e = os.WriteFile(filepath.Join(f.sourceDir, receipt.Path), []byte("newer"), 0644); e != nil {
		t.Fatal(e)
	}
	response := send(http.MethodPost, restoreHTTPPath, "alice", string(b), 200)
	if got, e := os.ReadFile(target); e != nil || string(got) != "hello" {
		t.Fatal("actual restored content", e)
	}
	if got, e := os.ReadFile(filepath.Join(f.sourceDir, receipt.Path)); e != nil || string(got) != "newer" {
		t.Fatal("original changed", e)
	}
	if again := send(http.MethodPost, restoreHTTPPath, "alice", string(b), 200); again != response {
		t.Fatal("replay changed receipt")
	}
	if !strings.Contains(response, receipt.SHA256) || !strings.Contains(response, receipt.ID) {
		t.Fatal("missing verified receipt", response)
	}
	allowed.Store(false)
	send(http.MethodPost, restoreHTTPPath, "alice", string(b), 403)
	allowed.Store(true)
	authority.allowed.Store(false)
	send(http.MethodPost, restoreHTTPPath, "alice", string(b), 503)
	authority.allowed.Store(true)
	// Proven exact same-key replay above succeeded. Sticky uncertainty is
	// different: never hint automatic retry and retain uncertain close error.
	r.mu.Lock()
	r.uncertain = true
	r.mu.Unlock()
	sticky = true
	send(http.MethodPost, restoreHTTPPath, "alice", string(b), 503)
	if e = h.Close(); !errors.Is(e, ErrProviderCleanupUncertain) {
		t.Fatal("uncertain close lost", e)
	}
	if e = h.Close(); !errors.Is(e, ErrProviderCleanupUncertain) {
		t.Fatal("uncertain repeat close lost", e)
	}
	send(http.MethodPost, restoreHTTPPath, "alice", string(b), 503)
}
