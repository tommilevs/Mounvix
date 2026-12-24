//go:build linux

package resumable

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/volumewriter"
)

func TestCommittedCompletionLeaseActualGuardedReceipt(t *testing.T) {
	d, p, o, allowed, isolated := guardedFixture(t)
	now := time.Now().UTC().Truncate(time.Second)
	o.Now = func() time.Time { return now }
	var grantHeld atomic.Bool
	prior := o.HTTP.PublishGrant
	o.HTTP.PublishGrant = func(r *http.Request, a Access) (func(), error) {
		release, e := prior(r, a)
		if e != nil {
			return nil, e
		}
		grantHeld.Store(true)
		return func() { grantHeld.Store(false); release() }, nil
	}
	scope := CompletionScope{RootID: "share", RootRevision: strings.Repeat("a", 64)}
	o.HTTP.CompletionScope = func(_ *http.Request, a Access) (CompletionScope, error) {
		if !grantHeld.Load() || a.Operation != OpPublish {
			return CompletionScope{}, ErrForbidden
		}
		return scope, nil
	}
	h, e := openGuardedPinned(p, uploadFixtureIdentity(d), p.VerifyMarker, o)
	if e != nil {
		t.Fatal(e)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	loc := createHTTP(t, srv, "alice", "data.bin", "6").h.Get("Location")
	id := path.Base(loc)
	ctx := context.Background()
	if l, e := h.AcquireCompletion(ctx, id); e == nil {
		l.Release()
		t.Fatal("unpublished admitted")
	}
	expect(t, patchHTTP(t, srv, loc, "alice", "0", "abc", nil), 204)
	if l, e := h.AcquireCompletion(ctx, id); e == nil {
		l.Release()
		t.Fatal("partial admitted")
	}
	allowed.Store(false)
	expect(t, patchHTTP(t, srv, loc, "alice", "3", "def", nil), 403)
	if l, e := h.AcquireCompletion(ctx, id); e == nil {
		l.Release()
		t.Fatal("denied publication admitted")
	}
	allowed.Store(true)
	now = now.Add(time.Minute)
	expect(t, patchHTTP(t, srv, loc, "alice", "3", "def", nil), 204)
	l, e := h.AcquireCompletion(ctx, id)
	if e != nil {
		t.Fatal(e)
	}
	proof := l.Proof()
	if proof.ID != id || proof.Owner != "alice" || proof.RootID != scope.RootID || proof.RootRevision != scope.RootRevision || proof.Bytes != 6 || !proof.CompletedAt.Equal(now) {
		l.Release()
		t.Fatal(proof)
	}
	if _, e = h.AcquireCompletion(ctx, id); !errors.Is(e, ErrBusy) {
		l.Release()
		t.Fatal(e)
	}
	copyLease := *l
	l.Release()
	copyLease.Release() // copy-safe idempotent release
	isolated.Store(false)
	if l, e = h.AcquireCompletion(ctx, id); e == nil {
		l.Release()
		t.Fatal("isolation revoked")
	}
	isolated.Store(true)
	srv.Close()
	if e = h.Close(); e != nil {
		t.Fatal(e)
	}
	now = now.Add(time.Minute)
	p = freshUploadPin(t, d)
	o.Lease = &uploadFeatureFixture{want: volumewriter.ResumableUpload, id: uploadFixtureIdentity(d)}
	h, e = openGuardedPinned(p, uploadFixtureIdentity(d), p.VerifyMarker, o)
	if e != nil {
		t.Fatal(e)
	}
	defer h.Close()
	l, e = h.AcquireCompletion(ctx, id)
	if e != nil {
		t.Fatal(e)
	}
	if l.Proof() != proof {
		l.Release()
		t.Fatal("receipt changed on restart")
	}
	l.Release()
	now = now.Add(time.Hour)
	if l, e = h.AcquireCompletion(ctx, id); e == nil {
		l.Release()
		t.Fatal("expired receipt")
	}
}

func TestCompletionLegacyNotBackfilled(t *testing.T) {
	s, _, now, _, _ := fixture(t)
	st := mustCreate(t, s, "alice", "legacy", 3, "")
	mustPatch(t, s, "alice", st.ID, 0, "abc", nil)
	st, e := s.Finish(context.Background(), "alice", st.ID)
	if e != nil || !st.Published || st.Completion != (CompletionStamp{}) {
		t.Fatal(st, e)
	}
	if l, e := s.acquireCompletion(context.Background(), st.ID); e == nil {
		l.Release()
		t.Fatal("legacy admitted")
	}
	*now = now.Add(time.Minute)
	st, e = s.finishWithCompletion(context.Background(), "alice", st.ID, func(State) (func(), error) { return func() {}, nil }, func(State) (CompletionScope, error) {
		t.Fatal("legacy completion backfilled")
		return CompletionScope{}, ErrForbidden
	})
	if e != nil || st.Completion != (CompletionStamp{}) {
		t.Fatal(st, e)
	}
}
