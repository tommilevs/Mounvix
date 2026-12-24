//go:build linux

package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/eventrules"
)

type localCompletionFixture struct {
	p      localUploadCompletion
	denied bool
	held   bool
}

func (f *localCompletionFixture) Acquire(_ context.Context, id string) (localCompletionLease, error) {
	if f.denied || f.held || id != f.p.ID {
		return nil, errLocalEventIngress
	}
	f.held = true
	return f, nil
}
func (f *localCompletionFixture) Completion() localUploadCompletion { return f.p }
func (f *localCompletionFixture) Release()                          { f.held = false }

func TestLocalEventIngressDurableReplayAndRevocation(t *testing.T) {
	dir := t.TempDir()
	s, e := NewStore(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer s.auditF.Close()
	if e = s.AddUser("owner", "fixture-pass", "user"); e != nil {
		t.Fatal(e)
	}
	if e = s.AddUser("other", "fixture-pass", "user"); e != nil {
		t.Fatal(e)
	}
	root := Root{Name: "share", Path: "/fixture/private/path"}
	s.SetACL("owner", map[string]string{"share": "rw"})
	s.SetACL("other", map[string]string{"share": "rw"})
	a := &App{cfg: Config{DataDir: dir, Roots: []Root{root}}, store: s}
	owner := s.CreateBrowserSession("owner")
	other := s.CreateSession("other")
	outDir := filepath.Join(dir, "local-outbox")
	if e = os.Mkdir(outDir, 0700); e != nil {
		t.Fatal(e)
	}
	p := eventrules.DefaultPolicy()
	rules := []eventrules.Rule{{ID: "notify", Enabled: true, Kind: eventrules.UploadDone, Action: eventrules.Action{Kind: eventrules.NotifyAdmin}, PerMinute: 4, PerDay: 8}}
	dp := eventrules.DeliveryPolicy{Lease: 30 * time.Second, MaxAttempts: 2, MaxRetry: time.Minute}
	o, e := eventrules.CreateOutbox(outDir, p, rules, eventrules.Catalog{}, dp)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = o.Close() }()
	now := time.Now().UTC()
	f := &localCompletionFixture{p: localUploadCompletion{ID: "stable-local-completion", Owner: "owner", RootID: root.Name, RootRevision: localRootRevision(root), CompletedAt: now, Bytes: 10, SizeKnown: true, HTTPStatus: 201}}
	opt := localEventIngressOptions{Enabled: true, Source: f, Outbox: o, Now: func() time.Time { return now }}
	i, e := a.newLocalEventIngress(opt)
	if e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	deny := func(token string) {
		t.Helper()
		if _, e := i.SubmitUpload(ctx, f.p.ID, token); e == nil {
			t.Fatal("unexpected admission")
		}
		if f.held {
			t.Fatal("leaked completion lease")
		}
	}
	i.mu.Lock()
	deny(owner)
	i.mu.Unlock()
	deny("")
	deny(other)
	f.denied = true
	deny(owner)
	f.denied = false
	s.SetACL("owner", map[string]string{"share": "r"})
	deny(owner)
	s.SetACL("owner", map[string]string{"share": "rw"})
	a.cfg.Roots[0].Path = "/replaced"
	deny(owner)
	a.cfg.Roots[0] = root
	f.p.HTTPStatus = 500
	deny(owner)
	f.p.HTTPStatus = 201
	f.p.Durable = true
	deny(owner)
	f.p.HTTPStatus = 0
	if deliveries, e := o.Snapshot(now); e != nil || len(deliveries) != 0 {
		t.Fatal(deliveries, e)
	}
	r, e := i.SubmitUpload(ctx, f.p.ID, owner)
	if e != nil || r.Duplicate || len(r.PendingIntentIDs) != 1 || f.held {
		t.Fatal(r, e)
	}
	deliveries, e := o.Snapshot(now)
	if e != nil || len(deliveries) != 1 || deliveries[0].IntentID != r.PendingIntentIDs[0] || deliveries[0].Status != eventrules.Pending {
		t.Fatal(deliveries, e)
	}
	if r, e := i.SubmitUpload(ctx, f.p.ID, owner); e != nil || !r.Duplicate || len(r.PendingIntentIDs) != 0 {
		t.Fatal(r, e)
	}
	f.p.Bytes++
	if _, e = i.SubmitUpload(ctx, f.p.ID, owner); !errors.Is(e, eventrules.ErrEventConflict) {
		t.Fatal(e)
	}
	f.p.Bytes--
	i.Disable()
	deny(owner)
	if e = o.Close(); e != nil {
		t.Fatal(e)
	}
	o, e = eventrules.OpenOutbox(outDir, p, rules, eventrules.Catalog{}, dp)
	if e != nil {
		t.Fatal(e)
	}
	opt.Outbox = o
	i, e = a.newLocalEventIngress(opt)
	if e != nil {
		t.Fatal(e)
	}
	if r, e := i.SubmitUpload(ctx, f.p.ID, owner); e != nil || !r.Duplicate || len(r.PendingIntentIDs) != 0 {
		t.Fatal(r, e)
	}
	deliveries, e = o.Snapshot(now)
	if e != nil || len(deliveries) != 1 || deliveries[0].Status != eventrules.Pending {
		t.Fatal(deliveries, e)
	}
	s.DropSession(owner)
	deny(owner)
	owner = s.CreateSession("owner")
	s.ToggleUser("owner")
	deny(owner)
	s.ToggleUser("owner")
	now = now.Add(11 * time.Minute)
	deny(owner)
}
func TestLocalEventIngressDisabledNoDependencies(t *testing.T) {
	i, e := (*App)(nil).newLocalEventIngress(localEventIngressOptions{})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = i.SubmitUpload(context.Background(), "x", "session"); !errors.Is(e, errLocalEventIngress) {
		t.Fatal(e)
	}
}
