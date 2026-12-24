//go:build linux

package eventrules

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type inboxAuth struct {
	mu                                         sync.Mutex
	now                                        *time.Time
	deny, stale, notAdmin, wrongActor, noLease bool
	grants, releases                           int
}

func (a *inboxAuth) AcquireInbox(ctx context.Context, access InboxAccess) (InboxGrant, error) {
	a.mu.Lock()
	a.grants++
	actor := access.ActorID
	if a.wrongActor {
		actor = "wrong"
	}
	checked := *a.now
	if a.stale {
		checked = checked.Add(-time.Minute)
	}
	grant := InboxGrant{Admin: !a.notAdmin, Authorization: Authorization{ActorID: actor, TargetRevision: access.TargetRevision, ConfigDigest: access.ConfigDigest, CheckedAt: checked, PolicyCurrent: true, ACLAllowed: !a.deny, LocalOnly: true, TargetVerified: true}, Release: func() { a.releases++; a.mu.Unlock() }}
	if a.noLease {
		a.mu.Unlock()
		grant.Release = nil
	}
	return grant, nil
}
func inboxFixture(t *testing.T, cap int) (string, InboxConfig, *time.Time, *inboxAuth, *AdminInbox) {
	t.Helper()
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	p := DefaultPolicy()
	now := time.Unix(100000, 0)
	c := InboxConfig{Policy: p, ConfigDigest: strings.Repeat("b", 64), TargetRevision: strings.Repeat("a", 64), Capacity: cap, Retention: p.MaxCorrelationAge, AuthorizationMaxAge: time.Second}
	auth := &inboxAuth{now: &now}
	s, e := CreateAdminInbox(dir, c, auth, func() time.Time { return now })
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { s.Close() })
	return dir, c, &now, auth, s
}
func inboxRequest(c InboxConfig, now time.Time, id string) DispatchRequest {
	i := intentFor(upload(id, now), rule(c.Policy, "notify", UploadDone, Action{Kind: NotifyAdmin}), now)
	return DispatchRequest{i, "private-actor", c.TargetRevision}
}
func TestInboxRestartIdempotencyAndRedaction(t *testing.T) {
	dir, c, now, a, s := inboxFixture(t, 4)
	ctx := context.Background()
	q := inboxRequest(c, *now, "private-trigger")
	r, e := s.Lookup(ctx, q)
	if e != nil || r.Status != ReceiptAbsent || !r.Verified {
		t.Fatal(r, e)
	}
	r, e = s.NotifyAdmin(ctx, q)
	if e != nil || r.Status != ReceiptCommitted || !receiptMatches(r, q) {
		t.Fatal(r, e)
	}
	id := r.RecordID
	for j := 0; j < 3; j++ {
		r, e = s.NotifyAdmin(ctx, q)
		if e != nil || r.RecordID != id {
			t.Fatal(r, e)
		}
	}
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	s, e = OpenAdminInbox(dir, c, a, func() time.Time { return *now })
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	r, e = s.Lookup(ctx, q)
	if e != nil || r.RecordID != id {
		t.Fatal(r, e)
	}
	q.ActorID = "different-actor"
	if _, e = s.Lookup(ctx, q); !errors.Is(e, ErrInboxConflict) {
		t.Fatal(e)
	}
	if _, e = s.NotifyAdmin(ctx, q); !errors.Is(e, ErrInboxConflict) {
		t.Fatal(e)
	}
	page, e := s.Page(ctx, "admin-reader", 0, 10)
	if e != nil || len(page.Items) != 1 || page.Items[0].RecordID != id || page.LatestSeq != 1 {
		t.Fatal(page, e)
	}
	b, e := os.ReadFile(filepath.Join(dir, "inbox.json"))
	if e != nil {
		t.Fatal(e)
	}
	pb, _ := json.Marshal(page)
	for _, secret := range []string{"private-actor", "different-actor", "private-trigger", "admin-reader"} {
		if bytes.Contains(b, []byte(secret)) || bytes.Contains(pb, []byte(secret)) {
			t.Fatal("unredacted fixture value", secret)
		}
	}
	if a.grants != a.releases {
		t.Fatal("authority lease not released")
	}
}
func TestInboxConcurrentSameIntentAndExclusiveOwnership(t *testing.T) {
	dir, c, now, a, s := inboxFixture(t, 4)
	ctx := context.Background()
	if other, e := OpenAdminInbox(dir, c, a, func() time.Time { return *now }); !errors.Is(e, ErrOutboxBusy) {
		if other != nil {
			other.Close()
		}
		t.Fatal(e)
	}
	q := inboxRequest(c, *now, "one")
	var wg sync.WaitGroup
	results := make(chan DurableReceipt, 32)
	for j := 0; j < 32; j++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, e := s.NotifyAdmin(ctx, q)
			if e != nil {
				t.Error(e)
				return
			}
			results <- r
		}()
	}
	wg.Wait()
	close(results)
	if len(results) != 32 {
		t.Fatal(len(results))
	}
	for r := range results {
		if r.RecordID != inboxRecordID(q.Intent.ID) || r.Status != ReceiptCommitted {
			t.Fatal(r)
		}
	}
	p, e := s.Page(ctx, "admin", 0, 5)
	if e != nil || len(p.Items) != 1 || p.LatestSeq != 1 {
		t.Fatal(p, e)
	}
}
func TestInboxACLCurrentActorTargetAndUnsupported(t *testing.T) {
	_, c, now, a, s := inboxFixture(t, 4)
	ctx := context.Background()
	q := inboxRequest(c, *now, "one")
	for _, change := range []func(bool){
		func(v bool) { a.deny = v }, func(v bool) { a.stale = v }, func(v bool) { a.notAdmin = v }, func(v bool) { a.wrongActor = v }, func(v bool) { a.noLease = v },
	} {
		change(true)
		if _, e := s.Lookup(ctx, q); !errors.Is(e, ErrInboxDenied) {
			t.Fatal("lookup", e)
		}
		if _, e := s.NotifyAdmin(ctx, q); !errors.Is(e, ErrInboxDenied) {
			t.Fatal("insert", e)
		}
		if _, e := s.Page(ctx, "reader", 0, 5); !errors.Is(e, ErrInboxDenied) {
			t.Fatal("page", e)
		}
		change(false)
	}
	bad := q
	bad.TargetRevision = strings.Repeat("c", 64)
	if _, e := s.NotifyAdmin(ctx, bad); !errors.Is(e, ErrInboxDenied) {
		t.Fatal(e)
	}
	bad.Intent.Action = Action{QueueLocalBackup, "test"}
	if _, e := s.QueueLocalBackup(ctx, bad); !errors.Is(e, ErrInboxUnsupported) {
		t.Fatal(e)
	}
	if _, e := s.QueueLocalIndex(ctx, bad); !errors.Is(e, ErrInboxUnsupported) {
		t.Fatal(e)
	}
	if _, e := s.NotifyAdmin(ctx, bad); !errors.Is(e, ErrInboxDenied) {
		t.Fatal(e)
	}
	p, e := s.Page(ctx, "admin", 0, 5)
	if e != nil || len(p.Items) != 0 {
		t.Fatal(p, e)
	}
}
func TestInboxCapRetentionAndPaging(t *testing.T) {
	_, c, now, _, s := inboxFixture(t, 2)
	ctx := context.Background()
	q1, q2, q3 := inboxRequest(c, *now, "one"), inboxRequest(c, *now, "two"), inboxRequest(c, *now, "three")
	for _, q := range []DispatchRequest{q1, q2} {
		if r, e := s.NotifyAdmin(ctx, q); e != nil || r.Status != ReceiptCommitted {
			t.Fatal(r, e)
		}
	}
	r, e := s.NotifyAdmin(ctx, q3)
	if e != nil || r.Status != ReceiptRetryableNoEffect || !receiptMatches(r, q3) {
		t.Fatal(r, e)
	}
	r, e = s.Lookup(ctx, q1)
	if e != nil || r.Status != ReceiptCommitted {
		t.Fatal(r, e)
	}
	p, e := s.Page(ctx, "reader", 0, 1)
	if e != nil || len(p.Items) != 1 || !p.HasMore || p.NextSeq != 1 {
		t.Fatal(p, e)
	}
	p, e = s.Page(ctx, "reader", p.NextSeq, 1)
	if e != nil || len(p.Items) != 1 || p.HasMore || p.NextSeq != 2 {
		t.Fatal(p, e)
	}
	*now = now.Add(c.Retention + time.Second)
	if _, e = s.NotifyAdmin(ctx, q1); !errors.Is(e, ErrInboxDenied) {
		t.Fatal("expired replay", e)
	}
	q4 := inboxRequest(c, *now, "new")
	r, e = s.NotifyAdmin(ctx, q4)
	if e != nil || r.Status != ReceiptCommitted {
		t.Fatal(r, e)
	}
	p, e = s.Page(ctx, "reader", 0, 10)
	if e != nil || !p.Reset || len(p.Items) != 1 || p.Items[0].Seq != 3 || p.LatestSeq != 3 {
		t.Fatal(p, e)
	}
}
func TestInboxFailedCommitClockAndCorruption(t *testing.T) {
	dir, c, now, a, s := inboxFixture(t, 2)
	ctx := context.Background()
	q := inboxRequest(c, *now, "one")
	tmp := filepath.Join(dir, "inbox.tmp")
	if e := os.Mkdir(tmp, 0700); e != nil {
		t.Fatal(e)
	}
	if _, e := s.NotifyAdmin(ctx, q); e == nil {
		t.Fatal("false success")
	}
	os.Remove(tmp)
	r, e := s.Lookup(ctx, q)
	if e != nil || r.Status != ReceiptAbsent {
		t.Fatal(r, e)
	}
	if _, e = s.NotifyAdmin(ctx, q); e != nil {
		t.Fatal(e)
	}
	*now = now.Add(-time.Second)
	if _, e = s.Page(ctx, "admin", 0, 1); !errors.Is(e, ErrClock) {
		t.Fatal(e)
	}
	s.Close()
	bad := c
	bad.Capacity++
	if _, e = OpenAdminInbox(dir, bad, a, func() time.Time { return *now }); !errors.Is(e, ErrInvalidState) {
		t.Fatal(e)
	}
	f := filepath.Join(dir, "inbox.json")
	st, e := os.Stat(f)
	if e != nil || st.Mode().Perm() != 0600 {
		t.Fatal(st, e)
	}
	if e = os.WriteFile(f, []byte("{}"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = OpenAdminInbox(dir, c, a, func() time.Time { return *now }); !errors.Is(e, ErrInvalidState) {
		t.Fatal(e)
	}
	os.Remove(f)
	if _, e = OpenAdminInbox(dir, c, a, func() time.Time { return *now }); !errors.Is(e, ErrOutboxMissing) {
		t.Fatal(e)
	}
}
func TestInboxTypedDispatchIntegrationFixture(t *testing.T) {
	_, p, _, _, _, now, o := outboxFixture(t)
	i := mustAdmit(t, o, now, "one")
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	digest, err := o.ConfigurationDigest()
	if err != nil {
		t.Fatal(err)
	}
	c := InboxConfig{p, digest, strings.Repeat("a", 64), 4, p.MaxCorrelationAge, time.Second}
	a := &inboxAuth{now: &now}
	s, e := CreateAdminInbox(dir, c, a, func() time.Time { return now })
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	d, e := NewDispatchAdapter(o, &fakeAuth{now: &now, revision: c.TargetRevision}, s, func() time.Time { return now }, DispatchConfig{true, time.Second, time.Second})
	if e != nil {
		t.Fatal(e)
	}
	r := step(t, d)
	if r.Delivery.Status != Acknowledged || r.Delivery.IntentID != i.ID || r.Delivery.ReceiptID != inboxRecordID(i.ID) {
		t.Fatal(r)
	}
	page, e := s.Page(context.Background(), "admin", 0, 10)
	if e != nil || len(page.Items) != 1 || page.Items[0].RecordID != r.Delivery.ReceiptID {
		t.Fatal(page, e)
	}
	if step(t, d).Claimed {
		t.Fatal("duplicate")
	}
}
