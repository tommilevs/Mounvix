//go:build linux

package eventrules

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func outboxFixture(t *testing.T) (string, Policy, []Rule, Catalog, DeliveryPolicy, time.Time, *Outbox) {
	t.Helper()
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	p := DefaultPolicy()
	rules := []Rule{rule(p, "notify", UploadDone, Action{Kind: NotifyAdmin})}
	c := Catalog{}
	d := DeliveryPolicy{Lease: 10 * time.Second, MaxAttempts: 2, MaxRetry: time.Minute}
	now := time.Unix(100000, 0)
	o, e := CreateOutbox(dir, p, rules, c, d)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { o.Close() })
	return dir, p, rules, c, d, now, o
}
func mustAdmit(t *testing.T, o *Outbox, now time.Time, id string) Intent {
	t.Helper()
	r, e := o.EvaluateAndCommit(now, upload(id, now), Admit)
	if e != nil || len(r.Intents) != 1 {
		t.Fatalf("admit: %+v %v", r, e)
	}
	return r.Intents[0]
}
func mustClaim(t *testing.T, o *Outbox, now time.Time) Claim {
	t.Helper()
	c, ok, e := o.ClaimNext(now)
	if e != nil || !ok {
		t.Fatalf("claim: %v %v", ok, e)
	}
	return c
}
func TestOutboxRestartAtomicIdentityAndCAS(t *testing.T) {
	dir, p, rules, c, d, now, o := outboxFixture(t)
	i := mustAdmit(t, o, now, "upload-1")
	first := mustClaim(t, o, now)
	if first.Intent.ID != i.ID {
		t.Fatal("identity")
	}
	if e := o.Close(); e != nil {
		t.Fatal(e)
	}
	n, e := OpenOutbox(dir, p, rules, c, d)
	if e != nil {
		t.Fatal(e)
	}
	defer n.Close()
	r, e := n.EvaluateAndCommit(now, upload("upload-1", now), Admit)
	if e != nil || !r.Duplicate || len(r.Intents) != 0 {
		t.Fatal("duplicate", r, e)
	}
	if _, ok, e := n.ClaimNext(now); ok || e != nil {
		t.Fatal("second live claim", ok, e)
	}
	second := mustClaim(t, n, now.Add(d.Lease))
	if second.Intent.ID != i.ID || second.Delivery.Attempts != 2 || second.Delivery.Revision == first.Delivery.Revision {
		t.Fatal(second)
	}
	if _, e = n.Ack(now.Add(d.Lease), i.ID, first.Delivery.Revision); !errors.Is(e, ErrOutboxCAS) {
		t.Fatal(e)
	}
	rec, e := n.Ack(now.Add(d.Lease), i.ID, second.Delivery.Revision)
	if e != nil || rec.Status != Acknowledged {
		t.Fatal(rec, e)
	}
	n.Close()
	n, e = OpenOutbox(dir, p, rules, c, d)
	if e != nil {
		t.Fatal(e)
	}
	defer n.Close()
	s, e := n.Snapshot(now.Add(d.Lease))
	if e != nil || len(s) != 1 || s[0] != rec {
		t.Fatal(s, e)
	}
	if _, e := n.Ack(now.Add(d.Lease), i.ID, second.Delivery.Revision); !errors.Is(e, ErrOutboxCAS) {
		t.Fatal(e)
	}
}
func TestOutboxConcurrentClaimsAndOwnership(t *testing.T) {
	dir, p, rules, c, d, now, o := outboxFixture(t)
	if other, e := OpenOutbox(dir, p, rules, c, d); !errors.Is(e, ErrOutboxBusy) {
		if other != nil {
			other.Close()
		}
		t.Fatal(e)
	}
	mustAdmit(t, o, now, "one")
	var wg sync.WaitGroup
	results := make(chan Claim, 32)
	for j := 0; j < 32; j++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, ok, e := o.ClaimNext(now)
			if e != nil {
				t.Error(e)
			}
			if ok {
				results <- c
			}
		}()
	}
	wg.Wait()
	close(results)
	if len(results) != 1 {
		t.Fatal(len(results))
	}
}
func TestOutboxRetryCancelExpireAndLimit(t *testing.T) {
	_, p, _, _, _, now, o := outboxFixture(t)
	a := mustAdmit(t, o, now, "a")
	b := mustAdmit(t, o, now, "b")
	c := mustClaim(t, o, now)
	rec, e := o.Retry(now, a.ID, c.Delivery.Revision, 5*time.Second)
	if e != nil || rec.Status != Pending {
		t.Fatal(rec, e)
	}
	c = mustClaim(t, o, now)
	if c.Intent.ID != b.ID {
		t.Fatal("delayed item blocked eligible work")
	}
	cancelled, e := o.Cancel(now, b.ID, c.Delivery.Revision)
	if e != nil || cancelled.Status != DeliveryCancelled {
		t.Fatal(cancelled, e)
	}
	if _, e = o.Ack(now, b.ID, c.Delivery.Revision); !errors.Is(e, ErrOutboxCAS) {
		t.Fatal(e)
	}
	c = mustClaim(t, o, now.Add(5*time.Second))
	if c.Intent.ID != a.ID || c.Delivery.Attempts != 2 {
		t.Fatal(c)
	}
	rec, e = o.Retry(now.Add(5*time.Second), a.ID, c.Delivery.Revision, time.Second)
	if e != nil || rec.Status != Exhausted {
		t.Fatal(rec, e)
	}
	late := mustAdmit(t, o, now.Add(time.Minute), "late")
	s, e := o.Snapshot(now.Add(time.Minute + p.MaxCorrelationAge))
	if e != nil {
		t.Fatal(e)
	}
	for _, x := range s {
		if x.IntentID == late.ID && x.Status != Expired {
			t.Fatal(x)
		}
	}
	s, e = o.Snapshot(now.Add(48 * time.Hour))
	if e != nil || len(s) != 0 {
		t.Fatal(s, e)
	}
}
func TestOutboxFailClosedCorruptConfigClockMissing(t *testing.T) {
	dir, p, r, c, d, now, o := outboxFixture(t)
	mustAdmit(t, o, now, "one")
	if _, _, e := o.ClaimNext(now.Add(-time.Second)); !errors.Is(e, ErrClock) {
		t.Fatal(e)
	}
	if e := o.Close(); e != nil {
		t.Fatal(e)
	}
	bad := d
	bad.MaxAttempts++
	if _, e := OpenOutbox(dir, p, r, c, bad); !errors.Is(e, ErrInvalidState) {
		t.Fatal(e)
	}
	if _, e := CreateOutbox(dir, p, r, c, d); !errors.Is(e, os.ErrExist) {
		t.Fatal(e)
	}
	f := filepath.Join(dir, "checkpoint.json")
	st, e := os.Stat(f)
	if e != nil || st.Mode().Perm() != 0600 {
		t.Fatal(st, e)
	}
	if e = os.WriteFile(f, []byte("{}"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = OpenOutbox(dir, p, r, c, d); !errors.Is(e, ErrInvalidState) {
		t.Fatal(e)
	}
	if e = os.Remove(f); e != nil {
		t.Fatal(e)
	}
	if _, e = OpenOutbox(dir, p, r, c, d); !errors.Is(e, ErrOutboxMissing) {
		t.Fatal(e)
	}
}
func TestOutboxCapDryRunAndFailedCommit(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	p := DefaultPolicy()
	p.MaxEvents = 1
	p.MaxIntents = 1
	p.GlobalPerDay = 1
	p.GlobalPerMinute = 1
	r := []Rule{rule(p, "notify", UploadDone, Action{Kind: NotifyAdmin})}
	d := DeliveryPolicy{time.Second, 1, time.Minute}
	o, e := CreateOutbox(dir, p, r, Catalog{}, d)
	if e != nil {
		t.Fatal(e)
	}
	defer o.Close()
	now := time.Unix(100000, 0)
	out, e := o.EvaluateAndCommit(now, upload("one", now), DryRun)
	if e != nil || len(out.Intents) != 0 || !out.DryRun {
		t.Fatal(out, e)
	}
	// Simulate staging failure while old checkpoint remains readable: a
	// directory at the temporary filename cannot be unlinked as a file.
	tmp := filepath.Join(dir, "checkpoint.tmp")
	if e = os.Mkdir(tmp, 0700); e != nil {
		t.Fatal(e)
	}
	if _, e = o.EvaluateAndCommit(now, upload("one", now), Admit); e == nil {
		t.Fatal("commit claimed success")
	}
	if e = os.Remove(tmp); e != nil {
		t.Fatal(e)
	}
	mustAdmit(t, o, now, "one")
	if _, e = o.EvaluateAndCommit(now, upload("two", now), Admit); !errors.Is(e, ErrStateFull) {
		t.Fatal(e)
	}
	s, e := o.Snapshot(now)
	if e != nil || len(s) != 1 {
		t.Fatal(s, e)
	}
}
func TestOutboxDerivedOutcomeRequiresAcknowledgement(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	p := DefaultPolicy()
	r := []Rule{rule(p, "backup", UploadDone, Action{QueueLocalBackup, "local"}), rule(p, "notify", BackupDone, Action{Kind: NotifyAdmin})}
	d := DeliveryPolicy{time.Second, 2, time.Minute}
	o, e := CreateOutbox(dir, p, r, Catalog{LocalBackupIDs: []string{"local"}}, d)
	if e != nil {
		t.Fatal(e)
	}
	defer o.Close()
	now := time.Unix(100000, 0)
	i := mustAdmit(t, o, now, "root")
	ev := DerivedEvent(i, "done", BackupDone, now, backupPayload("local"))
	if _, e = o.EvaluateAndCommit(now, ev, Admit); !errors.Is(e, ErrInvalidEvent) {
		t.Fatal(e)
	}
	cl := mustClaim(t, o, now)
	if _, e = o.Ack(now, i.ID, cl.Delivery.Revision); e != nil {
		t.Fatal(e)
	}
	out, e := o.EvaluateAndCommit(now, ev, Admit)
	if e != nil || len(out.Intents) != 1 || out.Intents[0].Action.Kind != NotifyAdmin {
		t.Fatal(out, e)
	}
}
