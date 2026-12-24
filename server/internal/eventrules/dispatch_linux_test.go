//go:build linux

package eventrules

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

type fakeAuth struct {
	now      *time.Time
	calls    int
	deniedAt int
	revision string
	stale    bool
}

func (f *fakeAuth) Revalidate(_ context.Context, _ Intent, digest string) (Authorization, error) {
	f.calls++
	checked := *f.now
	if f.stale {
		checked = checked.Add(-time.Minute)
	}
	return Authorization{ActorID: "local-admin", TargetRevision: f.revision, ConfigDigest: digest, CheckedAt: checked, PolicyCurrent: true, ACLAllowed: f.deniedAt != f.calls, LocalOnly: true, TargetVerified: true}, nil
}

type fakeLocal struct {
	lookup, notify, backup, index                    int
	r                                                ReceiptStatus
	applied                                          bool
	uncertain, invalidReadback, retry, wrongIdentity bool
}

func (f *fakeLocal) receipt(q DispatchRequest, s ReceiptStatus) DurableReceipt {
	r := DurableReceipt{IntentID: q.Intent.ID, ActorID: q.ActorID, TargetRevision: q.TargetRevision, Action: q.Intent.Action, Status: s, Verified: true}
	if s == ReceiptCommitted {
		r.RecordID = "durable-record"
	}
	if f.wrongIdentity {
		r.IntentID = "wrong"
	}
	return r
}
func (f *fakeLocal) Lookup(_ context.Context, q DispatchRequest) (DurableReceipt, error) {
	f.lookup++
	if f.applied && !f.invalidReadback {
		return f.receipt(q, ReceiptCommitted), nil
	}
	return f.receipt(q, ReceiptAbsent), nil
}
func (f *fakeLocal) apply(q DispatchRequest) (DurableReceipt, error) {
	if f.retry {
		return f.receipt(q, ReceiptRetryableNoEffect), nil
	}
	f.applied = true
	if f.uncertain {
		return DurableReceipt{}, errors.New("opaque downstream error")
	}
	return f.receipt(q, ReceiptCommitted), nil
}
func (f *fakeLocal) NotifyAdmin(_ context.Context, q DispatchRequest) (DurableReceipt, error) {
	f.notify++
	return f.apply(q)
}
func (f *fakeLocal) QueueLocalBackup(_ context.Context, q DispatchRequest) (DurableReceipt, error) {
	f.backup++
	return f.apply(q)
}
func (f *fakeLocal) QueueLocalIndex(_ context.Context, q DispatchRequest) (DurableReceipt, error) {
	f.index++
	return f.apply(q)
}
func adapter(t *testing.T, o *Outbox, now *time.Time, f *fakeLocal) (*DispatchAdapter, *fakeAuth) {
	t.Helper()
	auth := &fakeAuth{now: now, revision: strings.Repeat("a", 64)}
	a, e := NewDispatchAdapter(o, auth, f, func() time.Time { return *now }, DispatchConfig{true, time.Second, time.Second})
	if e != nil {
		t.Fatal(e)
	}
	return a, auth
}
func step(t *testing.T, a *DispatchAdapter) DispatchResult {
	t.Helper()
	r, e := a.Step(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	return r
}
func TestDispatcherDisabledAndVerifiedReadback(t *testing.T) {
	_, _, _, _, _, now, o := outboxFixture(t)
	i := mustAdmit(t, o, now, "one")
	disabled, e := NewDispatchAdapter(nil, nil, nil, nil, DispatchConfig{})
	if e != nil {
		t.Fatal(e)
	}
	if !step(t, disabled).Disabled {
		t.Fatal("not disabled")
	}
	f := &fakeLocal{}
	a, auth := adapter(t, o, &now, f)
	r := step(t, a)
	if r.Delivery.Status != Acknowledged || r.Delivery.IntentID != i.ID || r.Delivery.ReceiptID != "durable-record" || f.lookup != 2 || f.notify != 1 || f.backup != 0 || f.index != 0 || auth.calls != 2 {
		t.Fatal(r, f, auth.calls)
	}
	if step(t, a).Claimed {
		t.Fatal("duplicate dispatch")
	}
}
func TestDispatcherRecoveryUsesExistingReceiptAndPinsIdentity(t *testing.T) {
	dir, p, rules, c, d, now, o := outboxFixture(t)
	i := mustAdmit(t, o, now, "one")
	cl := mustClaim(t, o, now)
	x := Authorization{ActorID: "local-admin", TargetRevision: strings.Repeat("a", 64), ConfigDigest: o.state.ConfigDigest}
	cl, e := o.bindClaim(now, cl, x)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = o.Ack(now, i.ID, cl.Delivery.Revision); !errors.Is(e, ErrOutboxCAS) {
		t.Fatal("unchecked ack allowed", e)
	}
	o.Close()
	n, e := OpenOutbox(dir, p, rules, c, d)
	if e != nil {
		t.Fatal(e)
	}
	defer n.Close()
	now = now.Add(d.Lease)
	f := &fakeLocal{applied: true}
	a, _ := adapter(t, n, &now, f)
	r := step(t, a)
	if r.Delivery.Status != Acknowledged || r.Delivery.Attempts != 2 || f.lookup != 1 || f.notify != 0 {
		t.Fatal(r, f)
	}
}
func TestDispatcherPolicyChangeAndUncertainQuarantine(t *testing.T) {
	for _, test := range []struct {
		name      string
		configure func(*fakeAuth, *fakeLocal)
		why       QuarantineReason
		submits   int
	}{
		{"denied initially", func(a *fakeAuth, f *fakeLocal) { a.deniedAt = 1 }, AuthorizationRejected, 0},
		{"denied before effect", func(a *fakeAuth, f *fakeLocal) { a.deniedAt = 2 }, AuthorizationRejected, 0},
		{"stale ACL", func(a *fakeAuth, f *fakeLocal) { a.stale = true }, AuthorizationUnknown, 0},
		{"unknown effect", func(a *fakeAuth, f *fakeLocal) { f.uncertain = true }, OutcomeUnknown, 1},
		{"no durable readback", func(a *fakeAuth, f *fakeLocal) { f.invalidReadback = true }, ReceiptMismatch, 1},
		{"wrong intent ID", func(a *fakeAuth, f *fakeLocal) { f.wrongIdentity = true }, ReceiptMismatch, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, _, _, _, _, now, o := outboxFixture(t)
			mustAdmit(t, o, now, "a")
			f := &fakeLocal{}
			a, auth := adapter(t, o, &now, f)
			test.configure(auth, f)
			r := step(t, a)
			if r.Delivery.Status != Quarantined || r.Delivery.QuarantineReason != test.why || f.notify != test.submits {
				t.Fatal(r, f)
			}
			now = now.Add(time.Minute)
			if step(t, a).Claimed {
				t.Fatal("quarantine retried")
			}
		})
	}
}
func TestDispatcherRetryRequiresAuthoritativeAbsenceAndPinnedTarget(t *testing.T) {
	_, _, _, _, _, now, o := outboxFixture(t)
	mustAdmit(t, o, now, "a")
	f := &fakeLocal{retry: true}
	a, auth := adapter(t, o, &now, f)
	r := step(t, a)
	if r.Delivery.Status != Pending || r.Delivery.ActorID != "local-admin" || f.notify != 1 || f.lookup != 2 {
		t.Fatal(r, f)
	}
	if step(t, a).Claimed {
		t.Fatal("early retry")
	}
	now = now.Add(time.Second)
	auth.revision = strings.Repeat("b", 64)
	r = step(t, a)
	if r.Delivery.Status != Quarantined || r.Delivery.QuarantineReason != TargetChanged || f.notify != 1 {
		t.Fatal(r, f)
	}
}
func TestDispatcherRetryThenAckAndExhaustion(t *testing.T) {
	for _, exhaust := range []bool{false, true} {
		_, _, _, _, _, now, o := outboxFixture(t)
		mustAdmit(t, o, now, "a")
		f := &fakeLocal{retry: true}
		a, _ := adapter(t, o, &now, f)
		if r := step(t, a); r.Delivery.Status != Pending {
			t.Fatal(r)
		}
		now = now.Add(time.Second)
		f.retry = exhaust
		r := step(t, a)
		want := Acknowledged
		if exhaust {
			want = Exhausted
		}
		if r.Delivery.Status != want || r.Delivery.Attempts != 2 || f.notify != 2 {
			t.Fatal(r, f)
		}
	}
}
func TestDispatcherQuarantineLateCASAndNoOutcomeLoop(t *testing.T) {
	_, _, _, _, d, now, o := outboxFixture(t)
	i := mustAdmit(t, o, now, "a")
	cl := mustClaim(t, o, now)
	x := Authorization{ActorID: "local-admin", TargetRevision: strings.Repeat("a", 64), ConfigDigest: o.state.ConfigDigest}
	cl, e := o.bindClaim(now, cl, x)
	if e != nil {
		t.Fatal(e)
	}
	now = now.Add(d.Lease)
	q, e := o.quarantine(now, cl, OutcomeUnknown)
	if e != nil || q.Status != Quarantined {
		t.Fatal(q, e)
	}
	if _, e = o.EvaluateAndCommit(now, DerivedEvent(i, "derived", BackupDone, now, backupPayload("local")), Admit); !errors.Is(e, ErrInvalidEvent) {
		t.Fatal(e)
	}
}

func TestDispatcherOnlyTypedLocalActionsAndBoundFinalLease(t *testing.T) {
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	p := DefaultPolicy()
	rules := []Rule{rule(p, "a_backup", UploadDone, Action{QueueLocalBackup, "local-backup"}), rule(p, "b_index", UploadDone, Action{QueueLocalIndex, "local-index"})}
	d := DeliveryPolicy{time.Second, 1, time.Minute}
	o, e := CreateOutbox(dir, p, rules, Catalog{LocalBackupIDs: []string{"local-backup"}, LocalIndexIDs: []string{"local-index"}}, d)
	if e != nil {
		t.Fatal(e)
	}
	defer o.Close()
	now := time.Unix(100000, 0)
	out, e := o.EvaluateAndCommit(now, upload("typed", now), Admit)
	if e != nil || len(out.Intents) != 2 {
		t.Fatal(out, e)
	}
	f := &fakeLocal{}
	a, _ := adapter(t, o, &now, f)
	if r := step(t, a); r.Delivery.Status != Acknowledged || f.backup != 1 || f.index != 0 || f.notify != 0 {
		t.Fatal(r, f)
	}
	f.applied = false
	if r := step(t, a); r.Delivery.Status != Acknowledged || f.backup != 1 || f.index != 1 || f.notify != 0 {
		t.Fatal(r, f)
	}
	// A last attempt may have performed an effect before a crash, so a
	// timed-out bound claim must not be reported as a known exhausted failure.
	now = now.Add(time.Minute)
	out, e = o.EvaluateAndCommit(now, upload("last", now), Admit)
	if e != nil || len(out.Intents) != 2 {
		t.Fatal(out, e)
	}
	cl := mustClaim(t, o, now)
	x := Authorization{ActorID: "local-admin", TargetRevision: strings.Repeat("a", 64), ConfigDigest: o.state.ConfigDigest}
	cl, e = o.bindClaim(now, cl, x)
	if e != nil {
		t.Fatal(e)
	}
	now = now.Add(d.Lease)
	rows, e := o.Snapshot(now)
	if e != nil {
		t.Fatal(e)
	}
	for _, row := range rows {
		if row.IntentID == cl.Intent.ID && (row.Status != Quarantined || row.QuarantineReason != OutcomeUnknown) {
			t.Fatal(row)
		}
	}
	cl = mustClaim(t, o, now)
	cl, e = o.bindClaim(now, cl, x)
	if e != nil {
		t.Fatal(e)
	}
	r, e := o.Cancel(now, cl.Intent.ID, cl.Delivery.Revision)
	if e != nil || r.Status != Quarantined || r.QuarantineReason != OutcomeUnknown {
		t.Fatal(r, e)
	}
}
