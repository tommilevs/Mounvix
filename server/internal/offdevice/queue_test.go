package offdevice

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var ctx = context.Background()

type fixture struct {
	root  *os.Root
	q     *Queue
	opts  Options
	now   atomic.Int64
	allow atomic.Bool
}

var w1 = WorkerIdentity{OwnerID: "alice", WorkerID: "worker-a", EndpointID: "endpoint-a"}
var w2 = WorkerIdentity{OwnerID: "bob", WorkerID: "worker-b", EndpointID: "endpoint-b"}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	r, e := os.OpenRoot(dir)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { r.Close() })
	f := &fixture{root: r}
	f.now.Store(1000)
	f.allow.Store(true)
	f.opts = Options{Limits: Limits{MaxRecords: 6, MaxActive: 4, MaxLeases: 1, MaxPerWorkerLeases: 1, MaxAttempts: 2,
		LeaseTTL: 10 * time.Second, JobTTL: time.Minute, BaseBackoff: 2 * time.Second, MaxBackoff: 8 * time.Second, ReceiptTTL: 20 * time.Second},
		Bindings: []Binding{{OwnerID: "alice", WorkerID: "worker-a", EndpointID: "endpoint-a", Capabilities: []Capability{OCR, AI}},
			{OwnerID: "bob", WorkerID: "worker-b", EndpointID: "endpoint-b", Capabilities: []Capability{Video, Face}}},
		Now: func() time.Time { return time.Unix(f.now.Load(), 0).UTC() },
		Authorize: func(_ context.Context, a Access) error {
			if !f.allow.Load() {
				return fmt.Errorf("private failure path: %w", ErrForbidden)
			}
			return nil
		}}
	f.q, e = Open(r, f.opts)
	if e != nil {
		t.Fatal(e)
	}
	return f
}
func rq(w WorkerIdentity, c Capability, key string) Request {
	return Request{OwnerID: w.OwnerID, WorkerID: w.WorkerID, EndpointID: w.EndpointID, Capability: c, InputRef: "asset_" + key, RequestKey: key}
}
func enqueue(t *testing.T, f *fixture, r Request) Job {
	t.Helper()
	j, e := f.q.Enqueue(ctx, r)
	if e != nil {
		t.Fatal(e)
	}
	return j
}
func claim(t *testing.T, f *fixture, w WorkerIdentity, c Capability) Lease {
	t.Helper()
	l, e := f.q.Claim(ctx, w, c)
	if e != nil {
		t.Fatal(e)
	}
	return l
}
func token(l Lease) string { return l.Token.RevealToAuthenticatedWorker() }
func want(t *testing.T, e, target error) {
	t.Helper()
	if !errors.Is(e, target) {
		t.Fatalf("got %v want %v", e, target)
	}
}
func reopen(t *testing.T, f *fixture, opts Options) {
	t.Helper()
	var e error
	f.q, e = Open(f.root, opts)
	if e != nil {
		t.Fatal(e)
	}
}

func TestExplicitBindingAllowlistOwnershipAndIdempotency(t *testing.T) {
	f := newFixture(t)
	r := rq(w1, OCR, "key1")
	f.allow.Store(false)
	_, e := f.q.Enqueue(ctx, r)
	want(t, e, ErrForbidden)
	f.allow.Store(true)
	if _, e = f.root.Lstat(stateName); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("denied write altered state")
	}
	for _, bad := range []Request{
		rq(WorkerIdentity{OwnerID: "bob", WorkerID: w1.WorkerID, EndpointID: w1.EndpointID}, OCR, "a"),
		rq(WorkerIdentity{OwnerID: w1.OwnerID, WorkerID: w1.WorkerID, EndpointID: "other"}, OCR, "b"),
		rq(w1, Video, "c"),
		{OwnerID: w1.OwnerID, WorkerID: w1.WorkerID, EndpointID: w1.EndpointID, Capability: OCR, InputRef: "../../private", RequestKey: "d"},
	} {
		if _, e = f.q.Enqueue(ctx, bad); e == nil {
			t.Fatal("untrusted request admitted")
		}
	}
	j := enqueue(t, f, r)
	again := enqueue(t, f, r)
	if j.ID != again.ID {
		t.Fatal("duplicate idempotency request")
	}
	other := r
	other.InputRef = "different"
	_, e = f.q.Enqueue(ctx, other)
	want(t, e, ErrConflict)
	_, e = f.q.Claim(ctx, w2, Video)
	want(t, e, ErrNoWork)
	_, e = f.q.Inspect(ctx, "bob", j.ID)
	want(t, e, ErrNotFound)
	list, e := f.q.List(ctx, "bob")
	if e != nil || len(list) != 0 {
		t.Fatal("other owner list leak")
	}
	list, e = f.q.List(ctx, "alice")
	if e != nil || len(list) != 1 || list[0].ID != j.ID {
		t.Fatal("owner list mismatch")
	}
	if j.Status != Queued {
		t.Fatal("automatic local execution occurred")
	}
	r2 := rq(w2, Video, "key1")
	j2 := enqueue(t, f, r2)
	if j2.ID == j.ID {
		t.Fatal("cross owner idempotency collision")
	}
}

func TestLeaseExpiryBackoffRestartReceiptAndRedaction(t *testing.T) {
	f := newFixture(t)
	request := rq(w1, OCR, "private_request_key")
	request.InputRef = "asset_private_ref"
	j := enqueue(t, f, request)
	l := claim(t, f, w1, OCR)
	if l.Job.ID != j.ID || l.Job.Attempts != 1 || l.Job.Status != Leased {
		t.Fatal("lease mismatch")
	}
	raw := token(l)
	if !hexString(raw, 32) {
		t.Fatal("invalid token")
	}
	encoded, e := json.Marshal(l)
	if e != nil {
		t.Fatal(e)
	}
	logText := fmt.Sprintf("%+v %#v %v", l, l, l.Token)
	if strings.Contains(string(encoded), raw) || strings.Contains(logText, raw) {
		t.Fatal("raw token logged")
	}
	persisted, e := f.root.ReadFile(stateName)
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(string(persisted), raw) || strings.Contains(string(persisted), "private_request_key") {
		t.Fatal("raw token/key persisted")
	}
	reopen(t, f, f.opts)
	_, e = f.q.Claim(ctx, w1, OCR)
	want(t, e, ErrNoWork)
	f.now.Add(11)
	_, e = f.q.Complete(ctx, w1, j.ID, raw, OCR, Completion{Outcome: Success, ResultRef: "late"})
	want(t, e, ErrLeaseExpired)
	_, e = f.q.Claim(ctx, w1, OCR)
	want(t, e, ErrNoWork)
	pending, e := f.q.Inspect(ctx, "alice", j.ID)
	if e != nil || pending.Status != Queued || !pending.NextAttemptAt.After(f.opts.Now()) {
		t.Fatal("missing bounded retry")
	}
	f.now.Store(pending.NextAttemptAt.Unix() + 1)
	second := claim(t, f, w1, OCR)
	if second.Job.Attempts != 2 || token(second) == raw {
		t.Fatal("stale capability lease reused")
	}
	_, e = f.q.Complete(ctx, w1, j.ID, raw, OCR, Completion{Outcome: Success, ResultRef: "late"})
	want(t, e, ErrNotFound)
	result := Completion{Outcome: Success, ResultRef: "result_abc"}
	receipt, e := f.q.Complete(ctx, w1, j.ID, token(second), OCR, result)
	if e != nil || receipt.Status != Succeeded || receipt.Receipt.ResultRef != "result_abc" {
		t.Fatal("completion not durable")
	}
	reopen(t, f, f.opts)
	same, e := f.q.Complete(ctx, w1, j.ID, token(second), OCR, result)
	if e != nil || same.Receipt.ResultRef != "result_abc" {
		t.Fatal("duplicate receipt lost")
	}
	_, e = f.q.Complete(ctx, w1, j.ID, token(second), OCR, Completion{Outcome: Success, ResultRef: "different"})
	want(t, e, ErrConflict)
	list, e := f.q.List(ctx, "alice")
	if e != nil || len(list) != 1 {
		t.Fatal("list")
	}
	data, _ := json.Marshal(list)
	if strings.Contains(string(data), token(second)) || strings.Contains(string(data), "LeaseHash") || strings.Contains(string(data), "RequestHash") {
		t.Fatal("public view internal fields leaked")
	}
}

func TestRetryExhaustionCancelAndOwnerSweep(t *testing.T) {
	f := newFixture(t)
	j := enqueue(t, f, rq(w1, AI, "retries"))
	l := claim(t, f, w1, AI)
	retry := Completion{Outcome: Retry}
	r, e := f.q.Complete(ctx, w1, j.ID, token(l), AI, retry)
	if e != nil || r.Status != Queued || !r.NextAttemptAt.After(f.opts.Now()) {
		t.Fatal("retry missing")
	}
	dup, e := f.q.Complete(ctx, w1, j.ID, token(l), AI, retry)
	if e != nil || !dup.NextAttemptAt.Equal(r.NextAttemptAt) {
		t.Fatal("duplicate retry changed schedule")
	}
	f.now.Store(r.NextAttemptAt.Unix() + 1)
	l = claim(t, f, w1, AI)
	r, e = f.q.Complete(ctx, w1, j.ID, token(l), AI, retry)
	if e != nil || r.Status != Failed || r.Receipt.Code != CodeAttemptsExhausted {
		t.Fatal("retry budget not enforced")
	}
	q := enqueue(t, f, rq(w1, OCR, "cancel"))
	lc := claim(t, f, w1, OCR)
	_, e = f.q.Cancel(ctx, "bob", q.ID)
	want(t, e, ErrNotFound)
	cancelled, e := f.q.Cancel(ctx, "alice", q.ID)
	if e != nil || cancelled.Status != Cancelled {
		t.Fatal("cancel failed")
	}
	_, e = f.q.Complete(ctx, w1, q.ID, token(lc), OCR, Completion{Outcome: Success, ResultRef: "stale"})
	want(t, e, ErrNotFound)
	other := enqueue(t, f, rq(w2, Video, "other"))
	f.now.Add(21)
	sweep, e := f.q.Sweep(ctx, "alice")
	if e != nil || sweep.Pruned != 2 {
		t.Fatalf("sweep %v %+v", e, sweep)
	}
	if _, e = f.q.Inspect(ctx, "bob", other.ID); e != nil {
		t.Fatal("other owner pruned")
	}
}

func TestRevokedBindingAndExpiredJobNoFallback(t *testing.T) {
	f := newFixture(t)
	j := enqueue(t, f, rq(w1, OCR, "revoked"))
	l := claim(t, f, w1, OCR)
	opts := f.opts
	opts.Bindings = []Binding{{OwnerID: "alice", WorkerID: "new-worker", EndpointID: "new-endpoint", Capabilities: []Capability{OCR}}}
	reopen(t, f, opts)
	_, e := f.q.Claim(ctx, w1, OCR)
	want(t, e, ErrForbidden)
	_, e = f.q.Complete(ctx, w1, j.ID, token(l), OCR, Completion{Outcome: Success, ResultRef: "old"})
	want(t, e, ErrForbidden)
	newWorker := WorkerIdentity{OwnerID: "alice", WorkerID: "new-worker", EndpointID: "new-endpoint"}
	_, e = f.q.Claim(ctx, newWorker, OCR)
	want(t, e, ErrNoWork)
	f.now.Add(61)
	r, e := f.q.Sweep(ctx, "alice")
	if e != nil || r.Advanced != 1 {
		t.Fatal("expired job not reconciled")
	}
	expired, e := f.q.Inspect(ctx, "alice", j.ID)
	if e != nil || expired.Status != Expired || expired.Receipt.Code != CodeExpired {
		t.Fatal("wrong expired receipt")
	}
}

func TestConcurrentClaimsGlobalBoundAndQueueQuota(t *testing.T) {
	f := newFixture(t)
	j := enqueue(t, f, rq(w1, OCR, "first"))
	other := enqueue(t, f, rq(w2, Video, "second"))
	enqueue(t, f, rq(w1, AI, "third"))
	enqueue(t, f, rq(w2, Face, "fourth"))
	_, e := f.q.Enqueue(ctx, rq(w1, OCR, "too-many"))
	want(t, e, ErrQuota)
	var wg sync.WaitGroup
	wg.Add(2)
	leases := make(chan Lease, 2)
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() {
			defer wg.Done()
			l, e := f.q.Claim(ctx, w1, OCR)
			if e == nil {
				leases <- l
			} else {
				errs <- e
			}
		}()
	}
	wg.Wait()
	close(leases)
	close(errs)
	if len(leases) != 1 || len(errs) != 1 {
		t.Fatal("duplicate lease")
	}
	l := <-leases
	if l.Job.ID != j.ID {
		t.Fatal("wrong lease")
	}
	e = <-errs
	if !errors.Is(e, ErrBusy) && !errors.Is(e, ErrNoWork) {
		t.Fatal(e)
	}
	_, e = f.q.Claim(ctx, w2, Video)
	want(t, e, ErrBusy)
	if _, e = f.q.Complete(ctx, w1, j.ID, token(l), OCR, Completion{Outcome: Success, ResultRef: "done"}); e != nil {
		t.Fatal(e)
	}
	l2 := claim(t, f, w2, Video)
	if l2.Job.ID != other.ID {
		t.Fatal("queued remote job lost")
	}
}

func TestCorruptStateSymlinkAndPendingInitialFailClosed(t *testing.T) {
	f := newFixture(t)
	enqueue(t, f, rq(w1, OCR, "safe"))
	if e := f.root.WriteFile(stateName, []byte("{broken"), 0600); e != nil {
		t.Fatal(e)
	}
	_, e := Open(f.root, f.opts)
	want(t, e, ErrCorrupt)
	persisted, e := f.root.ReadFile(stateName)
	if e != nil || string(persisted) != "{broken" {
		t.Fatal("corrupt state overwritten")
	}
	_, e = f.q.Enqueue(ctx, rq(w1, OCR, "not-overwrite"))
	want(t, e, ErrCorrupt)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	r, e := os.OpenRoot(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	other, e := os.CreateTemp(t.TempDir(), "outside")
	if e != nil {
		t.Fatal(e)
	}
	_, _ = other.WriteString("private")
	other.Close()
	if e = r.Symlink(other.Name(), stateName); e != nil {
		t.Fatal(e)
	}
	_, e = Open(r, f.opts)
	want(t, e, ErrCorrupt)
	b, e := os.ReadFile(other.Name())
	if e != nil || string(b) != "private" {
		t.Fatal("outside altered")
	}
	if e = r.Remove(stateName); e != nil {
		t.Fatal(e)
	}
	if e = r.WriteFile(tempName, []byte("interrupted"), 0600); e != nil {
		t.Fatal(e)
	}
	_, e = Open(r, f.opts)
	want(t, e, ErrCorrupt)
	if _, e = r.Lstat(stateName); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("pending first commit synthesized empty queue")
	}
}
