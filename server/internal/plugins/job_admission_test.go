package plugins

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/pressure"
)

type admissionTestLease struct{ count *atomic.Int32 }

func (l admissionTestLease) Release() { l.count.Add(1) }

func newAdmissionTestManager(t *testing.T, hook JobAdmissionHook, exec JobExecutor) (*JobStore, *JobManager) {
	t.Helper()
	store, err := NewJobStoreRetainingPending(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	manager, err := NewJobManager(store, exec, exec, exec)
	if err != nil {
		t.Fatal(err)
	}
	if err = manager.SetAdmissionHook(hook); err != nil {
		t.Fatal(err)
	}
	if err = manager.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := manager.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
	})
	return store, manager
}
func admissionJob(t *testing.T, m *JobManager, plugin, job string) JobRecord {
	t.Helper()
	r, err := m.Enqueue(context.Background(), JobRequest{ActorID: "admin", Kind: "plugin", PluginID: plugin, JobID: job, IdempotencyKey: job})
	if err != nil {
		t.Fatal(err)
	}
	return r
}
func awaitAdmission(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for admission condition")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
func statusIs(s *JobStore, id string, want JobStatus) bool {
	r, ok := s.record(id)
	return ok && r.Status == want
}
func deferredIs(m *JobManager, id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.deferred[id]
	return ok
}
func noPendingAdmission(m *JobManager, id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, pending := m.pending[id]
	_, deferred := m.deferred[id]
	return !pending && !deferred
}

func TestAdmissionDeferredResumesAndEligibleJobDoesNotWait(t *testing.T) {
	var ready atomic.Bool
	var attempts, released atomic.Int32
	var lastAttempt atomic.Int64
	var tooFast atomic.Bool
	safeMetadata := atomic.Bool{}
	safeMetadata.Store(true)
	exec := func(ctx context.Context, r JobRecord) (string, error) { return r.JobID, nil }
	store, m := newAdmissionTestManager(t, func(_ context.Context, r JobRecord, _ uint) (JobAdmissionLease, time.Duration) {
		if r.ActorID != "" || r.Payload != nil || r.IdempotencyKeyHash != "" || r.RequestDigest != "" {
			safeMetadata.Store(false)
		}
		if r.JobID == "slow" {
			attempts.Add(1)
			now := time.Now().UnixNano()
			previous := lastAttempt.Swap(now)
			if previous != 0 && time.Duration(now-previous) < 900*time.Millisecond {
				tooFast.Store(true)
			}
			if !ready.Load() {
				return nil, 0
			} // clamp to 1s, never busy spin
			return admissionTestLease{&released}, 0
		}
		return LightweightLease{}, 0
	}, exec)
	slow, err := m.Enqueue(context.Background(), JobRequest{ActorID: "admin", Kind: "plugin", PluginID: "demo", JobID: "slow", Payload: json.RawMessage(`{"private":"fixture"}`), IdempotencyKey: "slow"})
	if err != nil {
		t.Fatal(err)
	}
	awaitAdmission(t, func() bool { return deferredIs(m, slow.RunID) })
	current, ok := store.record(slow.RunID)
	if !ok || current.Status != JobStatusQueued || !current.StartedAt.IsZero() || current.Seq != slow.Seq {
		t.Fatalf("deferral changed durable status: %+v", current)
	}
	same, err := m.Enqueue(context.Background(), JobRequest{ActorID: "admin", Kind: "plugin", PluginID: "demo", JobID: "slow", Payload: json.RawMessage(`{"private":"fixture"}`), IdempotencyKey: "slow"})
	if err != nil || same.RunID != slow.RunID {
		t.Fatalf("deferred idempotency: %v", err)
	}
	light := admissionJob(t, m, "other", "eligible")
	awaitAdmission(t, func() bool { return statusIs(store, light.RunID, JobStatusSucceeded) })
	if !statusIs(store, slow.RunID, JobStatusQueued) {
		t.Fatal("denied job not queued")
	}
	ready.Store(true)
	awaitAdmission(t, func() bool { return statusIs(store, slow.RunID, JobStatusSucceeded) && released.Load() == 1 })
	if attempts.Load() < 2 || tooFast.Load() || !safeMetadata.Load() {
		t.Fatal("unsafe retry cadence or metadata")
	}
}
func TestAdmissionCancelDeferredJob(t *testing.T) {
	var executed atomic.Int32
	store, m := newAdmissionTestManager(t, func(context.Context, JobRecord, uint) (JobAdmissionLease, time.Duration) { return nil, time.Hour },
		func(context.Context, JobRecord) (string, error) { executed.Add(1); return "", nil })
	r := admissionJob(t, m, "demo", "deferred")
	awaitAdmission(t, func() bool { return deferredIs(m, r.RunID) })
	if err := m.Cancel(context.Background(), r.RunID); err != nil {
		t.Fatal(err)
	}
	if !statusIs(store, r.RunID, JobStatusCancelled) || !noPendingAdmission(m, r.RunID) || executed.Load() != 0 {
		t.Fatal("deferred cancellation not terminal")
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
}
func TestAdmissionCancelWhileHookReturnsLease(t *testing.T) {
	entered := make(chan struct{}, 1)
	var released, executed atomic.Int32
	store, m := newAdmissionTestManager(t, func(ctx context.Context, _ JobRecord, _ uint) (JobAdmissionLease, time.Duration) {
		entered <- struct{}{}
		<-ctx.Done()
		return admissionTestLease{&released}, 0 // late result must be released, not executed
	}, func(context.Context, JobRecord) (string, error) { executed.Add(1); return "", nil })
	r := admissionJob(t, m, "demo", "admitting")
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("hook not entered")
	}
	if err := m.Cancel(context.Background(), r.RunID); err != nil {
		t.Fatal(err)
	}
	awaitAdmission(t, func() bool { return released.Load() == 1 })
	if !statusIs(store, r.RunID, JobStatusCancelled) || executed.Load() != 0 || !noPendingAdmission(m, r.RunID) {
		t.Fatal("late lease ran cancelled job")
	}
}
func TestAdmissionDisablePendingAndReenable(t *testing.T) {
	entered := make(chan struct{}, 1)
	var released atomic.Int32
	store, m := newAdmissionTestManager(t, func(ctx context.Context, r JobRecord, _ uint) (JobAdmissionLease, time.Duration) {
		if r.JobID == "slow" {
			return nil, maxAdmissionRetry
		}
		if r.JobID == "checking" {
			entered <- struct{}{}
			<-ctx.Done()
			return admissionTestLease{&released}, 0
		}
		return LightweightLease{}, 0
	}, func(context.Context, JobRecord) (string, error) { return "", nil })
	d := admissionJob(t, m, "demo", "slow")
	awaitAdmission(t, func() bool { return deferredIs(m, d.RunID) })
	c := admissionJob(t, m, "demo", "checking")
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("hook not entered")
	}
	other := admissionJob(t, m, "other", "other")
	if err := m.DisablePlugin(context.Background(), "demo"); err != nil {
		t.Fatal(err)
	}
	if !statusIs(store, d.RunID, JobStatusCancelled) || !statusIs(store, c.RunID, JobStatusCancelled) {
		t.Fatal("disable missed deferred or admitting job")
	}
	m.EnablePlugin("demo")
	after := admissionJob(t, m, "demo", "new")
	awaitAdmission(t, func() bool {
		return released.Load() == 1 && statusIs(store, after.RunID, JobStatusSucceeded) && statusIs(store, other.RunID, JobStatusSucceeded)
	})
	if !statusIs(store, d.RunID, JobStatusCancelled) || !statusIs(store, c.RunID, JobStatusCancelled) {
		t.Fatal("disabled jobs revived")
	}
}
func TestAdmissionCloseDrainsAllPending(t *testing.T) {
	entered := make(chan struct{}, 1)
	store, m := newAdmissionTestManager(t, func(ctx context.Context, r JobRecord, _ uint) (JobAdmissionLease, time.Duration) {
		if r.JobID == "deferred" {
			return nil, maxAdmissionRetry
		}
		entered <- struct{}{}
		<-ctx.Done()
		return nil, maxAdmissionRetry
	}, func(context.Context, JobRecord) (string, error) { t.Error("unexpected executor"); return "", nil })
	d := admissionJob(t, m, "demo", "deferred")
	awaitAdmission(t, func() bool { return deferredIs(m, d.RunID) })
	c := admissionJob(t, m, "demo", "checking")
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("hook not entered")
	}
	q := admissionJob(t, m, "demo", "queued")
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{d.RunID, c.RunID, q.RunID} {
		if !statusIs(store, id, JobStatusCancelled) || !noPendingAdmission(m, id) {
			t.Fatalf("pending after close: %s", id)
		}
	}
}
func TestAdmissionQueueBoundIncludesAllDeferred(t *testing.T) {
	store, m := newAdmissionTestManager(t, func(context.Context, JobRecord, uint) (JobAdmissionLease, time.Duration) {
		return nil, maxAdmissionRetry
	},
		func(context.Context, JobRecord) (string, error) { t.Error("unexpected executor"); return "", nil })
	var first JobRecord
	for i := 0; i < jobQueueCapacity; i++ {
		r := admissionJob(t, m, "demo", fmt.Sprintf("job-%d", i))
		if i == 0 {
			first = r
		}
	}
	awaitAdmission(t, func() bool { m.mu.Lock(); defer m.mu.Unlock(); return len(m.deferred) == jobQueueCapacity })
	if _, err := m.Enqueue(context.Background(), JobRequest{ActorID: "admin", Kind: "plugin", PluginID: "demo", JobID: "overflow"}); !errors.Is(err, ErrJobQueueFull) {
		t.Fatalf("overflow=%v", err)
	}
	next, err := m.Enqueue(context.Background(), JobRequest{ActorID: "admin", Kind: "plugin", PluginID: "demo", JobID: "job-0", IdempotencyKey: "job-0"})
	if err != nil || next.RunID != first.RunID {
		t.Fatalf("idempotent deferred full queue result=%v", err)
	}
	if err = m.Close(); err != nil {
		t.Fatal(err)
	}
	page, err := store.ListAfter(context.Background(), 0, jobQueueCapacity+1)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != jobQueueCapacity {
		t.Fatalf("durable records=%d", len(page.Items))
	}
	for _, r := range page.Items {
		if r.Status != JobStatusCancelled {
			t.Fatal("nonterminal queued job")
		}
	}
}
func TestAdmissionDoesNotTerminateActiveExecutor(t *testing.T) {
	started := make(chan struct{})
	complete := make(chan struct{})
	defer func() {
		select {
		case <-complete:
		default:
			close(complete)
		}
	}()
	var allowed atomic.Bool
	allowed.Store(true)
	var checks atomic.Int32
	store, m := newAdmissionTestManager(t, func(context.Context, JobRecord, uint) (JobAdmissionLease, time.Duration) {
		checks.Add(1)
		if allowed.Load() {
			return LightweightLease{}, 0
		}
		return nil, minAdmissionRetry
	}, func(ctx context.Context, _ JobRecord) (string, error) {
		close(started)
		select {
		case <-complete:
			return "done", nil
		case <-ctx.Done():
			return "", ctx.Err()
		}
	})
	r := admissionJob(t, m, "demo", "active")
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("executor not started")
	}
	allowed.Store(false)
	if !statusIs(store, r.RunID, JobStatusRunning) || checks.Load() != 1 {
		t.Fatal("active state incorrect")
	}
	close(complete)
	awaitAdmission(t, func() bool { return statusIs(store, r.RunID, JobStatusSucceeded) })
}
func TestPendingRetentionPreservesOldDeferredAndResetsCursor(t *testing.T) {
	dir := t.TempDir()
	s, err := NewJobStoreRetainingPending(dir)
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.Enqueue(context.Background(), JobRequest{ActorID: "admin", Kind: "plugin", PluginID: "x", JobID: "old"})
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.journal.Records[0].Record.CreatedAt = time.Now().Add(-31 * 24 * time.Hour)
	for i := uint64(2); i <= jobRetentionLimit+1; i++ {
		s.journal.Records = append(s.journal.Records, persistedJobRecord{Record: JobRecord{Seq: i, RunID: fmt.Sprint(i), Kind: "package", JobID: "history", Status: JobStatusSucceeded, CreatedAt: time.Now()}})
	}
	s.journal.LatestSeq = jobRetentionLimit + 1
	if err = s.trimLocked(time.Now()); err != nil {
		s.mu.Unlock()
		t.Fatal(err)
	}
	if len(s.journal.Records) != jobRetentionLimit || s.journal.PrunedThrough != 2 {
		s.mu.Unlock()
		t.Fatal("retention bound/watermark")
	}
	if err = s.saveLocked(); err != nil {
		s.mu.Unlock()
		t.Fatal(err)
	}
	s.mu.Unlock()
	s, err = NewJobStoreRetainingPending(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !statusIs(s, r.RunID, JobStatusQueued) {
		t.Fatal("old queued record pruned on restart")
	}
	page, err := s.ListAfter(context.Background(), 1, 10)
	if err != nil || !page.Reset || len(page.Items) == 0 || page.Items[0].RunID != r.RunID {
		t.Fatalf("cursor reset page=%+v err=%v", page, err)
	}
	m, err := NewJobManager(s, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = m.SetAdmissionHook(func(context.Context, JobRecord, uint) (JobAdmissionLease, time.Duration) {
		return nil, maxAdmissionRetry
	}); err != nil {
		t.Fatal(err)
	}
	if err = m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Error(err)
		}
	})
	awaitAdmission(t, func() bool { return deferredIs(m, r.RunID) })
	if !statusIs(s, r.RunID, JobStatusQueued) {
		t.Fatal("restored denied job not queued")
	}
}
func TestPendingRetentionKeepsTerminalOutcomeAfterLongDeferral(t *testing.T) {
	dir := t.TempDir()
	s, err := NewJobStoreRetainingPending(dir)
	if err != nil {
		t.Fatal(err)
	}
	r, err := s.Enqueue(context.Background(), JobRequest{ActorID: "admin", Kind: "plugin", PluginID: "demo", JobID: "long-held"})
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.journal.Records[0].Record.CreatedAt = time.Now().Add(-40 * 24 * time.Hour)
	s.mu.Unlock()
	if err = s.MarkRunning(context.Background(), r.RunID); err != nil {
		t.Fatal(err)
	}
	if err = s.Finish(context.Background(), r.RunID, "success", "done"); err != nil {
		t.Fatal(err)
	}
	if !statusIs(s, r.RunID, JobStatusSucceeded) {
		t.Fatal("terminal outcome pruned at finish")
	}
	s, err = NewJobStoreRetainingPending(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !statusIs(s, r.RunID, JobStatusSucceeded) {
		t.Fatal("terminal outcome pruned on restart")
	}
}
func TestAdmissionOptInRequiredAndPressureAdapter(t *testing.T) {
	s, err := NewJobStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewJobManager(s, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = m.SetAdmissionHook(func(context.Context, JobRecord, uint) (JobAdmissionLease, time.Duration) { return nil, 0 }); err == nil {
		t.Fatal("unsafe legacy retention allowed")
	}
	if err = m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if err = m.SetAdmissionHook(nil); err == nil {
		t.Fatal("policy changed after start")
	}
	now := time.Unix(1000, 0)
	c := pressure.DefaultConfig()
	c.RecoverySamples = 1
	c.RecoveryFor = 0
	gate, err := pressure.New(c, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	hook, err := NewPressureAdmission(gate, func(r JobRecord) (WorkloadClass, pressure.Requirements) {
		switch r.Kind {
		case "light":
			return WorkloadLightweight, pressure.Requirements{}
		case "heavy":
			return WorkloadHeavy, pressure.Requirements{}
		case "net":
			return WorkloadHeavy, pressure.Requirements{WAN: true}
		default:
			return WorkloadUnknown, pressure.Requirements{}
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if l, _ := hook(ctx, JobRecord{Kind: "heavy"}, 0); l != nil {
		t.Fatal("unknown pressure acquired")
	}
	if l, _ := hook(ctx, JobRecord{Kind: "light"}, 0); l == nil {
		t.Fatal("light denied")
	} else {
		l.Release()
	}
	gate.Observe(pressure.Sample{At: now, CPU: pressure.Percent{Value: 20, Known: true}, DiskBusy: pressure.Percent{Value: 20, Known: true}, Memory: pressure.Capacity{Available: 128 << 20, Total: 256 << 20, Known: true}, Disk: pressure.Capacity{Available: 2 << 30, Total: 8 << 30, Known: true}})
	if l, _ := hook(ctx, JobRecord{Kind: "net"}, 0); l != nil {
		t.Fatal("unknown required WAN acquired")
	}
	if l, _ := hook(ctx, JobRecord{Kind: "unknown"}, 0); l != nil {
		t.Fatal("unknown classification acquired")
	}
	l, _ := hook(ctx, JobRecord{Kind: "heavy"}, 0)
	if l == nil {
		t.Fatal("healthy resource job denied")
	}
	if second, _ := hook(ctx, JobRecord{Kind: "heavy"}, 0); second != nil {
		t.Fatal("heavy leases overlap")
	}
	l.Release()
	if next, _ := hook(ctx, JobRecord{Kind: "heavy"}, 0); next == nil {
		t.Fatal("released gate not reusable")
	} else {
		next.Release()
	}
}
