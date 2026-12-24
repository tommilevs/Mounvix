package plugins

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"sort"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/pressure"
)

const minAdmissionRetry = time.Second
const maxAdmissionRetry = 2 * time.Minute

// JobAdmissionLease represents an acquired permission to execute one job.
// Release must be safe and prompt; the manager holds it until execution and
// terminal-state handling return. Pressure never cancels an active executor.
type JobAdmissionLease interface{ Release() }

// JobAdmissionHook is an opt-in, nonblocking admission callback. A nil lease
// defers the still-queued durable job; retry is clamped to [1s,2m]. The hook
// gets safe job metadata (no payload or actor/idempotency secrets), attempt
// zero on first check and a context cancelled on disable, cancel or close.
// It must return promptly and must not perform active probes or wait for
// pressure to clear; the one existing manager worker handles deferred retries.
type JobAdmissionHook func(context.Context, JobRecord, uint) (JobAdmissionLease, time.Duration)

// LightweightLease permits a job explicitly classified as not heavy. Do not
// use it as an override for missing metrics or unclassified jobs.
type LightweightLease struct{}

func (LightweightLease) Release() {}

type WorkloadClass uint8

const (
	WorkloadUnknown WorkloadClass = iota
	WorkloadLightweight
	WorkloadHeavy
)

type JobPressureClassifier func(JobRecord) (WorkloadClass, pressure.Requirements)

// NewPressureAdmission adapts one shared pressure gate to the manager. Unknown
// job kinds are deferred conservatively, and required WAN/VPN signals are
// explicit per heavy job. No metrics provider or manager is wired automatically.
func NewPressureAdmission(gate *pressure.Gate, classify JobPressureClassifier) (JobAdmissionHook, error) {
	if gate == nil || classify == nil {
		return nil, errors.New("pressure gate and job classifier are required")
	}
	return func(ctx context.Context, r JobRecord, attempt uint) (JobAdmissionLease, time.Duration) {
		if ctx.Err() != nil {
			return nil, minAdmissionRetry
		}
		class, requirements := classify(r)
		h := fnv.New64a()
		_, _ = h.Write([]byte(r.RunID))
		delay := gate.RetryDelay(attempt, h.Sum64())
		switch class {
		case WorkloadLightweight:
			return LightweightLease{}, 0
		case WorkloadHeavy:
			lease, decision := gate.TryAcquire(requirements)
			if !decision.Allowed {
				return nil, delay
			}
			if ctx.Err() != nil {
				lease.Release()
				return nil, delay
			}
			return lease, 0
		default:
			return nil, delay
		}
	}, nil
}

// SetAdmissionHook installs or removes the opt-in policy before Start. A store
// constructed using NewJobStoreRetainingPending is required so long-lived
// deferred queued records cannot silently age out of the durable journal.
func (m *JobManager) SetAdmissionHook(hook JobAdmissionHook) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.started || m.closed {
		return errors.New("admission policy must be configured before manager start")
	}
	if hook != nil && !m.store.retainPending {
		return errors.New("admission requires pending-safe job retention")
	}
	m.admission = hook
	return nil
}

type deferredJob struct {
	record  JobRecord
	attempt uint
	due     time.Time
}

func admissionDelay(d time.Duration) time.Duration {
	if d < minAdmissionRetry {
		return minAdmissionRetry
	}
	if d > maxAdmissionRetry {
		return maxAdmissionRetry
	}
	return d
}
func (m *JobManager) queueFullLocked() bool {
	return len(m.queue) >= cap(m.queue) || (m.admission != nil && len(m.pending) >= cap(m.queue))
}
func (m *JobManager) wakeAdmissionLocked() {
	if m.admission == nil {
		return
	}
	select {
	case m.admissionWake <- struct{}{}:
	default:
	}
}
func (m *JobManager) clearPendingAdmissionLocked(runID string) {
	delete(m.pending, runID)
	delete(m.deferred, runID)
	if m.admittingRunID == runID && m.admittingCancel != nil {
		m.admittingCancel()
	}
	m.wakeAdmissionLocked()
}
func (m *JobManager) deferLocked(item deferredJob, delay time.Duration) {
	if item.attempt < ^uint(0) {
		item.attempt++
	}
	item.due = time.Now().Add(admissionDelay(delay))
	m.deferred[item.record.RunID] = item
}
func (m *JobManager) earliestDeferredLocked() (deferredJob, bool) {
	var first deferredJob
	found := false
	for _, item := range m.deferred {
		if !found || item.due.Before(first.due) || (item.due.Equal(first.due) && item.record.Seq < first.record.Seq) {
			first = item
			found = true
		}
	}
	return first, found
}
func (m *JobManager) takeDue(now time.Time) (deferredJob, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	item, ok := m.earliestDeferredLocked()
	if !ok || item.due.After(now) {
		return deferredJob{}, false
	}
	delete(m.deferred, item.record.RunID)
	return item, true
}
func (m *JobManager) retryTimer() *time.Timer {
	m.mu.Lock()
	defer m.mu.Unlock()
	item, ok := m.earliestDeferredLocked()
	if !ok {
		return nil
	}
	return time.NewTimer(time.Until(item.due))
}

// A single worker alternates ready deferred and fresh jobs. Sticky denials
// remain pending (count against the same 100-slot queue bound), but cannot
// block eligible later jobs or create a goroutine/timer per job.
func (m *JobManager) runAdmitted() {
	defer m.worker.Done()
	preferDeferred := true
	for {
		if m.ctx.Err() != nil {
			m.cancelAllAdmissionPending()
			return
		}
		if preferDeferred {
			if item, ok := m.takeDue(time.Now()); ok {
				m.tryAdmitted(item)
				preferDeferred = false
				continue
			}
		}
		select {
		case r := <-m.queue:
			m.tryAdmitted(deferredJob{record: r})
			preferDeferred = true
			continue
		default:
		}
		if item, ok := m.takeDue(time.Now()); ok {
			m.tryAdmitted(item)
			preferDeferred = false
			continue
		}
		timer := m.retryTimer()
		var tick <-chan time.Time
		if timer != nil {
			tick = timer.C
		}
		var fresh JobRecord
		gotFresh := false
		select {
		case <-m.ctx.Done():
		case <-m.admissionWake:
		case <-tick:
		case fresh = <-m.queue:
			gotFresh = true
		}
		if timer != nil {
			timer.Stop()
		}
		if gotFresh {
			m.tryAdmitted(deferredJob{record: fresh})
			preferDeferred = true
		}
	}
}

// Called with m.mu. A failed durable cancellation leaves the record pending
// so later retry/close can observe it instead of fabricating cancellation.
func (m *JobManager) cancelAdmissionPendingLocked(ctx context.Context, runID string) (bool, error) {
	record, ok := m.store.record(runID)
	if !ok || terminalJobStatus(record.Status) {
		m.clearPendingAdmissionLocked(runID)
		return false, nil
	}
	if err := m.store.Cancel(ctx, runID); err != nil {
		return false, err
	}
	m.clearPendingAdmissionLocked(runID)
	return true, nil
}

func (m *JobManager) tryAdmitted(item deferredJob) {
	r := item.record
	m.mu.Lock()
	if _, ok := m.pending[r.RunID]; !ok {
		m.mu.Unlock()
		return
	}
	if m.closed || m.ctx.Err() != nil {
		m.mu.Unlock()
		return
	} // close drains pending, including this item
	record, ok := m.store.record(r.RunID)
	if !ok || record.Status != JobStatusQueued {
		m.clearPendingAdmissionLocked(r.RunID)
		m.mu.Unlock()
		return
	}
	if r.Kind == "plugin" && m.disabled[r.PluginID] {
		publish, err := m.cancelAdmissionPendingLocked(context.Background(), r.RunID)
		if err != nil {
			m.deferLocked(item, maxAdmissionRetry)
		}
		m.mu.Unlock()
		if publish {
			m.publishOutcome(r.RunID)
		}
		return
	}
	hook := m.admission
	ctx, cancel := context.WithCancel(m.ctx)
	m.admittingRunID = r.RunID
	m.admittingCancel = cancel
	m.mu.Unlock()
	lease, delay := hook(ctx, safeJobRecord(r), item.attempt)
	interrupted := ctx.Err() != nil
	cancel()
	m.mu.Lock()
	m.admittingRunID = ""
	m.admittingCancel = nil
	_, pending := m.pending[r.RunID]
	stopping := m.closed || m.ctx.Err() != nil
	disabled := r.Kind == "plugin" && m.disabled[r.PluginID]
	if !pending || stopping || interrupted || disabled {
		// Cancellation/disable normally removes the pending record. If disable
		// failed its durable write, keep the item retryable rather than lose it.
		if pending && !stopping {
			m.deferLocked(item, minAdmissionRetry)
		}
		m.mu.Unlock()
		if lease != nil {
			lease.Release()
		}
		return
	}
	if lease == nil {
		m.deferLocked(item, delay)
		m.mu.Unlock()
		return
	}
	m.mu.Unlock()
	defer lease.Release()
	// execute rechecks pending and cancellation during the transition to running.
	m.execute(r)
}

func (m *JobManager) cancelAllAdmissionPending() {
	m.mu.Lock()
	ids := make([]string, 0, len(m.pending))
	for id := range m.pending {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var cancelled []string
	var result error
	for _, id := range ids {
		publish, err := m.cancelAdmissionPendingLocked(context.Background(), id)
		if err != nil {
			result = errors.Join(result, fmt.Errorf("cancel deferred or queued job: %w", err))
		} else if publish {
			cancelled = append(cancelled, id)
		}
	}
	// No producer can enqueue after the manager context is cancelled. Preserve
	// failed durable queued records on disk, but discard in-memory queue only
	// on shutdown; return the blocker from Close.
	for len(m.queue) > 0 {
		<-m.queue
	}
	clear(m.deferred)
	m.admissionShutdownErr = result
	m.mu.Unlock()
	for _, id := range cancelled {
		m.publishOutcome(id)
	}
}

// Disable drains all matching pending records (including the in-flight
// admission check and delayed jobs), so a subsequent enable cannot resurrect
// their previous admission. Called with m.mu locked while disabled is set.
func (m *JobManager) disableAdmissionPendingLocked(ctx context.Context, pluginID string) ([]string, error) {
	var cancelled []string
	var result error
	for id := range m.pending {
		record, ok := m.store.record(id)
		if !ok || record.Kind != "plugin" || record.PluginID != pluginID {
			continue
		}
		publish, err := m.cancelAdmissionPendingLocked(ctx, id)
		if err != nil {
			result = errors.Join(result, fmt.Errorf("cancel deferred plugin job: %w", err))
		} else if publish {
			cancelled = append(cancelled, id)
		}
	}
	keep := make([]JobRecord, 0, len(m.queue))
	// Worker may be receiving concurrently, so a nonblocking drain is needed.
	for {
		select {
		case r := <-m.queue:
			if _, ok := m.pending[r.RunID]; ok {
				keep = append(keep, r)
			}
		default:
			for _, r := range keep {
				m.queue <- r
			}
			return cancelled, result
		}
	}
}
