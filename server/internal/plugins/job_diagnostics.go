package plugins

import "time"

// JobDiagnosticCounts is an anonymous aggregate over retained job records.
// These are current journal states, not lifetime transition/event counters.
type JobDiagnosticCounts struct {
	Queued, Running, Succeeded, Failed, Cancelled, Interrupted, Other uint64
	RuntimeSamples, MaxRuntimeMS                                      uint64
}
type JobDiagnosticSnapshot struct {
	Available, Busy          bool
	Retained, RetentionLimit uint64
	All, Rclone              JobDiagnosticCounts
}

func (c *JobDiagnosticCounts) observe(r *JobRecord, now time.Time) {
	switch r.Status {
	case JobStatusQueued:
		c.Queued++
	case JobStatusRunning:
		c.Running++
	case JobStatusSucceeded:
		c.Succeeded++
	case JobStatusFailed:
		c.Failed++
	case JobStatusCancelled:
		c.Cancelled++
	case JobStatusInterrupted:
		c.Interrupted++
	default:
		c.Other++
	}
	// Queued cancellations and direct queued failures have no observed start.
	// Neither missing timestamps nor clock rollback imply a zero runtime.
	if !terminalJobStatus(r.Status) || r.StartedAt.IsZero() || r.FinishedAt.IsZero() || r.FinishedAt.Before(r.StartedAt) || r.FinishedAt.After(now) || (!r.CreatedAt.IsZero() && r.StartedAt.Before(r.CreatedAt)) {
		return
	}
	dur := r.FinishedAt.Sub(r.StartedAt)
	if !r.StartedAt.Add(dur).Equal(r.FinishedAt) {
		return
	}
	c.RuntimeSamples++
	ms := uint64(dur.Milliseconds())
	if ms > c.MaxRuntimeMS {
		c.MaxRuntimeMS = ms
	}
}

// DiagnosticSnapshot only examines bounded in-memory journal records. The
// persistence lock is also held across fsync: TryLock prevents an export
// from waiting for slow storage. The snapshot is not independent proof of
// the last disk commit (the store's existing write-failure semantics apply).
func (s *JobStore) DiagnosticSnapshot(now time.Time) JobDiagnosticSnapshot {
	if s == nil {
		return JobDiagnosticSnapshot{}
	}
	if !s.mu.TryLock() {
		return JobDiagnosticSnapshot{Busy: true}
	}
	defer s.mu.Unlock()
	if len(s.journal.Records) > jobRetentionLimit {
		return JobDiagnosticSnapshot{}
	}
	out := JobDiagnosticSnapshot{Available: true, Retained: uint64(len(s.journal.Records)), RetentionLimit: jobRetentionLimit}
	for i := range s.journal.Records {
		r := &s.journal.Records[i].Record
		out.All.observe(r, now)
		if r.Kind == "rclone" {
			out.Rclone.observe(r, now)
		}
	}
	return out
}

type ManagerDiagnosticSnapshot struct {
	Available, Busy                   bool
	Started, Closed                   bool
	QueueDepth, QueueCapacity, Active uint64
}

// Separate instantaneous in-memory view. Queue depth counts waiting channel
// entries and active counts tracked executions; do not sum these with the
// retained journal counts or assume atomic consistency across both views.
func (m *JobManager) DiagnosticSnapshot() ManagerDiagnosticSnapshot {
	if m == nil {
		return ManagerDiagnosticSnapshot{}
	}
	if !m.mu.TryLock() {
		return ManagerDiagnosticSnapshot{Busy: true}
	}
	defer m.mu.Unlock()
	return ManagerDiagnosticSnapshot{Available: true, Started: m.started, Closed: m.closed, QueueDepth: uint64(len(m.queue)), QueueCapacity: uint64(cap(m.queue)), Active: uint64(len(m.active))}
}
