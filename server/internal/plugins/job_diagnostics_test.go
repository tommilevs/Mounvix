package plugins

import (
	"context"
	"testing"
	"time"
)

func TestJobDiagnosticsStatesDurationsAndBounds(t *testing.T) {
	now := time.Now()
	s := &JobStore{}
	if v := s.DiagnosticSnapshot(now); !v.Available || v.Retained != 0 {
		t.Fatal("empty journal is known zero")
	}
	for _, status := range []JobStatus{JobStatusQueued, JobStatusRunning, JobStatusSucceeded, JobStatusFailed, JobStatusCancelled, JobStatusInterrupted, "private-unknown-status"} {
		r := JobRecord{Status: status, Kind: "rclone", RunID: "private-run", JobID: "private-job", Summary: "private-summary", StartedAt: now.Add(-3 * time.Second), FinishedAt: now.Add(-time.Second)}
		if status == JobStatusCancelled {
			r.StartedAt = time.Time{}
		}
		if status == JobStatusInterrupted {
			r.FinishedAt = now.Add(time.Hour)
		}
		if status == JobStatusSucceeded {
			r.Kind = "plugin"
		}
		s.journal.Records = append(s.journal.Records, persistedJobRecord{Record: r})
	}
	v := s.DiagnosticSnapshot(now)
	c := v.All
	if !v.Available || v.Retained != 7 || c.Queued != 1 || c.Running != 1 || c.Succeeded != 1 || c.Failed != 1 || c.Cancelled != 1 || c.Interrupted != 1 || c.Other != 1 || c.RuntimeSamples != 2 || c.MaxRuntimeMS != 2000 || v.Rclone.RuntimeSamples != 1 || v.Rclone.Succeeded != 0 {
		t.Fatalf("incorrect aggregate: %+v", v)
	}
	s.journal.Records = make([]persistedJobRecord, jobRetentionLimit)
	if v = s.DiagnosticSnapshot(now); !v.Available || v.Retained != jobRetentionLimit || v.All.Other != jobRetentionLimit {
		t.Fatal("retained maximum not counted")
	}
	s.journal.Records = append(s.journal.Records, persistedJobRecord{})
	if v = s.DiagnosticSnapshot(now); v.Available {
		t.Fatal("unexpected oversized journal not rejected")
	}
}
func TestJobDiagnosticsTryLockAndManager(t *testing.T) {
	var missing *JobStore
	if missing.DiagnosticSnapshot(time.Now()).Available {
		t.Fatal("missing source known")
	}
	s := &JobStore{}
	s.mu.Lock()
	v := s.DiagnosticSnapshot(time.Now())
	s.mu.Unlock()
	if v.Available || !v.Busy {
		t.Fatal("locked writer exposed partial state or waited")
	}
	m := &JobManager{started: true, queue: make(chan JobRecord, jobQueueCapacity), active: map[string]context.CancelFunc{"private-active": func() {}}}
	m.queue <- JobRecord{RunID: "private-queued"}
	a := m.DiagnosticSnapshot()
	if !a.Available || !a.Started || a.Closed || a.QueueCapacity != jobQueueCapacity || a.QueueDepth != 1 || a.Active != 1 {
		t.Fatalf("manager view %+v", a)
	}
	m.mu.Lock()
	a = m.DiagnosticSnapshot()
	m.mu.Unlock()
	if a.Available || !a.Busy {
		t.Fatal("locked manager exposed state or waited")
	}
}
