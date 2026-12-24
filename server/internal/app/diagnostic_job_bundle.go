package app

import (
	"github.com/tommilevs/Mounvix/server/internal/diagnosticbundle"
	"github.com/tommilevs/Mounvix/server/internal/plugins"
	"time"
)

func (a *App) supportJobDiagnostics(now time.Time) diagnosticbundle.JobDiagnostics {
	v := diagnosticbundle.JobDiagnostics{Journal: diagnosticbundle.JobJournal{State: diagnosticbundle.Unavailable}, Manager: diagnosticbundle.JobManager{State: diagnosticbundle.Unavailable}}
	s := a.jobStore.DiagnosticSnapshot(now)
	if s.Busy {
		v.Journal.State = diagnosticbundle.Busy
	}
	if s.Available {
		v.Journal.State = diagnosticbundle.Available
		v.Journal.Current = &diagnosticbundle.JobJournalGauge{Retained: s.Retained, RetentionLimit: s.RetentionLimit, All: bundleJobCounts(s.All), Rclone: bundleJobCounts(s.Rclone)}
	}
	m := a.jobManager.DiagnosticSnapshot()
	if m.Busy {
		v.Manager.State = diagnosticbundle.Busy
	}
	if m.Available {
		v.Manager.State = diagnosticbundle.Available
		v.Manager.Current = &diagnosticbundle.JobManagerGauge{Started: m.Started, Closed: m.Closed, QueueDepth: m.QueueDepth, QueueCapacity: m.QueueCapacity, Active: m.Active}
	}
	return v
}

func bundleJobCounts(c plugins.JobDiagnosticCounts) diagnosticbundle.JobCounts {
	v := diagnosticbundle.JobCounts{Queued: c.Queued, Running: c.Running, Succeeded: c.Succeeded, Failed: c.Failed, Cancelled: c.Cancelled, Interrupted: c.Interrupted, Other: c.Other, RuntimeSamples: c.RuntimeSamples}
	if c.RuntimeSamples > 0 {
		v.MaxRuntimeMS = &c.MaxRuntimeMS
	}
	return v
}
