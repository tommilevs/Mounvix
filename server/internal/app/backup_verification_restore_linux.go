package app

import (
	"errors"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/backup"
)

// Restore publication is bound to an independently admitted rehearsal plan.
// The HTTP adapter never owns or invokes the plan, and cannot start restore.
// Only authenticated checkpoint evidence is accepted, not transient reports.
type backupRestorePublisher struct {
	view *backupVerificationView
	plan *backup.RestoreRehearsalPlan
}

func newBackupVerificationViewWithRestore(scrub *backup.OperatorScrubSession, restore *backup.RestoreRehearsalPlan) (*backupVerificationView, *backupRestorePublisher) {
	view := newBackupVerificationView(scrub)
	return view, &backupRestorePublisher{view: view, plan: restore}
}
func (p *backupRestorePublisher) publish(c backup.RestoreRehearsalCursor, key []byte) error {
	if p == nil || p.view == nil {
		return errors.New("restore verification view unavailable")
	}
	v := p.view
	v.mu.Lock()
	defer v.mu.Unlock()
	if p.plan == nil || v.invalidated {
		v.restoreSlot = unknownBackupSlot("restore_checkpoint", "preflight")
		return errors.New("restore verification unavailable")
	}
	report, e := p.plan.RestoreOperatorSnapshot(c, key)
	if e != nil {
		v.restoreSlot = unknownBackupSlot("restore_checkpoint", "preflight")
		return errors.New("restore verification checkpoint unavailable")
	}
	previous := v.restoreSlot.LastObservation
	if previous.Complete && !report.Complete || report.PreflightVerified < previous.PreflightVerified || report.Copied < previous.Copied || report.Verified < previous.Verified {
		return errors.New("stale restore verification checkpoint")
	}
	v.restoreSlot = backupVerificationSlot{LastObservation: report, PublishedUnix: time.Now().UTC().Unix()}
	return nil
}
