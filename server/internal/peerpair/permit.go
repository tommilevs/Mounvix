package peerpair

import (
	"context"
	"crypto/subtle"
)

// A Permit contains a private, process-local witness set only by successful
// ConsumeGrant. Exported preview fields alone do not authorize any transfer.
func permitMatches(r *record, p Permit) bool {
	return r != nil && r.phase == consumed && len(p.seal) == 64 && len(r.permitSeal) == 64 &&
		subtle.ConstantTimeCompare([]byte(p.seal), []byte(r.permitSeal)) == 1 &&
		r.detail.Sender == p.Sender && r.recipient == p.Receiver &&
		r.detail.Metadata == p.Metadata && r.detail.ExpiresAt.Equal(p.ExpiresAt)
}
func (m *Manager) permitLiveLocked(p Permit) bool {
	return validPairID(p.ID) && permitMatches(m.currentLocked(p.ID), p)
}
func (m *Manager) permitPrecheck(p Permit) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.permitLiveLocked(p)
}

// CheckPermit revalidates the live one-use admission before file streaming
// checkpoints. It grants no extra consumption and cannot extend expiry.
func (m *Manager) CheckPermit(ctx context.Context, p Permit) error {
	if !m.permitPrecheck(p) {
		return ErrUnavailable
	}
	return m.trusted(ctx, []Peer{p.Sender, p.Receiver}, func() error {
		m.mu.Lock()
		defer m.mu.Unlock()
		if !m.permitLiveLocked(p) {
			return ErrUnavailable
		}
		return nil
	})
}

// PublishPermit holds the exact trusted-peer binding through ONE synchronous
// atomic publication callback. It finishes/invalidates the permit before that
// callback even if publication fails. Callback must report published=true
// immediately once the final atomic name is installed, even on an ambiguous
// post-publication error. No retries, file IO or cleanup is done here. The
// transfer adapter must hold current destination ACL/mount grant outside
// this method with lock ordering destination grant -> peer trust -> pair state.
func (m *Manager) PublishPermit(ctx context.Context, p Permit, publish func() (bool, error)) (published bool, err error) {
	if publish == nil || !m.permitPrecheck(p) {
		return false, ErrUnavailable
	}
	err = m.trusted(ctx, []Peer{p.Sender, p.Receiver}, func() error {
		m.mu.Lock()
		defer m.mu.Unlock()
		if !m.permitLiveLocked(p) {
			return ErrUnavailable
		}
		r := m.records[p.ID]
		r.permitSeal, r.phase = "", completed
		var e error
		published, e = publish()
		if e == nil && !published {
			return ErrUnavailable
		}
		return e
	})
	return published, err
}

// AbortPermit consumes the remaining process-local witness after a failed
// transfer. It is not a file delete or rollback. The original grant token
// remains consumed and cannot be retried.
func (m *Manager) AbortPermit(p Permit) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.permitLiveLocked(p) {
		return false
	}
	r := m.records[p.ID]
	r.permitSeal, r.phase = "", completed
	return true
}
