//go:build linux

package app

import (
	"context"
	"sync"

	"github.com/tommilevs/Mounvix/server/internal/resumable"
)

// r3CompletionSource admits only durable R3 metadata receipts from the same
// dedicated guarded route. Caller must explicitly enable completion stamps
// when constructing that route. No production registration, polling or
// automatic dispatch; a trusted local caller supplies its original upload ID
// and authenticated session to ingress.
type r3CompletionSource struct{ route *appGuardedUploadRoute }
type r3CompletionLease struct {
	proof      localUploadCompletion
	underlying *resumable.CompletionLease
	route      *appGuardedUploadRoute
	once       *sync.Once
}

func (s r3CompletionSource) Acquire(ctx context.Context, id string) (localCompletionLease, error) {
	r := s.route
	if r == nil || !r.mu.TryRLock() {
		return nil, errLocalEventIngress
	}
	if r.closed || r.policy == nil || r.handler == nil || !r.policy.app.uploadOnlyLifecycle() {
		r.mu.RUnlock()
		return nil, errLocalEventIngress
	}
	l, e := r.handler.AcquireCompletion(ctx, id)
	if e != nil {
		r.mu.RUnlock()
		return nil, e
	}
	p := l.Proof()
	if p.RootID != r.policy.root || p.ID != id {
		l.Release()
		r.mu.RUnlock()
		return nil, errLocalEventIngress
	}
	return &r3CompletionLease{once: &sync.Once{}, underlying: l, route: r, proof: localUploadCompletion{
		ID: p.ID, Owner: p.Owner, RootID: p.RootID, RootRevision: p.RootRevision, CompletedAt: p.CompletedAt, Bytes: p.Bytes, SizeKnown: true, Durable: true,
	}}, nil
}
func (l *r3CompletionLease) Completion() localUploadCompletion { return l.proof }
func (l *r3CompletionLease) Release() {
	if l != nil && l.once != nil {
		l.once.Do(func() { l.underlying.Release(); l.route.mu.RUnlock() })
	}
}
