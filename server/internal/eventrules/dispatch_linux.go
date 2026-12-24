//go:build linux

package eventrules

import (
	"context"
	"errors"
	"time"
)

// Quarantine requires explicit operator review; this package never retries it.
type QuarantineReason string

const (
	AuthorizationRejected QuarantineReason = "authorization_rejected"
	AuthorizationUnknown  QuarantineReason = "authorization_unknown"
	TargetChanged         QuarantineReason = "target_changed"
	OutcomeUnknown        QuarantineReason = "outcome_unknown"
	ReceiptMismatch       QuarantineReason = "receipt_mismatch"
)

func validQuarantine(r QuarantineReason) bool {
	switch r {
	case AuthorizationRejected, AuthorizationUnknown, TargetChanged, OutcomeUnknown, ReceiptMismatch:
		return true
	}
	return false
}

// Authorization is an attestation from trusted server-side code, not a
// client/plugin payload. The validator must re-resolve the current rule,
// actor/ACL, target identity, admin-only inbox and local-only storage scope.
// TargetRevision is the digest of the immutable approved target identity
// and effective configuration, not a user-supplied identifier.
type Authorization struct {
	ActorID, TargetRevision, ConfigDigest                string
	CheckedAt                                            time.Time
	PolicyCurrent, ACLAllowed, LocalOnly, TargetVerified bool
}
type Authorizer interface {
	Revalidate(context.Context, Intent, string) (Authorization, error)
}
type DispatchRequest struct {
	Intent                  Intent
	ActorID, TargetRevision string
}

// DurableReceipt is a typed readback from a trusted downstream adapter.
// Verified must mean an authoritative durable lookup (not mere HTTP success,
// enqueue return, cache hit or model assertion). The downstream must atomically
// deduplicate and bind Intent.ID to action, actor and target revision.
type ReceiptStatus string

const (
	ReceiptCommitted         ReceiptStatus = "committed"
	ReceiptAbsent            ReceiptStatus = "absent"
	ReceiptRetryableNoEffect ReceiptStatus = "retryable_no_effect"
)

type DurableReceipt struct {
	IntentID, ActorID, TargetRevision, RecordID string
	Action                                      Action
	Status                                      ReceiptStatus
	Verified                                    bool
}

// This intentionally has no generic command, plugin, rclone, URL or executable
// method. Future local backup/index adapters must implement durable built-in
// admission + lineage; never map these to the generic JobManager plugin kinds.
// NotificationStore currently handles terminal plugin/rclone events only;
// a dedicated local admin notification receipt will be needed.
type LocalDispatcher interface {
	Lookup(context.Context, DispatchRequest) (DurableReceipt, error)
	NotifyAdmin(context.Context, DispatchRequest) (DurableReceipt, error)
	QueueLocalBackup(context.Context, DispatchRequest) (DurableReceipt, error)
	QueueLocalIndex(context.Context, DispatchRequest) (DurableReceipt, error)
}

type DispatchConfig struct {
	Enabled                         bool
	RetryDelay, AuthorizationMaxAge time.Duration
}
type DispatchResult struct {
	Disabled, Claimed bool
	Delivery          Delivery
}
type DispatchAdapter struct {
	store *Outbox
	auth  Authorizer
	local LocalDispatcher
	now   func() time.Time
	cfg   DispatchConfig
}

func NewDispatchAdapter(store *Outbox, auth Authorizer, local LocalDispatcher, now func() time.Time, cfg DispatchConfig) (*DispatchAdapter, error) {
	if !cfg.Enabled {
		return &DispatchAdapter{cfg: cfg}, nil
	}
	if store == nil || auth == nil || local == nil || now == nil || cfg.RetryDelay < time.Second || cfg.RetryDelay > store.delivery.MaxRetry || cfg.AuthorizationMaxAge <= 0 || cfg.AuthorizationMaxAge > 5*time.Second {
		return nil, ErrInvalidConfig
	}
	return &DispatchAdapter{store, auth, local, now, cfg}, nil
}

func (o *Outbox) currentClaim(now time.Time, cl Claim) (checkpoint, int, Delivery, error) {
	next, e := o.transition(now)
	if e != nil {
		return checkpoint{}, 0, Delivery{}, e
	}
	n, i, ok := locate(next, cl.Intent.ID)
	if !ok || next.Outbox[n].Status != Claimed || next.Outbox[n].Revision != cl.Delivery.Revision || !validIntent(cl.Intent, o.p, next.State.Watermark) || i.Action != cl.Intent.Action || i.RuleID != cl.Intent.RuleID || !sameLineage(i.NextLineage, cl.Intent.NextLineage) {
		return checkpoint{}, 0, Delivery{}, ErrOutboxCAS
	}
	return next, n, next.Outbox[n], nil
}
func (o *Outbox) checkClaim(now time.Time, cl Claim) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	_, _, _, e := o.currentClaim(now, cl)
	return e
}
func (o *Outbox) bindClaim(now time.Time, cl Claim, a Authorization) (Claim, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	next, n, d, e := o.currentClaim(now, cl)
	if e != nil {
		return Claim{}, e
	}
	if !token(a.ActorID, 64) || !hexDigest(a.TargetRevision) || a.ConfigDigest != next.ConfigDigest {
		return Claim{}, ErrInvalidConfig
	}
	if d.ActorID != "" {
		if d.ActorID != a.ActorID || d.TargetRevision != a.TargetRevision {
			return Claim{}, ErrOutboxCAS
		}
		return Claim{cl.Intent, d}, nil
	}
	d.ActorID = a.ActorID
	d.TargetRevision = a.TargetRevision
	d.Revision++
	d.UpdatedAt = now.UTC()
	next.Outbox[n] = d
	if e = o.persist(next); e != nil {
		return Claim{}, e
	}
	return Claim{cl.Intent, d}, nil
}
func (o *Outbox) ackVerified(now time.Time, cl Claim, r DurableReceipt) (Delivery, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	next, n, d, e := o.currentClaim(now, cl)
	if e != nil {
		return Delivery{}, e
	}
	if d.ActorID == "" || !receiptMatches(r, DispatchRequest{cl.Intent, d.ActorID, d.TargetRevision}) || r.Status != ReceiptCommitted {
		return Delivery{}, ErrOutboxCAS
	}
	d = finish(d, Acknowledged, now)
	d.ReceiptID = r.RecordID
	next.Outbox[n] = d
	if e = o.persist(next); e != nil {
		return Delivery{}, e
	}
	return d, nil
}
func (o *Outbox) quarantine(now time.Time, cl Claim, reason QuarantineReason) (Delivery, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !validQuarantine(reason) {
		return Delivery{}, ErrInvalidConfig
	}
	// A late uncertain call may be quarantined only if the original claim
	// still owns the durable record. Never override a new claim or terminal row.
	raw, _, ok := locate(o.state, cl.Intent.ID)
	if !ok || o.state.Outbox[raw].Revision != cl.Delivery.Revision || o.state.Outbox[raw].Status != Claimed {
		return Delivery{}, ErrOutboxCAS
	}
	next, e := o.transition(now)
	if e != nil {
		return Delivery{}, e
	}
	n, _, ok := locate(next, cl.Intent.ID)
	if !ok {
		return Delivery{}, ErrOutboxCAS
	}
	d := finish(o.state.Outbox[raw], Quarantined, now)
	d.QuarantineReason = reason
	next.Outbox[n] = d
	if e = o.persist(next); e != nil {
		return Delivery{}, e
	}
	return d, nil
}
func receiptMatches(r DurableReceipt, q DispatchRequest) bool {
	if !r.Verified || r.IntentID != q.Intent.ID || r.ActorID != q.ActorID || r.TargetRevision != q.TargetRevision || r.Action != q.Intent.Action {
		return false
	}
	switch r.Status {
	case ReceiptCommitted:
		return token(r.RecordID, 128)
	case ReceiptAbsent, ReceiptRetryableNoEffect:
		return r.RecordID == ""
	}
	return false
}
func (a *DispatchAdapter) revalidate(ctx context.Context, cl Claim) (Authorization, QuarantineReason) {
	// Digest is immutable for a store lifetime. Read it under the state mutex.
	a.store.mu.Lock()
	digest := a.store.state.ConfigDigest
	a.store.mu.Unlock()
	allowed, e := validateCatalog(a.store.catalog)
	if e != nil || !allowed[cl.Intent.Action] {
		return Authorization{}, AuthorizationRejected
	}
	x, e := a.auth.Revalidate(ctx, cl.Intent, digest)
	now := a.now()
	if e != nil || ctx.Err() != nil || now.IsZero() || x.CheckedAt.IsZero() || x.CheckedAt.After(now) || now.Sub(x.CheckedAt) > a.cfg.AuthorizationMaxAge {
		return Authorization{}, AuthorizationUnknown
	}
	if !x.PolicyCurrent || !x.ACLAllowed || !x.LocalOnly || !x.TargetVerified || x.ConfigDigest != digest || !token(x.ActorID, 64) || !hexDigest(x.TargetRevision) {
		return Authorization{}, AuthorizationRejected
	}
	if cl.Delivery.ActorID != "" && (cl.Delivery.ActorID != x.ActorID || cl.Delivery.TargetRevision != x.TargetRevision) {
		return Authorization{}, TargetChanged
	}
	return x, ""
}

// Step claims at most one plan. Default disabled returns without touching the
// checkpoint or calling the injected services. No goroutine or polling loop.
// A crash/lease timeout can reissue a stable key, but every attempt first
// verifies authoritative downstream readback. An uncertain result is
// quarantined, never retried just because an error/timeout was returned.
func (a *DispatchAdapter) Step(ctx context.Context) (DispatchResult, error) {
	if a == nil || !a.cfg.Enabled {
		return DispatchResult{Disabled: true}, nil
	}
	if ctx == nil || ctx.Err() != nil {
		return DispatchResult{}, context.Canceled
	}
	// All adapters sharing this store serialize their injected dispatch calls.
	a.store.dispatchMu.Lock()
	defer a.store.dispatchMu.Unlock()
	if e := ctx.Err(); e != nil {
		return DispatchResult{}, e
	}
	cl, ok, e := a.store.ClaimNext(a.now())
	if e != nil || !ok {
		return DispatchResult{}, e
	}
	result := DispatchResult{Claimed: true}
	quarantine := func(reason QuarantineReason) (DispatchResult, error) {
		d, e := a.store.quarantine(a.now(), cl, reason)
		result.Delivery = d
		return result, e
	}
	remaining := cl.Delivery.LeaseUntil.Sub(a.now())
	if remaining <= 0 {
		return quarantine(AuthorizationUnknown)
	}
	if remaining > 30*time.Second {
		remaining = 30 * time.Second
	}
	work, cancel := context.WithTimeout(ctx, remaining)
	defer cancel()
	x, why := a.revalidate(work, cl)
	if why != "" {
		return quarantine(why)
	}
	bound, e := a.store.bindClaim(a.now(), cl, x)
	if e != nil {
		return result, e
	}
	cl = bound
	q := DispatchRequest{cl.Intent, x.ActorID, x.TargetRevision}
	if e = a.store.checkClaim(a.now(), cl); e != nil {
		return result, e
	}
	r, e := a.local.Lookup(work, q)
	if e != nil || work.Err() != nil {
		return quarantine(OutcomeUnknown)
	}
	if !receiptMatches(r, q) {
		return quarantine(ReceiptMismatch)
	}
	if r.Status == ReceiptCommitted {
		d, e := a.store.ackVerified(a.now(), cl, r)
		if errors.Is(e, ErrOutboxCAS) {
			return quarantine(OutcomeUnknown)
		}
		result.Delivery = d
		return result, e
	}
	if r.Status != ReceiptAbsent {
		return quarantine(ReceiptMismatch)
	}
	// A fresh ACL/target check immediately before any side effect. Production
	// backend must atomically enforce these same constraints when admitting it.
	_, why = a.revalidate(work, cl)
	if why != "" {
		return quarantine(why)
	}
	if e = a.store.checkClaim(a.now(), cl); e != nil {
		return result, e
	}
	if work.Err() != nil {
		return quarantine(AuthorizationUnknown)
	}
	switch cl.Intent.Action.Kind {
	case NotifyAdmin:
		r, e = a.local.NotifyAdmin(work, q)
	case QueueLocalBackup:
		r, e = a.local.QueueLocalBackup(work, q)
	case QueueLocalIndex:
		r, e = a.local.QueueLocalIndex(work, q)
	default:
		return quarantine(AuthorizationRejected)
	}
	if e != nil || work.Err() != nil {
		return quarantine(OutcomeUnknown)
	}
	if !receiptMatches(r, q) {
		return quarantine(ReceiptMismatch)
	}
	switch r.Status {
	case ReceiptCommitted:
		// Do not trust enqueue response alone; require matching durable readback.
		check, e := a.local.Lookup(work, q)
		if e != nil || work.Err() != nil {
			return quarantine(OutcomeUnknown)
		}
		if !receiptMatches(check, q) || check.Status != ReceiptCommitted || check.RecordID != r.RecordID {
			return quarantine(ReceiptMismatch)
		}
		d, e := a.store.ackVerified(a.now(), cl, check)
		if errors.Is(e, ErrOutboxCAS) {
			return quarantine(OutcomeUnknown)
		}
		result.Delivery = d
		return result, e
	case ReceiptRetryableNoEffect:
		// Authoritative second lookup must also prove no effect before retry.
		check, e := a.local.Lookup(work, q)
		if e != nil || work.Err() != nil {
			return quarantine(OutcomeUnknown)
		}
		if !receiptMatches(check, q) || check.Status != ReceiptAbsent {
			return quarantine(ReceiptMismatch)
		}
		d, e := a.store.Retry(a.now(), cl.Intent.ID, cl.Delivery.Revision, a.cfg.RetryDelay)
		if errors.Is(e, ErrOutboxCAS) {
			return quarantine(OutcomeUnknown)
		}
		result.Delivery = d
		return result, e
	default:
		return quarantine(OutcomeUnknown)
	}
}
