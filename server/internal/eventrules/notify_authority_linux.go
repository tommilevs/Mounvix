//go:build linux

package eventrules

import (
	"sync"
	"time"
)

// ConfigurationSnapshot returns only the immutable policy and configuration
// fingerprint required to bind a local inbox. It is not an authorization grant.
func (o *Outbox) ConfigurationSnapshot() (Policy, string, error) {
	if o == nil {
		return Policy{}, "", ErrOutboxClosed
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		return Policy{}, "", ErrOutboxClosed
	}
	return o.p, o.state.ConfigDigest, nil
}

// AcquireLocalNotifyAuthority holds the durable current outbox policy/claim
// mutex until release. Call only from trusted server authority code, while
// current recipient ACL and exact local target are also locked. No execution.
// nil intent is a read-only configuration lease; nonnil must be the exact
// currently claimed NotifyAdmin intent under the enabled approved rule.
// requireBound is true at durable inbox lookup/insert; false is solely the
// pre-binding dispatcher authorization check. Existing bound identity must
// match in both cases. No caller-supplied arbitrary commands are accepted.
func (o *Outbox) AcquireLocalNotifyAuthority(now time.Time, intent *Intent, digest, actor, target string, requireBound bool) (func(), error) {
	if o == nil {
		return nil, ErrOutboxClosed
	}
	if intent == nil && requireBound {
		return nil, ErrInvalidState
	}
	if !o.mu.TryLock() {
		return nil, ErrOutboxBusy
	}
	fail := func() (func(), error) { o.mu.Unlock(); return nil, ErrInvalidState }
	if o.closed || now.IsZero() || now.Before(o.state.State.Watermark) || digest != o.state.ConfigDigest {
		return fail()
	}
	if intent != nil {
		i := *intent
		n, record, ok := locate(o.state, i.ID)
		if !ok || !token(actor, 64) || !hexDigest(target) || i.Action != (Action{Kind: NotifyAdmin}) ||
			!validIntent(i, o.p, o.state.State.Watermark) || record.ID != i.ID || record.TriggerID != i.TriggerID || record.RuleID != i.RuleID || record.Action != i.Action || !record.PlannedAt.Equal(i.PlannedAt) || !sameLineage(record.NextLineage, i.NextLineage) {
			return fail()
		}
		d := o.state.Outbox[n]
		if d.Status != Claimed || !now.Before(d.LeaseUntil) || d.ActorID == "" && requireBound || d.ActorID != "" && (d.ActorID != actor || d.TargetRevision != target) {
			return fail()
		}
		allowed := false
		for _, rule := range o.rules {
			if rule.ID == i.RuleID && rule.Enabled && rule.Action == i.Action {
				allowed = true
				break
			}
		}
		if !allowed {
			return fail()
		}
	}
	var once sync.Once
	return func() { once.Do(o.mu.Unlock) }, nil
}
