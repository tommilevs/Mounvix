package volumewriter

import "github.com/tommilevs/Mounvix/server/internal/volumeguard"

// FeatureLeaseSource is the writer constructor contract. ClaimFeature must
// atomically attach ONE route/store lifetime to an exact feature and identity.
// A bare identity check cannot establish exclusivity: passing the same lease
// to two different (or identical) feature constructors would bypass Acquire.
// Only trusted server-side lease sources may implement this interface.
type FeatureLeaseSource interface {
	ClaimFeature(volumeguard.Identity, Feature) (FeatureClaim, error)
}

// FeatureClaim belongs to exactly one writer lifetime. It is not a per-request
// grant and never transfers to another constructor. VerifyFeature must be
// called at actual operation/publication checks. CloseAfterDrain is called
// only after all handlers and pinned stores definitely drained/closed; if
// a known Busy response means still running, do NOT call CloseAfterDrain yet.
// An uncertain close error permanently poisons the claim and parent lease;
// a later nil close cannot clear that uncertainty.
type FeatureClaim interface {
	VerifyFeature(volumeguard.Identity, Feature) error
	CloseAfterDrain(error) error
}
type featureClaimState uint8

const (
	claimUnbound featureClaimState = iota
	claimActive
	claimDrained
	claimUncertain
)

type featureClaim struct{ state *leaseState }

var _ FeatureLeaseSource = (*Lease)(nil)
var _ FeatureClaim = (*featureClaim)(nil)

func (handle *Lease) ClaimFeature(id volumeguard.Identity, f Feature) (FeatureClaim, error) {
	if handle == nil || handle.state == nil || !f.valid() {
		return nil, ErrUnavailable
	}
	l := handle.state
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.proof.Feature != f || l.proof.Identity != id {
		return nil, ErrUnavailable
	}
	if l.claim != claimUnbound {
		return nil, ErrBusy
	}
	if e := l.verifyLocked(id); e != nil {
		return nil, e
	}
	l.claim = claimActive
	return &featureClaim{l}, nil
}

func (c *featureClaim) VerifyFeature(id volumeguard.Identity, f Feature) error {
	if c == nil || c.state == nil || !f.valid() {
		return ErrUnavailable
	}
	l := c.state
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.claim != claimActive || l.proof.Feature != f || l.proof.Identity != id {
		return ErrUnavailable
	}
	return l.verifyLocked(id)
}

func (c *featureClaim) CloseAfterDrain(closeErr error) error {
	if c == nil || c.state == nil {
		return ErrUnavailable
	}
	l := c.state
	l.mu.Lock()
	defer l.mu.Unlock()
	switch l.claim {
	case claimUncertain:
		return ErrCleanupUncertain
	case claimDrained:
		if closeErr != nil {
			return ErrCleanupUncertain
		}
		return nil
	case claimActive:
		l.revoked = true
		if closeErr != nil {
			l.claim = claimUncertain
			r := l.owner.registry
			r.mu.Lock()
			r.markUncertain(l.reservation)
			r.mu.Unlock()
			return ErrCleanupUncertain
		}
		l.claim = claimDrained
		return nil
	default:
		return ErrUnavailable
	}
}
