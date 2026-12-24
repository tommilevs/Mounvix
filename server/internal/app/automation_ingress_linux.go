//go:build linux

package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/eventrules"
)

var errLocalEventIngress = errors.New("local automation event ingress unavailable")

// Only an internal completed-upload producer can supply this proof. A durable
// completion journal must bind ID, owner, root revision and original time to
// a verified successful publication, never an HTTP parameter or generic hook
// map. The lease must prevent replacement/revocation until Release; it must
// not reenter App or Outbox. No producer is installed by App.New.
type localUploadCompletion struct {
	ID, Owner, RootID, RootRevision string
	CompletedAt                     time.Time
	Bytes                           uint64
	SizeKnown                       bool
	HTTPStatus                      uint16
}
type localCompletionLease interface {
	Completion() localUploadCompletion
	Release()
}
type localCompletionSource interface {
	Acquire(context.Context, string) (localCompletionLease, error)
}

type localEventIngressOptions struct {
	Enabled bool
	Source  localCompletionSource
	Outbox  *eventrules.Outbox
	Now     func() time.Time
}
type localEventIngress struct {
	mu      sync.Mutex
	enabled bool
	app     *App
	store   *Store
	source  localCompletionSource
	outbox  *eventrules.Outbox
	digest  string
	now     func() time.Time
}

// Narrow receipts do not expose event payload, owner/session, root path or
// full outbox checkpoint. An accepted intent is a pending plan, not an effect.
type localEventReceipt struct {
	Duplicate        bool
	Receipts         []eventrules.Receipt
	PendingIntentIDs []string
}

func localRootRevision(r Root) string {
	// Bind current exact root policy, including path/volume marker, but never
	// persist or return the raw path or serialized configuration.
	b, e := json.Marshal(r)
	if e != nil {
		return ""
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func (a *App) newLocalEventIngress(opt localEventIngressOptions) (*localEventIngress, error) {
	if !opt.Enabled {
		return &localEventIngress{}, nil
	}
	if a == nil || a.store == nil || opt.Source == nil || opt.Outbox == nil || opt.Now == nil {
		return nil, errLocalEventIngress
	}
	digest, e := opt.Outbox.ConfigurationDigest()
	if e != nil {
		return nil, errLocalEventIngress
	}
	return &localEventIngress{enabled: true, app: a, store: a.store, source: opt.Source, outbox: opt.Outbox, digest: digest, now: opt.Now}, nil
}

func (i *localEventIngress) Disable() {
	if i == nil {
		return
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	i.enabled = false
}

// SubmitUpload is not a handler; only call from a trusted local completion
// producer after durable publication. Caller passes the authenticated session
// token from that operation, never from an endpoint accepting events. No
// dispatch, arbitrary event kind/lineage, command or external webhook exists.
// Lock order: ingress -> source -> app config -> account store -> outbox.
func (i *localEventIngress) SubmitUpload(ctx context.Context, completionID, sessionToken string) (localEventReceipt, error) {
	if i == nil {
		return localEventReceipt{}, errLocalEventIngress
	}
	if !i.mu.TryLock() {
		return localEventReceipt{}, errLocalEventIngress
	}
	defer i.mu.Unlock()
	if !i.enabled || ctx == nil || ctx.Err() != nil || !automationToken(completionID, 128) || sessionToken == "" || len(sessionToken) > 256 {
		return localEventReceipt{}, errLocalEventIngress
	}
	lease, e := i.source.Acquire(ctx, completionID)
	if e != nil || lease == nil {
		return localEventReceipt{}, errLocalEventIngress
	}
	defer lease.Release()
	p := lease.Completion()
	if p.ID != completionID || !automationToken(p.Owner, 64) || !automationToken(p.RootID, 64) || len(p.RootRevision) != 64 ||
		p.CompletedAt.IsZero() || p.HTTPStatus < 200 || p.HTTPStatus >= 300 || (!p.SizeKnown && p.Bytes != 0) {
		return localEventReceipt{}, errLocalEventIngress
	}
	if !i.app.cfgMu.TryRLock() {
		return localEventReceipt{}, errLocalEventIngress
	}
	defer i.app.cfgMu.RUnlock()
	if i.app.store != i.store || ctx.Err() != nil {
		return localEventReceipt{}, errLocalEventIngress
	}
	found := false
	for _, r := range i.app.cfg.Roots {
		if r.Name == p.RootID {
			if found || r.ReadOnly || localRootRevision(r) != p.RootRevision {
				return localEventReceipt{}, errLocalEventIngress
			}
			found = true
		}
	}
	if !found || !i.store.mu.TryLock() {
		return localEventReceipt{}, errLocalEventIngress
	}
	defer i.store.mu.Unlock()
	s, ok := i.store.sessions[sessionToken]
	if !ok || s.User != p.Owner || !time.Now().Before(s.Exp) {
		return localEventReceipt{}, errLocalEventIngress
	}
	allowed := false
	for _, u := range i.store.users {
		if u != nil && u.Name == p.Owner && !u.Disabled && i.app.userPerm(u, p.RootID) == "rw" {
			allowed = true
			break
		}
	}
	if !allowed || ctx.Err() != nil {
		return localEventReceipt{}, errLocalEventIngress
	}
	digest, e := i.outbox.ConfigurationDigest()
	if e != nil || digest != i.digest {
		return localEventReceipt{}, errLocalEventIngress
	}
	// The source's globally stable ID is domain-separated; repeated completion
	// must reuse its original timestamp/metadata. Never accept parent lineage
	// from a caller, so a local upload cannot fabricate automation feedback.
	hash := sha256.Sum256([]byte("mounvix-local-upload-v1\x00" + p.ID))
	event := eventrules.NewRootEvent(hex.EncodeToString(hash[:]), eventrules.UploadDone, p.CompletedAt.UTC(),
		eventrules.Payload{Upload: &eventrules.UploadPayload{RootID: p.RootID, SizeKnown: p.SizeKnown, Bytes: p.Bytes, HTTPStatus: p.HTTPStatus}})
	r, e := i.outbox.EvaluateAndCommit(i.now(), event, eventrules.Admit)
	if e != nil {
		return localEventReceipt{}, e
	}
	receipt := localEventReceipt{Duplicate: r.Duplicate, Receipts: r.Receipts}
	for _, intent := range r.Intents {
		receipt.PendingIntentIDs = append(receipt.PendingIntentIDs, intent.ID)
	}
	return receipt, nil
}
