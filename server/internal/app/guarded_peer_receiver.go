package app

import (
	"context"
	"encoding/hex"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/guestdrop"
	"github.com/tommilevs/Mounvix/server/internal/peerpair"
	"github.com/tommilevs/Mounvix/server/internal/peerprotocol"
	"github.com/tommilevs/Mounvix/server/internal/peertransfer"
	"github.com/tommilevs/Mounvix/server/internal/peertransport"
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"github.com/tommilevs/Mounvix/server/internal/volumewriter"
)

// PeerReceiveApproval is an immutable, local human-approved selection for ONE
// exact pairing, manifest, receiving actor and destination. It contains no
// bearer token or private key. Never derive it from a sender HTTP request.
type PeerReceiveApproval struct {
	PairID                               string
	Sender, Receiver                     peerpair.Peer
	Metadata                             peerpair.Metadata
	ExpiresAt                            time.Time
	Actor, Owner, Root, Directory, Batch string
}

// PeerLocalApproval rechecks the live local human authorization, never grants
// consent automatically. Called inside destination locks at publication; it
// must be nonblocking and not reenter App or Manager.
type PeerLocalApproval interface {
	Verify(PeerReceiveApproval) error
}
type GuardedPeerOptions struct {
	Enabled       bool
	Lease         GuestWriterLease
	Approval      PeerReceiveApproval
	LocalApproval PeerLocalApproval
	Manager       *peerpair.Manager
	Transport     *peertransport.Pair
	Receiver      peertransfer.Options
	Timeout       time.Duration
}
type GuardedPeerReceiver struct {
	mu                    sync.Mutex
	closed, busy, closing bool
	handler               *peerprotocol.Handler
	claim                 volumewriter.FeatureClaim
	closeErr              error
}

func (g *GuardedPeerReceiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	g.mu.Lock()
	if g.closed || g.closing || g.busy {
		g.mu.Unlock()
		w.Header().Set("Connection", "close")
		if r != nil {
			r.Close = true
			_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(2 * time.Second))
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	g.busy = true
	g.mu.Unlock()
	defer func() { g.mu.Lock(); g.busy = false; g.mu.Unlock() }()
	g.handler.ServeHTTP(w, r)
}

// Close only after draining active calls. Caller retains lifetime writer lease
// and private staging ownership until successful Close, never auto-releases.
func (g *GuardedPeerReceiver) Close() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closing = true
	if g.closed {
		return g.closeErr
	}
	if g.busy {
		return peertransfer.ErrBusy
	}
	g.closeErr = g.claim.CloseAfterDrain(nil)
	g.closed = true
	return g.closeErr
}

// NewGuardedPeerReceiver creates an isolated direct-LAN handler, no listener,
// dial, proxy, relay, NAT, discovery or route registration. Normal App.New
// has unfenced legacy writers; explicitly refuse it until a shared authoritative
// lifetime lease covers ALL writers (including SMB and background workers).
func (a *App) NewGuardedPeerReceiver(opt GuardedPeerOptions) (*GuardedPeerReceiver, error) {
	if a == nil || opt.Transport == nil {
		return nil, peertransfer.ErrUnavailable
	}
	return a.newGuardedPeerReceiver(opt, a.newGuardedGuestPolicy(), opt.Transport.ServerAuth)
}
func (a *App) newGuardedPeerReceiver(opt GuardedPeerOptions, guard *guardedGuestPolicy, authFactory func(peertransport.Selection) peerprotocol.Auth) (*GuardedPeerReceiver, error) {
	if a == nil || a.store == nil || guard == nil || guard.app != a || !opt.Enabled || opt.Lease == nil || opt.LocalApproval == nil || opt.Manager == nil || opt.Transport == nil || authFactory == nil {
		return nil, peertransfer.ErrUnavailable
	}
	if a.mux != nil || a.ctx != nil || a.backups != nil || a.feeds != nil || a.jobManager != nil || a.runtime != nil {
		return nil, peertransfer.ErrUnavailable
	}
	ap := opt.Approval
	raw, e := hex.DecodeString(ap.PairID)
	if e != nil || len(raw) != 32 || hex.EncodeToString(raw) != ap.PairID || ap.Actor == "" || ap.Owner == "" || ap.Root == "" || ap.Directory == "" || ap.Directory == "." || ap.Batch == "" || strings.HasPrefix(ap.Batch, ".") || strings.ContainsAny(ap.Batch, "/\\") || ap.Sender == ap.Receiver || !time.Now().Before(ap.ExpiresAt) || opt.LocalApproval.Verify(ap) != nil {
		return nil, peertransfer.ErrUnavailable
	}
	cfg := a.configSnapshot()
	if len(cfg.Roots) != 1 || !guardedRootsPresent(cfg.Roots) || validateVolumeGuardConfig(cfg, a.cfgPath) != nil {
		return nil, peertransfer.ErrUnavailable
	}
	root := cfg.Roots[0]
	if root.Name != ap.Root || root.ReadOnly || root.VolumeGuard == nil {
		return nil, peertransfer.ErrUnavailable
	}
	// Attach exactly one receiver lifetime to the explicit PeerUpload claim;
	// no identity-only verification or multi-root fallback.
	claim, e := opt.Lease.ClaimFeature(*root.VolumeGuard, volumewriter.PeerUpload)
	if e != nil || claim == nil {
		return nil, peertransfer.ErrUnavailable
	}
	built := false
	// Failed construction has not started any file writes/worker/store; all
	// readonly temporary volume descriptors are closed before this defer.
	defer func() {
		if !built {
			_ = claim.CloseAfterDrain(nil)
		}
	}()
	if claim.VerifyFeature(*root.VolumeGuard, volumewriter.PeerUpload) != nil {
		return nil, peertransfer.ErrUnavailable
	}
	policy := *guard
	policy.lease = func(id volumeguard.Identity) error { return claim.VerifyFeature(id, volumewriter.PeerUpload) }
	target, e := policy.BindTarget(context.Background(), guestdrop.Target{Root: ap.Root, Directory: ap.Directory, Creator: ap.Owner})
	if e != nil {
		return nil, peertransfer.ErrUnavailable
	}
	p := &guardedPeerDestination{guard: &policy, approval: ap, local: opt.LocalApproval, target: target}
	// The private staging namespace is preprovisioned on the exact guarded
	// mount, outside the selected final directory and inaccessible to guests.
	// All ordinary paths/backup scans must hide the reserved top-level entry.
	e = policy.withTarget(context.Background(), target, func(id volumeguard.Identity, pin *volumeguard.PinnedRoot) error {
		stage, e := pin.OpenPeerStagingRoot()
		if e != nil {
			return e
		}
		defer stage.Close()
		ino, e := pin.VerifyPeerStagingStamp(stage)
		if e != nil {
			return e
		}
		p.stageStamp = ino
		return nil
	})
	if e != nil {
		return nil, peertransfer.ErrUnavailable
	}
	opt.Receiver.MaxConcurrent = 1
	receiver, e := peertransfer.New(opt.Manager, p, opt.Receiver)
	if e != nil {
		return nil, e
	}
	auth := authFactory(func(ctx context.Context, s, r peerpair.Peer) (string, string, error) {
		if s != ap.Sender || r != ap.Receiver || !p.approved(ctx) {
			return "", "", peertransfer.ErrUnavailable
		}
		// Bind selected target and current owner ACL before reading manifest.
		root, e := policy.OpenDrop(ctx, target)
		if e != nil {
			return "", "", peertransfer.ErrUnavailable
		}
		root.Close()
		return ap.Actor, ap.Batch, nil
	})
	handler, e := peerprotocol.New(auth, func(ctx context.Context, actor, grant string, sender peerpair.Peer, batch string, files []peertransfer.FileSpec, source peertransfer.Source) (peertransfer.Receipt, error) {
		// Exact pairing ID is checked atomically before consuming grant; another
		// valid pairing with same peers and manifest cannot be consumed here.
		return receiver.ReceiveFor(ctx, ap.PairID, actor, grant, sender, batch, files, source)
	}, opt.Timeout)
	if e != nil {
		return nil, e
	}
	built = true
	return &GuardedPeerReceiver{handler: handler, claim: claim}, nil
}

type guardedPeerDestination struct {
	guard      *guardedGuestPolicy
	approval   PeerReceiveApproval
	local      PeerLocalApproval
	target     guestdrop.Target
	stageStamp volumeguard.DirectoryStamp
}

func (p *guardedPeerDestination) approved(ctx context.Context) bool {
	return ctx.Err() == nil && time.Now().Before(p.approval.ExpiresAt) && p.local.Verify(p.approval) == nil
}
func (p *guardedPeerDestination) matches(ctx context.Context, q peerpair.Permit, batch string) bool {
	a := p.approval
	return p.approved(ctx) && q.ID == a.PairID && q.Sender == a.Sender && q.Receiver == a.Receiver && q.Metadata == a.Metadata && q.ExpiresAt.Equal(a.ExpiresAt) && batch == a.Batch
}
func (p *guardedPeerDestination) current(pin *volumeguard.PinnedRoot, id volumeguard.Identity, d peertransfer.Destination) bool {
	stage, e := pin.VerifyPeerStagingStamp(d.Staging)
	if e != nil || stage != p.stageStamp {
		return false
	}
	final, e := pin.VerifyDirectoryStamp(p.target.Directory, d.Final)
	return e == nil && guestBinding(id, p.target, final) == p.target.VolumeBinding
}
func (p *guardedPeerDestination) OpenDestination(ctx context.Context, q peerpair.Permit, batch string) (peertransfer.Destination, error) {
	var d peertransfer.Destination
	if !p.matches(ctx, q, batch) {
		return d, peertransfer.ErrUnavailable
	}
	e := p.guard.withTarget(ctx, p.target, func(id volumeguard.Identity, pin *volumeguard.PinnedRoot) error {
		var e error
		d.Staging, e = pin.OpenPeerStagingRoot()
		if e != nil {
			return e
		}
		d.Final, e = pin.OpenDirectoryRoot(p.target.Directory)
		if e != nil {
			return e
		}
		if !p.current(pin, id, d) || !p.matches(ctx, q, batch) {
			return peertransfer.ErrUnavailable
		}
		return nil
	})
	if e != nil {
		if d.Staging != nil {
			d.Staging.Close()
		}
		if d.Final != nil {
			d.Final.Close()
		}
		return peertransfer.Destination{}, peertransfer.ErrUnavailable
	}
	return d, nil
}
func (p *guardedPeerDestination) WithWriteGrant(ctx context.Context, q peerpair.Permit, d peertransfer.Destination, batch string, publish func() error) error {
	if publish == nil || !p.matches(ctx, q, batch) {
		return peertransfer.ErrUnavailable
	}
	return p.guard.withTarget(ctx, p.target, func(id volumeguard.Identity, pin *volumeguard.PinnedRoot) error {
		// Lock order: current cfg/store owner ACL -> peer trust registry ->
		// pairing state. Peer trust callback must not reenter App. The receiver
		// checks FD statfs reserve before staging and within publication callback.
		if !p.current(pin, id, d) || !p.matches(ctx, q, batch) || p.guard.lease(id) != nil {
			return peertransfer.ErrUnavailable
		}
		if e := publish(); e != nil {
			return e
		}
		if p.guard.lease(id) != nil {
			return peertransfer.ErrCommitUncertain
		}
		fresh, e := p.guard.open(id)
		if e != nil || fresh == nil {
			return peertransfer.ErrCommitUncertain
		}
		defer fresh.Close()
		if !p.current(fresh, id, d) {
			return peertransfer.ErrCommitUncertain
		}
		return nil
	})
}
