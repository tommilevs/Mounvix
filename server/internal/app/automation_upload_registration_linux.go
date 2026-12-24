//go:build linux

package app

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/eventrules"
	"github.com/tommilevs/Mounvix/server/internal/resumable"
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"github.com/tommilevs/Mounvix/server/internal/volumewriter"
)

const localUploadOutboxDirectory = "automation-upload-outbox"

type localUploadAutomationOptions struct {
	Enabled                     bool
	Root                        string
	Limits                      resumable.Limits
	ReserveBytes                uint64
	BodyTimeout, PublishTimeout time.Duration
	Lease                       volumewriter.FeatureLeaseSource
	Outbox                      *eventrules.Outbox
	Now                         func() time.Time
}

// Explicit dedicated local registration. Not registered in App.mux and no
// event HTTP endpoint, worker, polling or automatic dispatch. The caller
// serves only this tus handler and separately submits trusted completion IDs
// using the authenticated operation session. Caller owns the existing Outbox
// and writer fence until successful Close; no provisioning/recreation here.
type localUploadAutomation struct {
	app                 *App
	route               *appGuardedUploadRoute
	ingress             *localEventIngress
	outbox              *eventrules.Outbox
	stateBase, stateDir string
	stateInfo           os.FileInfo
}

func (a *App) newGuardedUploadAutomation(opt localUploadAutomationOptions) (*localUploadAutomation, error) {
	return a.openGuardedUploadAutomation(opt, resumable.OpenGuarded)
}
func (a *App) openGuardedUploadAutomation(opt localUploadAutomationOptions, open guardedUploadOpener) (*localUploadAutomation, error) {
	if !opt.Enabled {
		return &localUploadAutomation{}, nil
	}
	if !a.uploadOnlyLifecycle() || opt.Outbox == nil || opt.Lease == nil || opt.Now == nil || open == nil {
		return nil, errLocalEventIngress
	}
	cfg := a.configSnapshot()
	base, e := automationDataDir(cfg.DataDir)
	if e != nil {
		return nil, e
	}
	state := filepath.Join(base, localUploadOutboxDirectory)
	info, e := opt.Outbox.VerifyLocalDirectory(state)
	if e != nil {
		return nil, errLocalEventIngress
	}
	// The existing pinned state dir must be physically off the guarded volume,
	// including same-device bind aliases. Reuse its stable descriptor metadata
	// across R3's frequent checks, not an expensive outbox read per chunk.
	route, e := a.openGuardedUploadRoute(opt.Root, opt.Limits, opt.ReserveBytes, opt.BodyTimeout, opt.PublishTimeout, opt.Lease, true, opt.Now,
		func(pin *volumeguard.PinnedRoot) bool { return pin != nil && !pin.SharesFilesystem(info) }, open)
	if e != nil {
		return nil, e
	}
	ingress, e := a.newLocalEventIngress(localEventIngressOptions{Enabled: true, Source: r3CompletionSource{route: route}, Outbox: opt.Outbox, Now: opt.Now})
	if e != nil {
		return nil, errors.Join(e, route.Close())
	}
	return &localUploadAutomation{app: a, route: route, ingress: ingress, outbox: opt.Outbox, stateBase: base, stateDir: state, stateInfo: info}, nil
}

func (a *localUploadAutomation) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if a == nil || a.route == nil {
		w.Header().Set("Cache-Control", "no-store")
		http.NotFound(w, r)
		return
	}
	a.route.ServeHTTP(w, r)
}
func (a *localUploadAutomation) SubmitCommitted(ctx context.Context, id, session string) (localEventReceipt, error) {
	if a == nil || a.ingress == nil || !a.app.uploadOnlyLifecycle() {
		return localEventReceipt{}, errLocalEventIngress
	}
	cfg := a.app.configSnapshot()
	base, e := automationDataDir(cfg.DataDir)
	if e != nil || base != a.stateBase {
		return localEventReceipt{}, errLocalEventIngress
	}
	info, e := a.outbox.VerifyLocalDirectory(a.stateDir)
	if e != nil || !os.SameFile(info, a.stateInfo) {
		return localEventReceipt{}, errLocalEventIngress
	}
	// Ingress revalidates exact store/owner/root/session/config and commits
	// evaluator+outbox only while holding the actual R3 receipt lease.
	return a.ingress.SubmitUpload(ctx, id, session)
}
func (a *localUploadAutomation) Close() error {
	if a == nil || a.route == nil {
		return nil
	}
	a.ingress.Disable()
	return a.route.Close()
}
