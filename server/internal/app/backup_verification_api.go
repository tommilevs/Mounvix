package app

import (
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/backup"
)

const backupVerificationAPIPath = "/api/v1/backup/verification"

// Legacy backup.Manager has no authenticated manifest, pinned generation or
// scrub checkpoint. Its copy counters must never be treated as integrity
// evidence. This strictly read-only endpoint is an opt-in adapter for a
// separate trusted verifier. No filesystem/network work at request time.
type backupVerificationSlot struct {
	LastObservation backup.OperatorVerification `json:"last_observation"`
	PublishedUnix   int64                       `json:"published_unix,omitempty"`
}
type backupVerificationResponse struct {
	CurrentIntegrity backup.VerificationFinding `json:"current_integrity"`
	Scrub            backupVerificationSlot     `json:"scrub"`
	Restore          backupVerificationSlot     `json:"restore"`
}

// A private monotonic watermark belongs to one immutable scrub session.
// An unauthenticated checkpoint clears the visible slot, not the previously
// accepted progress. A new generation/run/target requires a new view.
type scrubVerificationWatermark struct {
	examined, verified, disagreement, unknown int
	complete                                  bool
}

// One bounded in-memory snapshot per modality. A binding is immutable;
// replacing a configured generation must create a new view. Private
// checkpoint/key/paths are never retained in this view or exposed in HTTP.
type backupVerificationView struct {
	mu                     sync.RWMutex
	scrub                  *backup.OperatorScrubSession
	invalidated            bool
	scrubSlot, restoreSlot backupVerificationSlot
	scrubWatermark         scrubVerificationWatermark
}

func unknownBackupSlot(evidence, phase string) backupVerificationSlot {
	return backupVerificationSlot{LastObservation: backup.OperatorVerification{Status: backup.VerificationUnknown, Evidence: evidence, Phase: phase}}
}
func newBackupVerificationView(scrub *backup.OperatorScrubSession) *backupVerificationView {
	return &backupVerificationView{scrub: scrub, scrubSlot: unknownBackupSlot("scrub_cycle", "scrub"), restoreSlot: unknownBackupSlot("restore_checkpoint", "preflight")}
}

// publishScrub is for the trusted verifier only, never for HTTP clients.
// Snapshot authenticates the cursor against the independently configured
// session (manifest/generation/run/target). Mere legacy copy success cannot
// populate this state. On invalid proof, invalidate prior evidence rather
// than silently retaining a positive report.
func (v *backupVerificationView) publishScrub(c backup.OperatorScrubCursor, key []byte) error {
	if v == nil {
		return errors.New("verification view unavailable")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.scrub == nil || v.invalidated {
		v.scrubSlot = unknownBackupSlot("scrub_cycle", "scrub")
		return errors.New("verification session unavailable")
	}
	report, e := v.scrub.Snapshot(c, key)
	if e != nil {
		v.scrubSlot = unknownBackupSlot("scrub_cycle", "scrub")
		return errors.New("verification checkpoint unavailable")
	}
	previous := v.scrubWatermark
	if previous.complete && !report.Complete || report.Examined < previous.examined ||
		report.Verified < previous.verified || report.Disagreement < previous.disagreement ||
		report.Unknown < previous.unknown {
		return errors.New("stale verification checkpoint")
	}
	v.scrubWatermark = scrubVerificationWatermark{
		examined: report.Examined, verified: report.Verified,
		disagreement: report.Disagreement, unknown: report.Unknown, complete: report.Complete,
	}
	v.scrubSlot = backupVerificationSlot{LastObservation: report, PublishedUnix: time.Now().UTC().Unix()}
	return nil
}

// Call on loss/replacement of the independently verified root/configuration.
// This does not query any live root; caller owns admission and invalidation.
func (v *backupVerificationView) invalidate() {
	if v == nil {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.invalidated = true
	v.scrubSlot = unknownBackupSlot("scrub_cycle", "scrub")
	v.restoreSlot = unknownBackupSlot("restore_checkpoint", "preflight")
}
func (v *backupVerificationView) snapshot() backupVerificationResponse {
	r := backupVerificationResponse{CurrentIntegrity: backup.VerificationUnknown, Scrub: unknownBackupSlot("scrub_cycle", "scrub"), Restore: unknownBackupSlot("restore_checkpoint", "preflight")}
	if v == nil {
		return r
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	r.Scrub = v.scrubSlot
	r.Restore = v.restoreSlot
	// A zero-value view is safe too. Never serialize empty state as verified.
	if r.Scrub.LastObservation.Status == "" {
		r.Scrub = unknownBackupSlot("scrub_cycle", "scrub")
	}
	if r.Restore.LastObservation.Status == "" {
		r.Restore = unknownBackupSlot("restore_checkpoint", "preflight")
	}
	return r
}

// Explicit pre-serve opt-in registration, intentionally NOT invoked from
// App.New/registerRoutes until independent pinned verification configuration
// exists. Disabled default leaves existing backup routes untouched. A future
// enabled route without proof safely returns unknown, not legacy counters.
func (a *App) registerBackupVerificationAPI(enabled bool, view *backupVerificationView) {
	if !enabled {
		return
	}
	a.mux.HandleFunc(backupVerificationAPIPath, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Vary", "Cookie")
		if _, ok := a.backupAuth(w, r); !ok {
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.URL.RawQuery != "" {
			http.Error(w, "query not supported", http.StatusBadRequest)
			return
		}
		// No request-provided path, ID, manifest or checkpoint; only a bounded
		// snapshot. current_integrity always unknown because no request-time
		// verification. PublishedUnix is publication time, NOT observation time.
		writeJSON(w, view.snapshot())
	})
}
