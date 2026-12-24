package backup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
)

const maxOperatorCursorBytes = maxScrubCursorBytes + 4096

type VerificationFinding string

const (
	VerificationUnknown      VerificationFinding = "unknown"
	VerificationDisagreement VerificationFinding = "disagreement"
	VerificationVerified     VerificationFinding = "verified"
)

// OperatorVerification is the only public/admin projection. No paths,
// source/destination identifiers, checkpoint bytes, hashes, raw errors,
// credentials or arbitrary strings. Verified refers to the completed
// observed cycle, not a guarantee of current filesystem state. A trusted
// immutable generation is required for a whole-generation assertion.
type OperatorVerification struct {
	Status                VerificationFinding `json:"status"`
	Evidence              string              `json:"evidence"`
	Phase                 string              `json:"phase"`
	ManifestAuthenticated bool                `json:"manifest_authenticated"`
	Complete              bool                `json:"complete"`
	Expected              int                 `json:"expected"`
	Examined              int                 `json:"examined"`
	Verified              int                 `json:"verified"`
	Disagreement          int                 `json:"disagreement"`
	Unknown               int                 `json:"unknown"`
	Pending               int                 `json:"pending"`
	PreflightVerified     int                 `json:"preflight_verified,omitempty"`
	Copied                int                 `json:"copied,omitempty"`
	LastBytesRead         int64               `json:"last_bytes_read,omitempty"`
}

// AuthenticatedManifestReport authenticates expected inventory only.
// It deliberately cannot attest that backup files exist or match it.
func AuthenticatedManifestReport(r io.Reader, generation string, key []byte) (OperatorVerification, error) {
	v := OperatorVerification{Status: VerificationUnknown, Evidence: "manifest", Phase: "expected"}
	p, e := DecodeAuthenticatedManifest(r, generation, key)
	if e != nil {
		return v, errors.New("manifest authentication unavailable")
	}
	v.ManifestAuthenticated = true
	v.Expected = p.Count()
	v.Pending = p.Count()
	return v, nil
}

type OperatorScrubSession struct {
	id, target string
	plan       *ScrubPlan
}

func NewOperatorScrubSession(r io.Reader, generation, runID, targetID string, key []byte) (*OperatorScrubSession, error) {
	if generation == "" || runID == "" || targetID == "" || len(runID) > 128 || len(targetID) > 256 {
		return nil, errors.New("invalid verification session")
	}
	p, e := DecodeAuthenticatedManifest(r, generation, key)
	if e != nil {
		return nil, errors.New("manifest authentication unavailable")
	}
	b, e := json.Marshal([]string{"mounvix-operator-scrub-v1", generation, runID, targetID, p.digest})
	if e != nil {
		return nil, errors.New("invalid verification session")
	}
	h := sha256.Sum256(b)
	return &OperatorScrubSession{id: hex.EncodeToString(h[:]), target: targetID, plan: p}, nil
}

// OperatorScrubCursor is PRIVATE checkpoint state. The nested scrub cursor
// can contain path names and must not be sent to UI/logs. Store it atomically
// with private permissions; the operator sees only OperatorVerification.
type OperatorScrubCursor struct {
	Session      string      `json:"session"`
	Scan         ScrubCursor `json:"scan"`
	Verified     int         `json:"verified"`
	Disagreement int         `json:"disagreement"`
	Unknown      int         `json:"unknown"`
	Done         bool        `json:"done"`
	MAC          string      `json:"mac,omitempty"`
}

func operatorCursorMAC(c OperatorScrubCursor, key []byte) (string, error) {
	c.MAC = ""
	return privateMAC(key, "mounvix-operator-scrub-cursor-v1", c, maxOperatorCursorBytes-128)
}
func DecodeOperatorScrubCursor(r io.Reader) (OperatorScrubCursor, error) {
	var c OperatorScrubCursor
	e := decodeBoundedJSON(r, &c, maxOperatorCursorBytes)
	if e != nil {
		return OperatorScrubCursor{}, errors.New("invalid verification checkpoint")
	}
	return c, nil // authenticated by Snapshot / Step before use
}
func (p *OperatorScrubSession) cursor(c OperatorScrubCursor, key []byte) (OperatorScrubCursor, error) {
	if p == nil || len(key) < 32 {
		return OperatorScrubCursor{}, errors.New("invalid verification session")
	}
	if c.Session == "" && c.MAC == "" && c.Verified == 0 && c.Disagreement == 0 && c.Unknown == 0 && !c.Done {
		if scan, e := p.plan.cursor(c.Scan); e != nil || scan.Index != 0 || scan.Cycle != 1 || scan.Phase != "" {
			return OperatorScrubCursor{}, errors.New("invalid verification checkpoint")
		}
		return OperatorScrubCursor{Session: p.id}, nil
	}
	want, e := operatorCursorMAC(c, key)
	n := p.plan.Count()
	if e != nil || !authentic(c.MAC, want) || c.Session != p.id || c.Verified < 0 || c.Verified > n || c.Disagreement < 0 || c.Disagreement > n || c.Unknown < 0 || c.Unknown > n || c.Verified+c.Disagreement+c.Unknown > n {
		return OperatorScrubCursor{}, errors.New("invalid or stale verification checkpoint")
	}
	scan, e := p.plan.cursor(c.Scan)
	examined := c.Verified + c.Disagreement + c.Unknown
	if e != nil || c.Done && (examined != n || scan.Index != 0 || scan.Cycle != 2 || scan.Phase != "") || !c.Done && (examined >= n || scan.Cycle != 1 || scan.Index != examined) {
		return OperatorScrubCursor{}, errors.New("invalid verification cursor progress")
	}
	return c, nil
}
func (p *OperatorScrubSession) view(c OperatorScrubCursor) OperatorVerification {
	examined := c.Verified + c.Disagreement + c.Unknown
	v := OperatorVerification{Status: VerificationUnknown, Evidence: "scrub_cycle", Phase: "scrub", ManifestAuthenticated: true, Complete: c.Done, Expected: p.plan.Count(), Examined: examined, Verified: c.Verified, Disagreement: c.Disagreement, Unknown: c.Unknown, Pending: p.plan.Count() - examined}
	if v.Disagreement > 0 {
		v.Status = VerificationDisagreement
	} else if c.Done && v.Verified == v.Expected {
		v.Status = VerificationVerified
	}
	return v
}
func (p *OperatorScrubSession) Snapshot(c OperatorScrubCursor, key []byte) (OperatorVerification, error) {
	c, e := p.cursor(c, key)
	if e != nil {
		return OperatorVerification{Status: VerificationUnknown, Evidence: "scrub_cycle", Phase: "scrub"}, e
	}
	return p.view(c), nil
}
func findingStatus(s ScrubStatus) VerificationFinding {
	switch s {
	case ScrubVerified:
		return VerificationVerified
	case ScrubMissing, ScrubCorrupt, ScrubChanged, ScrubUnsafe:
		return VerificationDisagreement
	default:
		return VerificationUnknown
	}
}

// Step is read-only and caller-driven. Check must validate the authorized
// pinned target before/after a tick; Open must resolve only authorized paths
// on that root. No scheduler, restore, live data discovery or Manager wiring.
// A failed or canceled tick is discarded; prior authenticated progress stays.
func (p *OperatorScrubSession) Step(ctx context.Context, checkpoint OperatorScrubCursor, budget ScrubBudget, check func(context.Context, string) error, open ScrubOpen, key []byte) (OperatorScrubCursor, OperatorVerification, error) {
	c, e := p.cursor(checkpoint, key)
	if e != nil {
		return OperatorScrubCursor{}, OperatorVerification{Status: VerificationUnknown, Evidence: "scrub_cycle", Phase: "scrub"}, e
	}
	if ctx == nil || check == nil || open == nil || !budget.valid() {
		return checkpoint, p.view(c), errors.New("invalid verification request")
	}
	if c.Done {
		return c, p.view(c), nil
	}
	finishUnknown := func() (OperatorScrubCursor, OperatorVerification, error) {
		c.MAC, _ = operatorCursorMAC(c, key)
		v := p.view(c)
		// Previous disagreements remain evidence, but an interrupted tick can
		// never create positive verification. Failed target check is separate.
		return c, v, errors.New("verification tick unavailable")
	}
	if ctx.Err() != nil || check(ctx, p.target) != nil {
		return finishUnknown()
	}
	report, e := p.plan.Step(ctx, c.Scan, budget, open)
	if e != nil || ctx.Err() != nil || check(ctx, p.target) != nil {
		return finishUnknown()
	}
	for _, r := range report.Results {
		switch findingStatus(r.Status) {
		case VerificationVerified:
			c.Verified++
		case VerificationDisagreement:
			c.Disagreement++
		default:
			c.Unknown++
		}
	}
	c.Scan = report.Cursor
	c.Done = report.CycleComplete
	c.MAC, e = operatorCursorMAC(c, key)
	if e != nil {
		return checkpoint, OperatorVerification{Status: VerificationUnknown, Evidence: "scrub_cycle", Phase: "scrub"}, errors.New("verification checkpoint too large")
	}
	// Revalidate structural bounds before returning a report.
	if _, e = p.cursor(c, key); e != nil {
		return checkpoint, OperatorVerification{Status: VerificationUnknown, Evidence: "scrub_cycle", Phase: "scrub"}, e
	}
	v := p.view(c)
	v.LastBytesRead = report.BytesRead
	return c, v, nil
}
