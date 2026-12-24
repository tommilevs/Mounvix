package backup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
)

// RestoreRehearsalPlan is intentionally separate from Manager.Restore. It
// restores verified artifacts as files; safe tar artifacts are copied intact,
// never extracted. Caller authorizes a NEW private disposable target, pins
// source/target identities and freezes both for this rehearsal. No source
// mutation, overwrite, automatic deletion or cleanup of published artifacts.
type RestoreRehearsalPlan struct {
	id, source, target string
	plan               *ScrubPlan
}

func NewRestoreRehearsalPlan(manifest io.Reader, generation, sourceID, targetID string, key []byte) (*RestoreRehearsalPlan, error) {
	if generation == "" || sourceID == "" || targetID == "" || sourceID == targetID || len(sourceID) > 256 || len(targetID) > 256 || len(key) < 32 {
		return nil, errors.New("invalid restore rehearsal identity")
	}
	p, e := DecodeAuthenticatedManifest(manifest, generation, key)
	if e != nil {
		return nil, e
	}
	if len(p.entries) > maxLocalPlanFiles {
		return nil, errors.New("restore rehearsal inventory too large")
	}
	for _, entry := range p.entries {
		if entry.Size > maxVerifiedCopyBytes {
			return nil, errors.New("restore rehearsal file exceeds stage limit")
		}
	}
	b, e := json.Marshal([]string{"mounvix-restore-v1", generation, p.digest, sourceID, targetID})
	if e != nil {
		return nil, e
	}
	h := sha256.Sum256(b)
	return &RestoreRehearsalPlan{id: hex.EncodeToString(h[:]), source: sourceID, target: targetID, plan: p}, nil
}

type RestoreRehearsalAccess struct {
	LocalBackupAccess
	// AdmitEmpty must verify the authorized pinned disposable destination is
	// empty of files (and separate from live data and backup source). Required
	// throughout preflight. It is not called after a restore phase begins;
	// publication may have happened just before a checkpoint was persisted.
	// Check must continue to verify the same authorized target on every tick.
	AdmitEmpty func(context.Context, string) error
}
type RestoreRehearsalCursor struct {
	Plan         string                `json:"plan"`
	Phase        string                `json:"phase"`
	SourceStamps []ScrubStamp          `json:"source_stamps,omitempty"`
	Receipts     []VerifiedCopyReceipt `json:"receipts,omitempty"`
	FinalChecked int                   `json:"final_checked"`
	Scan         ScrubCursor           `json:"scan"`
	MAC          string                `json:"mac,omitempty"`
}

func restoreMAC(c RestoreRehearsalCursor, key []byte) (string, error) {
	c.MAC = ""
	return privateMAC(key, "mounvix-restore-rehearsal-cursor-v1", c, maxLocalCheckpoint-128)
}
func DecodeRestoreRehearsalCursor(r io.Reader) (RestoreRehearsalCursor, error) {
	var c RestoreRehearsalCursor
	e := decodeBoundedJSON(r, &c, maxLocalCheckpoint)
	return c, e // Step authenticates and validates all state before use.
}
func (p *RestoreRehearsalPlan) cursor(c RestoreRehearsalCursor, key []byte) (RestoreRehearsalCursor, error) {
	n := len(p.plan.entries)
	if c.Plan == "" && c.Phase == "" && c.MAC == "" && len(c.SourceStamps) == 0 && len(c.Receipts) == 0 && c.FinalChecked == 0 {
		if scan, e := p.plan.cursor(c.Scan); e != nil || scan.Index != 0 || scan.Cycle != 1 || scan.Phase != "" {
			return RestoreRehearsalCursor{}, errors.New("invalid empty restore cursor")
		}
		return RestoreRehearsalCursor{Plan: p.id, Phase: "preflight"}, nil
	}
	want, e := restoreMAC(c, key)
	if e != nil || !authentic(c.MAC, want) || c.Plan != p.id || len(c.SourceStamps) > n || len(c.Receipts) > len(c.SourceStamps) || c.FinalChecked < 0 || c.FinalChecked > len(c.Receipts) {
		return RestoreRehearsalCursor{}, errors.New("invalid or stale restore cursor")
	}
	for i, s := range c.SourceStamps {
		if !validStamp(s) || s.Size != p.plan.entries[i].Size {
			return RestoreRehearsalCursor{}, errors.New("invalid source verification state")
		}
	}
	for i, r := range c.Receipts {
		mac, e := receiptMAC(r, key)
		if e != nil || !authentic(r.MAC, mac) || r.Generation != p.id || r.Entry != p.plan.entries[i] || r.Pair.Source != c.SourceStamps[i] || !validPair(r.Pair) {
			return RestoreRehearsalCursor{}, errors.New("invalid restore receipt")
		}
	}
	scan, e := p.plan.cursor(c.Scan)
	if e != nil || scan.Cycle != 1 {
		return RestoreRehearsalCursor{}, errors.New("invalid restore scan state")
	}
	switch c.Phase {
	case "preflight":
		if len(c.SourceStamps) >= n || len(c.Receipts) != 0 || c.FinalChecked != 0 || scan.Index != len(c.SourceStamps) {
			return RestoreRehearsalCursor{}, errors.New("invalid preflight cursor")
		}
	case "copy":
		if len(c.SourceStamps) != n || len(c.Receipts) >= n || c.FinalChecked != 0 || scan.Index != 0 || scan.Phase != "" {
			return RestoreRehearsalCursor{}, errors.New("invalid restore copy cursor")
		}
	case "final":
		if len(c.SourceStamps) != n || len(c.Receipts) != n || c.FinalChecked >= n || scan.Index != c.FinalChecked {
			return RestoreRehearsalCursor{}, errors.New("invalid restore readback cursor")
		}
	default:
		return RestoreRehearsalCursor{}, errors.New("completed or invalid restore phase")
	}
	c.SourceStamps = append([]ScrubStamp(nil), c.SourceStamps...)
	c.Receipts = append([]VerifiedCopyReceipt(nil), c.Receipts...)
	return c, nil
}

type RestoreRehearsalReport struct {
	Cursor            RestoreRehearsalCursor `json:"cursor"`
	Status            string                 `json:"status"`
	Path              string                 `json:"path,omitempty"`
	Copied            int                    `json:"copied"`
	DataBudgetUsed    int64                  `json:"data_budget_used"`
	VerifiedBytesRead int64                  `json:"verified_bytes_read"`
	// Per-file terminal finding for the current tick. Complete is only true
	// after preflight of all source artifacts, verified copy, and final scrub.
	Result   *ScrubResult `json:"result,omitempty"`
	Complete bool         `json:"complete"`
}

// Step handles one bounded preflight/final scrub item or one bounded copy
// batch, with phase transitions returned separately for durable checkpointing.
// Caller must atomically save cursor in private state before next tick.
func (p *RestoreRehearsalPlan) Step(ctx context.Context, checkpoint RestoreRehearsalCursor, budget LocalBackupBudget, access RestoreRehearsalAccess, key []byte) (RestoreRehearsalReport, error) {
	if p == nil || ctx == nil || access.Check == nil || access.AdmitEmpty == nil || access.Source == nil || access.Destination == nil || access.Parents == nil || len(key) < 32 || budget.MaxFiles < 1 || budget.MaxFiles > 8 || budget.MaxDataBytes < 0 || budget.MaxDataBytes > 4*maxVerifiedCopyBytes || !budget.Verify.valid() {
		return RestoreRehearsalReport{}, errors.New("invalid restore rehearsal request")
	}
	c, e := p.cursor(checkpoint, key)
	if e != nil {
		return RestoreRehearsalReport{}, e
	}
	r := RestoreRehearsalReport{}
	finish := func(status string, err error) (RestoreRehearsalReport, error) {
		c.MAC, _ = restoreMAC(c, key)
		if c.MAC == "" {
			return RestoreRehearsalReport{}, errors.New("restore cursor exceeds limit")
		}
		r.Cursor = c
		r.Status = status
		return r, err
	}
	check := func() error {
		if e := ctx.Err(); e != nil {
			return e
		}
		if e := access.Check(ctx, p.source, p.target); e != nil {
			return errors.New("restore root identity unavailable")
		}
		if c.Phase == "preflight" {
			if e := access.AdmitEmpty(ctx, p.target); e != nil {
				return errors.New("restore target not proven new and empty")
			}
		}
		return nil
	}
	if e := check(); e != nil {
		return finish("unknown", e)
	}
	if c.Phase == "copy" {
		for len(c.Receipts) < len(p.plan.entries) && r.Copied < budget.MaxFiles {
			i := len(c.Receipts)
			entry := p.plan.entries[i]
			r.Path = entry.Path
			if 4*entry.Size > budget.MaxDataBytes-r.DataBudgetUsed {
				if r.Copied == 0 {
					return finish("budget_too_small", errors.New("restore file exceeds step budget"))
				}
				break
			}
			if e := check(); e != nil {
				return finish("unknown", e)
			}
			dest, receipts, e := access.Parents(ctx, entry.Path)
			if e != nil || dest == nil || receipts == nil {
				if dest != nil {
					_ = dest.Close()
				}
				if receipts != nil {
					_ = receipts.Close()
				}
				return finish("unknown", errors.New("restore parent unavailable"))
			}
			expected := c.SourceStamps[i]
			changed := false
			r.DataBudgetUsed += 4 * entry.Size
			receipt, e := VerifiedCopyStage(ctx, VerifiedCopyRequest{TargetType: "local", Generation: p.id, Entry: ManifestInput{entry.Path, entry.Kind}, MaxBytes: entry.Size}, watchedOpen(access.Source, &expected, entry.Size, &changed), dest, receipts, key)
			de, re := dest.Close(), receipts.Close()
			if changed {
				return finish("changed", errors.New("restore source changed since authenticated preflight"))
			}
			if errors.Is(e, ErrVerifiedConflict) {
				return finish("conflict", e)
			}
			if e != nil || de != nil || re != nil {
				return finish("unknown", errors.New("restore stage failed"))
			}
			if receipt.Entry != entry || receipt.Pair.Source != c.SourceStamps[i] {
				return finish("corrupt", errors.New("restore receipt differs from authenticated manifest"))
			}
			if e := check(); e != nil {
				return finish("unknown", e)
			}
			c.Receipts = append(c.Receipts, receipt)
			r.Copied++
		}
		if len(c.Receipts) == len(p.plan.entries) {
			c.Phase = "final"
		}
		r.Path = ""
		return finish("pending", nil)
	}
	i := len(c.SourceStamps)
	open := access.Source
	var expected ScrubStamp
	if c.Phase == "final" {
		i = c.FinalChecked
		open = access.Destination
		expected = c.Receipts[i].Pair.Destination
	}
	entry := p.plan.entries[i]
	r.Path = entry.Path
	changed := false
	b := budget.Verify
	b.MaxItems = 1 // associate exact stamp with one result
	report, e := p.plan.Step(ctx, c.Scan, b, watchedOpen(open, &expected, entry.Size, &changed))
	r.VerifiedBytesRead = report.BytesRead
	if changed {
		return finish("changed", errors.New("restore verification stamp changed"))
	}
	if e != nil {
		return finish("unknown", errors.New("restore scan incomplete"))
	}
	if e := check(); e != nil {
		return finish("unknown", e)
	}
	if len(report.Results) == 0 {
		c.Scan = report.Cursor
		return finish("pending", nil)
	}
	if len(report.Results) != 1 || report.Results[0].Path != entry.Path {
		return finish("unknown", errors.New("restore scan inventory mismatch"))
	}
	finding := report.Results[0]
	r.Result = &finding
	if finding.Status != ScrubVerified {
		return finish(string(finding.Status), errors.New("restore artifact failed verification"))
	}
	if !validStamp(expected) || expected.Size != entry.Size {
		return finish("unknown", errors.New("restore artifact stamp unavailable"))
	}
	if c.Phase == "preflight" {
		c.SourceStamps = append(c.SourceStamps, expected)
	} else {
		c.FinalChecked++
	}
	c.Scan = report.Cursor
	if report.CycleComplete {
		if c.Phase == "preflight" && len(c.SourceStamps) == len(p.plan.entries) {
			c.Phase = "copy"
			c.Scan = ScrubCursor{}
		}
		if c.Phase == "final" && c.FinalChecked == len(p.plan.entries) {
			c.Phase = "complete"
			r.Complete = true
			return finish("complete", nil)
		}
	}
	return finish("pending", nil)
}
