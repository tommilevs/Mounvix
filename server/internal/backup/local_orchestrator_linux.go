package backup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sort"
)

const maxLocalPlanFiles = 256
const maxLocalCheckpoint = 2 << 20

type LocalBackupInput struct {
	ManifestInput
	Size int64 `json:"size"`
}
type LocalBackupPlan struct {
	id, source, target string
	inputs             []LocalBackupInput
	builder            *ManifestBuilder
}

// Source/target identities are opaque caller-verified generation/root IDs,
// not credentials. The caller supplies a trusted COMPLETE inventory from
// immutable source snapshot, including exact expected sizes. The inventory
// is never inferred from destination files. Generation must be unique.
func NewLocalBackupPlan(generation, sourceID, targetID string, inventory []LocalBackupInput) (*LocalBackupPlan, error) {
	if generation == "" || sourceID == "" || targetID == "" || sourceID == targetID || len(generation) > 128 || len(sourceID) > 256 || len(targetID) > 256 || len(inventory) == 0 || len(inventory) > maxLocalPlanFiles {
		return nil, errors.New("invalid local backup identity or inventory")
	}
	in := append([]LocalBackupInput(nil), inventory...)
	sort.Slice(in, func(i, j int) bool { return in[i].Path < in[j].Path })
	manifestInputs := make([]ManifestInput, len(in))
	for i, e := range in {
		if e.Size < 0 || e.Size > maxVerifiedCopyBytes {
			return nil, errors.New("local backup file size exceeds stage limit")
		}
		manifestInputs[i] = e.ManifestInput
	}
	b, e := json.Marshal(struct {
		Generation, Source, Target string
		Inputs                     []LocalBackupInput
	}{generation, sourceID, targetID, in})
	if e != nil {
		return nil, e
	}
	hash := sha256.Sum256(append([]byte("mounvix-local-plan-v1\x00"), b...))
	id := hex.EncodeToString(hash[:])
	builder, e := NewManifestBuilder(id, manifestInputs)
	if e != nil {
		return nil, e
	}
	return &LocalBackupPlan{id: id, source: sourceID, target: targetID, inputs: in, builder: builder}, nil
}

// GenerationID is the independently expected, identity+inventory-bound
// generation for DecodeAuthenticatedManifest.
func (p *LocalBackupPlan) GenerationID() string { return p.id }

type LocalBackupAccess struct {
	// Check must confirm the same verified pinned source/destination roots.
	// No ambient path fallback, untrusted writers, nested mounts or writes to
	// source/destination from other jobs. All callbacks belong to one generation.
	Check       func(context.Context, string, string) error
	Source      ScrubOpen
	Destination ScrubOpen
	// Parents returns owned, pinned exact destination parent and private
	// per-destination receipt directory. Step closes both; no mkdir here.
	Parents func(context.Context, string) (*os.Root, *os.Root, error)
}
type LocalBackupBudget struct {
	MaxFiles     int
	MaxDataBytes int64 // upper bound data transfer: <=4*sum(file size), excludes metadata
	Verify       ScrubBudget
}

func DefaultLocalBackupBudget() LocalBackupBudget {
	return LocalBackupBudget{MaxFiles: 2, MaxDataBytes: 32 << 20, Verify: DefaultScrubBudget()}
}

type LocalBackupCursor struct {
	Plan     string                `json:"plan"`
	Receipts []VerifiedCopyReceipt `json:"receipts,omitempty"`
	Verify   ManifestBuildCursor   `json:"verify"`
	Done     bool                  `json:"done"`
	MAC      string                `json:"mac,omitempty"`
}

func localCursorMAC(c LocalBackupCursor, key []byte) (string, error) {
	c.MAC = ""
	return privateMAC(key, "mounvix-local-backup-cursor-v1", c, maxLocalCheckpoint-128)
}
func DecodeLocalBackupCursor(r io.Reader) (LocalBackupCursor, error) {
	var c LocalBackupCursor
	err := decodeBoundedJSON(r, &c, maxLocalCheckpoint)
	return c, err // Step authenticates before use.
}
func (p *LocalBackupPlan) cursor(c LocalBackupCursor, key []byte) (LocalBackupCursor, error) {
	if c.Plan == "" && c.MAC == "" && len(c.Receipts) == 0 && c.Verify.Plan == "" && c.Verify.MAC == "" && !c.Done {
		// Disallow smuggled inner partial state even for an ostensibly empty cursor.
		if _, e := p.builder.cursor(c.Verify, key); e != nil {
			return LocalBackupCursor{}, e
		}
		return LocalBackupCursor{Plan: p.id}, nil
	}
	mac, e := localCursorMAC(c, key)
	if e != nil || !authentic(c.MAC, mac) || c.Plan != p.id || c.Done || len(c.Receipts) > len(p.inputs) {
		return LocalBackupCursor{}, errors.New("invalid, stale or completed backup cursor")
	}
	for i, r := range c.Receipts {
		input := p.inputs[i]
		want, e := receiptMAC(r, key)
		if e != nil || !authentic(r.MAC, want) || r.Generation != p.id || r.Entry.Path != input.Path || r.Entry.Kind != input.Kind || r.Entry.Size != input.Size || !validPair(r.Pair) || r.Pair.Source.Size != input.Size || !isHexDigest(r.Entry.SHA256) {
			return LocalBackupCursor{}, errors.New("invalid backup receipt checkpoint")
		}
	}
	if len(c.Receipts) < len(p.inputs) && c.Verify.Plan != "" {
		return LocalBackupCursor{}, errors.New("verification before copy completion")
	}
	if _, e := p.builder.cursor(c.Verify, key); e != nil {
		return LocalBackupCursor{}, e
	}
	c.Receipts = append([]VerifiedCopyReceipt(nil), c.Receipts...)
	return c, nil
}

type LocalBackupReport struct {
	Cursor            LocalBackupCursor      `json:"cursor"`
	Status            string                 `json:"status"`
	Path              string                 `json:"path,omitempty"`
	Files             int                    `json:"files"`
	DataBudgetUsed    int64                  `json:"data_budget_used"`
	VerifiedBytesRead int64                  `json:"verified_bytes_read"`
	Manifest          *AuthenticatedManifest `json:"manifest,omitempty"`
}

// Watch source/destination stamps even when inner stage returns opaque error.
// For copy, first stamp must match inventory and remains fixed; final verify
// pins both stamps to the authenticated receipts.
type observedFile struct {
	ScrubReadFile
	expected *ScrubStamp
	size     int64
	changed  *bool
}

func (f observedFile) Snapshot() (ScrubStamp, error) {
	s, e := f.ScrubReadFile.Snapshot()
	if e != nil || !validStamp(s) {
		return ScrubStamp{}, errors.New("backup stamp unavailable")
	}
	if s.Size != f.size || (*f.expected != (ScrubStamp{}) && s != *f.expected) {
		*f.changed = true
		return ScrubStamp{}, errors.New("backup stamp changed")
	}
	*f.expected = s
	return s, nil
}
func watchedOpen(open ScrubOpen, expected *ScrubStamp, size int64, changed *bool) ScrubOpen {
	return func(ctx context.Context, name string) (ScrubReadFile, error) {
		f, e := open(ctx, name)
		if e != nil || f == nil {
			return f, e
		}
		return observedFile{ScrubReadFile: f, expected: expected, size: size, changed: changed}, nil
	}
}

// Step performs either a bounded copy batch or a bounded read-only verification
// tick. Failed item is never advanced and a partial generation never yields
// a manifest. Caller atomically persists the HMAC cursor in private state.
// Receipt-based retry rechecks content; no deletion, restore, remote or legacy
// Manager wiring. The completed authenticated manifest is returned only after
// all files are copied/verified and rechecked against exact receipt stamps.
func (p *LocalBackupPlan) Step(ctx context.Context, checkpoint LocalBackupCursor, budget LocalBackupBudget, access LocalBackupAccess, key []byte) (LocalBackupReport, error) {
	if p == nil || ctx == nil || access.Check == nil || access.Source == nil || access.Destination == nil || access.Parents == nil || len(key) < 32 || budget.MaxFiles < 1 || budget.MaxFiles > 8 || budget.MaxDataBytes < 0 || budget.MaxDataBytes > 4*maxVerifiedCopyBytes || !budget.Verify.valid() || budget.Verify.MaxItems < 2 {
		return LocalBackupReport{}, errors.New("invalid local backup request or budget")
	}
	c, e := p.cursor(checkpoint, key)
	if e != nil {
		return LocalBackupReport{}, e
	}
	r := LocalBackupReport{Status: "pending"}
	finish := func(status string, err error) (LocalBackupReport, error) {
		c.MAC, _ = localCursorMAC(c, key)
		if c.MAC == "" {
			return LocalBackupReport{}, errors.New("local backup checkpoint too large")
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
			return errors.New("backup root identity unavailable")
		}
		return nil
	}
	if e := check(); e != nil {
		return finish("unknown", e)
	}
	if len(c.Receipts) < len(p.inputs) {
		for len(c.Receipts) < len(p.inputs) && r.Files < budget.MaxFiles {
			entry := p.inputs[len(c.Receipts)]
			r.Path = entry.Path
			if 4*entry.Size > budget.MaxDataBytes-r.DataBudgetUsed {
				if r.Files == 0 {
					return finish("budget_too_small", errors.New("next file exceeds step data budget"))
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
				return finish("unknown", errors.New("backup parent unavailable"))
			}
			var expected ScrubStamp
			changed := false
			r.DataBudgetUsed += 4 * entry.Size
			receipt, e := VerifiedCopyStage(ctx, VerifiedCopyRequest{TargetType: "local", Generation: p.id, Entry: entry.ManifestInput, MaxBytes: entry.Size}, watchedOpen(access.Source, &expected, entry.Size, &changed), dest, receipts, key)
			dErr, rErr := dest.Close(), receipts.Close()
			if changed {
				return finish("changed", errors.New("source differs from backup inventory or changed"))
			}
			if errors.Is(e, ErrVerifiedConflict) {
				return finish("conflict", e)
			}
			if e != nil || dErr != nil || rErr != nil {
				return finish("unknown", errors.New("verified copy failed"))
			}
			if e := check(); e != nil {
				return finish("unknown", e)
			}
			if receipt.Entry.Size != entry.Size || receipt.Pair.Source != expected {
				return finish("changed", errors.New("source changed"))
			}
			c.Receipts = append(c.Receipts, receipt)
			r.Files++
		}
		r.Path = ""
		return finish("pending", nil)
	}
	// Content recheck uses previously authenticated receipts as immutable stamp
	// expectations. No new file opens for writing in this phase.
	byName := make(map[string]int, len(p.inputs))
	for i, in := range p.inputs {
		byName[in.Path] = i
	}
	changed := false
	watch := func(open ScrubOpen, source bool) ScrubOpen {
		return func(ctx context.Context, name string) (ScrubReadFile, error) {
			i, ok := byName[name]
			if !ok {
				return nil, errors.New("unexpected inventory path")
			}
			expected := c.Receipts[i].Pair.Destination
			if source {
				expected = c.Receipts[i].Pair.Source
			}
			return watchedOpen(open, &expected, p.inputs[i].Size, &changed)(ctx, name)
		}
	}
	verify, e := p.builder.Step(ctx, c.Verify, budget.Verify, watch(access.Source, true), watch(access.Destination, false), key)
	r.VerifiedBytesRead = verify.BytesRead
	if changed {
		return finish("changed", errors.New("verified backup pair changed since receipt"))
	}
	if e != nil {
		return finish("unknown", errors.New("read-only manifest verification incomplete"))
	}
	if e := check(); e != nil {
		return finish("unknown", e)
	}
	if verify.Manifest == nil {
		c.Verify = verify.Cursor
		return finish("pending", nil)
	}
	if len(verify.Manifest.Manifest.Entries) != len(c.Receipts) {
		return finish("unknown", errors.New("manifest inventory mismatch"))
	}
	for i, entry := range verify.Manifest.Manifest.Entries {
		if entry != c.Receipts[i].Entry {
			return finish("changed", errors.New("manifest digest differs from receipt"))
		}
	}
	c.Verify = verify.Cursor
	c.Done = true
	r.Manifest = verify.Manifest
	return finish("complete", nil)
}
