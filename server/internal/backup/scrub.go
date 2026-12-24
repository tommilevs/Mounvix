package backup

// The scrubber is a read-only foundation. Existing Manager jobs copy ordinary
// files without a checksum manifest; they cannot be called verified until a
// trusted, independently produced manifest is available. Nothing here creates,
// deletes, repairs or restores backup files.

import (
	"context"
	"crypto/sha256"
	"encoding"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxScrubManifestBytes = 1 << 20
	maxScrubEntries       = 4096
	maxScrubPathBytes     = 1024
	maxScrubStepBytes     = 64 << 20
	maxScrubStepItems     = 64
	maxScrubStepHeaders   = 256
	maxScrubArtifactSize  = 1 << 50
	maxScrubCursorBytes   = 512 << 10
	scrubChunk            = 64 << 10
)

type ScrubKind string

const (
	ScrubFileKind ScrubKind = "file"
	ScrubTarKind  ScrubKind = "tar"
)

type ScrubEntry struct {
	Path   string    `json:"path"`
	Kind   ScrubKind `json:"kind"`
	Size   int64     `json:"size"`
	SHA256 string    `json:"sha256"`
}
type ScrubManifest struct {
	Version int          `json:"version"`
	Entries []ScrubEntry `json:"entries"`
}

// A plan is immutable and sorted. Its fingerprint prevents a cursor from
// silently resuming against a different version of the manifest. The caller
// must authenticate/trust the expected digests independently of the files.
type ScrubPlan struct {
	entries []ScrubEntry
	digest  string
}

func (p *ScrubPlan) Fingerprint() string { return p.digest }
func (p *ScrubPlan) Count() int          { return len(p.entries) }

func canonicalScrubPath(s string) bool {
	if !utf8.ValidString(s) || s == "" || s == "." || len(s) > maxScrubPathBytes || strings.HasPrefix(s, "/") || path.Clean(s) != s || strings.ContainsAny(s, "\\:\x00") {
		return false
	}
	parts := strings.Split(s, "/")
	if len(parts) > 128 {
		return false
	}
	for _, part := range parts {
		if part == "" || part == ".." || part == "." || len(part) > 255 {
			return false
		}
		for _, r := range part {
			if unicode.IsControl(r) {
				return false
			}
		}
	}
	return true
}

func isHexDigest(s string) bool {
	if len(s) != sha256.Size*2 || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func NewScrubPlan(m ScrubManifest) (*ScrubPlan, error) {
	if m.Version != 1 || len(m.Entries) == 0 || len(m.Entries) > maxScrubEntries {
		return nil, errors.New("invalid or oversized scrub manifest")
	}
	entries := append([]ScrubEntry(nil), m.Entries...)
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	seen := make(map[string]bool, len(entries))
	for _, e := range entries {
		if !canonicalScrubPath(e.Path) || !isHexDigest(e.SHA256) || e.Size < 0 || e.Size > maxScrubArtifactSize || (e.Kind != ScrubFileKind && e.Kind != ScrubTarKind) {
			return nil, errors.New("invalid scrub entry")
		}
		if seen[e.Path] {
			return nil, errors.New("duplicate scrub entry")
		}
		for parent := path.Dir(e.Path); parent != "."; parent = path.Dir(parent) {
			if seen[parent] {
				return nil, errors.New("overlapping scrub entry")
			}
		}
		seen[e.Path] = true
	}
	b, err := json.Marshal(ScrubManifest{Version: 1, Entries: entries})
	if err != nil || len(b) > maxScrubManifestBytes {
		return nil, errors.New("scrub manifest exceeds size limit")
	}
	h := sha256.Sum256(b)
	return &ScrubPlan{entries: entries, digest: hex.EncodeToString(h[:])}, nil
}

func decodeBoundedJSON(r io.Reader, dst any, limit int) error {
	if r == nil {
		return errors.New("missing JSON reader")
	}
	b, err := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	if err != nil {
		return err
	}
	if len(b) > limit {
		return errors.New("JSON size limit exceeded")
	}
	decoder := json.NewDecoder(strings.NewReader(string(b)))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(dst); err != nil {
		return err
	}
	var extra json.RawMessage
	if err = decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("trailing or invalid JSON")
	}
	return nil
}
func DecodeScrubManifest(r io.Reader) (*ScrubPlan, error) {
	var m ScrubManifest
	if err := decodeBoundedJSON(r, &m, maxScrubManifestBytes); err != nil {
		return nil, err
	}
	return NewScrubPlan(m)
}

// ScrubStamp identifies the same immutable data between bounded steps. Token
// must change when a file is replaced or modified (Linux adapter includes
// device, inode and ctime). No digest is certified on a changing artifact.
type ScrubStamp struct {
	Size       int64  `json:"size"`
	ModifiedNS int64  `json:"modified_ns"`
	Token      string `json:"token"`
}

func validStamp(s ScrubStamp) bool {
	return s.Size >= 0 && s.Size <= maxScrubArtifactSize && len(s.Token) > 0 && len(s.Token) <= 256
}

// The caller owns safe path admission, e.g. an already verified volume's
// pinned root. Open must return a read-only regular file handle for this exact
// canonical path or an error. Scrub uses no filesystem path resolution itself.
type ScrubReadFile interface {
	io.ReaderAt
	Snapshot() (ScrubStamp, error)
	Close() error
}
type ScrubOpen func(context.Context, string) (ScrubReadFile, error)

// WrapScrubFile adopts an already safely opened read-only *os.File. Its
// method set cannot write the file. The Linux stamp uses real kernel metadata.
func WrapScrubFile(f *os.File) (ScrubReadFile, error) {
	if f == nil {
		return nil, errors.New("missing file")
	}
	wrapped := scrubOSFile{f: f}
	if _, err := wrapped.Snapshot(); err != nil {
		return nil, err
	}
	return wrapped, nil
}

type scrubOSFile struct{ f *os.File }

func (f scrubOSFile) ReadAt(b []byte, off int64) (int, error) { return f.f.ReadAt(b, off) }
func (f scrubOSFile) Snapshot() (ScrubStamp, error)           { return scrubFileStamp(f.f) }
func (f scrubOSFile) Close() error                            { return f.f.Close() }

type ScrubBudget struct {
	MaxBytes      int64
	MaxItems      int
	MaxTarHeaders int
}

func DefaultScrubBudget() ScrubBudget {
	return ScrubBudget{MaxBytes: 8 << 20, MaxItems: 8, MaxTarHeaders: 64}
}
func (b ScrubBudget) valid() bool {
	return b.MaxBytes >= 512 && b.MaxBytes <= maxScrubStepBytes && b.MaxItems > 0 && b.MaxItems <= maxScrubStepItems && b.MaxTarHeaders > 0 && b.MaxTarHeaders <= maxScrubStepHeaders
}

type ScrubStatus string

const (
	ScrubVerified    ScrubStatus = "verified"
	ScrubMissing     ScrubStatus = "missing"
	ScrubCorrupt     ScrubStatus = "corrupt"
	ScrubChanged     ScrubStatus = "changed"
	ScrubUnavailable ScrubStatus = "unavailable"
	ScrubUnsafe      ScrubStatus = "unsafe"
	ScrubUnsupported ScrubStatus = "unsupported"
)

type ScrubResult struct {
	Path   string      `json:"path"`
	Status ScrubStatus `json:"status"`
	Reason string      `json:"reason,omitempty"`
}

// Cursor state may contain private manifest paths. Store only in trusted,
// access-controlled state. The checksum detects accidental checkpoint damage,
// not malicious modification; expected digests require a trusted manifest.
type ScrubCursor struct {
	Plan         string           `json:"plan"`
	Cycle        uint64           `json:"cycle"`
	Index        int              `json:"index"`
	Phase        string           `json:"phase,omitempty"`
	Offset       int64            `json:"offset,omitempty"`
	Stamp        ScrubStamp       `json:"stamp"`
	HashState    []byte           `json:"hash_state,omitempty"`
	TarSeen      []scrubTarMember `json:"tar_seen,omitempty"`
	TarNameBytes int              `json:"tar_name_bytes,omitempty"`
	TarTailBytes int64            `json:"tar_tail_bytes,omitempty"`
	Checksum     string           `json:"checksum,omitempty"`
}

func cloneCursor(c ScrubCursor) ScrubCursor {
	c.HashState = append([]byte(nil), c.HashState...)
	c.TarSeen = append([]scrubTarMember(nil), c.TarSeen...)
	return c
}
func cursorDigest(c ScrubCursor) (string, error) {
	c.Checksum = ""
	b, err := json.Marshal(c)
	if err != nil || len(b) > maxScrubCursorBytes {
		return "", errors.New("oversized scrub checkpoint")
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}
func sealCursor(c ScrubCursor) ScrubCursor {
	// Structural limits below guarantee a bounded serializable checkpoint.
	c.Checksum, _ = cursorDigest(c)
	return c
}
func DecodeScrubCursor(r io.Reader) (ScrubCursor, error) {
	var c ScrubCursor
	if err := decodeBoundedJSON(r, &c, maxScrubCursorBytes); err != nil {
		return ScrubCursor{}, err
	}
	h, err := cursorDigest(c)
	if err != nil || h != c.Checksum {
		return ScrubCursor{}, errors.New("invalid scrub checkpoint checksum")
	}
	return c, nil
}
func (p *ScrubPlan) cursor(c ScrubCursor) (ScrubCursor, error) {
	if c.Plan == "" && c.Checksum == "" && c.Cycle == 0 && c.Index == 0 && c.Phase == "" && c.Offset == 0 && c.Stamp == (ScrubStamp{}) && len(c.HashState) == 0 && len(c.TarSeen) == 0 && c.TarNameBytes == 0 && c.TarTailBytes == 0 {
		return ScrubCursor{Plan: p.digest, Cycle: 1}, nil
	}
	h, err := cursorDigest(c)
	if err != nil || h != c.Checksum || c.Plan != p.digest || c.Cycle == 0 || c.Index < 0 || c.Index >= len(p.entries) {
		return ScrubCursor{}, errors.New("invalid or stale scrub checkpoint")
	}
	e := p.entries[c.Index]
	noTar := len(c.TarSeen) == 0 && c.TarNameBytes == 0 && c.TarTailBytes == 0
	switch c.Phase {
	case "":
		if c.Offset != 0 || c.Stamp != (ScrubStamp{}) || len(c.HashState) != 0 || !noTar {
			return ScrubCursor{}, errors.New("invalid idle scrub checkpoint")
		}
	case "hash":
		if !validStamp(c.Stamp) || c.Stamp.Size != e.Size || c.Offset < 0 || c.Offset > e.Size || !noTar ||
			(c.Offset == 0 && len(c.HashState) != 0) || (c.Offset > 0 && (len(c.HashState) == 0 || len(c.HashState) > 128)) {
			return ScrubCursor{}, errors.New("invalid hash scrub checkpoint")
		}
		if c.Offset > 0 {
			hash := sha256.New()
			if err := hash.(encoding.BinaryUnmarshaler).UnmarshalBinary(c.HashState); err != nil {
				return ScrubCursor{}, errors.New("invalid scrub hash state")
			}
		}
	case "tar", "tar_tail":
		if e.Kind != ScrubTarKind || !validStamp(c.Stamp) || c.Stamp.Size != e.Size || c.Offset < 0 || c.Offset > e.Size || len(c.HashState) != 0 || !validTarCheckpoint(c) {
			return ScrubCursor{}, errors.New("invalid tar scrub checkpoint")
		}
	default:
		return ScrubCursor{}, errors.New("unknown scrub checkpoint phase")
	}
	return cloneCursor(c), nil
}

type ScrubStepReport struct {
	Cursor        ScrubCursor   `json:"cursor"`
	Results       []ScrubResult `json:"results"`
	BytesRead     int64         `json:"bytes_read"`
	Opened        int           `json:"opened"`
	TarHeaders    int           `json:"tar_headers"`
	CycleComplete bool          `json:"cycle_complete"`
}

func verdict(e ScrubEntry, status ScrubStatus, reason string) *ScrubResult {
	return &ScrubResult{Path: e.Path, Status: status, Reason: reason}
}

func advanceCursor(p *ScrubPlan, c ScrubCursor) (ScrubCursor, bool) {
	next := c.Index + 1
	cycle := c.Cycle
	wrapped := next >= len(p.entries)
	if wrapped {
		next = 0
		if cycle == ^uint64(0) {
			cycle = 1
		} else {
			cycle++
		}
	}
	return ScrubCursor{Plan: p.digest, Cycle: cycle, Index: next}, wrapped
}

type scrubMeter struct {
	b ScrubBudget
	r *ScrubStepReport
}

func (m scrubMeter) remaining() int64 { return m.b.MaxBytes - m.r.BytesRead }
func (m scrubMeter) read(ctx context.Context, f ScrubReadFile, off int64, b []byte) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if int64(len(b)) > m.remaining() {
		return false, errors.New("internal scrub budget exceeded")
	}
	n, err := f.ReadAt(b, off)
	// Treat impossible counts as an unavailable reader, never make a
	// hash claim based on untrusted ReaderAt output.
	if n < 0 || n > len(b) {
		return false, errors.New("invalid scrub reader count")
	}
	m.r.BytesRead += int64(n)
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	if n != len(b) {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return true, io.ErrUnexpectedEOF
		}
		return false, errors.New("scrub read incomplete")
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	return false, nil
}

func scrubHash(ctx context.Context, f ScrubReadFile, e ScrubEntry, c *ScrubCursor, m scrubMeter) (*ScrubResult, error) {
	h := sha256.New()
	if c.Offset > 0 {
		if err := h.(encoding.BinaryUnmarshaler).UnmarshalBinary(c.HashState); err != nil {
			return nil, err
		}
	}
	buf := make([]byte, scrubChunk)
	for c.Offset < e.Size && m.remaining() > 0 {
		n := min(int64(len(buf)), e.Size-c.Offset, m.remaining())
		truncated, err := m.read(ctx, f, c.Offset, buf[:int(n)])
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if truncated {
				return verdict(e, ScrubCorrupt, "truncated"), nil
			}
			return verdict(e, ScrubUnavailable, "read_error"), nil
		}
		_, _ = h.Write(buf[:int(n)])
		c.Offset += n
		c.HashState, _ = h.(encoding.BinaryMarshaler).MarshalBinary()
	}
	if c.Offset < e.Size {
		return nil, nil
	}
	if hex.EncodeToString(h.Sum(nil)) != e.SHA256 {
		return verdict(e, ScrubCorrupt, "checksum_mismatch"), nil
	}
	if e.Kind == ScrubFileKind {
		return verdict(e, ScrubVerified, ""), nil
	}
	// The raw archive checksum matched. A second bounded metadata pass is
	// required before claiming that a tar is structurally safe.
	c.Phase = "tar"
	c.Offset = 0
	c.HashState = nil
	return nil, nil
}

// Step performs bounded read-only work, returns a sealed next cursor, and
// rotates to the next item after every terminal finding. A changing or missing
// file is revisited on the next cycle. Stable large files are hashed across
// steps. Cancellation returns both the safe checkpoint and context error.
func (p *ScrubPlan) Step(ctx context.Context, checkpoint ScrubCursor, budget ScrubBudget, open ScrubOpen) (ScrubStepReport, error) {
	if p == nil || len(p.entries) == 0 || ctx == nil || open == nil || !budget.valid() {
		return ScrubStepReport{}, errors.New("invalid scrub request or budget")
	}
	c, err := p.cursor(checkpoint)
	if err != nil {
		return ScrubStepReport{}, err
	}
	report := ScrubStepReport{Results: []ScrubResult{}}
	m := scrubMeter{b: budget, r: &report}
	finish := func(err error) (ScrubStepReport, error) {
		report.Cursor = sealCursor(c)
		if report.Cursor.Checksum == "" {
			return ScrubStepReport{}, errors.New("scrub checkpoint exceeds limit")
		}
		return report, err
	}
	for report.Opened < budget.MaxItems && m.remaining() > 0 && !report.CycleComplete {
		if err = ctx.Err(); err != nil {
			return finish(err)
		}
		e := p.entries[c.Index]
		report.Opened++
		f, err := open(ctx, e.Path)
		var result *ScrubResult
		working := cloneCursor(c)
		if err != nil || f == nil {
			if f != nil {
				_ = f.Close()
			}
			if ctx.Err() != nil {
				return finish(ctx.Err())
			}
			if errors.Is(err, os.ErrNotExist) {
				result = verdict(e, ScrubMissing, "missing")
			} else {
				result = verdict(e, ScrubUnavailable, "open_error")
			}
		} else {
			before, statErr := f.Snapshot()
			if statErr != nil || !validStamp(before) {
				result = verdict(e, ScrubUnavailable, "identity_unavailable")
			} else if c.Phase != "" && c.Stamp != before {
				result = verdict(e, ScrubChanged, "changed_since_checkpoint")
			} else if before.Size != e.Size {
				result = verdict(e, ScrubCorrupt, "size_mismatch")
			} else {
				if working.Phase == "" {
					working.Phase = "hash"
					working.Stamp = before
				}
				if working.Phase == "hash" {
					result, err = scrubHash(ctx, f, e, &working, m)
				}
				if err == nil && result == nil && (working.Phase == "tar" || working.Phase == "tar_tail") {
					result, err = scrubTar(ctx, f, e, &working, m)
				}
			}
			after, afterErr := f.Snapshot()
			closeErr := f.Close()
			if afterErr != nil || closeErr != nil || !validStamp(after) {
				result = verdict(e, ScrubUnavailable, "identity_unavailable")
			} else if statErr == nil && validStamp(before) && before != after {
				result = verdict(e, ScrubChanged, "changed_during_step")
			}
			if err != nil && ctx.Err() == nil {
				return finish(err)
			}
			if ctx.Err() != nil {
				// Do not advance to a verdict based on canceled I/O. Only keep
				// partial progress when both descriptor stamps agree.
				if statErr == nil && afterErr == nil && closeErr == nil && validStamp(before) && before == after && result == nil {
					c = working
				}
				return finish(ctx.Err())
			}
		}
		if result == nil {
			c = working
			// Budget/preemption left this artifact pending; next tick resumes.
			break
		}
		report.Results = append(report.Results, *result)
		c, report.CycleComplete = advanceCursor(p, c)
	}
	return finish(nil)
}
