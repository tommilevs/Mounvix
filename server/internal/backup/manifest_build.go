package backup

// A completed manifest is only a certificate for a caller-owned immutable
// backup generation. The caller must pin both roots, freeze writes (or use
// immutable snapshots), enumerate the exact expected file set independently,
// and keep the key and generation ID in private state. This builder neither
// copies files nor wires into legacy Manager. Revalidation detects changes
// observed during the job; it cannot provide a global filesystem snapshot.
import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

const maxBuildStateBytes = 4 << 20

type ManifestInput struct {
	Path string    `json:"path"`
	Kind ScrubKind `json:"kind"`
}

type ManifestBuilder struct {
	generation  string
	fingerprint string
	inputs      []ManifestInput
}

func NewManifestBuilder(generation string, inputs []ManifestInput) (*ManifestBuilder, error) {
	// Generation is an opaque unique ID, not a user path or secret.
	if generation == "" || len(generation) > 128 || !canonicalScrubPath(generation) || strings.Contains(generation, "/") {
		return nil, errors.New("invalid backup generation")
	}
	m := ScrubManifest{Version: 1}
	for _, i := range inputs {
		if len(m.Entries) >= maxScrubEntries {
			return nil, errors.New("manifest input limit")
		}
		m.Entries = append(m.Entries, ScrubEntry{Path: i.Path, Kind: i.Kind, SHA256: strings.Repeat("0", 64)})
	}
	p, err := NewScrubPlan(m)
	if err != nil {
		return nil, err
	}
	ordered := make([]ManifestInput, 0, len(p.entries))
	for _, i := range p.entries {
		ordered = append(ordered, ManifestInput{Path: i.Path, Kind: i.Kind})
	}
	h := sha256.Sum256([]byte("mounvix-build-v1\x00" + generation + "\x00" + p.digest))
	return &ManifestBuilder{generation: generation, fingerprint: hex.EncodeToString(h[:]), inputs: ordered}, nil
}

type ManifestPair struct {
	Source      ScrubStamp `json:"source"`
	Destination ScrubStamp `json:"destination"`
}

type ManifestBuildCursor struct {
	Plan      string         `json:"plan"`
	Index     int            `json:"index"`
	Offset    int64          `json:"offset"`
	Pair      ManifestPair   `json:"pair"`
	HashState []byte         `json:"hash_state,omitempty"`
	Entries   []ScrubEntry   `json:"entries,omitempty"`
	Pairs     []ManifestPair `json:"pairs,omitempty"`
	Recheck   int            `json:"recheck"`
	MAC       string         `json:"mac,omitempty"`
}

type AuthenticatedManifest struct {
	Generation string        `json:"generation"`
	Manifest   ScrubManifest `json:"manifest"`
	MAC        string        `json:"mac"`
}

func privateMAC(key []byte, domain string, obj any, limit int) (string, error) {
	if len(key) < 32 {
		return "", errors.New("manifest key must contain at least 32 private random bytes")
	}
	b, err := json.Marshal(obj)
	if err != nil || len(b) > limit {
		return "", errors.New("manifest state exceeds limit")
	}
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte(domain + "\x00"))
	_, _ = h.Write(b)
	return hex.EncodeToString(h.Sum(nil)), nil
}
func authentic(got, want string) bool {
	a, e := hex.DecodeString(got)
	b, f := hex.DecodeString(want)
	return e == nil && f == nil && len(a) == sha256.Size && hmac.Equal(a, b)
}
func buildMAC(c ManifestBuildCursor, key []byte) (string, error) {
	c.MAC = ""
	return privateMAC(key, "mounvix-build-cursor-v1", c, maxBuildStateBytes-128)
}
func manifestMAC(m AuthenticatedManifest, key []byte) (string, error) {
	m.MAC = ""
	return privateMAC(key, "mounvix-authenticated-manifest-v1", m, maxScrubManifestBytes+1024)
}

// DecodeAuthenticatedManifest requires the expected unique generation and
// private app key. Never derive the expected generation from the envelope.
func DecodeAuthenticatedManifest(r io.Reader, generation string, key []byte) (*ScrubPlan, error) {
	var m AuthenticatedManifest
	if err := decodeBoundedJSON(r, &m, maxScrubManifestBytes+1024); err != nil {
		return nil, err
	}
	if generation == "" || m.Generation != generation {
		return nil, errors.New("manifest generation mismatch")
	}
	want, err := manifestMAC(m, key)
	if err != nil || !authentic(m.MAC, want) {
		return nil, errors.New("manifest authentication failed")
	}
	return NewScrubPlan(m.Manifest)
}
func DecodeManifestBuildCursor(r io.Reader) (ManifestBuildCursor, error) {
	var c ManifestBuildCursor
	err := decodeBoundedJSON(r, &c, maxBuildStateBytes)
	return c, err // Step authenticates and validates before use.
}

func validPair(p ManifestPair) bool {
	return validStamp(p.Source) && validStamp(p.Destination) && p.Source.Size == p.Destination.Size && p.Source.Token != p.Destination.Token
}
func (p *ManifestBuilder) cursor(c ManifestBuildCursor, key []byte) (ManifestBuildCursor, error) {
	if c.Plan == "" && c.MAC == "" && c.Index == 0 && c.Offset == 0 && c.Pair == (ManifestPair{}) && len(c.HashState) == 0 && len(c.Entries) == 0 && len(c.Pairs) == 0 && c.Recheck == 0 {
		return ManifestBuildCursor{Plan: p.fingerprint}, nil
	}
	want, err := buildMAC(c, key)
	if err != nil || !authentic(c.MAC, want) || c.Plan != p.fingerprint || c.Index < 0 || c.Index > len(p.inputs) || len(c.Entries) != c.Index || len(c.Pairs) != c.Index || c.Recheck < 0 || c.Recheck > c.Index || (c.Index < len(p.inputs) && c.Recheck != 0) {
		return ManifestBuildCursor{}, errors.New("invalid or stale manifest checkpoint")
	}
	for i, e := range c.Entries {
		if e.Path != p.inputs[i].Path || e.Kind != p.inputs[i].Kind || !isHexDigest(e.SHA256) || !validPair(c.Pairs[i]) || e.Size != c.Pairs[i].Source.Size {
			return ManifestBuildCursor{}, errors.New("invalid completed manifest checkpoint")
		}
	}
	if c.Pair == (ManifestPair{}) {
		if c.Offset != 0 || len(c.HashState) != 0 {
			return ManifestBuildCursor{}, errors.New("invalid idle manifest checkpoint")
		}
	} else {
		if c.Index == len(p.inputs) || !validPair(c.Pair) || c.Offset < 0 || c.Offset > c.Pair.Source.Size || len(c.HashState) > 128 || (c.Offset > 0) == (len(c.HashState) == 0) {
			return ManifestBuildCursor{}, errors.New("invalid partial manifest checkpoint")
		}
		if c.Offset > 0 {
			if err := sha256.New().(encoding.BinaryUnmarshaler).UnmarshalBinary(c.HashState); err != nil {
				return ManifestBuildCursor{}, errors.New("invalid manifest hash state")
			}
		}
	}
	c.HashState = append([]byte(nil), c.HashState...)
	c.Entries = append([]ScrubEntry(nil), c.Entries...)
	c.Pairs = append([]ManifestPair(nil), c.Pairs...)
	return c, nil
}

type ManifestBuildReport struct {
	Cursor    ManifestBuildCursor    `json:"cursor"`
	BytesRead int64                  `json:"bytes_read"`
	Opened    int                    `json:"opened"`
	Manifest  *AuthenticatedManifest `json:"manifest,omitempty"`
}

func closeBuildPair(s, d ScrubReadFile) {
	if s != nil {
		_ = s.Close()
	}
	if d != nil {
		_ = d.Close()
	}
}
func readBuildPair(s, d ScrubReadFile) (ManifestPair, error) {
	a, e := s.Snapshot()
	b, f := d.Snapshot()
	p := ManifestPair{Source: a, Destination: b}
	if e != nil || f != nil || !validPair(p) {
		return ManifestPair{}, errors.New("backup pair identity, size or independence invalid")
	}
	return p, nil
}
func openBuildPair(ctx context.Context, source, destination ScrubOpen, name string) (ScrubReadFile, ScrubReadFile, error) {
	s, err := source(ctx, name)
	if err != nil || s == nil {
		closeBuildPair(s, nil)
		return nil, nil, errors.New("source unavailable")
	}
	d, err := destination(ctx, name)
	if err != nil || d == nil {
		closeBuildPair(s, d)
		return nil, nil, errors.New("destination unavailable")
	}
	return s, d, nil
}

// Step compares both files byte-for-byte, hashing the common bytes. Its
// byte budget counts both reads; open budget counts both handles. No
// manifest is emitted until every pair is verified and rechecked.
// A failure requires caller to restart the generation after diagnosis;
// never use a returned partial cursor to attest an incomplete backup.
func (p *ManifestBuilder) Step(ctx context.Context, checkpoint ManifestBuildCursor, budget ScrubBudget, source, dest ScrubOpen, key []byte) (ManifestBuildReport, error) {
	if p == nil || ctx == nil || source == nil || dest == nil || !budget.valid() || budget.MaxItems < 2 || len(key) < 32 {
		return ManifestBuildReport{}, errors.New("invalid manifest build request")
	}
	c, err := p.cursor(checkpoint, key)
	if err != nil {
		return ManifestBuildReport{}, err
	}
	if c.Index == len(p.inputs) && c.Recheck == len(p.inputs) {
		return ManifestBuildReport{}, errors.New("manifest generation already completed")
	}
	r := ManifestBuildReport{}
	finish := func(err error) (ManifestBuildReport, error) {
		c.MAC, _ = buildMAC(c, key)
		if c.MAC == "" {
			return ManifestBuildReport{}, errors.New("manifest checkpoint exceeds limit")
		}
		r.Cursor = c
		return r, err
	}
	for r.Opened+2 <= budget.MaxItems && (c.Index < len(p.inputs) || c.Recheck < len(p.inputs)) {
		if err := ctx.Err(); err != nil {
			return finish(err)
		}
		recheck := c.Index == len(p.inputs)
		n := c.Index
		if recheck {
			n = c.Recheck
		} else if budget.MaxBytes-r.BytesRead < 2 {
			break
		}
		input := p.inputs[n]
		r.Opened += 2 // conservative count, includes failed opens.
		s, d, err := openBuildPair(ctx, source, dest, input.Path)
		if err != nil {
			return ManifestBuildReport{}, err
		}
		before, err := readBuildPair(s, d)
		expected := c.Pair
		if recheck {
			expected = c.Pairs[n]
		}
		if err != nil || (expected != (ManifestPair{}) && before != expected) {
			closeBuildPair(s, d)
			return ManifestBuildReport{}, errors.New("backup pair changed or invalid")
		}
		next := c
		if !recheck {
			next.Pair = before
			h := sha256.New()
			if c.Offset > 0 {
				if err := h.(encoding.BinaryUnmarshaler).UnmarshalBinary(c.HashState); err != nil {
					closeBuildPair(s, d)
					return ManifestBuildReport{}, errors.New("invalid manifest hash checkpoint")
				}
			}
			a, b := make([]byte, scrubChunk), make([]byte, scrubChunk)
			meterReport := ScrubStepReport{BytesRead: r.BytesRead}
			meter := scrubMeter{b: budget, r: &meterReport}
			for next.Offset < before.Source.Size && meter.remaining() >= 2 {
				size := min(int64(scrubChunk), before.Source.Size-next.Offset, meter.remaining()/2)
				_, err = meter.read(ctx, s, next.Offset, a[:size])
				if err == nil {
					_, err = meter.read(ctx, d, next.Offset, b[:size])
				}
				r.BytesRead = meterReport.BytesRead
				if err != nil || !bytes.Equal(a[:size], b[:size]) {
					closeBuildPair(s, d)
					if ctx.Err() != nil {
						return finish(ctx.Err())
					}
					return ManifestBuildReport{}, errors.New("backup read or content mismatch")
				}
				_, _ = h.Write(a[:size])
				next.Offset += size
				next.HashState, _ = h.(encoding.BinaryMarshaler).MarshalBinary()
			}
			if next.Offset == before.Source.Size {
				next.Entries = append(next.Entries, ScrubEntry{Path: input.Path, Kind: input.Kind, Size: before.Source.Size, SHA256: hex.EncodeToString(h.Sum(nil))})
				next.Pairs = append(next.Pairs, before)
				next.Index++
				next.Offset = 0
				next.Pair = ManifestPair{}
				next.HashState = nil
			}
		} else {
			next.Recheck++
		}
		after, statErr := readBuildPair(s, d)
		closeS, closeD := s.Close(), d.Close()
		if statErr != nil || closeS != nil || closeD != nil || after != before {
			return ManifestBuildReport{}, errors.New("backup pair changed during verification")
		}
		if ctx.Err() != nil {
			return finish(ctx.Err())
		}
		c = next
	}
	if c.Index == len(p.inputs) && c.Recheck == len(p.inputs) {
		m := ScrubManifest{Version: 1, Entries: append([]ScrubEntry(nil), c.Entries...)}
		if _, err := NewScrubPlan(m); err != nil {
			return ManifestBuildReport{}, err
		}
		env := AuthenticatedManifest{Generation: p.generation, Manifest: m}
		env.MAC, err = manifestMAC(env, key)
		if err != nil {
			return ManifestBuildReport{}, err
		}
		r.Manifest = &env
	}
	return finish(nil)
}
