package plugins

// Future built-in bounded local scrub admission contract. Existing JobManager
// accepts only plugin/rclone/package, none of which proves this scope. This
// reserved kind is intentionally NOT registered or accepted by normalizeJobRequest.
import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/backup"
	"github.com/tommilevs/Mounvix/server/internal/sysbusy"
)

const LocalScrubKind = "local.scrub"
const LocalScrubJobID = "local.scrub.step"
const LocalScrubOperation = "step"
const maxLocalScrubPayload = 2048

var ErrLocalScrubScope = errors.New("unverified local scrub scope")

// Exact trusted current config for one immutable plan and checkpoint. The
// configured actor is a server-side local service identity; not a user hint.
type LocalScrubConfig struct {
	ActorID, VolumeID                 string
	ManifestFingerprint, CursorDigest string
	Roots                             LocalScrubRootIDs
	Budget                            backup.ScrubBudget
}

// The journal, cursor, manifest and outcome/receipt roots account for
// attributed durable metadata writes as well as workload data I/O.
type LocalScrubRootIDs struct {
	Data, Manifest, Cursor, Journal, Outcome string
}
type LocalScrubPayload struct {
	Version             int    `json:"version"`
	VolumeID            string `json:"volume_id"`
	ManifestFingerprint string `json:"manifest_fingerprint"`
	CursorDigest        string `json:"cursor_digest"`
	ConfigDigest        string `json:"config_digest"`
	MaxBytes            int64  `json:"max_bytes"`
	MaxItems            int    `json:"max_items"`
	MaxTarHeaders       int    `json:"max_tar_headers"`
}

// Root proofs must come from trusted pinned-root admission, not merely
// filepath prefix, statfs, device names, plugin declarations or raw request.
// The future executor must enforce no-crossing per descendant open (including
// same-device bind mounts), no symlink/special-file fallback and immutable
// root binding for the full execution/checkpoint lifetime.
type LocalScrubRootProof struct {
	RootID, VolumeID                  string
	Mount                             sysbusy.MountRef
	ObservedAt                        time.Time
	Verified, Pinned, NoMountCrossing bool
}
type LocalScrubRootProofs struct {
	Data, Manifest, Cursor, Journal, Outcome LocalScrubRootProof
}

// Approval is separate from the durable job record and supplied by trusted
// server state. A SHA digest in the job journal is not authentication against
// deliberate tampering with both the payload and digest. An independently
// retained approved run/request binding and current authorization are required.
type LocalScrubApproval struct {
	Enabled, Authorized                  bool
	ExpectedRunID, ExpectedRequestDigest string
	Config                               LocalScrubConfig
	// Already authenticated manifest, not just a user-supplied digest.
	Plan                                       *backup.ScrubPlan
	ManifestAuthenticated, CursorAuthenticated bool
	CurrentCursorDigest                        string
	// Future dedicated executor/receipt path with no process/network/ambient IO.
	BuiltinReadOnly, NoNetwork, NoAmbientIO bool
	Roots                                   LocalScrubRootProofs
	MaxAge                                  time.Duration
}
type LocalScrubScope struct {
	RunID, RequestDigest, VolumeID string
	Mount                          sysbusy.MountRef
	ObservedAt                     time.Time
	Budget                         backup.ScrubBudget
}

func localScrubToken(s string, max int) bool {
	if len(s) == 0 || len(s) > max || s == "." || s == ".." {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}
func localScrubHex(s string, n int) bool {
	if len(s) != n || strings.ToLower(s) != s {
		return false
	}
	_, e := hex.DecodeString(s)
	return e == nil
}
func localScrubRun(s string) bool {
	return strings.HasPrefix(s, "run-") && localScrubHex(strings.TrimPrefix(s, "run-"), 32)
}
func (c LocalScrubConfig) valid() bool {
	if !localScrubToken(c.ActorID, 64) || !localScrubToken(c.VolumeID, 128) || !localScrubHex(c.ManifestFingerprint, 64) || !localScrubHex(c.CursorDigest, 64) {
		return false
	}
	// A deliberately conservative subset of backup.DefaultScrubBudget.
	b := c.Budget
	if b.MaxBytes < 512 || b.MaxBytes > 8<<20 || b.MaxItems < 1 || b.MaxItems > 8 || b.MaxTarHeaders < 1 || b.MaxTarHeaders > 64 {
		return false
	}
	for _, id := range []string{c.Roots.Data, c.Roots.Manifest, c.Roots.Cursor, c.Roots.Journal, c.Roots.Outcome} {
		if !localScrubHex(id, 64) {
			return false
		}
	}
	return true
}
func (c LocalScrubConfig) digest() string {
	b, _ := json.Marshal(c)
	h := sha256.Sum256(append([]byte("mounvix-local-scrub-scope-v1\x00"), b...))
	return hex.EncodeToString(h[:])
}
func (c LocalScrubConfig) payload() LocalScrubPayload {
	return LocalScrubPayload{1, c.VolumeID, c.ManifestFingerprint, c.CursorDigest, c.digest(), c.Budget.MaxBytes, c.Budget.MaxItems, c.Budget.MaxTarHeaders}
}

// EncodeLocalScrubPayload produces the sole permitted canonical future
// payload. No arbitrary path, URL, command, plugin params, network target or
// user text. Encoding is NOT admission and JobManager rejects this kind.
func EncodeLocalScrubPayload(c LocalScrubConfig) (json.RawMessage, error) {
	if !c.valid() {
		return nil, ErrLocalScrubScope
	}
	return json.Marshal(c.payload())
}
func localScrubMount(m sysbusy.MountRef) bool {
	if m.MountID == 0 || len(m.MountPoint) == 0 || len(m.MountPoint) > 4096 || !strings.HasPrefix(m.MountPoint, "/") || path.Clean(m.MountPoint) != m.MountPoint {
		return false
	}
	for _, r := range m.MountPoint {
		if r < 32 || r == 127 {
			return false
		}
	}
	a, b, ok := strings.Cut(m.Device, ":")
	if !ok {
		return false
	}
	major, e := strconv.ParseUint(a, 10, 32)
	minor, e2 := strconv.ParseUint(b, 10, 32)
	if e != nil || e2 != nil || strconv.FormatUint(major, 10) != a || strconv.FormatUint(minor, 10) != b {
		return false
	}
	switch m.FileSystem {
	case "ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "vfat", "msdos", "exfat", "ntfs3":
		return true
	}
	return false
}

// ValidateLocalScrubScope is a pure fail-closed classifier for a future
// dedicated built-in only. It checks full trusted internal durable record,
// exact canonical payload, existing request digest algorithm, independent
// approval, current config/plan/cursor and all five pinned mount identities.
// It performs no IO, lookup, network, queue insertion or executor registration.
// Repeat at executor entry and keep actual pinned roots alive throughout.
func ValidateLocalScrubScope(now time.Time, r JobRecord, a LocalScrubApproval) (LocalScrubScope, error) {
	return validateLocalScrubScope(now, r, a, JobStatusQueued)
}

// ValidateLocalScrubExecutionScope is the same proof at future executor
// entry against the re-read durable running record. It does not execute.
func ValidateLocalScrubExecutionScope(now time.Time, r JobRecord, a LocalScrubApproval) (LocalScrubScope, error) {
	return validateLocalScrubScope(now, r, a, JobStatusRunning)
}
func validateLocalScrubScope(now time.Time, r JobRecord, a LocalScrubApproval, status JobStatus) (LocalScrubScope, error) {
	fail := func() (LocalScrubScope, error) { return LocalScrubScope{}, ErrLocalScrubScope }
	if !a.Enabled || !a.Authorized || !a.ManifestAuthenticated || !a.CursorAuthenticated || a.CurrentCursorDigest != a.Config.CursorDigest || !a.BuiltinReadOnly || !a.NoNetwork || !a.NoAmbientIO || !a.Config.valid() || now.IsZero() || a.MaxAge <= 0 || a.MaxAge > 30*time.Second {
		return fail()
	}
	if r.Kind != LocalScrubKind || r.JobID != LocalScrubJobID || r.Operation != LocalScrubOperation || r.PluginID != "" || r.ScheduledSlot != "" || r.Status != status || !localScrubRun(r.RunID) || r.RunID != a.ExpectedRunID || r.ActorID != a.Config.ActorID || r.Seq == 0 || r.CreatedAt.IsZero() || r.CreatedAt.After(now) {
		return fail()
	}
	if !localScrubHex(r.RequestDigest, 64) || r.RequestDigest != a.ExpectedRequestDigest || len(r.Payload) == 0 || len(r.Payload) > maxLocalScrubPayload {
		return fail()
	}
	expected, e := EncodeLocalScrubPayload(a.Config)
	// The existing journal uses MarshalIndent, so accept only insignificant
	// formatting differences after JSON compaction. Exact canonical key order,
	// spelling, value representation and content rejects duplicate/case alias
	// keys, unknown fields, escape aliases, coercion and trailing values.
	var compact bytes.Buffer
	if e != nil || json.Compact(&compact, r.Payload) != nil || !bytes.Equal(compact.Bytes(), expected) {
		return fail()
	}
	_, digest, e := jobRequestDigests(JobRequest{ActorID: r.ActorID, Kind: r.Kind, PluginID: r.PluginID, JobID: r.JobID, Operation: r.Operation, ScheduledSlot: r.ScheduledSlot, Payload: r.Payload})
	if e != nil || digest != r.RequestDigest {
		return fail()
	}
	if a.Plan == nil || a.Plan.Count() == 0 || a.Plan.Fingerprint() != a.Config.ManifestFingerprint {
		return fail()
	}
	ids := []string{a.Config.Roots.Data, a.Config.Roots.Manifest, a.Config.Roots.Cursor, a.Config.Roots.Journal, a.Config.Roots.Outcome}
	proofs := []LocalScrubRootProof{a.Roots.Data, a.Roots.Manifest, a.Roots.Cursor, a.Roots.Journal, a.Roots.Outcome}
	mount := proofs[0].Mount
	if !localScrubMount(mount) {
		return fail()
	}
	var earliest time.Time
	for n, p := range proofs {
		if !p.Verified || !p.Pinned || !p.NoMountCrossing || p.RootID != ids[n] || p.VolumeID != a.Config.VolumeID || p.Mount != mount || p.ObservedAt.IsZero() || p.ObservedAt.After(now) || now.Sub(p.ObservedAt) > a.MaxAge {
			return fail()
		}
		if earliest.IsZero() || p.ObservedAt.Before(earliest) {
			earliest = p.ObservedAt
		}
	}
	return LocalScrubScope{RunID: r.RunID, RequestDigest: r.RequestDigest, VolumeID: a.Config.VolumeID, Mount: mount, ObservedAt: earliest, Budget: a.Config.Budget}, nil
}
