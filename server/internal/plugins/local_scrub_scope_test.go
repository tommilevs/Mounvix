package plugins

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/backup"
	"github.com/tommilevs/Mounvix/server/internal/sysbusy"
)

func scrubHex(c string) string { return strings.Repeat(c, 64) }
func scrubScopeFixture(t *testing.T) (time.Time, JobRecord, LocalScrubApproval) {
	t.Helper()
	now := time.Unix(100000, 0)
	plan, e := backup.NewScrubPlan(backup.ScrubManifest{Version: 1, Entries: []backup.ScrubEntry{{Path: "fixture.dat", Kind: backup.ScrubFileKind, Size: 100, SHA256: scrubHex("a")}}})
	if e != nil {
		t.Fatal(e)
	}
	c := LocalScrubConfig{ActorID: "local-service", VolumeID: "fixture-volume", ManifestFingerprint: plan.Fingerprint(), CursorDigest: scrubHex("b"), Roots: LocalScrubRootIDs{scrubHex("1"), scrubHex("2"), scrubHex("3"), scrubHex("4"), scrubHex("5")}, Budget: backup.DefaultScrubBudget()}
	payload, e := EncodeLocalScrubPayload(c)
	if e != nil {
		t.Fatal(e)
	}
	q := JobRequest{ActorID: c.ActorID, Kind: LocalScrubKind, JobID: LocalScrubJobID, Operation: LocalScrubOperation, Payload: payload}
	_, digest, e := jobRequestDigests(q)
	if e != nil {
		t.Fatal(e)
	}
	r := JobRecord{RunID: "run-" + strings.Repeat("a", 32), Seq: 1, ActorID: q.ActorID, Kind: q.Kind, JobID: q.JobID, Operation: q.Operation, Payload: payload, Status: JobStatusQueued, RequestDigest: digest, CreatedAt: now.Add(-time.Minute)}
	m := sysbusy.MountRef{MountID: 17, Device: "8:2", MountPoint: "/mnt/fixture", FileSystem: "ext4"}
	proof := func(id string, age time.Duration) LocalScrubRootProof {
		return LocalScrubRootProof{RootID: id, VolumeID: c.VolumeID, Mount: m, ObservedAt: now.Add(-age), Verified: true, Pinned: true, NoMountCrossing: true}
	}
	a := LocalScrubApproval{Enabled: true, Authorized: true, ExpectedRunID: r.RunID, ExpectedRequestDigest: digest, Config: c, Plan: plan, ManifestAuthenticated: true, CursorAuthenticated: true, CurrentCursorDigest: c.CursorDigest, BuiltinReadOnly: true, NoNetwork: true, NoAmbientIO: true, MaxAge: 5 * time.Second, Roots: LocalScrubRootProofs{proof(c.Roots.Data, 0), proof(c.Roots.Manifest, time.Second), proof(c.Roots.Cursor, 2*time.Second), proof(c.Roots.Journal, 3*time.Second), proof(c.Roots.Outcome, 4*time.Second)}}
	return now, r, a
}
func TestLocalScrubScopeFutureContractAndDurableReload(t *testing.T) {
	now, r, a := scrubScopeFixture(t)
	scope, e := ValidateLocalScrubScope(now, r, a)
	if e != nil || scope.RunID != r.RunID || scope.RequestDigest != r.RequestDigest || scope.Mount != a.Roots.Data.Mount || scope.Budget != a.Config.Budget || !scope.ObservedAt.Equal(a.Roots.Outcome.ObservedAt) {
		t.Fatal(scope, e)
	}
	// Existing store's MarshalIndent adds insignificant payload whitespace.
	// A fixture of its actual journal structure must restore exact semantics.
	raw, e := json.MarshalIndent(persistedJobRecord{Record: r, ActorID: r.ActorID, RequestDigest: r.RequestDigest, Payload: r.Payload}, "", "  ")
	if e != nil {
		t.Fatal(e)
	}
	var restored persistedJobRecord
	if e = json.Unmarshal(raw, &restored); e != nil {
		t.Fatal(e)
	}
	rr := restored.Record
	rr.ActorID = restored.ActorID
	rr.RequestDigest = restored.RequestDigest
	rr.Payload = restored.Payload
	if _, e = ValidateLocalScrubScope(now, rr, a); e != nil {
		t.Fatal("valid reload denied", e)
	}
	rr.Status = JobStatusRunning
	if _, e = ValidateLocalScrubScope(now, rr, a); !errors.Is(e, ErrLocalScrubScope) {
		t.Fatal("running admitted twice", e)
	}
	if _, e = ValidateLocalScrubExecutionScope(now, rr, a); e != nil {
		t.Fatal(e)
	}
	// Contract is deliberately not a registered job route or executor.
	if _, e = normalizeJobRequest(JobRequest{ActorID: r.ActorID, Kind: r.Kind, JobID: r.JobID, Operation: r.Operation, Payload: r.Payload}); e == nil {
		t.Fatal("future kind accidentally accepted")
	}
}
func TestLocalScrubScopeExactPayloadAndIndependentDigest(t *testing.T) {
	now, r, a := scrubScopeFixture(t)
	for _, tc := range []struct {
		name   string
		mutate func(*JobRecord, *LocalScrubApproval)
	}{
		{"changed payload", func(r *JobRecord, a *LocalScrubApproval) {
			r.Payload = []byte(strings.Replace(string(r.Payload), "fixture-volume", "other-volume", 1))
		}},
		{"unknown field", func(r *JobRecord, a *LocalScrubApproval) {
			r.Payload = []byte(strings.TrimSuffix(string(r.Payload), "}") + ",\"command\":\"no\"}")
		}},
		{"duplicate key", func(r *JobRecord, a *LocalScrubApproval) {
			r.Payload = []byte(strings.TrimSuffix(string(r.Payload), "}") + ",\"version\":1}")
		}},
		{"case aliases", func(r *JobRecord, a *LocalScrubApproval) {
			r.Payload = []byte(strings.Replace(string(r.Payload), "version", "VERSION", 1))
		}},
		{"trailing value", func(r *JobRecord, a *LocalScrubApproval) {
			r.Payload = append(append([]byte(nil), r.Payload...), []byte("{}")...)
		}},
		{"digest replaced", func(r *JobRecord, a *LocalScrubApproval) { r.RequestDigest = scrubHex("f") }},
		{"safe public record only", func(r *JobRecord, a *LocalScrubApproval) { *r = safeJobRecord(*r) }},
		{"run identity replaced", func(r *JobRecord, a *LocalScrubApproval) { r.RunID = "run-" + strings.Repeat("b", 32) }},
		{"actor identity replaced", func(r *JobRecord, a *LocalScrubApproval) { r.ActorID = "other" }},
		{"config replaced", func(r *JobRecord, a *LocalScrubApproval) { a.Config.Budget.MaxBytes-- }},
		{"cursor changed", func(r *JobRecord, a *LocalScrubApproval) { a.CurrentCursorDigest = scrubHex("c") }},
		{"slot changed", func(r *JobRecord, a *LocalScrubApproval) { r.ScheduledSlot = "unexpected" }},
		{"plugin payload", func(r *JobRecord, a *LocalScrubApproval) { r.Kind = "plugin"; r.PluginID = "generic" }},
		{"rclone payload", func(r *JobRecord, a *LocalScrubApproval) { r.Kind = "rclone" }},
		{"package payload", func(r *JobRecord, a *LocalScrubApproval) { r.Kind = "package" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rr, aa := r, a
			tc.mutate(&rr, &aa)
			if _, e := ValidateLocalScrubScope(now, rr, aa); !errors.Is(e, ErrLocalScrubScope) {
				t.Fatal(e)
			}
		})
	}
	// Tampering with both payload and journal digest is still insufficient.
	rr, aa := r, a
	aa.Config.Budget.MaxBytes--
	rr.Payload, _ = EncodeLocalScrubPayload(aa.Config)
	_, rr.RequestDigest, _ = jobRequestDigests(JobRequest{ActorID: rr.ActorID, Kind: rr.Kind, JobID: rr.JobID, Operation: rr.Operation, Payload: rr.Payload})
	if _, e := ValidateLocalScrubScope(now, rr, aa); !errors.Is(e, ErrLocalScrubScope) {
		t.Fatal("rewritten journal bypassed separate approval", e)
	}
}
func TestLocalScrubScopeMountAndPolicyFailClosed(t *testing.T) {
	now, r, a := scrubScopeFixture(t)
	for _, tc := range []struct {
		name   string
		mutate func(*LocalScrubApproval)
	}{
		{"off", func(a *LocalScrubApproval) { a.Enabled = false }},
		{"ACL revoked", func(a *LocalScrubApproval) { a.Authorized = false }},
		{"unauthenticated manifest", func(a *LocalScrubApproval) { a.ManifestAuthenticated = false }},
		{"unauthenticated cursor", func(a *LocalScrubApproval) { a.CursorAuthenticated = false }},
		{"arbitrary executor", func(a *LocalScrubApproval) { a.BuiltinReadOnly = false }},
		{"network", func(a *LocalScrubApproval) { a.NoNetwork = false }},
		{"ambient IO", func(a *LocalScrubApproval) { a.NoAmbientIO = false }},
		{"same device distinct bind mount", func(a *LocalScrubApproval) { a.Roots.Manifest.Mount.MountID++ }},
		{"different journal volume", func(a *LocalScrubApproval) { a.Roots.Journal.VolumeID = "other" }},
		{"different cursor root", func(a *LocalScrubApproval) { a.Roots.Cursor.RootID = scrubHex("f") }},
		{"unpinned root", func(a *LocalScrubApproval) { a.Roots.Data.Pinned = false }},
		{"nested mount not proved", func(a *LocalScrubApproval) { a.Roots.Outcome.NoMountCrossing = false }},
		{"stale observation", func(a *LocalScrubApproval) { a.Roots.Data.ObservedAt = now.Add(-time.Minute) }},
		{"future observation", func(a *LocalScrubApproval) { a.Roots.Data.ObservedAt = now.Add(time.Second) }},
		{"remote filesystem", func(a *LocalScrubApproval) { a.Roots.Data.Mount.FileSystem = "nfs" }},
		{"unbounded budget", func(a *LocalScrubApproval) { a.Config.Budget.MaxBytes = 64 << 20 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			aa := a
			tc.mutate(&aa)
			if _, e := ValidateLocalScrubScope(now, r, aa); !errors.Is(e, ErrLocalScrubScope) {
				t.Fatal(e)
			}
		})
	}
	// Fresh proof after a reboot/remount is allowed only if all five roots
	// match the same newly verified mount and durable volume identity.
	b := a
	b.Roots.Data.Mount.MountID = 20
	b.Roots.Manifest.Mount = b.Roots.Data.Mount
	b.Roots.Cursor.Mount = b.Roots.Data.Mount
	b.Roots.Journal.Mount = b.Roots.Data.Mount
	b.Roots.Outcome.Mount = b.Roots.Data.Mount
	if scope, e := ValidateLocalScrubScope(now, r, b); e != nil || scope.Mount.MountID != 20 {
		t.Fatal(scope, e)
	}
}
