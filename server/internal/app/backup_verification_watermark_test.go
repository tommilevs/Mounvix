package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/tommilevs/Mounvix/server/internal/backup"
)

// An independently resumed verifier can produce two authentic cursors for
// the same manifest/run/target (e.g. duplicate workers or stale checkpoints).
// Build actual signed cursors through the public builder/session API; do not
// fabricate positive findings or simply alter a MAC-protected counter.
func verificationWatermarkFixture(t *testing.T) ([]byte, []byte, backup.ScrubOpen, backup.ScrubOpen) {
	t.Helper()
	payload := []byte("fixture integrity")
	good := func(_ context.Context, name string) (backup.ScrubReadFile, error) {
		return verificationFixtureFile{Reader: bytes.NewReader(payload), stamp: backup.ScrubStamp{Size: int64(len(payload)), Token: "target-" + name}}, nil
	}
	source := func(_ context.Context, name string) (backup.ScrubReadFile, error) {
		return verificationFixtureFile{Reader: bytes.NewReader(payload), stamp: backup.ScrubStamp{Size: int64(len(payload)), Token: "source-" + name}}, nil
	}
	corrupt := func(_ context.Context, name string) (backup.ScrubReadFile, error) {
		data := bytes.Repeat([]byte{9}, len(payload))
		return verificationFixtureFile{Reader: bytes.NewReader(data), stamp: backup.ScrubStamp{Size: int64(len(data)), Token: "target-" + name}}, nil
	}
	key := bytes.Repeat([]byte{11}, 32)
	builder, err := backup.NewManifestBuilder("watermark-generation", []backup.ManifestInput{
		{Path: "a", Kind: backup.ScrubFileKind}, {Path: "b", Kind: backup.ScrubFileKind},
	})
	if err != nil {
		t.Fatal(err)
	}
	report, err := builder.Step(context.Background(), backup.ManifestBuildCursor{}, backup.DefaultScrubBudget(), source, good, key)
	if err != nil || report.Manifest == nil {
		t.Fatalf("fixture manifest: %v", err)
	}
	raw, err := json.Marshal(report.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	return raw, key, good, corrupt
}

func watermarkStep(t *testing.T, session *backup.OperatorScrubSession, c backup.OperatorScrubCursor, open backup.ScrubOpen, key []byte, items int) (backup.OperatorScrubCursor, backup.OperatorVerification) {
	t.Helper()
	budget := backup.DefaultScrubBudget()
	budget.MaxItems = items
	next, _, err := session.Step(context.Background(), c, budget, func(context.Context, string) error { return nil }, open, key)
	if err != nil {
		t.Fatal(err)
	}
	// The operator publishes authenticated Snapshot evidence, not the Step
	// report's transient LastBytesRead metric.
	report, err := session.Snapshot(next, key)
	if err != nil {
		t.Fatal(err)
	}
	return next, report
}

func TestBackupVerificationRejectsDivergentAuthenticatedBranch(t *testing.T) {
	raw, key, good, corrupt := verificationWatermarkFixture(t)
	unavailable := func(context.Context, string) (backup.ScrubReadFile, error) {
		return nil, errors.New("fixture unavailable")
	}
	for _, tc := range []struct {
		name               string
		first, alternative backup.ScrubOpen
		alternativeItems   int
		firstFinding       backup.VerificationFinding
	}{
		{"equal-progress disagreement", corrupt, good, 1, backup.VerificationDisagreement},
		{"higher-progress disagreement", corrupt, good, 2, backup.VerificationDisagreement},
		{"higher-progress unknown", unavailable, good, 2, backup.VerificationUnknown},
		{"higher-progress verified", good, corrupt, 2, backup.VerificationUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session, err := backup.NewOperatorScrubSession(bytes.NewReader(raw), "watermark-generation", "same-run", "same-target", key)
			if err != nil {
				t.Fatal(err)
			}
			first, observed := watermarkStep(t, session, backup.OperatorScrubCursor{}, tc.first, key, 1)
			alternate, divergent := watermarkStep(t, session, backup.OperatorScrubCursor{}, tc.alternative, key, tc.alternativeItems)
			if observed.Examined != 1 || observed.Status != tc.firstFinding || observed.Complete || divergent.Examined != tc.alternativeItems || observed.Verified <= divergent.Verified && observed.Disagreement <= divergent.Disagreement && observed.Unknown <= divergent.Unknown {
				t.Fatal("fixture did not demonstrate a decreasing finding count")
			}
			// Both cursors are individually authentic under this exact binding.
			if _, err = session.Snapshot(first, key); err != nil {
				t.Fatal(err)
			}
			if _, err = session.Snapshot(alternate, key); err != nil {
				t.Fatal(err)
			}
			view := newBackupVerificationView(session)
			if err = view.publishScrub(first, key); err != nil {
				t.Fatal(err)
			}
			before := view.snapshot()
			if err = view.publishScrub(alternate, key); err == nil {
				t.Fatal("divergent authenticated branch overwrote historical finding")
			}
			if view.snapshot() != before {
				t.Fatal("rejected branch changed observation")
			}
			// Legitimate continuation of the admitted branch must still succeed.
			next, continued := watermarkStep(t, session, first, good, key, 1)
			if err = view.publishScrub(next, key); err != nil {
				t.Fatalf("valid continuation rejected: %v", err)
			}
			if got := view.snapshot(); got.CurrentIntegrity != backup.VerificationUnknown || got.Scrub.LastObservation != continued || !continued.Complete {
				t.Fatal("legitimate continuation not projected")
			}
		})
	}
}

func TestBackupVerificationWatermarkSurvivesInvalidProof(t *testing.T) {
	raw, key, good, _ := verificationWatermarkFixture(t)
	session, err := backup.NewOperatorScrubSession(bytes.NewReader(raw), "watermark-generation", "same-run", "same-target", key)
	if err != nil {
		t.Fatal(err)
	}
	partial, _ := watermarkStep(t, session, backup.OperatorScrubCursor{}, good, key, 1)
	complete, observed := watermarkStep(t, session, partial, good, key, 1)
	view := newBackupVerificationView(session)
	if err = view.publishScrub(complete, key); err != nil {
		t.Fatal(err)
	}
	invalid := complete
	invalid.MAC = ""
	if err = view.publishScrub(invalid, key); err == nil {
		t.Fatal("invalid proof accepted")
	}
	unknown := view.snapshot()
	if unknown.Scrub.LastObservation.Status != backup.VerificationUnknown || unknown.Scrub.LastObservation.ManifestAuthenticated || unknown.Scrub.PublishedUnix != 0 {
		t.Fatal("invalid proof retained visible positive evidence")
	}
	if err = view.publishScrub(partial, key); err == nil {
		t.Fatal("invalid proof erased same-run progress watermark")
	}
	if view.snapshot() != unknown {
		t.Fatal("stale proof resurrected cleared observation")
	}
	if err = view.publishScrub(complete, key); err != nil {
		t.Fatalf("freshly authenticated matching progress rejected: %v", err)
	}
	if view.snapshot().Scrub.LastObservation != observed {
		t.Fatal("matching progress not projected")
	}
	// A genuinely new bound run can start at zero without inheriting the
	// old run's counters. An old-run signed cursor cannot seed the new view.
	other, err := backup.NewOperatorScrubSession(bytes.NewReader(raw), "watermark-generation", "new-run", "same-target", key)
	if err != nil {
		t.Fatal(err)
	}
	fresh := newBackupVerificationView(other)
	if err = fresh.publishScrub(complete, key); err == nil {
		t.Fatal("old binding accepted")
	}
	next, report := watermarkStep(t, other, backup.OperatorScrubCursor{}, good, key, 1)
	if err = fresh.publishScrub(next, key); err != nil || fresh.snapshot().Scrub.LastObservation != report {
		t.Fatal("new binding did not start independently")
	}
}
