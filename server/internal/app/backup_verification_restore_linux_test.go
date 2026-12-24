package app

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"

	"github.com/tommilevs/Mounvix/server/internal/backup"
)

func TestBackupVerificationRestorePublisherHistoricalOnly(t *testing.T) {
	raw, key, source, _ := makeVerificationFixtureManifest(t)
	plan, e := backup.NewRestoreRehearsalPlan(bytes.NewReader(raw), "fixture-gen", "fixture-source", "fixture-disposable", key)
	if e != nil {
		t.Fatal(e)
	}
	target, receipts := t.TempDir(), t.TempDir()
	destRoot, e := os.OpenRoot(target)
	if e != nil {
		t.Fatal(e)
	}
	defer destRoot.Close()
	destination := func(_ context.Context, name string) (backup.ScrubReadFile, error) {
		f, e := destRoot.Open(name)
		if e != nil {
			return nil, e
		}
		wrapped, e := backup.WrapScrubFile(f)
		if e != nil {
			f.Close()
		}
		return wrapped, e
	}
	access := backup.RestoreRehearsalAccess{LocalBackupAccess: backup.LocalBackupAccess{
		Check: func(_ context.Context, s, d string) error {
			if s != "fixture-source" || d != "fixture-disposable" {
				return errors.New("wrong fixture")
			}
			return nil
		},
		Source: source, Destination: destination,
		Parents: func(context.Context, string) (*os.Root, *os.Root, error) {
			a, e := os.OpenRoot(target)
			if e != nil {
				return nil, nil, e
			}
			b, e := os.OpenRoot(receipts)
			if e != nil {
				a.Close()
				return nil, nil, e
			}
			return a, b, nil
		}},
		AdmitEmpty: func(context.Context, string) error {
			names, e := os.ReadDir(target)
			if e != nil || len(names) != 0 {
				return errors.New("not empty")
			}
			return nil
		},
	}
	view, publisher := newBackupVerificationViewWithRestore(nil, plan)
	var c backup.RestoreRehearsalCursor
	complete := false
	for i := 0; i < 5; i++ {
		report, e := plan.Step(context.Background(), c, backup.DefaultLocalBackupBudget(), access, key)
		if e != nil {
			t.Fatal(e)
		}
		c = report.Cursor
		if e := publisher.publish(c, key); e != nil {
			t.Fatal(e)
		}
		observation := view.snapshot()
		if observation.CurrentIntegrity != backup.VerificationUnknown {
			t.Fatal("claimed current integrity")
		}
		if report.Complete {
			if observation.Restore.LastObservation.Status != backup.VerificationVerified {
				t.Fatal("completed rehearsal not published")
			}
			complete = true
			break
		}
		if observation.Restore.LastObservation.Status != backup.VerificationUnknown {
			t.Fatal("partial rehearsal verified")
		}
	}
	if !complete {
		t.Fatal("fixture not complete")
	}
	view.invalidate()
	if e := publisher.publish(c, key); e == nil {
		t.Fatal("invalid binding resurrected")
	}
	if view.snapshot().Restore.LastObservation.Status != backup.VerificationUnknown {
		t.Fatal("invalidated restore observed")
	}
}
