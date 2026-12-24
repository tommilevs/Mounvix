//go:build linux && (amd64 || arm64)

package fileversions

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

func editFixtureSnapshotReceipt(t *testing.T, path string, fn func(*snapshotReceipt)) {
	t.Helper()
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var receipt snapshotReceipt
	if e = json.Unmarshal(raw, &receipt); e != nil {
		t.Fatal(e)
	}
	fn(&receipt)
	raw, e = json.Marshal(receipt)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(path, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(path, 0400); e != nil {
		t.Fatal(e)
	}
}
func TestVersionMetadataPermissionMtimeAndExplicitPolicy(t *testing.T) {
	c := context.Background()
	old := time.Unix(1600000000, 123456789)
	f := newRestoreFixtureMetadata(t, func(src string) {
		if e := os.Chmod(src, 0750|os.ModeSetuid|os.ModeSetgid|os.ModeSticky); e != nil {
			t.Fatal(e)
		}
		if e := os.Chtimes(src, old, old); e != nil {
			t.Fatal(e)
		}
		st, e := os.Stat(src)
		if e != nil || st.Mode().Perm() != 0750 || !st.ModTime().Equal(old) {
			t.Fatal(st, e)
		}
	}, nil)
	want := FileMetadata{Known: true, Mode: 0750, MtimeNS: old.UnixNano()}
	if f.confirmed.Metadata != want {
		t.Fatal("server receipt metadata", f.confirmed.Metadata)
	}
	target := filepath.Join(f.f.sourceDir, f.q.Target)
	f.permit = false
	if _, e := f.r.Restore(c, f.q); !errors.Is(e, ErrForbidden) {
		t.Fatal("unapproved mode", e)
	}
	if _, e := os.Stat(filepath.Join(f.f.sourceDir, volumeguard.VersionObjectsName)); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("denied created stage", e)
	}
	f.permit = true
	wrong := f.q
	wrong.Confirmed.Metadata.Mode = 0777
	if _, e := f.r.Restore(c, wrong); !errors.Is(e, ErrForbidden) {
		t.Fatal("client metadata accepted", e)
	}
	if e := os.WriteFile(target, []byte("existing"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := f.r.Restore(c, f.q); !errors.Is(e, ErrCollision) {
		t.Fatal("overwrite", e)
	}
	if b, e := os.ReadFile(target); e != nil || string(b) != "existing" {
		t.Fatal("existing modified", e)
	}
	if e := os.Remove(target); e != nil {
		t.Fatal(e)
	}
	v, e := f.r.Restore(c, f.q)
	if e != nil || v.Metadata != want {
		t.Fatal(v, e)
	}
	st, e := os.Stat(target)
	if e != nil || st.Mode().Perm() != 0750 || st.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || !st.ModTime().Equal(old) {
		t.Fatal(st, e)
	}
	if b, e := os.ReadFile(target); e != nil || string(b) != "hello" {
		t.Fatal("readback", e)
	}
	if again, e := f.r.Restore(c, f.q); e != nil || again != v {
		t.Fatal(again, e)
	}
	if e = os.Chmod(target, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e = f.r.Restore(c, f.q); !errors.Is(e, ErrConflict) {
		t.Fatal("tampered target mode replay", e)
	}
}
func TestVersionMetadataLegacyUnknownAndTamper(t *testing.T) {
	t.Run("legacy", func(t *testing.T) {
		f := newRestoreFixtureMetadata(t, nil, func(f *providerFixture, q SnapshotRequest, _ SnapshotResult) {
			editFixtureSnapshotReceipt(t, filepath.Join(fixtureObjectPath(f, q, false), "receipt.json"), func(r *snapshotReceipt) { r.Metadata = FileMetadata{} })
		})
		if f.confirmed.Metadata != (FileMetadata{}) {
			t.Fatal("legacy metadata fabricated")
		}
		f.permit = false
		v, e := f.r.Restore(context.Background(), f.q)
		if e != nil || v.Metadata != (FileMetadata{}) {
			t.Fatal(v, e)
		}
		st, e := os.Stat(filepath.Join(f.f.sourceDir, f.q.Target))
		if e != nil || st.Mode().Perm() != 0400 {
			t.Fatal(st, e)
		}
	})
	t.Run("tampered", func(t *testing.T) {
		f := newRestoreFixture(t)
		path := filepath.Join(f.f.dstDir, volumeguard.VersionObjectsName, f.confirmed.ObjectID, "receipt.json")
		editFixtureSnapshotReceipt(t, path, func(r *snapshotReceipt) { r.Metadata.Mode = 0777; r.Source.Mode = 0777 })
		if _, e := f.r.Restore(context.Background(), f.q); !errors.Is(e, ErrCorrupt) {
			t.Fatal("tamper accepted", e)
		}
		if _, e := os.Stat(filepath.Join(f.f.sourceDir, f.q.Target)); !errors.Is(e, os.ErrNotExist) {
			t.Fatal("target created", e)
		}
	})
}
