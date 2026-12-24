package backup

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

func restoreFixture(t *testing.T, data map[string][]byte, tarPath string) (*RestoreRehearsalPlan, RestoreRehearsalAccess, string, string, []byte) {
	t.Helper()
	s, d, src, dst := buildFixture(t, data)
	rec := t.TempDir()
	key := bytes.Repeat([]byte{7}, 32)
	m := AuthenticatedManifest{Generation: "trusted-gen", Manifest: ScrubManifest{Version: 1}}
	for name, b := range data {
		if e := os.Remove(filepath.Join(d, name)); e != nil {
			t.Fatal(e)
		}
		kind := ScrubFileKind
		if name == tarPath {
			kind = ScrubTarKind
		}
		m.Manifest.Entries = append(m.Manifest.Entries, scrubEntry(name, kind, b))
	}
	sort.Slice(m.Manifest.Entries, func(i, j int) bool { return m.Manifest.Entries[i].Path < m.Manifest.Entries[j].Path })
	m.MAC, _ = manifestMAC(m, key)
	raw, _ := json.Marshal(m)
	p, e := NewRestoreRehearsalPlan(bytes.NewReader(raw), "trusted-gen", "backup-root", "disposable-target", key)
	if e != nil {
		t.Fatal(e)
	}
	a := RestoreRehearsalAccess{LocalBackupAccess: LocalBackupAccess{
		Check: func(_ context.Context, s, d string) error {
			if s != "backup-root" || d != "disposable-target" {
				return errors.New("wrong identity")
			}
			return nil
		},
		Source: src, Destination: dst,
		Parents: func(_ context.Context, _ string) (*os.Root, *os.Root, error) {
			a, e := os.OpenRoot(d)
			if e != nil {
				return nil, nil, e
			}
			b, e := os.OpenRoot(rec)
			if e != nil {
				a.Close()
				return nil, nil, e
			}
			return a, b, nil
		}},
		AdmitEmpty: func(_ context.Context, id string) error {
			names, e := os.ReadDir(d)
			if id != "disposable-target" || e != nil || len(names) != 0 {
				return errors.New("not empty")
			}
			return nil
		},
	}
	return p, a, s, d, key
}
func TestRestoreRehearsalPreflightResumeReadback(t *testing.T) {
	data := map[string][]byte{"a": bytes.Repeat([]byte("abcd"), 333), "b": bytes.Repeat([]byte("xy"), 500)}
	p, a, s, d, key := restoreFixture(t, data, "")
	b := LocalBackupBudget{MaxFiles: 1, MaxDataBytes: 6000, Verify: ScrubBudget{MaxBytes: 512, MaxItems: 2, MaxTarHeaders: 1}}
	var c RestoreRehearsalCursor
	complete := false
	for i := 0; i < 40; i++ {
		r, e := p.Step(context.Background(), c, b, a, key)
		if e != nil {
			t.Fatal(e)
		}
		if r.Copied > b.MaxFiles || r.DataBudgetUsed > b.MaxDataBytes || r.VerifiedBytesRead > b.Verify.MaxBytes {
			t.Fatal("budget exceeded")
		}
		if r.Cursor.Phase == "preflight" || r.Cursor.Phase == "copy" && len(r.Cursor.Receipts) == 0 {
			names, _ := os.ReadDir(d)
			if len(names) != 0 {
				t.Fatal("write before complete preflight")
			}
		}
		raw, _ := json.Marshal(r.Cursor)
		c, e = DecodeRestoreRehearsalCursor(bytes.NewReader(raw))
		if e != nil {
			t.Fatal(e)
		}
		if r.Complete {
			complete = true
			break
		}
	}
	if !complete || c.FinalChecked != 2 || len(c.Receipts) != 2 {
		t.Fatal("incomplete restore")
	}
	for n, want := range data {
		for _, dir := range []string{s, d} {
			actual, e := os.ReadFile(filepath.Join(dir, n))
			if e != nil || !bytes.Equal(actual, want) {
				t.Fatal("artifact changed")
			}
		}
	}
	if _, e := p.Step(context.Background(), c, b, a, key); e == nil {
		t.Fatal("completed replay accepted")
	}
}
func TestRestoreRehearsalCorruptionBeforeAnyWrite(t *testing.T) {
	p, a, s, d, key := restoreFixture(t, map[string][]byte{"a": []byte("aaaa"), "b": []byte("bbbb")}, "")
	if e := os.WriteFile(filepath.Join(s, "b"), []byte("xxxx"), 0600); e != nil {
		t.Fatal(e)
	}
	r, e := p.Step(context.Background(), RestoreRehearsalCursor{}, DefaultLocalBackupBudget(), a, key)
	if e != nil || r.Cursor.Phase != "preflight" {
		t.Fatalf("first preflight %v", e)
	}
	r, e = p.Step(context.Background(), r.Cursor, DefaultLocalBackupBudget(), a, key)
	if e == nil || r.Status != "corrupt" || r.Complete {
		t.Fatalf("corruption accepted %+v %v", r, e)
	}
	names, _ := os.ReadDir(d)
	if len(names) != 0 {
		t.Fatal("wrote before verification")
	}
}
func TestRestoreRehearsalUnsafeTarNotExtracted(t *testing.T) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if e := tw.WriteHeader(&tar.Header{Name: "../outside", Mode: 0600, Size: 1}); e != nil {
		t.Fatal(e)
	}
	if _, e := tw.Write([]byte("x")); e != nil {
		t.Fatal(e)
	}
	if e := tw.Close(); e != nil {
		t.Fatal(e)
	}
	p, a, _, d, key := restoreFixture(t, map[string][]byte{"unsafe.tar": buf.Bytes()}, "unsafe.tar")
	r, e := p.Step(context.Background(), RestoreRehearsalCursor{}, DefaultLocalBackupBudget(), a, key)
	if e == nil || r.Status != "unsafe" || r.Complete {
		t.Fatalf("unsafe tar accepted %+v %v", r, e)
	}
	names, _ := os.ReadDir(d)
	if len(names) != 0 {
		t.Fatal("unsafe tar restored")
	}
}
func TestRestoreRehearsalChangedAfterPreflight(t *testing.T) {
	p, a, s, d, key := restoreFixture(t, map[string][]byte{"a": []byte("aaaa")}, "")
	r, e := p.Step(context.Background(), RestoreRehearsalCursor{}, DefaultLocalBackupBudget(), a, key)
	if e != nil || r.Cursor.Phase != "copy" {
		t.Fatalf("preflight %v", e)
	}
	if e := os.WriteFile(filepath.Join(s, "a"), []byte("xxxx"), 0600); e != nil {
		t.Fatal(e)
	}
	r, e = p.Step(context.Background(), r.Cursor, DefaultLocalBackupBudget(), a, key)
	if e == nil || r.Status != "changed" || r.Complete {
		t.Fatal("changed source restored")
	}
	names, _ := os.ReadDir(d)
	if len(names) != 0 {
		t.Fatal("changed data published")
	}
}
func TestRestoreRehearsalTargetAdmissionCancelAndFinalChanged(t *testing.T) {
	p, a, _, d, key := restoreFixture(t, map[string][]byte{"a": []byte("aaaa")}, "")
	if e := os.WriteFile(filepath.Join(d, "other"), []byte("preserve"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := p.Step(context.Background(), RestoreRehearsalCursor{}, DefaultLocalBackupBudget(), a, key); e == nil {
		t.Fatal("nonempty target admitted")
	}
	if e := os.Remove(filepath.Join(d, "other")); e != nil {
		t.Fatal(e)
	}
	r, e := p.Step(context.Background(), RestoreRehearsalCursor{}, DefaultLocalBackupBudget(), a, key)
	if e != nil {
		t.Fatal(e)
	}
	forged := r.Cursor
	forged.Plan = "forged"
	if _, e := p.Step(context.Background(), forged, DefaultLocalBackupBudget(), a, key); e == nil {
		t.Fatal("forged cursor accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := p.Step(ctx, r.Cursor, DefaultLocalBackupBudget(), a, key); e == nil {
		t.Fatal("canceled restore")
	}
	names, _ := os.ReadDir(d)
	if len(names) != 0 {
		t.Fatal("canceled data published")
	}
	r, e = p.Step(context.Background(), r.Cursor, DefaultLocalBackupBudget(), a, key)
	if e != nil || r.Cursor.Phase != "final" || r.Complete {
		t.Fatalf("copy %v", e)
	}
	if e := os.WriteFile(filepath.Join(d, "a"), []byte("xxxx"), 0600); e != nil {
		t.Fatal(e)
	}
	r, e = p.Step(context.Background(), r.Cursor, DefaultLocalBackupBudget(), a, key)
	if e == nil || r.Complete || r.Status != "changed" {
		t.Fatal("changed target verified")
	}
	actual, _ := os.ReadFile(filepath.Join(d, "a"))
	if string(actual) != "xxxx" {
		t.Fatal("target automatically removed or overwritten")
	}
}
