package backup

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func orchestratorFixture(t *testing.T) (*LocalBackupPlan, LocalBackupAccess, string, string, []byte) {
	t.Helper()
	data := map[string][]byte{"a": bytes.Repeat([]byte("abcd"), 333), "b": bytes.Repeat([]byte("xy"), 500)}
	s, d, src, dst := buildFixture(t, data)
	rec := t.TempDir()
	p, e := NewLocalBackupPlan("generation-1", "source-pinned", "target-pinned", []LocalBackupInput{{ManifestInput{"b", ScrubFileKind}, 1000}, {ManifestInput{"a", ScrubFileKind}, 1332}})
	if e != nil {
		t.Fatal(e)
	}
	check := func(_ context.Context, a, b string) error {
		if a != "source-pinned" || b != "target-pinned" {
			t.Fatal("wrong root identity")
		}
		return nil
	}
	parent := func(_ context.Context, name string) (*os.Root, *os.Root, error) {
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
	}
	return p, LocalBackupAccess{Check: check, Source: src, Destination: dst, Parents: parent}, s, d, bytes.Repeat([]byte{7}, 32)
}
func TestLocalBackupOrchestratorResumeManifest(t *testing.T) {
	p, access, _, d, key := orchestratorFixture(t)
	if e := os.Remove(filepath.Join(d, "a")); e != nil {
		t.Fatal(e)
	}
	b := LocalBackupBudget{MaxFiles: 1, MaxDataBytes: 6000, Verify: ScrubBudget{MaxBytes: 512, MaxItems: 2, MaxTarHeaders: 1}}
	var c LocalBackupCursor
	var env *AuthenticatedManifest
	ticks := 0
	for ; ticks < 30; ticks++ {
		r, e := p.Step(context.Background(), c, b, access, key)
		if e != nil {
			t.Fatal(e)
		}
		if r.Files > b.MaxFiles || r.DataBudgetUsed > b.MaxDataBytes || r.VerifiedBytesRead > b.Verify.MaxBytes {
			t.Fatal("budget exceeded")
		}
		if r.Manifest != nil {
			if len(r.Cursor.Receipts) != 2 || !r.Cursor.Done || r.Status != "complete" {
				t.Fatal("premature manifest")
			}
			env = r.Manifest
			c = r.Cursor
			break
		}
		raw, _ := json.Marshal(r.Cursor)
		c, e = DecodeLocalBackupCursor(bytes.NewReader(raw))
		if e != nil {
			t.Fatal(e)
		}
	}
	if env == nil || ticks < 6 {
		t.Fatalf("resume did not finish in bounded ticks %d", ticks)
	}
	raw, _ := json.Marshal(env)
	plan, e := DecodeAuthenticatedManifest(bytes.NewReader(raw), p.GenerationID(), key)
	if e != nil || plan.Count() != 2 {
		t.Fatalf("invalid manifest %v", e)
	}
	rep, e := plan.Step(context.Background(), ScrubCursor{}, DefaultScrubBudget(), access.Destination)
	if e != nil || !rep.CycleComplete {
		t.Fatalf("scrub %v", e)
	}
	for _, r := range rep.Results {
		if r.Status != ScrubVerified {
			t.Fatal(r)
		}
	}
	if _, e := p.Step(context.Background(), c, b, access, key); e == nil {
		t.Fatal("completed cursor replay accepted")
	}
}
func TestLocalBackupConflictStopsAndTamperedCheckpointRejected(t *testing.T) {
	p, access, _, d, key := orchestratorFixture(t)
	if e := os.WriteFile(filepath.Join(d, "b"), bytes.Repeat([]byte("no"), 500), 0600); e != nil {
		t.Fatal(e)
	}
	b := DefaultLocalBackupBudget()
	r, e := p.Step(context.Background(), LocalBackupCursor{}, b, access, key)
	if e == nil || r.Status != "conflict" || r.Manifest != nil || len(r.Cursor.Receipts) != 1 {
		t.Fatalf("conflict not recorded %+v %v", r, e)
	}
	data, _ := os.ReadFile(filepath.Join(d, "b"))
	if !bytes.Equal(data, bytes.Repeat([]byte("no"), 500)) {
		t.Fatal("conflicting destination overwritten")
	}
	forged := r.Cursor
	forged.Receipts = nil
	if _, e := p.Step(context.Background(), forged, b, access, key); e == nil {
		t.Fatal("forged checkpoint accepted")
	}
	other, e := NewLocalBackupPlan("generation-1", "source-pinned", "other-target", p.inputs)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := other.Step(context.Background(), r.Cursor, b, access, key); e == nil {
		t.Fatal("target identity swap accepted")
	}
}
func TestLocalBackupChangedAfterReceiptStopsManifest(t *testing.T) {
	p, access, s, d, key := orchestratorFixture(t)
	r, e := p.Step(context.Background(), LocalBackupCursor{}, DefaultLocalBackupBudget(), access, key)
	if e != nil || len(r.Cursor.Receipts) != 2 || r.Manifest != nil {
		t.Fatalf("copy not done %+v %v", r, e)
	}
	// Both files become identically changed after receipts. New matching bytes
	// must not be certified for the previously admitted immutable generation.
	for _, dir := range []string{s, d} {
		if e := os.WriteFile(filepath.Join(dir, "a"), bytes.Repeat([]byte("XXXX"), 333), 0600); e != nil {
			t.Fatal(e)
		}
	}
	r, e = p.Step(context.Background(), r.Cursor, DefaultLocalBackupBudget(), access, key)
	if e == nil || r.Status != "changed" || r.Manifest != nil {
		t.Fatalf("changed generation certified %+v %v", r, e)
	}
}
func TestLocalBackupBudgetAndInventorySize(t *testing.T) {
	p, access, s, _, key := orchestratorFixture(t)
	b := DefaultLocalBackupBudget()
	b.MaxDataBytes = 1
	r, e := p.Step(context.Background(), LocalBackupCursor{}, b, access, key)
	if e == nil || r.Status != "budget_too_small" || len(r.Cursor.Receipts) != 0 {
		t.Fatal("budget ignored")
	}
	if e := os.WriteFile(filepath.Join(s, "a"), []byte("short"), 0600); e != nil {
		t.Fatal(e)
	}
	r, e = p.Step(context.Background(), r.Cursor, DefaultLocalBackupBudget(), access, key)
	if e == nil || r.Status != "changed" || len(r.Cursor.Receipts) != 0 || r.Manifest != nil {
		t.Fatal("size mismatch certified")
	}
}
