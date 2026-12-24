package backup

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func buildFixture(t *testing.T, data map[string][]byte) (string, string, ScrubOpen, ScrubOpen) {
	t.Helper()
	s, d := t.TempDir(), t.TempDir()
	for name, b := range data {
		for _, dir := range []string{s, d} {
			if err := os.WriteFile(filepath.Join(dir, name), b, 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	open := func(dir string) ScrubOpen {
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { root.Close() })
		return func(_ context.Context, name string) (ScrubReadFile, error) {
			f, err := root.Open(name)
			if err != nil {
				return nil, err
			}
			w, err := WrapScrubFile(f)
			if err != nil {
				f.Close()
			}
			return w, err
		}
	}
	return s, d, open(s), open(d)
}
func TestManifestBuildResumeAuthenticateAndScrub(t *testing.T) {
	data := map[string][]byte{"a": bytes.Repeat([]byte("abcd"), 333), "b": {}}
	_, _, src, dst := buildFixture(t, data)
	key := bytes.Repeat([]byte{7}, 32)
	p, err := NewManifestBuilder("gen-1", []ManifestInput{{Path: "b", Kind: ScrubFileKind}, {Path: "a", Kind: ScrubFileKind}})
	if err != nil {
		t.Fatal(err)
	}
	var c ManifestBuildCursor
	var env *AuthenticatedManifest
	budget := ScrubBudget{MaxBytes: 513, MaxItems: 2, MaxTarHeaders: 1}
	ticks := 0
	for ; ticks < 20; ticks++ {
		r, e := p.Step(context.Background(), c, budget, src, dst, key)
		if e != nil {
			t.Fatal(e)
		}
		if r.BytesRead > 513 || r.Opened > 2 {
			t.Fatal("budget exceeded")
		}
		if r.Manifest != nil {
			env = r.Manifest
			break
		}
		raw, _ := json.Marshal(r.Cursor)
		c, e = DecodeManifestBuildCursor(bytes.NewReader(raw))
		if e != nil {
			t.Fatal(e)
		}
	}
	if env == nil || ticks < 6 {
		t.Fatalf("resume and recheck missing, ticks=%d", ticks)
	}
	raw, _ := json.Marshal(env)
	plan, err := DecodeAuthenticatedManifest(bytes.NewReader(raw), "gen-1", key)
	if err != nil || plan.Count() != 2 {
		t.Fatalf("manifest invalid: %v", err)
	}
	for _, bad := range []struct {
		id  string
		key []byte
	}{{"gen-2", key}, {"gen-1", bytes.Repeat([]byte{9}, 32)}} {
		if _, e := DecodeAuthenticatedManifest(bytes.NewReader(raw), bad.id, bad.key); e == nil {
			t.Fatal("untrusted manifest accepted")
		}
	}
	env.Manifest.Entries[0].SHA256 = env.Manifest.Entries[1].SHA256
	raw, _ = json.Marshal(env)
	if _, err := DecodeAuthenticatedManifest(bytes.NewReader(raw), "gen-1", key); err == nil {
		t.Fatal("altered manifest accepted")
	}
	rep, err := plan.Step(context.Background(), ScrubCursor{}, DefaultScrubBudget(), dst)
	if err != nil || !rep.CycleComplete || len(rep.Results) != 2 {
		t.Fatalf("scrub %+v %v", rep, err)
	}
	for _, v := range rep.Results {
		if v.Status != ScrubVerified {
			t.Fatal(v)
		}
	}
}

func TestManifestBuildRejectSameSizeCorruptionAndAlias(t *testing.T) {
	_, dir, src, dst := buildFixture(t, map[string][]byte{"a": []byte("aaaa")})
	p, _ := NewManifestBuilder("gen", []ManifestInput{{"a", ScrubFileKind}})
	key := bytes.Repeat([]byte{1}, 32)
	if err := os.WriteFile(filepath.Join(dir, "a"), []byte("bbbb"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, other := range []ScrubOpen{dst, src} {
		r, e := p.Step(context.Background(), ManifestBuildCursor{}, DefaultScrubBudget(), src, other, key)
		if e == nil || r.Manifest != nil {
			t.Fatal("bad pair certified")
		}
	}
}
func TestManifestBuildRejectsChangedPairsAndCheckpointForgery(t *testing.T) {
	data := bytes.Repeat([]byte("x"), 2048)
	s, d, src, dst := buildFixture(t, map[string][]byte{"a": data})
	p, _ := NewManifestBuilder("gen", []ManifestInput{{"a", ScrubFileKind}})
	key := bytes.Repeat([]byte{1}, 32)
	budget := ScrubBudget{MaxBytes: 512, MaxItems: 2, MaxTarHeaders: 1}
	first, e := p.Step(context.Background(), ManifestBuildCursor{}, budget, src, dst, key)
	if e != nil || first.Cursor.Offset != 256 {
		t.Fatalf("bad partial %v", e)
	}
	forged := first.Cursor
	forged.Offset = 512
	if _, e = p.Step(context.Background(), forged, budget, src, dst, key); e == nil {
		t.Fatal("forged cursor accepted")
	}
	p2, _ := NewManifestBuilder("gen-other", []ManifestInput{{"a", ScrubFileKind}})
	if _, e = p2.Step(context.Background(), first.Cursor, budget, src, dst, key); e == nil {
		t.Fatal("wrong-generation cursor accepted")
	}
	// Same source inode and restored mtime, but changed ctime.
	name := filepath.Join(s, "a")
	old, _ := os.Stat(name)
	if err := os.WriteFile(name, bytes.Repeat([]byte("y"), len(data)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(name, old.ModTime(), old.ModTime()); err != nil {
		t.Fatal(err)
	}
	r, e := p.Step(context.Background(), first.Cursor, budget, src, dst, key)
	if e == nil || r.Manifest != nil {
		t.Fatal("modified file certified")
	}
	if err := os.WriteFile(name, data, 0600); err != nil {
		t.Fatal(err)
	}
	budget.MaxBytes = 8192
	r, e = p.Step(context.Background(), ManifestBuildCursor{}, budget, src, dst, key)
	if e != nil || r.Manifest != nil || r.Cursor.Index != 1 {
		t.Fatalf("recheck must be pending: %v", e)
	}
	// Replacement with identical data and timestamp must still fail final recheck.
	name = filepath.Join(d, "a")
	old, _ = os.Stat(name)
	replacement := filepath.Join(d, "new")
	if err := os.WriteFile(replacement, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(replacement, old.ModTime(), old.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, name); err != nil {
		t.Fatal(err)
	}
	r, e = p.Step(context.Background(), r.Cursor, budget, src, dst, key)
	if e == nil || r.Manifest != nil {
		t.Fatal("replacement certified")
	}
}
func TestManifestBuildCancelAndInvalidInput(t *testing.T) {
	_, _, src, dst := buildFixture(t, map[string][]byte{"a": []byte("aaaa")})
	p, _ := NewManifestBuilder("g", []ManifestInput{{"a", ScrubFileKind}})
	key := bytes.Repeat([]byte{1}, 32)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r, e := p.Step(ctx, ManifestBuildCursor{}, DefaultScrubBudget(), src, dst, key)
	if e == nil || r.Manifest != nil || r.Cursor.MAC == "" {
		t.Fatal("cancel produced unsafe state")
	}
	for _, in := range [][]ManifestInput{{{"../a", ScrubFileKind}}, {{"a", ScrubFileKind}, {"a", ScrubFileKind}}, {{"a", ScrubFileKind}, {"a/b", ScrubFileKind}}} {
		if _, e := NewManifestBuilder("g", in); e == nil {
			t.Fatal("unsafe input accepted")
		}
	}
}
