package backup

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestScrubLocalReadOnlyReplacementDetected(t *testing.T) {
	dir := t.TempDir()
	data := bytes.Repeat([]byte("q"), 2048)
	pth := filepath.Join(dir, "backup")
	if err := os.WriteFile(pth, data, 0600); err != nil {
		t.Fatal(err)
	}
	plan := mustScrubPlan(t, scrubEntry("backup", ScrubFileKind, data))
	// This opener is only for the disposable test fixture. Real callers must
	// supply an authenticated volume-pinned read-only opener, not ambient paths.
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	open := func(_ context.Context, name string) (ScrubReadFile, error) {
		f, err := root.Open(name)
		if err != nil {
			return nil, err
		}
		wrapped, err := WrapScrubFile(f)
		if err != nil {
			f.Close()
		}
		return wrapped, err
	}
	budget := ScrubBudget{MaxBytes: 512, MaxItems: 1, MaxTarHeaders: 1}
	rep, err := plan.Step(context.Background(), ScrubCursor{}, budget, open)
	if err != nil || rep.Cursor.Offset != 512 {
		t.Fatalf("checkpoint=%+v err=%v", rep.Cursor, err)
	}
	old, err := os.Stat(pth)
	if err != nil {
		t.Fatal(err)
	}
	replacement := filepath.Join(dir, "new")
	if err := os.WriteFile(replacement, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(replacement, old.ModTime(), old.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, pth); err != nil {
		t.Fatal(err)
	}
	rep, err = plan.Step(context.Background(), rep.Cursor, budget, open)
	if err != nil || len(rep.Results) != 1 || rep.Results[0].Status != ScrubChanged {
		t.Fatalf("replaced inode verdict=%+v err=%v", rep.Results, err)
	}
	actual, err := os.ReadFile(pth)
	if err != nil || !bytes.Equal(actual, data) {
		t.Fatal("read-only scrub changed fixture")
	}
	d, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err = WrapScrubFile(d); err == nil {
		t.Fatal("non-regular file accepted")
	}
}
