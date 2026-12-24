package backup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type hookedRead struct {
	ScrubReadFile
	hook func()
}

func (h *hookedRead) ReadAt(b []byte, off int64) (int, error) {
	n, e := h.ScrubReadFile.ReadAt(b, off)
	if h.hook != nil {
		h.hook()
		h.hook = nil
	}
	return n, e
}
func copyFixture(t *testing.T) (string, string, string, ScrubOpen, *os.Root, *os.Root, VerifiedCopyRequest, []byte) {
	t.Helper()
	s, d, src, _ := buildFixture(t, map[string][]byte{"a": bytes.Repeat([]byte("abcd"), 20000)})
	rd := t.TempDir()
	dest, e := os.OpenRoot(d)
	if e != nil {
		t.Fatal(e)
	}
	rec, e := os.OpenRoot(rd)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { dest.Close(); rec.Close() })
	return s, d, rd, src, dest, rec, VerifiedCopyRequest{TargetType: "local", Generation: "g", Entry: ManifestInput{"a", ScrubFileKind}, MaxBytes: 1 << 20}, bytes.Repeat([]byte{9}, 32)
}
func TestVerifiedCopyConflictAndRemote(t *testing.T) {
	_, d, rd, src, dest, rec, req, key := copyFixture(t)
	wrong := bytes.Repeat([]byte("bad!"), 20000)
	if e := os.WriteFile(filepath.Join(d, "a"), wrong, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := VerifiedCopyStage(context.Background(), req, src, dest, rec, key); !errors.Is(e, ErrVerifiedConflict) {
		t.Fatalf("expected conflict %v", e)
	}
	actual, _ := os.ReadFile(filepath.Join(d, "a"))
	if !bytes.Equal(actual, wrong) {
		t.Fatal("overwritten")
	}
	req.TargetType = "webdav"
	if _, e := VerifiedCopyStage(context.Background(), req, src, dest, rec, key); !errors.Is(e, ErrRemoteUnverified) {
		t.Fatal(e)
	}
	names, _ := os.ReadDir(rd)
	if len(names) != 0 {
		t.Fatal("false receipt")
	}
}
func TestVerifiedCopyNewDurableReceiptAndRetry(t *testing.T) {
	s, d, rd, src, dest, rec, req, key := copyFixture(t)
	if e := os.Remove(filepath.Join(d, "a")); e != nil {
		t.Fatal(e)
	}
	r, e := VerifiedCopyStage(context.Background(), req, src, dest, rec, key)
	if e != nil {
		t.Fatal(e)
	}
	a, _ := os.ReadFile(filepath.Join(s, "a"))
	b, _ := os.ReadFile(filepath.Join(d, "a"))
	if !bytes.Equal(a, b) || r.Entry.Size != int64(len(a)) {
		t.Fatal("bad copy")
	}
	names, _ := os.ReadDir(rd)
	if len(names) != 1 {
		t.Fatal("receipt missing")
	}
	p := filepath.Join(rd, names[0].Name())
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0600 {
		t.Fatal("receipt permissions")
	}
	raw, _ := os.ReadFile(p)
	var got VerifiedCopyReceipt
	if json.Unmarshal(raw, &got) != nil || got != r {
		t.Fatal("receipt mismatch")
	}
	mac, _ := receiptMAC(got, key)
	if !authentic(got.MAC, mac) {
		t.Fatal("receipt invalid")
	}
	again, e := VerifiedCopyStage(context.Background(), req, src, dest, rec, key)
	if e != nil || again != r {
		t.Fatalf("retry %v", e)
	}
	names, _ = os.ReadDir(d)
	if len(names) != 1 {
		t.Fatal("staging residue")
	}
	if e := os.WriteFile(p, []byte("{}"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := VerifiedCopyStage(context.Background(), req, src, dest, rec, key); e == nil {
		t.Fatal("bad receipt replaced")
	}
	raw, _ = os.ReadFile(p)
	if string(raw) != "{}" {
		t.Fatal("receipt overwritten")
	}
}
func TestVerifiedCopyChangedSourceCancelAndRace(t *testing.T) {
	for _, mode := range []string{"changed", "cancel", "race"} {
		t.Run(mode, func(t *testing.T) {
			s, d, rd, src, dest, rec, req, key := copyFixture(t)
			if e := os.Remove(filepath.Join(d, "a")); e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			open := func(ctx context.Context, name string) (ScrubReadFile, error) {
				calls++
				if mode == "race" && calls == 2 {
					if e := os.WriteFile(filepath.Join(d, "a"), []byte("competing"), 0600); e != nil {
						t.Fatal(e)
					}
				}
				f, e := src(ctx, name)
				if e != nil {
					return nil, e
				}
				if calls != 1 {
					return f, nil
				}
				return &hookedRead{ScrubReadFile: f, hook: func() {
					switch mode {
					case "changed":
						st, _ := os.Stat(filepath.Join(s, "a"))
						if e := os.WriteFile(filepath.Join(s, "a"), bytes.Repeat([]byte("wxyz"), 20000), 0600); e != nil {
							t.Fatal(e)
						}
						if e := os.Chtimes(filepath.Join(s, "a"), st.ModTime(), st.ModTime()); e != nil {
							t.Fatal(e)
						}
					case "cancel":
						cancel()
					}
				}}, nil
			}
			if _, e := VerifiedCopyStage(ctx, req, open, dest, rec, key); e == nil {
				t.Fatal("unsafe copy succeeded")
			}
			names, _ := os.ReadDir(d)
			if mode == "race" {
				actual, _ := os.ReadFile(filepath.Join(d, "a"))
				if string(actual) != "competing" || len(names) != 1 {
					t.Fatal("racer overwritten")
				}
			} else if len(names) != 0 {
				t.Fatal("staging residue or published file")
			}
			names, _ = os.ReadDir(rd)
			if len(names) != 0 {
				t.Fatal("false receipt")
			}
		})
	}
}
func TestVerifiedCopySymlinkAndBudget(t *testing.T) {
	s, d, _, src, dest, rec, req, key := copyFixture(t)
	if e := os.Remove(filepath.Join(d, "a")); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(filepath.Join(s, "a"), filepath.Join(d, "a")); e != nil {
		t.Fatal(e)
	}
	if _, e := VerifiedCopyStage(context.Background(), req, src, dest, rec, key); !errors.Is(e, ErrVerifiedConflict) {
		t.Fatalf("symlink accepted %v", e)
	}
	req.MaxBytes = 1
	if _, e := VerifiedCopyStage(context.Background(), req, src, dest, rec, key); e == nil {
		t.Fatal("budget ignored")
	}
}
