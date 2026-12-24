//go:build linux

package streamzip

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func fixture(t *testing.T) (string, *os.Root) {
	t.Helper()
	d := t.TempDir()
	r, err := os.OpenRoot(d)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return d, r
}
func put(t *testing.T, d, name, data string) {
	t.Helper()
	p := filepath.Join(d, name)
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}
func allowAll(string, fs.FileInfo) error { return nil }
func zipFiles(t *testing.T, b []byte) map[string]string {
	t.Helper()
	reader, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string]string)
	for _, f := range reader.File {
		if f.Method != zip.Store {
			t.Fatalf("method=%d", f.Method)
		}
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		content, err := io.ReadAll(r)
		r.Close()
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := out[f.Name]; ok {
			t.Fatal("duplicate archive entry")
		}
		out[f.Name] = string(content)
	}
	return out
}
func TestStoreDirectoryAndMultiSelection(t *testing.T) {
	d, r := fixture(t)
	put(t, d, "docs/a.txt", "alpha")
	put(t, d, "docs/nested/b.bin", "\x00\x01\xff")
	put(t, d, "solo.txt", "solo")
	put(t, d, "unselected.txt", "skip")
	if err := os.Mkdir(filepath.Join(d, "docs/empty"), 0700); err != nil {
		t.Fatal(err)
	}
	checked := map[string]bool{}
	var b bytes.Buffer
	res, err := Stream(context.Background(), &b, r, []string{"docs", "solo.txt"}, DefaultLimits(), func(p string, _ fs.FileInfo) error { checked[p] = true; return nil })
	if err != nil {
		t.Fatal(err)
	}
	z := zipFiles(t, b.Bytes())
	want := map[string]string{"docs/": "", "docs/a.txt": "alpha", "docs/nested/": "", "docs/nested/b.bin": "\x00\x01\xff", "docs/empty/": "", "solo.txt": "solo"}
	if len(z) != len(want) || res.Entries != len(want) || res.PayloadBytes != 12 {
		t.Fatalf("unexpected result %+v names=%d", res, len(z))
	}
	for n, v := range want {
		if z[n] != v {
			t.Fatalf("bad entry %s", n)
		}
	}
	for _, n := range []string{".", "docs", "docs/a.txt", "docs/nested", "docs/nested/b.bin", "docs/empty", "solo.txt"} {
		if !checked[n] {
			t.Fatalf("ACL missing %s", n)
		}
	}
}
func TestNestedSelectionChecksImplicitParentsAndWholeRoot(t *testing.T) {
	d, r := fixture(t)
	put(t, d, "a/b/c", "payload")
	put(t, d, "a/no", "other")
	var b bytes.Buffer
	checked := []string{}
	_, err := Stream(context.Background(), &b, r, []string{"a/b/c"}, DefaultLimits(), func(p string, _ fs.FileInfo) error { checked = append(checked, p); return nil })
	if err != nil {
		t.Fatal(err)
	}
	z := zipFiles(t, b.Bytes())
	if len(z) != 1 || z["a/b/c"] != "payload" {
		t.Fatal("incorrect selection")
	}
	if strings.Join(checked, ",") != ".,a,a/b,a/b/c" {
		t.Fatalf("missing ancestor checks: %v", checked)
	}
	b.Reset()
	_, err = Stream(context.Background(), &b, r, []string{"."}, DefaultLimits(), allowAll)
	if err != nil {
		t.Fatal(err)
	}
	z = zipFiles(t, b.Bytes())
	if len(z) != 4 || z["a/no"] != "other" || z["a/b/c"] != "payload" {
		t.Fatal("root archive contents incorrect")
	}
}
func TestInvalidSelectionsAndAliases(t *testing.T) {
	d, r := fixture(t)
	put(t, d, "file", "x")
	put(t, d, "folder/a", "x")
	for _, p := range [][]string{{}, {"../file"}, {"/file"}, {"C:evil"}, {"x\\evil"}, {"a//b"}, {"a/./b"}, {"a/../b"}, {"folder/"}, {".", "file"}, {"NUL.txt"}, {"x. "}, {"file", "FILE"}, {"folder", "folder/a"}, {"folder/a", "folder"}, {"file\x00"}} {
		var b bytes.Buffer
		_, err := Stream(context.Background(), &b, r, p, DefaultLimits(), allowAll)
		if !errors.Is(err, ErrInvalid) || b.Len() != 0 {
			t.Fatalf("unsafe selection accepted: %q err=%v written=%d", p, err, b.Len())
		}
	}
	put(t, d, "Case", "x")
	put(t, d, "case", "y")
	var b bytes.Buffer
	_, err := Stream(context.Background(), &b, r, []string{"."}, DefaultLimits(), allowAll)
	if !errors.Is(err, ErrUnsafe) {
		t.Fatalf("case alias: %v", err)
	}
	if _, err := zip.NewReader(bytes.NewReader(b.Bytes()), int64(b.Len())); err == nil {
		t.Fatal("failure finalized partial archive")
	}
}
func TestNoSymlinksDevicesOrFIFOs(t *testing.T) {
	d, r := fixture(t)
	put(t, d, "dir/real", "hello")
	out := t.TempDir()
	put(t, out, "secret", "do not read")
	for name, target := range map[string]string{"internal-file": "dir/real", "internal-dir": "dir", "external": filepath.Join(out, "secret")} {
		if err := os.Symlink(target, filepath.Join(d, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := syscall.Mkfifo(filepath.Join(d, "fifo"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"internal-file", "internal-dir/real", "external", "fifo", "."} {
		var b bytes.Buffer
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		_, err := Stream(ctx, &b, r, []string{name}, DefaultLimits(), allowAll)
		cancel()
		if !errors.Is(err, ErrUnsafe) {
			t.Fatalf("unsafe object %s: %v", name, err)
		}
		if bytes.Contains(b.Bytes(), []byte("do not read")) {
			t.Fatal("external content leaked")
		}
	}
}
func TestPinnedInodeOnPathReplacement(t *testing.T) {
	d, r := fixture(t)
	put(t, d, "file", "original")
	out := t.TempDir()
	put(t, out, "secret", "secret")
	var b bytes.Buffer
	_, err := Stream(context.Background(), &b, r, []string{"file"}, DefaultLimits(), func(p string, _ fs.FileInfo) error {
		if p == "file" {
			if err := os.Rename(filepath.Join(d, p), filepath.Join(d, "original-moved")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(out, "secret"), filepath.Join(d, p)); err != nil {
				t.Fatal(err)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if z := zipFiles(t, b.Bytes()); z["file"] != "original" {
		t.Fatal("replaced path was followed")
	}
}
func TestPinnedRootAndDirectoryOnRename(t *testing.T) {
	parent := t.TempDir()
	d := filepath.Join(parent, "original")
	put(t, d, "dir/file", "pinned bytes")
	r, err := os.OpenRoot(d)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	moved := filepath.Join(parent, "moved")
	if err = os.Rename(d, moved); err != nil {
		t.Fatal(err)
	}
	put(t, d, "dir/file", "replacement")
	var b bytes.Buffer
	_, err = Stream(context.Background(), &b, r, []string{"dir"}, DefaultLimits(), func(p string, _ fs.FileInfo) error {
		if p == "dir" {
			if err := os.Rename(filepath.Join(moved, p), filepath.Join(moved, "renamed")); err != nil {
				t.Fatal(err)
			}
			put(t, moved, "dir/file", "second replacement")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if z := zipFiles(t, b.Bytes()); z["dir/file"] != "pinned bytes" {
		t.Fatal("ambient path replacement was followed")
	}
}
func TestDeniedAncestorAndRecursiveEntry(t *testing.T) {
	d, r := fixture(t)
	put(t, d, "protected/file", "private content")
	for _, paths := range [][]string{{"protected/file"}, {"."}} {
		var b bytes.Buffer
		_, err := Stream(context.Background(), &b, r, paths, DefaultLimits(), func(p string, _ fs.FileInfo) error {
			if p == "protected" {
				return errors.New("deny")
			}
			return nil
		})
		if !errors.Is(err, ErrDenied) {
			t.Fatalf("denial=%v", err)
		}
		if bytes.Contains(b.Bytes(), []byte("private content")) {
			t.Fatal("denied content read")
		}
	}
}
func TestLimitsAndCancellation(t *testing.T) {
	d, r := fixture(t)
	put(t, d, "dir/deep/file", strings.Repeat("x", 8192))
	put(t, d, "a", "a")
	put(t, d, "b", "b")
	cases := []func(*Limits){
		func(l *Limits) { l.MaxEntries = 1 },
		func(l *Limits) { l.MaxDepth = 1 },
		func(l *Limits) { l.MaxNameBytes = 3 },
		func(l *Limits) { l.MaxMetadataBytes = 512 },
		func(l *Limits) { l.MaxPayloadBytes = 10 },
	}
	for i, mutate := range cases {
		var b bytes.Buffer
		l := DefaultLimits()
		mutate(&l)
		_, err := Stream(context.Background(), &b, r, []string{"."}, l, allowAll)
		if !errors.Is(err, ErrLimit) {
			t.Fatalf("limit %d: %v", i, err)
		}
		if _, err := zip.NewReader(bytes.NewReader(b.Bytes()), int64(b.Len())); err == nil {
			t.Fatal("limited partial archive finalized")
		}
	}
	l := DefaultLimits()
	l.MaxSelections = 1
	if _, err := Stream(context.Background(), io.Discard, r, []string{"a", "b"}, l, allowAll); !errors.Is(err, ErrInvalid) {
		t.Fatal("selection count not enforced")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Stream(ctx, io.Discard, r, []string{"a"}, DefaultLimits(), allowAll); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation ignored")
	}
}

type checkWrites struct {
	max, n    int
	failAfter int
	cancel    context.CancelFunc
}

func (w *checkWrites) Write(p []byte) (int, error) {
	if len(p) > w.max {
		w.max = len(p)
	}
	w.n += len(p)
	if w.cancel != nil {
		w.cancel()
	}
	if w.failAfter > 0 && w.n >= w.failAfter {
		return 0, io.ErrClosedPipe
	}
	return len(p), nil
}
func TestBoundedStreamingAndWriterErrors(t *testing.T) {
	d, r := fixture(t)
	put(t, d, "big", strings.Repeat("payload", 50000))
	w := &checkWrites{}
	res, err := Stream(context.Background(), w, r, []string{"big"}, DefaultLimits(), allowAll)
	if err != nil || res.PayloadBytes != 350000 || w.max > copyBufferSize || w.n < 350000 {
		t.Fatalf("streaming result=%+v max=%d bytes=%d err=%v", res, w.max, w.n, err)
	}
	entries, err := os.ReadDir(d)
	if err != nil || len(entries) != 1 {
		t.Fatal("unexpected staging file")
	}
	w = &checkWrites{failAfter: 10000}
	if _, err = Stream(context.Background(), w, r, []string{"big"}, DefaultLimits(), allowAll); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("writer error=%v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w = &checkWrites{cancel: cancel}
	if _, err = Stream(ctx, w, r, []string{"big"}, DefaultLimits(), allowAll); !errors.Is(err, context.Canceled) {
		t.Fatalf("mid-stream cancellation=%v", err)
	}
}
func TestSourceShrinkDuringStreaming(t *testing.T) {
	d, r := fixture(t)
	put(t, d, "big", strings.Repeat("x", 200000))
	w := &mutationWriter{mutate: func() {
		if err := os.Truncate(filepath.Join(d, "big"), 0); err != nil {
			t.Fatal(err)
		}
	}}
	if _, err := Stream(context.Background(), w, r, []string{"big"}, DefaultLimits(), allowAll); !errors.Is(err, ErrChanged) {
		t.Fatalf("changed file err=%v", err)
	}
}

type mutationWriter struct {
	done   bool
	mutate func()
}

func (w *mutationWriter) Write(p []byte) (int, error) {
	if !w.done {
		w.done = true
		w.mutate()
	}
	return len(p), nil
}
func TestMountIdentityMismatchRejectedBeforeRead(t *testing.T) {
	d, r := fixture(t)
	put(t, d, "file", "data")
	parent, err := r.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	info, err := parent.Stat()
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity(parent, info)
	if err != nil {
		t.Fatal(err)
	}
	id.mount++
	called := false
	f, _, err := openChild(parent, "file", "file", id, func(string, fs.FileInfo) error { called = true; return nil })
	if f != nil || called || !errors.Is(err, ErrUnsafe) {
		t.Fatalf("cross-mount result f=%v called=%v err=%v", f, called, err)
	}
}

func TestCheckedStreamRefusesFinalization(t *testing.T) {
	d, r := fixture(t)
	put(t, d, "file", strings.Repeat("x", 2<<20))
	var b bytes.Buffer
	checks := 0
	_, e := StreamChecked(context.Background(), &b, r, []string{"file"}, DefaultLimits(), allowAll, Checks{DuringCopy: func() error { checks++; return nil }, BeforeFinalize: func() error { return ErrDenied }})
	if !errors.Is(e, ErrDenied) || checks < 3 {
		t.Fatalf("checked stream finalization/check count: %v %d", e, checks)
	}
	if _, e = zip.NewReader(bytes.NewReader(b.Bytes()), int64(b.Len())); e == nil {
		t.Fatal("failed gate finalized partial ZIP")
	}
}
