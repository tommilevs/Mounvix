//go:build linux

package resumable

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fixture(t *testing.T) (*Store, *os.Root, *time.Time, string, Limits) {
	t.Helper()
	d := t.TempDir()
	r, e := os.OpenRoot(d)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { r.Close() })
	now := time.Unix(1000, 0).UTC()
	l := Limits{MaxUploads: 4, MaxOwnerUploads: 2, MaxFileBytes: 64, MaxChunkBytes: 4, MaxReservedBytes: 20, MaxOwnerReservedBytes: 12, TTL: time.Hour}
	s, e := Open(r, l, func() time.Time { return now })
	if e != nil {
		t.Fatal(e)
	}
	return s, r, &now, d, l
}
func mustCreate(t *testing.T, s *Store, owner, name string, length int64, sum string) State {
	t.Helper()
	st, e := s.Create(owner, name, length, sum)
	if e != nil {
		t.Fatal(e)
	}
	return st
}
func mustPatch(t *testing.T, s *Store, owner, id string, offset int64, b string, check *Checksum) State {
	t.Helper()
	st, e := s.Append(owner, id, offset, int64(len(b)), strings.NewReader(b), check)
	if e != nil {
		t.Fatal(e)
	}
	return st
}
func want(t *testing.T, e, target error) {
	t.Helper()
	if !errors.Is(e, target) {
		t.Fatalf("got %v want %v", e, target)
	}
}

type brokenReader struct{ once bool }

func (r *brokenReader) Read(b []byte) (int, error) {
	if r.once {
		return 0, io.ErrUnexpectedEOF
	}
	r.once = true
	return copy(b, []byte("ab")), nil
}

func TestResumeDisconnectChecksumAndRestart(t *testing.T) {
	s, root, clock, d, l := fixture(t)
	full := sha256.Sum256([]byte("abcdefgh"))
	st := mustCreate(t, s, "owner1", "movie.bin", 8, hex.EncodeToString(full[:]))
	p := sha256.Sum256([]byte("abcd"))
	if got := mustPatch(t, s, "owner1", st.ID, 0, "abcd", &Checksum{"sha256", p[:]}); got.Offset != 4 {
		t.Fatal(got.Offset)
	}
	if _, e := s.Append("owner1", st.ID, 4, 4, &brokenReader{}, nil); !errors.Is(e, io.ErrUnexpectedEOF) {
		t.Fatal(e)
	}
	_, e := s.Append("owner1", st.ID, 4, 4, strings.NewReader("efgh"), &Checksum{"sha256", p[:]})
	want(t, e, ErrChecksum)
	_, e = s.Append("owner1", st.ID, 0, 4, strings.NewReader("efgh"), nil)
	want(t, e, ErrOffset)
	_, e = s.Append("owner1", st.ID, 4, 3, strings.NewReader("efgh"), nil)
	want(t, e, ErrInvalid)
	_, e = s.Head("owner2", st.ID)
	want(t, e, ErrNotFound)
	// Simulate process loss after writing and syncing bytes, before metadata.
	f, e := root.OpenFile(data(st.ID), os.O_WRONLY, 0600)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.WriteAt([]byte("xx"), 4); e != nil {
		t.Fatal(e)
	}
	f.Sync()
	f.Close()
	s, e = Open(root, l, func() time.Time { return *clock })
	if e != nil {
		t.Fatal(e)
	}
	got, e := s.Head("owner1", st.ID)
	if e != nil || got.Offset != 4 {
		t.Fatalf("offset %d %v", got.Offset, e)
	}
	info, e := root.Stat(data(st.ID))
	if e != nil || info.Size() != 4 {
		t.Fatal("uncommitted tail remained")
	}
	_, e = s.Finish(context.Background(), "owner1", st.ID)
	want(t, e, ErrIncomplete)
	p1 := sha1.Sum([]byte("efgh"))
	mustPatch(t, s, "owner1", st.ID, 4, "efgh", &Checksum{"sha1", p1[:]})
	done, e := s.Finish(context.Background(), "owner1", st.ID)
	if e != nil || !done.Published || done.SHA256 != hex.EncodeToString(full[:]) {
		t.Fatalf("finish %v %+v", e, done)
	}
	b, e := os.ReadFile(filepath.Join(d, "movie.bin"))
	if e != nil || string(b) != "abcdefgh" {
		t.Fatalf("readback %q %v", b, e)
	}
	if _, e = root.Stat(data(st.ID)); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("private alias still exists")
	}
	s, e = Open(root, l, func() time.Time { return *clock })
	if e != nil {
		t.Fatal(e)
	}
	again, e := s.Finish(context.Background(), "owner1", st.ID)
	if e != nil || again.SHA256 != done.SHA256 || !again.Published {
		t.Fatal("receipt lost")
	}
}

func TestQuotaExpiryCollisionAndTraversal(t *testing.T) {
	s, root, clock, d, _ := fixture(t)
	for _, name := range []string{"../bad", "/bad", "a/b", "a\\b", StageName, ".mounvix-volume-id"} {
		_, e := s.Create("owner", name, 1, "")
		want(t, e, ErrInvalid)
	}
	a := mustCreate(t, s, "owner1", "a", 10, "")
	_, e := s.Create("owner1", "b", 3, "")
	want(t, e, ErrQuota)
	_, e = s.Create("owner2", "a", 1, "")
	want(t, e, ErrCollision)
	mustCreate(t, s, "owner2", "b", 10, "")
	_, e = s.Create("owner2", "c", 1, "")
	want(t, e, ErrQuota)
	*clock = clock.Add(2 * time.Hour)
	_, e = s.Head("owner1", a.ID)
	want(t, e, ErrExpired)
	n, e := s.SweepExpired()
	if e != nil || n != 2 {
		t.Fatalf("sweep %d %v", n, e)
	}
	st := mustCreate(t, s, "owner1", "collision", 4, "")
	mustPatch(t, s, "owner1", st.ID, 0, "data", nil)
	if e = os.WriteFile(filepath.Join(d, "collision"), []byte("original"), 0600); e != nil {
		t.Fatal(e)
	}
	_, e = s.Finish(context.Background(), "owner1", st.ID)
	want(t, e, ErrCollision)
	b, e := os.ReadFile(filepath.Join(d, "collision"))
	if e != nil || string(b) != "original" {
		t.Fatal("overwritten")
	}
	zero := mustCreate(t, s, "owner2", "empty", 0, "")
	if _, e = s.Finish(context.Background(), "owner2", zero.ID); e != nil {
		t.Fatal(e)
	}
	*clock = clock.Add(2 * time.Hour)
	n, e = s.SweepExpired()
	if e != nil || n != 2 {
		t.Fatalf("sweep %d %v", n, e)
	}
	if _, e = root.Stat("empty"); e != nil {
		t.Fatal("published destination removed")
	}
}

func TestFinishCrashReceiptAndChecksum(t *testing.T) {
	s, root, clock, _, l := fixture(t)
	wrong := sha256.Sum256([]byte("fail"))
	st := mustCreate(t, s, "one", "wrong", 4, hex.EncodeToString(wrong[:]))
	mustPatch(t, s, "one", st.ID, 0, "data", nil)
	_, e := s.Finish(context.Background(), "one", st.ID)
	want(t, e, ErrChecksum)
	if _, e = root.Lstat("wrong"); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("bad checksum published")
	}
	a := mustCreate(t, s, "two", "ok", 4, "")
	mustPatch(t, s, "two", a.ID, 0, "data", nil)
	// Simulate crash after no-replace link but before writing published receipt.
	if e = root.Link(data(a.ID), "ok"); e != nil {
		t.Fatal(e)
	}
	want(t, s.Cancel("two", a.ID), ErrCollision)
	s, e = Open(root, l, func() time.Time { return *clock })
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Finish(context.Background(), "two", a.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = root.Lstat(data(a.ID)); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("alias not retired")
	}
}

type stalledReader struct{ entered, release chan struct{} }

func (r stalledReader) Read(b []byte) (int, error) {
	close(r.entered)
	<-r.release
	return copy(b, []byte("data")), io.EOF
}
func TestExclusiveChunkGateAndAnchoredRoot(t *testing.T) {
	s, root, _, d, _ := fixture(t)
	a := mustCreate(t, s, "one", "good", 4, "")
	entered := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() { _, e := s.Append("one", a.ID, 0, 4, stalledReader{entered, release}, nil); done <- e }()
	<-entered
	_, e := s.Head("one", a.ID)
	want(t, e, ErrBusy)
	_, e = s.Append("one", a.ID, 0, 4, strings.NewReader("evil"), nil)
	want(t, e, ErrBusy)
	close(release)
	if e = <-done; e != nil {
		t.Fatal(e)
	}
	// Renaming the original directory models a replaced ambient mount path.
	detached := d + "-old"
	if e = os.Rename(d, detached); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = os.RemoveAll(detached) })
	if e = os.Mkdir(d, 0700); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Finish(context.Background(), "one", a.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(filepath.Join(d, "good")); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("replacement path changed")
	}
	b, e := root.ReadFile("good")
	if e != nil || string(b) != "data" {
		t.Fatal("anchored publication failed")
	}
}

func TestShortDataFailsClosed(t *testing.T) {
	s, root, _, _, _ := fixture(t)
	a := mustCreate(t, s, "one", "safe", 4, "")
	mustPatch(t, s, "one", a.ID, 0, "data", nil)
	f, e := root.OpenFile(data(a.ID), os.O_RDWR, 0600)
	if e != nil {
		t.Fatal(e)
	}
	if e = f.Truncate(1); e != nil {
		t.Fatal(e)
	}
	f.Close()
	_, e = s.Head("one", a.ID)
	want(t, e, ErrCorrupt)
	if _, e = s.Finish(context.Background(), "one", a.ID); !errors.Is(e, ErrCorrupt) {
		t.Fatal(e)
	}
}

func TestStageSymlinksAndScratchRecovery(t *testing.T) {
	s, root, clock, d, l := fixture(t)
	a := mustCreate(t, s, "one", "safe", 4, "")
	if e := root.Remove(data(a.ID)); e != nil {
		t.Fatal(e)
	}
	outside := filepath.Join(t.TempDir(), "keep")
	if e := os.WriteFile(outside, []byte("original"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := root.Symlink(outside, data(a.ID)); e != nil {
		t.Fatal(e)
	}
	_, e := s.Head("one", a.ID)
	want(t, e, ErrCorrupt)
	_, e = s.Append("one", a.ID, 0, 4, strings.NewReader("evil"), nil)
	want(t, e, ErrCorrupt)
	b, e := os.ReadFile(outside)
	if e != nil || string(b) != "original" {
		t.Fatal("outside file mutated")
	}
	// Separate fixture with stage path aliased to an external directory.
	other := t.TempDir()
	external := t.TempDir()
	if e = os.Symlink(external, filepath.Join(other, StageName)); e != nil {
		t.Fatal(e)
	}
	r, e := os.OpenRoot(other)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	_, e = Open(r, l, func() time.Time { return *clock })
	want(t, e, ErrCorrupt)
	// Recover an interrupted create/retire scratch with only known regular
	// files; never recursively delete unfamiliar entries.
	s2, r2, c2, _, limits := fixture(t)
	b2 := mustCreate(t, s2, "one", "gone", 4, "")
	tmp := pathJoinStageNew(b2.ID)
	if e = r2.Rename(dir(b2.ID), tmp); e != nil {
		t.Fatal(e)
	}
	if e = r2.Remove(pathJoinMeta(tmp)); e != nil {
		t.Fatal(e)
	} // crash mid-cleanup
	s2, e = Open(r2, limits, func() time.Time { return *c2 })
	if e != nil {
		t.Fatal(e)
	}
	if _, e = r2.Lstat(tmp); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("scratch not recovered")
	}
	if _, e = s2.Head("one", b2.ID); !errors.Is(e, ErrNotFound) {
		t.Fatal(e)
	}
	if _, e = os.ReadDir(d); e != nil {
		t.Fatal(e)
	}
}
func pathJoinStageNew(id string) string { return StageName + "/.new-" + id }
func pathJoinMeta(d string) string      { return d + "/meta.json" }

func TestCancelPreservesExistingDestinationAndFreesQuota(t *testing.T) {
	s, root, _, _, _ := fixture(t)
	a := mustCreate(t, s, "one", "some", 12, "")
	want(t, s.Cancel("another", a.ID), ErrNotFound)
	if e := s.Cancel("one", a.ID); e != nil {
		t.Fatal(e)
	}
	_, e := s.Head("one", a.ID)
	want(t, e, ErrNotFound)
	b := mustCreate(t, s, "one", "published", 4, "")
	mustPatch(t, s, "one", b.ID, 0, "data", nil)
	if _, e = s.Finish(context.Background(), "one", b.ID); e != nil {
		t.Fatal(e)
	}
	want(t, s.Cancel("one", b.ID), ErrCollision)
	got, e := root.ReadFile("published")
	if e != nil || string(got) != "data" {
		t.Fatal("published content changed")
	}
}

func TestStreamedMultiChunkReadback(t *testing.T) {
	dir := t.TempDir()
	root, e := os.OpenRoot(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	const chunkBytes = 256 << 10
	const chunks = 16
	l := Limits{MaxUploads: 2, MaxOwnerUploads: 2, MaxFileBytes: chunkBytes * chunks,
		MaxReservedBytes: chunkBytes * chunks, MaxOwnerReservedBytes: chunkBytes * chunks,
		MaxChunkBytes: chunkBytes, TTL: time.Hour}
	s, e := Open(root, l, nil)
	if e != nil {
		t.Fatal(e)
	}
	payload := strings.Repeat("x", chunkBytes)
	h := sha256.New()
	for i := 0; i < chunks; i++ {
		_, _ = io.WriteString(h, payload)
	}
	st := mustCreate(t, s, "one", "sample.bin", chunkBytes*chunks, hex.EncodeToString(h.Sum(nil)))
	for i := 0; i < chunks; i++ {
		mustPatch(t, s, "one", st.ID, int64(i*chunkBytes), payload, nil)
	}
	done, e := s.Finish(context.Background(), "one", st.ID)
	if e != nil {
		t.Fatal(e)
	}
	f, e := root.Open("sample.bin")
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	readback := sha256.New()
	n, e := io.Copy(readback, f)
	if e != nil || n != chunkBytes*chunks || hex.EncodeToString(readback.Sum(nil)) != done.SHA256 {
		t.Fatal("readback mismatch")
	}
}
