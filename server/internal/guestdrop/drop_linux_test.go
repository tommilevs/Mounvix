//go:build linux

package guestdrop

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakePolicy struct {
	mu                   sync.Mutex
	allow                bool
	reportErrAfterCommit bool
	directory            string
}

func (p *fakePolicy) OpenDrop(ctx context.Context, target Target) (*os.Root, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.allow || target.Creator != "owner" || target.Root != "share" || target.Directory != "." {
		return nil, ErrUnavailable
	}
	return os.OpenRoot(p.directory)
}
func (p *fakePolicy) WithWriteGrant(ctx context.Context, target Target, root *os.Root, publish func() error) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.allow || target.Creator != "owner" {
		return ErrUnavailable
	}
	pinned, e := root.Stat(".")
	if e != nil {
		return e
	}
	current, e := os.Stat(p.directory)
	if e != nil || !os.SameFile(pinned, current) {
		return ErrUnavailable
	}
	e = publish()
	if e == nil && p.reportErrAfterCommit {
		return errors.New("synthetic post-publication error")
	}
	return e
}
func (p *fakePolicy) setAllowed(v bool) { p.mu.Lock(); p.allow = v; p.mu.Unlock() }
func newFixture(t *testing.T) (*Manager, *fakePolicy, string, string) {
	t.Helper()
	base := t.TempDir()
	state := filepath.Join(base, "state")
	drop := filepath.Join(base, "drop")
	if e := os.Mkdir(drop, 0700); e != nil {
		t.Fatal(e)
	}
	p := &fakePolicy{allow: true, directory: drop}
	m, e := New(state, Options{}, p)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if e := m.Close(); e != nil {
			t.Error(e)
		}
	})
	return m, p, state, drop
}

var target = Target{Root: "share", Directory: ".", Creator: "owner"}

func makeDrop(t *testing.T, m *Manager, l Limits, password string) Created {
	t.Helper()
	created, e := m.Create(context.Background(), target, time.Hour, password, l)
	if e != nil {
		t.Fatal(e)
	}
	return created
}
func upload(m *Manager, c Created, password, name, text string) (Receipt, error) {
	return m.Upload(context.Background(), c.Token, password, name, int64(len(text)), strings.NewReader(text))
}
func assertErr(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("err=%v want %v", err, want)
	}
}
func assertFile(t *testing.T, dir, name, want string) {
	t.Helper()
	b, e := os.ReadFile(filepath.Join(dir, name))
	if e != nil || string(b) != want {
		t.Fatalf("file %q content=%q err=%v", name, b, e)
	}
}
func noExtra(t *testing.T, dir string, count int) {
	t.Helper()
	entries, e := os.ReadDir(dir)
	if e != nil || len(entries) != count {
		t.Fatalf("dir entries %d want %d err=%v", len(entries), count, e)
	}
}
func TestUploadOnlyDigestPasswordQuotaRestartAndNoOverwrite(t *testing.T) {
	m, p, state, dir := newFixture(t)
	c := makeDrop(t, m, Limits{Bytes: 5, Files: 2}, "fixture-password")
	if len(c.Token) != 43 || !validID(c.ID) || c.ID == c.Token {
		t.Fatal("invalid opaque token")
	}
	b, e := os.ReadFile(filepath.Join(state, stateName))
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(string(b), c.Token) || strings.Contains(string(b), "fixture-password") {
		t.Fatal("plaintext secret persisted")
	}
	if !strings.Contains(string(b), c.ID) {
		t.Fatal("token digest absent")
	}
	fi, e := os.Stat(filepath.Join(state, stateName))
	if e != nil || fi.Mode().Perm() != 0600 {
		t.Fatal("state not private")
	}
	_, e = upload(m, c, "wrong", "a.txt", "one")
	assertErr(t, e, ErrUnavailable)
	_, e = upload(m, c, "fixture-password", "a.txt", "one")
	assertErr(t, e, nil)
	_, e = upload(m, c, "fixture-password", "a.txt", "xx")
	assertErr(t, e, ErrCollision)
	assertFile(t, dir, "a.txt", "one")
	// A different-process manager cannot race with this one.
	dup, e := New(state, Options{}, p)
	if dup != nil || !errors.Is(e, ErrUnavailable) {
		t.Fatal("double manager admitted")
	}
	if e = m.Close(); e != nil {
		t.Fatal(e)
	}
	again, e := New(state, Options{}, p)
	if e != nil {
		t.Fatal(e)
	}
	defer again.Close()
	_, e = upload(again, c, "fixture-password", "b.txt", "two")
	assertErr(t, e, ErrQuota)
	_, e = upload(again, c, "fixture-password", "b.txt", "xx")
	assertErr(t, e, nil)
	assertFile(t, dir, "b.txt", "xx")
	_, e = upload(again, c, "fixture-password", "z.txt", "")
	assertErr(t, e, ErrQuota)
	noExtra(t, dir, 2)
}
func TestMalformedExpiryRevocationACLAndReservedNames(t *testing.T) {
	m, p, _, dir := newFixture(t)
	now := time.Now()
	m.now = func() time.Time { return now }
	c := makeDrop(t, m, Limits{Bytes: 10, Files: 3}, "")
	for _, name := range []string{"", "..", ".marker", "a/b", "a\\b", "/abs", "C:evil", "NUL.txt", "x\x00", " x", "x.", "x\n"} {
		_, e := upload(m, c, "", name, "a")
		assertErr(t, e, ErrInvalid)
	}
	for _, token := range []string{"", "short", strings.Repeat("x", 43), c.Token + "="} {
		_, e := m.Upload(context.Background(), token, "", "ok.txt", 1, strings.NewReader("a"))
		assertErr(t, e, ErrUnavailable)
	}
	for _, d := range []string{"../other", "a/../b", "/abs", "a\\b", "a//b", "hidden/.x"} {
		_, e := m.Create(context.Background(), Target{Root: "share", Directory: d, Creator: "owner"}, time.Hour, "", Limits{1, 1})
		assertErr(t, e, ErrInvalid)
	}
	_, e := m.Create(context.Background(), target, 0, "", Limits{1, 1})
	assertErr(t, e, ErrInvalid)
	_, e = m.Create(context.Background(), target, 31*24*time.Hour, "", Limits{1, 1})
	assertErr(t, e, ErrInvalid)
	p.setAllowed(false)
	_, e = upload(m, c, "", "no.txt", "x")
	assertErr(t, e, ErrUnavailable)
	p.setAllowed(true)
	if yes, e := m.Revoke(c.ID, "stranger"); e != nil || yes {
		t.Fatal("nonowner revoke")
	}
	now = c.ExpiresAt
	_, e = upload(m, c, "", "expired.txt", "x")
	assertErr(t, e, ErrUnavailable)
	d := makeDrop(t, m, Limits{10, 3}, "")
	if yes, e := m.Revoke(d.ID, "owner"); e != nil || !yes {
		t.Fatal("owner revoke failed")
	}
	_, e = upload(m, d, "", "revoked.txt", "x")
	assertErr(t, e, ErrUnavailable)
	noExtra(t, dir, 0)
}
func TestLengthReserveCollisionAndZeroByte(t *testing.T) {
	m, _, _, dir := newFixture(t)
	c := makeDrop(t, m, Limits{Bytes: 4, Files: 2}, "")
	for _, case_ := range []struct {
		size int64
		body string
	}{{2, "123"}, {3, "1"}} {
		_, e := m.Upload(context.Background(), c.Token, "", "partial.txt", case_.size, strings.NewReader(case_.body))
		assertErr(t, e, ErrSize)
	}
	_, e := m.Upload(context.Background(), c.Token, "", "never.txt", 5, strings.NewReader("12345"))
	assertErr(t, e, ErrQuota)
	noExtra(t, dir, 0)
	if e = os.Symlink(filepath.Join(dir, "does-not-exist"), filepath.Join(dir, "link.txt")); e != nil {
		t.Fatal(e)
	}
	_, e = upload(m, c, "", "link.txt", "a")
	assertErr(t, e, ErrCollision)
	if _, e = os.Readlink(filepath.Join(dir, "link.txt")); e != nil {
		t.Fatal("symlink changed")
	}
	m.space = func(*os.File) (uint64, error) { return m.reserve + 1, nil }
	_, e = upload(m, c, "", "tiny.txt", "ab")
	assertErr(t, e, ErrSpace)
	calls := 0
	m.space = func(*os.File) (uint64, error) {
		calls++
		if calls == 1 {
			return m.reserve + 4, nil
		}
		return m.reserve - 1, nil
	}
	_, e = upload(m, c, "", "full.txt", "ab")
	assertErr(t, e, ErrSpace)
	noExtra(t, dir, 1)
	m.space = freeBytes
	receipt, e := upload(m, c, "", "empty.txt", "")
	assertErr(t, e, nil)
	if !receipt.Published || receipt.Bytes != 0 {
		t.Fatal("empty-file receipt ambiguous")
	}
	_, e = upload(m, c, "", "ok.txt", "four")
	assertErr(t, e, nil)
	assertFile(t, dir, "empty.txt", "")
	assertFile(t, dir, "ok.txt", "four")
	noExtra(t, dir, 3)
}

type gateReader struct {
	start, release chan struct{}
	once           sync.Once
	r              io.Reader
}

func (g *gateReader) Read(b []byte) (int, error) {
	g.once.Do(func() { close(g.start); <-g.release })
	return g.r.Read(b)
}
func gatedUpload(t *testing.T, m *Manager, c Created, name, body string) (chan struct{}, <-chan error) {
	t.Helper()
	started, release := make(chan struct{}), make(chan struct{})
	result := make(chan error, 1)
	g := &gateReader{start: started, release: release, r: strings.NewReader(body)}
	go func() { _, e := m.Upload(context.Background(), c.Token, "", name, int64(len(body)), g); result <- e }()
	select {
	case <-started:
	case e := <-result:
		t.Fatalf("upload failed before stage %v", e)
	case <-time.After(4 * time.Second):
		t.Fatal("stream not started")
	}
	return release, result
}
func await(t *testing.T, r <-chan error, want error) {
	t.Helper()
	select {
	case e := <-r:
		assertErr(t, e, want)
	case <-time.After(4 * time.Second):
		t.Fatal("upload did not finish")
	}
}
func TestConcurrentQuotaAndNoVisiblePartial(t *testing.T) {
	m, _, _, dir := newFixture(t)
	c := makeDrop(t, m, Limits{Bytes: 3, Files: 1}, "")
	release, r := gatedUpload(t, m, c, "first.txt", "abc")
	var once sync.Once
	done := func() { once.Do(func() { close(release) }) }
	defer done()
	noExtra(t, dir, 0)
	_, e := upload(m, c, "", "second.txt", "x")
	assertErr(t, e, ErrQuota)
	done()
	await(t, r, nil)
	assertFile(t, dir, "first.txt", "abc")
	noExtra(t, dir, 1)
}
func TestRevocationDuringBodyAndCreatorACLRevalidation(t *testing.T) {
	for _, revoke := range []bool{false, true} {
		t.Run(map[bool]string{true: "revoked", false: "acl-changed"}[revoke], func(t *testing.T) {
			m, p, _, dir := newFixture(t)
			c := makeDrop(t, m, Limits{Bytes: 3, Files: 1}, "")
			release, r := gatedUpload(t, m, c, "first.txt", "abc")
			var once sync.Once
			done := func() { once.Do(func() { close(release) }) }
			defer done()
			if revoke {
				yes, e := m.Revoke(c.ID, "owner")
				if e != nil || !yes {
					t.Fatal("revoke failed")
				}
			} else {
				p.setAllowed(false)
			}
			done()
			await(t, r, ErrUnavailable)
			noExtra(t, dir, 0)
			if !revoke {
				p.setAllowed(true)
				_, e := upload(m, c, "", "again.txt", "abc")
				assertErr(t, e, nil)
			}
		})
	}
}
func TestReplacementDuringBodyAndAnonymousFdPublication(t *testing.T) {
	m, _, _, dir := newFixture(t)
	c := makeDrop(t, m, Limits{Bytes: 3, Files: 1}, "")
	release, r := gatedUpload(t, m, c, "old.txt", "abc")
	var once sync.Once
	done := func() { once.Do(func() { close(release) }) }
	defer done()
	old := dir + "-old"
	if e := os.Rename(dir, old); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	done()
	await(t, r, ErrUnavailable)
	noExtra(t, dir, 0)
	noExtra(t, old, 0)
	// The primitive itself uses the actual directory fd even after pathname
	// replacement. Here direct fixture publication intentionally proves that.
	h, e := os.Open(old)
	if e != nil {
		t.Fatal(e)
	}
	defer h.Close()
	f, e := anonymousFile(h)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if _, e = f.WriteString("pinned"); e != nil {
		t.Fatal(e)
	}
	if e = publishFile(f, h, "pinned.txt"); e != nil {
		t.Fatal(e)
	}
	assertFile(t, old, "pinned.txt", "pinned")
	noExtra(t, dir, 0)
}
func TestCrashReservationConservativelyChargedAndCorruptStateRejected(t *testing.T) {
	m, p, state, dir := newFixture(t)
	c := makeDrop(t, m, Limits{Bytes: 3, Files: 1}, "")
	d, e := os.Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	if e = m.hold(c.ID, 3, d); e != nil {
		t.Fatal(e)
	}
	d.Close()
	// Model process death after durable reservation: no completion/refund.
	// Close in-memory resources directly (only a fixture, no live manager).
	m.lock.Close()
	m.state.Close()
	m.closed = true
	again, e := New(state, Options{}, p)
	if e != nil {
		t.Fatal(e)
	}
	_, e = upload(again, c, "", "retry.txt", "abc")
	assertErr(t, e, ErrQuota)
	if e = again.Close(); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(state, stateName), []byte("{broken"), 0600); e != nil {
		t.Fatal(e)
	}
	broken, e := New(state, Options{}, p)
	if broken != nil || !errors.Is(e, ErrUnavailable) {
		t.Fatal("corrupt state accepted")
	}
	assertFile(t, state, stateName, "{broken")
}

func TestPersistenceFailurePoisonsAndDoesNotPublish(t *testing.T) {
	m, _, state, dir := newFixture(t)
	c := makeDrop(t, m, Limits{Bytes: 10, Files: 2}, "")
	old := filepath.Join(state, stateName)
	if e := os.Rename(old, old+".saved"); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(old, 0700); e != nil {
		t.Fatal(e)
	}
	_, e := upload(m, c, "", "no.txt", "abc")
	assertErr(t, e, ErrUnavailable)
	_, e = upload(m, c, "", "no2.txt", "abc")
	assertErr(t, e, ErrUnavailable)
	noExtra(t, dir, 0)
}

func TestPublicationUncertaintyDoesNotRefund(t *testing.T) {
	m, p, _, dir := newFixture(t)
	p.reportErrAfterCommit = true
	c := makeDrop(t, m, Limits{Bytes: 3, Files: 1}, "")
	receipt, e := upload(m, c, "", "published.txt", "abc")
	assertErr(t, e, ErrCommitUncertain)
	if !receipt.Published || receipt.Bytes != 3 {
		t.Fatal("published receipt missing")
	}
	assertFile(t, dir, "published.txt", "abc")
	_, e = upload(m, c, "", "retry.txt", "abc")
	assertErr(t, e, ErrQuota)
	noExtra(t, dir, 1)
}
