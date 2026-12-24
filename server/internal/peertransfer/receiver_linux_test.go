//go:build linux && (amd64 || arm64)

package peertransfer

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/peerpair"
)

var ctx = context.Background()
var sendPeer = peerpair.Peer{ID: "sender", Endpoint: netip.MustParseAddrPort("192.168.10.2:50100"), Fingerprint: sha256.Sum256([]byte("sender key"))}
var receivePeer = peerpair.Peer{ID: "receiver", Endpoint: netip.MustParseAddrPort("192.168.10.3:50101"), Fingerprint: sha256.Sum256([]byte("recipient key"))}

type trust struct {
	mu            sync.Mutex
	senderAllowed bool
}

func (t *trust) Resolve(_ context.Context, handle string) (peerpair.Peer, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if handle == "s" && t.senderAllowed {
		return sendPeer, nil
	}
	if handle == "r" {
		return receivePeer, nil
	}
	return peerpair.Peer{}, peerpair.ErrUnavailable
}
func (t *trust) WithTrustedBindings(_ context.Context, bindings []peerpair.Peer, f func() error) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, p := range bindings {
		if p == receivePeer || p == sendPeer && t.senderAllowed {
			continue
		}
		return peerpair.ErrUnavailable
	}
	return f()
}
func (t *trust) denySender() { t.mu.Lock(); t.senderAllowed = false; t.mu.Unlock() }

type destPolicy struct {
	mu                      sync.Mutex
	staging, final          string
	allow, afterCommitError bool
}

func (d *destPolicy) OpenDestination(_ context.Context, p peerpair.Permit, _ string) (Destination, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.allow || p.Receiver != receivePeer {
		return Destination{}, ErrUnavailable
	}
	s, e := os.OpenRoot(d.staging)
	if e != nil {
		return Destination{}, e
	}
	f, e := os.OpenRoot(d.final)
	if e != nil {
		s.Close()
		return Destination{}, e
	}
	return Destination{Staging: s, Final: f}, nil
}
func (d *destPolicy) WithWriteGrant(_ context.Context, p peerpair.Permit, h Destination, _ string, f func() error) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.allow || p.Receiver != receivePeer {
		return ErrUnavailable
	}
	for _, check := range []struct {
		root *os.Root
		path string
	}{{h.Staging, d.staging}, {h.Final, d.final}} {
		current, e := os.Stat(check.path)
		if e != nil {
			return e
		}
		pinned, e := check.root.Stat(".")
		if e != nil || !os.SameFile(current, pinned) {
			return ErrUnavailable
		}
	}
	e := f()
	if e == nil && d.afterCommitError {
		return errors.New("synthetic post-publication error")
	}
	return e
}
func (d *destPolicy) deny() { d.mu.Lock(); d.allow = false; d.mu.Unlock() }

type fixtureSource struct {
	paths            []string
	opened           int
	finishBad        bool
	gateIndex        int
	started, release chan struct{}
}
type gatedRead struct {
	io.ReadCloser
	once             sync.Once
	started, release chan struct{}
}

func (g *gatedRead) Read(b []byte) (int, error) {
	g.once.Do(func() { close(g.started); <-g.release })
	return g.ReadCloser.Read(b)
}
func (s *fixtureSource) Open(_ context.Context, p peerpair.Permit, index int, _ FileSpec) (io.ReadCloser, error) {
	if p.Sender != sendPeer || p.Receiver != receivePeer || index != s.opened || index >= len(s.paths) {
		return nil, ErrUnavailable
	}
	s.opened++
	f, e := os.Open(s.paths[index])
	if e != nil {
		return nil, e
	}
	if s.started != nil && index == s.gateIndex {
		return &gatedRead{ReadCloser: f, started: s.started, release: s.release}, nil
	}
	return f, nil
}
func (s *fixtureSource) Finish(_ context.Context, _ peerpair.Permit) error {
	if s.finishBad || s.opened != len(s.paths) {
		return ErrIntegrity
	}
	return nil
}
func sourceFiles(t *testing.T, data ...string) *fixtureSource {
	t.Helper()
	dir := t.TempDir()
	s := &fixtureSource{}
	for i, b := range data {
		p := filepath.Join(dir, fmt.Sprintf("fixture-%02d", i))
		if e := os.WriteFile(p, []byte(b), 0600); e != nil {
			t.Fatal(e)
		}
		s.paths = append(s.paths, p)
	}
	return s
}
func fixture(t *testing.T, opt Options) (*Receiver, *peerpair.Manager, *trust, *destPolicy) {
	t.Helper()
	tr := &trust{senderAllowed: true}
	m, e := peerpair.New(peerpair.Options{LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24")}, AttemptsPerPeer: 100, AttemptsPerIP: 100}, tr)
	if e != nil {
		t.Fatal(e)
	}
	base := t.TempDir()
	d := &destPolicy{staging: filepath.Join(base, "trusted-private"), final: filepath.Join(base, "final"), allow: true}
	for _, p := range []string{d.staging, d.final} {
		if e = os.Mkdir(p, 0700); e != nil {
			t.Fatal(e)
		}
	}
	r, e := New(m, d, opt)
	if e != nil {
		t.Fatal(e)
	}
	return r, m, tr, d
}
func makeGrant(t *testing.T, m *peerpair.Manager, files []FileSpec) (peerpair.Invitation, peerpair.Confirmed) {
	t.Helper()
	meta, e := ManifestMetadata(files)
	if e != nil {
		t.Fatal(e)
	}
	i, e := m.Create(ctx, "s", meta, 2*time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	p, e := m.Accept(ctx, "r", i.Token, i.Details, true)
	if e != nil {
		t.Fatal(e)
	}
	g, e := m.Confirm(ctx, "s", i.ID, receivePeer, p.ComparisonCode, true)
	if e != nil {
		t.Fatal(e)
	}
	return i, g
}
func wantErr(t *testing.T, e, want error) {
	t.Helper()
	if !errors.Is(e, want) {
		t.Fatalf("error=%v want %v", e, want)
	}
}
func count(t *testing.T, dir string, n int) {
	t.Helper()
	v, e := os.ReadDir(dir)
	if e != nil || len(v) != n {
		t.Fatalf("entries=%d want %d err=%v", len(v), n, e)
	}
}
func noFiles(t *testing.T, d *destPolicy) { t.Helper(); count(t, d.staging, 0); count(t, d.final, 0) }
func contents(t *testing.T, p, want string) {
	t.Helper()
	b, e := os.ReadFile(p)
	if e != nil || string(b) != want {
		t.Fatalf("fixture contents mismatch size=%d err=%v", len(b), e)
	}
}
func receive(r *Receiver, g peerpair.Confirmed, name string, files []FileSpec, s *fixtureSource) (Receipt, error) {
	return r.Receive(ctx, "r", g.GrantToken, sendPeer, name, files, s)
}

type result struct {
	receipt Receipt
	err     error
}

func startGated(t *testing.T, r *Receiver, g peerpair.Confirmed, batch string, files []FileSpec, s *fixtureSource, index int) (func(), <-chan result) {
	t.Helper()
	s.gateIndex = index
	s.started = make(chan struct{})
	s.release = make(chan struct{})
	done := make(chan result, 1)
	go func() { receipt, e := receive(r, g, batch, files, s); done <- result{receipt, e} }()
	var once sync.Once
	release := func() { once.Do(func() { close(s.release) }) }
	select {
	case <-s.started:
	case v := <-done:
		release()
		t.Fatalf("not streaming: %v", v.err)
	case <-time.After(5 * time.Second):
		release()
		t.Fatal("no stream checkpoint")
	}
	return release, done
}
func await(t *testing.T, done <-chan result, want error) Receipt {
	t.Helper()
	select {
	case v := <-done:
		wantErr(t, v.err, want)
		return v.receipt
	case <-time.After(5 * time.Second):
		t.Fatal("transfer did not finish")
	}
	return Receipt{}
}

func TestStreamedFixtureHashesAndAtomicBatchPublication(t *testing.T) {
	r, m, _, d := fixture(t, Options{})
	data := strings.Repeat("fixture", 300000) // 2.1 MB real local stream, no user data
	files := []FileSpec{spec("a.bin", data), spec("b.txt", "")}
	_, g := makeGrant(t, m, files)
	release, done := startGated(t, r, g, "incoming", files, sourceFiles(t, data, ""), 1)
	defer release()
	// First file fully streamed/hashed in private staging, final names absent.
	count(t, d.final, 0)
	count(t, d.staging, 1)
	release()
	receipt := await(t, done, nil)
	if !receipt.Published || !receipt.DurabilityConfirmed || receipt.Files != 2 || receipt.Bytes != int64(len(data)) {
		t.Fatal("invalid receipt")
	}
	meta, _ := ManifestMetadata(files)
	if receipt.ManifestSHA256 != meta.ManifestSHA256 {
		t.Fatal("receipt manifest mismatch")
	}
	contents(t, filepath.Join(d.final, "incoming", "a.bin"), data)
	contents(t, filepath.Join(d.final, "incoming", "b.txt"), "")
	count(t, d.final, 1)
	count(t, d.staging, 0)
	_, e := receive(r, g, "replay", files, sourceFiles(t, data, ""))
	wantErr(t, e, peerpair.ErrUnavailable)
	count(t, d.final, 1)
}
func TestWrongManifestDoesNotStageOrConsumeCorrectGrant(t *testing.T) {
	r, m, _, d := fixture(t, Options{})
	good := []FileSpec{spec("a", "right")}
	_, g := makeGrant(t, m, good)
	wrong := []FileSpec{spec("a", "bad!!")}
	_, e := receive(r, g, "batch", wrong, sourceFiles(t, "bad!!"))
	wantErr(t, e, peerpair.ErrUnavailable)
	noFiles(t, d)
	receipt, e := receive(r, g, "batch", good, sourceFiles(t, "right"))
	wantErr(t, e, nil)
	if !receipt.Published {
		t.Fatal("correct grant was consumed by mismatch")
	}
	contents(t, filepath.Join(d.final, "batch", "a"), "right")
}
func TestHashLengthAndTranscriptFailureNeverPublish(t *testing.T) {
	for _, test := range []struct {
		bad       string
		finishBad bool
	}{{"bad!", false}, {"x", false}, {"good-extra", false}, {"good", true}} {
		t.Run(fmt.Sprintf("%d-%t", len(test.bad), test.finishBad), func(t *testing.T) {
			r, m, _, d := fixture(t, Options{})
			files := []FileSpec{spec("a", "first"), spec("b", "good")}
			_, g := makeGrant(t, m, files)
			s := sourceFiles(t, "first", test.bad)
			s.finishBad = test.finishBad
			receipt, e := receive(r, g, "batch", files, s)
			wantErr(t, e, ErrIntegrity)
			if receipt.Published {
				t.Fatal("invalid manifest staged data published")
			}
			noFiles(t, d)
			_, e = receive(r, g, "retry", files, sourceFiles(t, "first", "good"))
			wantErr(t, e, peerpair.ErrUnavailable)
		})
	}
}
func TestNoOverwriteEvenRacingFinalNameAndDanglingSymlink(t *testing.T) {
	r, m, _, d := fixture(t, Options{})
	files := []FileSpec{spec("a", "data")}
	_, g := makeGrant(t, m, files)
	release, done := startGated(t, r, g, "batch", files, sourceFiles(t, "data"), 0)
	defer release()
	sentinel := filepath.Join(d.final, "batch")
	if e := os.Mkdir(sentinel, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(sentinel, "keep"), []byte("original"), 0600); e != nil {
		t.Fatal(e)
	}
	release()
	receipt := await(t, done, ErrCollision)
	if receipt.Published {
		t.Fatal("collision published")
	}
	contents(t, filepath.Join(sentinel, "keep"), "original")
	count(t, sentinel, 1)
	count(t, d.staging, 0)
	_, g = makeGrant(t, m, files)
	link := filepath.Join(d.final, "link")
	if e := os.Symlink(filepath.Join(d.final, "missing"), link); e != nil {
		t.Fatal(e)
	}
	_, e := receive(r, g, "link", files, sourceFiles(t, "data"))
	wantErr(t, e, ErrCollision)
	if _, e = os.Readlink(link); e != nil {
		t.Fatal("symlink replaced")
	}
	count(t, d.staging, 0)
}
func TestRevocationTrustAndMountedDestinationChangeAbortBeforePublish(t *testing.T) {
	for _, mode := range []string{"revoked", "trust-changed", "acl-changed", "destination-replaced"} {
		t.Run(mode, func(t *testing.T) {
			r, m, tr, d := fixture(t, Options{})
			files := []FileSpec{spec("a", "data")}
			invite, g := makeGrant(t, m, files)
			release, done := startGated(t, r, g, "batch", files, sourceFiles(t, "data"), 0)
			defer release()
			old := d.final + "-old"
			switch mode {
			case "revoked":
				wantErr(t, m.Revoke(ctx, "s", invite.ID), nil)
			case "trust-changed":
				tr.denySender()
			case "acl-changed":
				d.deny()
			case "destination-replaced":
				if e := os.Rename(d.final, old); e != nil {
					t.Fatal(e)
				}
				if e := os.Mkdir(d.final, 0700); e != nil {
					t.Fatal(e)
				}
			}
			release()
			select {
			case v := <-done:
				if v.receipt.Published || v.err == nil {
					t.Fatal("unsafe publication")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("transfer did not stop")
			}
			noFiles(t, d)
			if mode == "destination-replaced" {
				count(t, old, 0)
			}
		})
	}
}
func TestPermitWitnessCannotBeForgedAndPublicationIsSingleUse(t *testing.T) {
	_, m, _, _ := fixture(t, Options{})
	files := []FileSpec{spec("a", "data")}
	_, g := makeGrant(t, m, files)
	meta, _ := ManifestMetadata(files)
	p, e := m.ConsumeGrant(ctx, "r", g.GrantToken, sendPeer, meta)
	wantErr(t, e, nil)
	forged := peerpair.Permit{ID: p.ID, Sender: p.Sender, Receiver: p.Receiver, Metadata: p.Metadata, ExpiresAt: p.ExpiresAt}
	wantErr(t, m.CheckPermit(ctx, forged), peerpair.ErrUnavailable)
	called := 0
	ok, e := m.PublishPermit(ctx, forged, func() (bool, error) { called++; return true, nil })
	wantErr(t, e, peerpair.ErrUnavailable)
	if ok || called != 0 {
		t.Fatal("forged witness reached publication")
	}
	wantErr(t, m.CheckPermit(ctx, p), nil)
	ok, e = m.PublishPermit(ctx, p, func() (bool, error) { called++; return true, nil })
	wantErr(t, e, nil)
	if !ok || called != 1 {
		t.Fatal("legitimate permit failed")
	}
	_, e = m.PublishPermit(ctx, p, func() (bool, error) { called++; return true, nil })
	wantErr(t, e, peerpair.ErrUnavailable)
	if called != 1 {
		t.Fatal("permit replay callback")
	}
	if m.AbortPermit(p) {
		t.Fatal("completed publication abort")
	}
	wantErr(t, m.Revoke(ctx, "r", p.ID), peerpair.ErrUnavailable)
}
func TestReservePrivateStageAndConcurrentAdmission(t *testing.T) {
	t.Run("reserve", func(t *testing.T) {
		r, m, _, d := fixture(t, Options{Limits: Limits{MaxFiles: 1, MaxFileBytes: 4, MaxTotalBytes: 4}})
		files := []FileSpec{spec("a", "123")}
		_, g := makeGrant(t, m, files)
		r.space = func(*os.File) (uint64, error) { return r.reserve + 2, nil }
		_, e := receive(r, g, "batch", files, sourceFiles(t, "123"))
		wantErr(t, e, ErrSpace)
		noFiles(t, d)
		// Final reserve loss after correct hashing also refuses publication.
		_, g = makeGrant(t, m, files)
		calls := 0
		r.space = func(*os.File) (uint64, error) {
			calls++
			if calls <= 2 {
				return r.reserve + 3, nil
			}
			return r.reserve - 1, nil
		}
		_, e = receive(r, g, "batch", files, sourceFiles(t, "123"))
		wantErr(t, e, ErrSpace)
		noFiles(t, d)
	})
	t.Run("private parent", func(t *testing.T) {
		r, m, _, d := fixture(t, Options{})
		if e := os.Chmod(d.staging, 0755); e != nil {
			t.Fatal(e)
		}
		files := []FileSpec{spec("a", "data")}
		_, g := makeGrant(t, m, files)
		_, e := receive(r, g, "batch", files, sourceFiles(t, "data"))
		wantErr(t, e, ErrUnavailable)
		noFiles(t, d)
	})
	t.Run("concurrent", func(t *testing.T) {
		r, m, _, d := fixture(t, Options{})
		files := []FileSpec{spec("a", "data")}
		_, g1 := makeGrant(t, m, files)
		_, g2 := makeGrant(t, m, files)
		release, done := startGated(t, r, g1, "one", files, sourceFiles(t, "data"), 0)
		defer release()
		_, e := receive(r, g2, "two", files, sourceFiles(t, "data"))
		wantErr(t, e, ErrBusy)
		release()
		await(t, done, nil)
		receipt, e := receive(r, g2, "two", files, sourceFiles(t, "data"))
		wantErr(t, e, nil)
		if !receipt.Published {
			t.Fatal("busy consumed second grant")
		}
		count(t, d.final, 2)
		count(t, d.staging, 0)
	})
}
func TestPublishedButUncertainReceiptNeverRollsBack(t *testing.T) {
	r, m, _, d := fixture(t, Options{})
	d.afterCommitError = true
	files := []FileSpec{spec("a", "data")}
	_, g := makeGrant(t, m, files)
	receipt, e := receive(r, g, "batch", files, sourceFiles(t, "data"))
	wantErr(t, e, ErrCommitUncertain)
	if !receipt.Published || receipt.DurabilityConfirmed {
		t.Fatal("uncertain receipt missing")
	}
	contents(t, filepath.Join(d.final, "batch", "a"), "data")
	_, e = receive(r, g, "retry", files, sourceFiles(t, "data"))
	wantErr(t, e, peerpair.ErrUnavailable)
	count(t, d.final, 1)
	count(t, d.staging, 0)
}
