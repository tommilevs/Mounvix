//go:build linux

package peertransport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

type fixtureTrustWitness struct {
	mu          sync.Mutex
	stamp       TrustStamp
	deny, after bool
}

func (w *fixtureTrustWitness) Verify(ctx context.Context, s TrustStamp) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if ctx.Err() != nil || w.deny || s != w.stamp {
		return ErrDurableTrustUncertain
	}
	return nil
}
func (w *fixtureTrustWitness) Advance(ctx context.Context, from, to TrustStamp) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if ctx.Err() != nil || w.deny || from != w.stamp || to.Generation != from.Generation+1 || to.Digest == ([32]byte{}) {
		return ErrDurableTrustUncertain
	}
	w.stamp = to
	if w.after {
		return ErrDurableTrustUncertain
	}
	return nil
}

type fixtureDurableConsent struct {
	mu                   sync.Mutex
	local, remote        Enrollment
	now                  func() time.Time
	allowed              map[DurableTrustAction]bool
	receipt              DurableConsentReceipt
	counter              int
	duplicate, denyAfter bool
}

func (p *fixtureDurableConsent) WithDurableConsent(ctx context.Context, r DurableConsentRequest, fn func(DurableConsentReceipt) error) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if ctx.Err() != nil || r.Actor != "local_admin" || !p.allowed[r.Action] || !sameEnrollment(r.Local, p.local) || r.Entry.Record.Local != p.local.Peer || r.Entry.Record.Remote != p.remote.Peer || r.Entry.LocalCertificateSHA256 != certDigest(p.local) || r.Entry.RemoteCertificateSHA256 != certDigest(p.remote) {
		return ErrEnrollmentDenied
	}
	if r.Action == DurablePersistConsent || r.Action == DurableRestoreConsent {
		if !sameEnrollment(r.Remote, p.remote) {
			return ErrEnrollmentDenied
		}
	}
	if r.Action == DurablePersistConsent {
		p.counter++
		id := fmt.Sprintf("receipt_%d", p.counter)
		h := sha256.Sum256([]byte(id + certDigest(p.local) + certDigest(p.remote)))
		p.receipt = DurableConsentReceipt{id, hex.EncodeToString(h[:]), p.now()}
	} else if !sameReceipt(r.Entry.Receipt, p.receipt) {
		return ErrEnrollmentDenied
	}
	e := fn(p.receipt)
	if p.duplicate {
		_ = fn(p.receipt)
	}
	if p.denyAfter {
		return ErrEnrollmentDenied
	}
	return e
}
func durableFixture(t *testing.T) (*os.Root, string, DurableEnrollmentOptions, *fixtureConsent, *fixtureDurableConsent, *fixtureTrustWitness, Enrollment, func(time.Duration)) {
	t.Helper()
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	root, e := os.OpenRoot(dir)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { root.Close() })
	now := time.Now()
	local, _ := cert(t, "local", "192.168.3.2:50100", now.Add(time.Hour))
	remote, _ := cert(t, "remote", "192.168.3.3:50101", now.Add(time.Hour))
	p := &fixtureConsent{local: local, remote: remote, actions: map[EnrollmentAction]bool{EnrollmentIssue: true, EnrollmentAccept: true, EnrollmentUse: true, EnrollmentRevoke: true, EnrollmentViewAction: true}, calls: map[EnrollmentAction]int{}}
	d := &fixtureDurableConsent{local: local, remote: remote, now: func() time.Time { return now }, allowed: map[DurableTrustAction]bool{DurablePersistConsent: true, DurableRestoreConsent: true, DurableRevokeConsent: true, DurableViewConsent: true}}
	w := &fixtureTrustWitness{}
	o := DurableEnrollmentOptions{Enabled: true, Authority: d, Witness: w, Enrollment: EnrollmentOptions{Enabled: true, Local: local, Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.3.0/24")}, MaxRecords: 2, MaxPending: 2, RequestsPerMinute: 60, Authority: p, Now: func() time.Time { return now }}}
	return root, dir, o, p, d, w, remote, func(delta time.Duration) { now = now.Add(delta) }
}
func trustFiles(t *testing.T, dir string, want int) {
	t.Helper()
	d, e := os.ReadDir(dir)
	if e != nil || len(d) != want {
		t.Fatalf("private state entries=%d want=%d", len(d), want)
	}
}
func enrollDurable(t *testing.T, m *DurableEnrollmentRegistry, remote Enrollment) (EnrollmentRecord, string) {
	t.Helper()
	ctx := context.Background()
	v, e := m.Issue(ctx, "local_admin", remote, time.Minute, 10*time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	r, e := m.Accept(ctx, "local_admin", v.DisplayPayload(), remote)
	if e != nil {
		t.Fatal(e)
	}
	return r, v.DisplayPayload()
}
func TestDurableEnrollmentRestartDormantNoHiddenWrites(t *testing.T) {
	root, dir, o, p, d, w, remote, advance := durableFixture(t)
	ctx := context.Background()
	// independently generated disposable local certificate and matching signer
	local, key := cert(t, "local", "192.168.3.2:50100", time.Now().Add(time.Hour))
	o.Enrollment.Local = local
	p.local = local
	d.local = local
	for _, mut := range []func(*DurableEnrollmentOptions){func(o *DurableEnrollmentOptions) { o.Enabled = false }, func(o *DurableEnrollmentOptions) { o.Witness = nil }, func(o *DurableEnrollmentOptions) { o.Authority = nil }} {
		x := o
		mut(&x)
		if _, e := NewDurableEnrollmentRegistry(ctx, root, x); e == nil {
			t.Fatal("unsafe default")
		}
	}
	trustFiles(t, dir, 0)
	m, e := NewDurableEnrollmentRegistry(ctx, root, o)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = NewDurableEnrollmentRegistry(ctx, root, o); e == nil {
		t.Fatal("duplicate directory owner")
	}
	v, e := m.Issue(ctx, "local_admin", remote, time.Minute, 10*time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	trustFiles(t, dir, 0)
	if e = m.Close(); e != nil {
		t.Fatal(e)
	}
	m, e = NewDurableEnrollmentRegistry(ctx, root, o)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = m.Accept(ctx, "local_admin", v.DisplayPayload(), remote); e == nil {
		t.Fatal("pending QR survived restart")
	}
	trustFiles(t, dir, 0)
	record, token := enrollDurable(t, m, remote)
	trustFiles(t, dir, 1)
	path := dir + "/" + durableTrustState
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(raw, []byte(token)) || bytes.Contains(raw, []byte(base64.StdEncoding.EncodeToString(remote.CertificateDER))) || strings.Contains(string(raw), "PrivateKey") || strings.Contains(string(raw), "CertificateDER") || !bytes.Contains(raw, []byte(certDigest(remote))) {
		t.Fatal("wrong durable content")
	}
	if w.stamp.Generation != 1 {
		t.Fatal("generation")
	}
	if e = m.WithPair(ctx, "local_admin", record, key, func(*Pair) error { return nil }); e != nil {
		t.Fatal(e)
	}
	if e = m.Close(); e != nil {
		t.Fatal(e)
	}
	before, e := os.Stat(path)
	if e != nil {
		t.Fatal(e)
	}
	m, e = NewDurableEnrollmentRegistry(ctx, root, o)
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	rows, e := m.List(ctx, "local_admin")
	if e != nil || len(rows) != 1 || rows[0].Active {
		t.Fatal("not dormant")
	}
	if e = m.WithPair(ctx, "local_admin", record, key, func(*Pair) error { t.Fatal("dormant trust used"); return nil }); e == nil {
		t.Fatal("dormant accepted")
	}
	bad := remote
	bad.CertificateDER = bytes.Clone(remote.CertificateDER)
	bad.CertificateDER[len(bad.CertificateDER)-1] ^= 1
	if _, e = m.Restore(ctx, "local_admin", bad); e == nil {
		t.Fatal("different DER accepted")
	}
	bad = remote
	bad.Peer.Endpoint = netip.MustParseAddrPort("192.168.3.3:50102")
	if _, e = m.Restore(ctx, "local_admin", bad); e == nil {
		t.Fatal("different endpoint accepted")
	}
	d.allowed[DurableRestoreConsent] = false
	if _, e = m.Restore(ctx, "local_admin", remote); e == nil {
		t.Fatal("stale receipt alone trusted")
	}
	d.allowed[DurableRestoreConsent] = true
	restored, e := m.Restore(ctx, "local_admin", remote)
	if e != nil || !sameRecord(restored, record) {
		t.Fatal("restore")
	}
	if e = m.WithPair(ctx, "local_admin", restored, key, func(*Pair) error { return nil }); e != nil {
		t.Fatal(e)
	}
	p.actions[EnrollmentUse] = false
	if e = m.WithPair(ctx, "local_admin", restored, key, func(*Pair) error { t.Fatal("revoked"); return nil }); e == nil {
		t.Fatal("stale active proof")
	}
	p.actions[EnrollmentUse] = true
	after, e := os.Stat(path)
	again, _ := os.ReadFile(path)
	if e != nil || !before.ModTime().Equal(after.ModTime()) || !bytes.Equal(raw, again) || w.stamp.Generation != 1 {
		t.Fatal("read/restore rewrote state")
	}
	advance(11 * time.Minute)
	if _, e = m.Restore(ctx, "local_admin", remote); e == nil {
		t.Fatal("expired restored")
	}
	if e = m.WithPair(ctx, "local_admin", restored, key, func(*Pair) error { t.Fatal("expired"); return nil }); e == nil {
		t.Fatal("expired use")
	}
	if e = m.RevokeID(ctx, "local_admin", remote.Peer.ID); e != nil {
		t.Fatal(e)
	}
	if w.stamp.Generation != 2 {
		t.Fatal("revoke generation")
	}
	if rows, e = m.List(ctx, "local_admin"); e != nil || len(rows) != 0 {
		t.Fatal("revoke persisted")
	}
	if _, e = m.Restore(ctx, "local_admin", remote); e == nil {
		t.Fatal("revoked restored")
	}
	if e = m.Close(); e != nil {
		t.Fatal(e)
	}
	againRegistry, e := NewDurableEnrollmentRegistry(ctx, root, o)
	if e != nil {
		t.Fatal(e)
	}
	defer againRegistry.Close()
	if rows, e = againRegistry.List(ctx, "local_admin"); e != nil || len(rows) != 0 {
		t.Fatal("revoke lost on restart")
	}
}
func TestDurableTrustCorruptionRollbackAndUncertainWitness(t *testing.T) {
	for _, mode := range []string{"rollback", "corrupt", "pending", "uncertain", "symlink", "hardlink", "missing_witness"} {
		t.Run(mode, func(t *testing.T) {
			root, dir, o, _, _, w, remote, _ := durableFixture(t)
			ctx := context.Background()
			path := dir + "/" + durableTrustState
			pending := dir + "/" + durableTrustPending
			if mode == "pending" {
				if e := os.WriteFile(pending, []byte("unknown pending"), 0600); e != nil {
					t.Fatal(e)
				}
				if _, e := NewDurableEnrollmentRegistry(ctx, root, o); e == nil {
					t.Fatal("pending accepted")
				}
				b, e := os.ReadFile(pending)
				if e != nil || string(b) != "unknown pending" {
					t.Fatal("pending changed")
				}
				return
			}
			if mode == "symlink" || mode == "hardlink" {
				sentinel := dir + "/sentinel"
				if e := os.WriteFile(sentinel, []byte("unchanged"), 0600); e != nil {
					t.Fatal(e)
				}
				var e error
				if mode == "symlink" {
					e = os.Symlink("sentinel", path)
				} else {
					e = os.Link(sentinel, path)
				}
				if e != nil {
					t.Fatal(e)
				}
				if _, e = NewDurableEnrollmentRegistry(ctx, root, o); e == nil {
					t.Fatal("unsafe state accepted")
				}
				if b, e := os.ReadFile(sentinel); e != nil || string(b) != "unchanged" {
					t.Fatal("unknown state changed")
				}
				return
			}
			if mode == "missing_witness" {
				w.deny = true
				if _, e := NewDurableEnrollmentRegistry(ctx, root, o); e == nil {
					t.Fatal("missing witness accepted")
				}
				trustFiles(t, dir, 0)
				return
			}
			m, e := NewDurableEnrollmentRegistry(ctx, root, o)
			if e != nil {
				t.Fatal(e)
			}
			if mode == "uncertain" {
				v, e := m.Issue(ctx, "local_admin", remote, time.Minute, 10*time.Minute)
				if e != nil {
					t.Fatal(e)
				}
				w.after = true
				if _, e = m.Accept(ctx, "local_admin", v.DisplayPayload(), remote); !errors.Is(e, ErrDurableTrustUncertain) {
					t.Fatal("uncertain witness accepted")
				}
				if !errors.Is(m.Close(), ErrDurableTrustUncertain) {
					t.Fatal("uncertain lock released")
				}
				if _, e = NewDurableEnrollmentRegistry(ctx, root, o); e == nil {
					t.Fatal("second owner")
				}
				b, e := os.ReadFile(pending)
				if e != nil || len(b) == 0 || bytes.Contains(b, []byte(v.DisplayPayload())) {
					t.Fatal("pending missing/leaked")
				}
				// Disposable test-only simulated process exit; marker remains untouched.
				if e = m.store.lock.Close(); e != nil {
					t.Fatal(e)
				}
				w.after = false
				if _, e = NewDurableEnrollmentRegistry(ctx, root, o); e == nil {
					t.Fatal("uncertain restart accepted")
				}
				if again, e := os.ReadFile(pending); e != nil || !bytes.Equal(again, b) {
					t.Fatal("pending modified")
				}
				return
			}
			_, _ = enrollDurable(t, m, remote)
			old, e := os.ReadFile(path)
			if e != nil {
				t.Fatal(e)
			}
			if mode == "rollback" {
				if e = m.RevokeID(ctx, "local_admin", remote.Peer.ID); e != nil {
					t.Fatal(e)
				}
			}
			if e = m.Close(); e != nil {
				t.Fatal(e)
			}
			tampered := bytes.Clone(old)
			if mode == "corrupt" {
				tampered = append(tampered, ' ')
			}
			if e = os.WriteFile(path, tampered, 0600); e != nil {
				t.Fatal(e)
			}
			if _, e = NewDurableEnrollmentRegistry(ctx, root, o); e == nil {
				t.Fatalf("%s accepted", mode)
			}
			if b, e := os.ReadFile(path); e != nil || !bytes.Equal(b, tampered) {
				t.Fatal("bad state silently repaired")
			}
		})
	}
}
func TestDurableConsentDenialDoesNotPersist(t *testing.T) {
	root, dir, o, _, d, w, remote, _ := durableFixture(t)
	ctx := context.Background()
	m, e := NewDurableEnrollmentRegistry(ctx, root, o)
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	for _, mode := range []string{"deny", "duplicate", "deny_after"} {
		v, e := m.Issue(ctx, "local_admin", remote, time.Minute, 10*time.Minute)
		if e != nil {
			t.Fatal(e)
		}
		d.allowed[DurablePersistConsent] = mode != "deny"
		d.duplicate = mode == "duplicate"
		d.denyAfter = mode == "deny_after"
		if _, e = m.Accept(ctx, "local_admin", v.DisplayPayload(), remote); e == nil {
			t.Fatal("uncertain consent persisted")
		}
		d.allowed[DurablePersistConsent] = true
		d.duplicate = false
		d.denyAfter = false
		if _, e = m.Accept(ctx, "local_admin", v.DisplayPayload(), remote); e == nil {
			t.Fatal("denied token reused")
		}
		trustFiles(t, dir, 0)
		if w.stamp.Generation != 0 {
			t.Fatal("witness advanced on denial")
		}
	}
	_, _ = enrollDurable(t, m, remote)
}
