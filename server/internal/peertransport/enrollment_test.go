package peertransport

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fixtureConsent struct {
	mu                         sync.Mutex
	local, remote              Enrollment
	actions                    map[EnrollmentAction]bool
	calls                      map[EnrollmentAction]int
	skip, duplicate, denyAfter bool
}

func (p *fixtureConsent) WithConsent(ctx context.Context, r ConsentRequest, fn func() error) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if ctx.Err() != nil || !sameEnrollment(r.Local, p.local) || !sameEnrollment(r.Remote, p.remote) || !p.actions[r.Action] || r.Actor != "local_admin" {
		return ErrEnrollmentDenied
	}
	p.calls[r.Action]++
	if p.skip {
		return nil
	}
	e := fn()
	if p.duplicate {
		_ = fn()
	}
	if p.denyAfter {
		return ErrEnrollmentDenied
	}
	return e
}
func enrollmentFixture(t *testing.T) (*EnrollmentRegistry, *fixtureConsent, EnrollmentOptions, Enrollment, Enrollment, func(time.Duration)) {
	t.Helper()
	now := time.Now()
	a, _ := cert(t, "local", "192.168.3.2:50100", now.Add(time.Hour))
	b, _ := cert(t, "remote", "192.168.3.3:50101", now.Add(time.Hour))
	p := &fixtureConsent{local: a, remote: b, actions: map[EnrollmentAction]bool{EnrollmentIssue: true, EnrollmentAccept: true, EnrollmentUse: true, EnrollmentRevoke: true}, calls: map[EnrollmentAction]int{}}
	o := EnrollmentOptions{Enabled: true, Local: a, Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.3.0/24")}, MaxRecords: 2, MaxPending: 2, RequestsPerMinute: 20, Authority: p, Now: func() time.Time { return now }}
	m, e := NewEnrollmentRegistry(o)
	if e != nil {
		t.Fatal(e)
	}
	return m, p, o, a, b, func(d time.Duration) { now = now.Add(d) }
}
func TestEnrollmentPreviewAndMutualConsent(t *testing.T) {
	m, p, o, a, b, _ := enrollmentFixture(t)
	ctx := context.Background()
	defer m.Close()
	// Use the fixture key matching the local certificate, not a generated runtime key.
	local, k := cert(t, "local", "192.168.3.2:50100", time.Now().Add(time.Hour))
	p.local = local
	o.Local = local
	m, e := NewEnrollmentRegistry(o)
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	if _, e = m.Issue(ctx, "anon", b, time.Minute, 10*time.Minute); e == nil {
		t.Fatal("anonymous issue")
	}
	v, e := m.Issue(ctx, "local_admin", b, time.Minute, 10*time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	data, _ := json.Marshal(v)
	payload := v.DisplayPayload()
	if strings.Contains(string(data), payload) || strings.Contains(fmt.Sprintf("%+v %#v", v, v), payload) || strings.Contains(payload, "://") || strings.Contains(payload, b.Peer.Endpoint.String()) {
		t.Fatal("QR leaked or URL")
	}
	if len(m.pending) != 1 || len(m.records) != 0 {
		t.Fatal("unexpected trust")
	}
	if _, e = m.Accept(ctx, "local_admin", payload+"=", b); e == nil {
		t.Fatal("noncanonical token")
	}
	wrong := b
	wrong.Peer.Endpoint = netip.MustParseAddrPort("192.168.3.3:50103")
	if _, e = m.Accept(ctx, "local_admin", payload, wrong); e == nil {
		t.Fatal("wrong endpoint accepted")
	}
	if _, e = m.Issue(ctx, "local_admin", b, time.Minute, 10*time.Minute); e == nil {
		t.Fatal("duplicate invitation")
	}
	p.actions[EnrollmentAccept] = false
	if _, e = m.Accept(ctx, "local_admin", payload, b); e == nil {
		t.Fatal("accept without consent")
	}
	p.actions[EnrollmentAccept] = true
	if _, e = m.Accept(ctx, "local_admin", payload, b); e == nil {
		t.Fatal("denied token reused")
	}
	v, e = m.Issue(ctx, "local_admin", b, time.Minute, 10*time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	record, e := m.Accept(ctx, "local_admin", v.DisplayPayload(), b)
	if e != nil || record.Remote != b.Peer || record.Local != local.Peer {
		t.Fatal("accept")
	}
	if _, e = m.Accept(ctx, "local_admin", v.DisplayPayload(), b); e == nil {
		t.Fatal("replay")
	}
	if e = m.WithPair(ctx, "local_admin", record, k, func(pair *Pair) error {
		if pair.local.Peer != local.Peer || pair.remote.Peer != b.Peer {
			t.Fatal("wrong pins")
		}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	_, wrongKey := cert(t, "other", "192.168.3.5:50105", time.Now().Add(time.Hour))
	if e = m.WithPair(ctx, "local_admin", record, wrongKey, func(*Pair) error { t.Fatal("wrong key"); return nil }); e == nil {
		t.Fatal("wrong signer")
	}
	p.actions[EnrollmentUse] = false
	if e = m.WithPair(ctx, "local_admin", record, k, func(*Pair) error { t.Fatal("revoked"); return nil }); e == nil {
		t.Fatal("revoked use")
	}
	if e = m.Revoke(ctx, "local_admin", b.Peer); e != nil {
		t.Fatal(e)
	}
	p.actions[EnrollmentUse] = true
	if e = m.WithPair(ctx, "local_admin", record, k, func(*Pair) error { t.Fatal("removed"); return nil }); e == nil {
		t.Fatal("removed record")
	}
	_ = a
}
func TestEnrollmentPinExpiryBoundsAndRevocation(t *testing.T) {
	m, p, o, a, b, advance := enrollmentFixture(t)
	defer m.Close()
	ctx := context.Background()
	for _, mut := range []func(*EnrollmentOptions){func(o *EnrollmentOptions) { o.Enabled = false }, func(o *EnrollmentOptions) { o.Authority = nil }, func(o *EnrollmentOptions) { o.Prefixes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")} }, func(o *EnrollmentOptions) { o.MaxRecords = 33 }, func(o *EnrollmentOptions) { o.RequestsPerMinute = 121 }} {
		x := o
		mut(&x)
		if _, e := NewEnrollmentRegistry(x); e == nil {
			t.Fatal("invalid config")
		}
	}
	for _, bad := range []Enrollment{a, {Peer: b.Peer, CertificateDER: a.CertificateDER}} {
		if _, e := m.Issue(ctx, "local_admin", bad, time.Minute, 2*time.Minute); e == nil {
			t.Fatal("wrong pin")
		}
	}
	for _, endpoint := range []string{"127.0.0.1:50101", "8.8.8.8:50101", "192.168.4.3:50101", "192.168.3.3:22", "192.168.3.2:50101"} {
		bad, _ := cert(t, "bad", endpoint, time.Now().Add(time.Hour))
		if _, e := m.Issue(ctx, "local_admin", bad, time.Minute, 2*time.Minute); e == nil {
			t.Fatal("wrong endpoint")
		}
	}
	expired, _ := cert(t, "expired", "192.168.3.3:50101", time.Now().Add(-time.Minute))
	if _, e := m.Issue(ctx, "local_admin", expired, time.Minute, 2*time.Minute); e == nil {
		t.Fatal("expired cert")
	}
	if _, e := m.Issue(ctx, "local_admin", b, 6*time.Minute, 10*time.Minute); e == nil {
		t.Fatal("scan cap")
	}
	if _, e := m.Issue(ctx, "local_admin", b, time.Minute, 2*time.Hour); e == nil {
		t.Fatal("trust outlives cert")
	}
	v, e := m.Issue(ctx, "local_admin", b, time.Minute, 2*time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	advance(time.Minute)
	if _, e = m.Accept(ctx, "local_admin", v.DisplayPayload(), b); e == nil {
		t.Fatal("expired scan")
	}
	v, e = m.Issue(ctx, "local_admin", b, time.Minute, 2*time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	if e = m.Revoke(ctx, "local_admin", b.Peer); e != nil {
		t.Fatal(e)
	}
	if _, e = m.Accept(ctx, "local_admin", v.DisplayPayload(), b); e == nil {
		t.Fatal("revoked scan")
	}
	v, e = m.Issue(ctx, "local_admin", b, time.Minute, 2*time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	fresh, e := NewEnrollmentRegistry(o)
	if e != nil {
		t.Fatal(e)
	}
	defer fresh.Close()
	if _, e = fresh.Accept(ctx, "local_admin", v.DisplayPayload(), b); e == nil {
		t.Fatal("restart scan survived")
	}
	p.skip = true
	if _, e = m.Accept(ctx, "local_admin", v.DisplayPayload(), b); e == nil {
		t.Fatal("missing callback")
	}
	p.skip = false
	if len(m.records) != 0 {
		t.Fatal("unexpected trust")
	}
}
func TestEnrollmentSingleWinnerAndRate(t *testing.T) {
	m, p, o, _, b, advance := enrollmentFixture(t)
	defer m.Close()
	ctx := context.Background()
	v, e := m.Issue(ctx, "local_admin", b, time.Minute, 2*time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	var win atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, e := m.Accept(ctx, "local_admin", v.DisplayPayload(), b); e == nil {
				win.Add(1)
			}
		}()
	}
	wg.Wait()
	if win.Load() != 1 || len(m.records) != 1 {
		t.Fatal("multiple winners")
	}
	if e = m.Revoke(ctx, "local_admin", b.Peer); e != nil {
		t.Fatal(e)
	}
	o.RequestsPerMinute = 2
	n, e := NewEnrollmentRegistry(o)
	if e != nil {
		t.Fatal(e)
	}
	defer n.Close()
	p.actions[EnrollmentIssue] = false
	for i := 0; i < 2; i++ {
		_, _ = n.Issue(ctx, "local_admin", b, time.Minute, 2*time.Minute)
	}
	p.actions[EnrollmentIssue] = true
	if _, e = n.Issue(ctx, "local_admin", b, time.Minute, 2*time.Minute); e == nil {
		t.Fatal("rate bypass")
	}
	advance(time.Minute)
	v, e = n.Issue(ctx, "local_admin", b, time.Minute, 2*time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	p.duplicate = true
	if _, e = n.Accept(ctx, "local_admin", v.DisplayPayload(), b); e == nil || len(n.records) != 0 {
		t.Fatal("duplicate callback trusted")
	}
}
