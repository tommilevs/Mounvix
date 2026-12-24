package peerpair

import (
	"context"
	"crypto/sha256"
	"errors"
	mathrand "math/rand"
	"net/netip"
	"sync"
	"testing"
	"time"
)

type fakePolicy struct {
	mu       sync.Mutex
	bindings map[string]Peer
	denied   map[Peer]bool
	skip     bool
}

func (p *fakePolicy) Resolve(ctx context.Context, handle string) (Peer, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	b, ok := p.bindings[handle]
	if !ok || p.denied[b] {
		return Peer{}, errors.New("private policy detail")
	}
	return b, nil
}
func (p *fakePolicy) WithTrustedBindings(ctx context.Context, peers []Peer, transition func() error) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.skip {
		return nil
	}
	for _, expected := range peers {
		found := false
		for _, actual := range p.bindings {
			if actual == expected && !p.denied[actual] {
				found = true
				break
			}
		}
		if !found {
			return errors.New("private policy changed")
		}
	}
	return transition()
}
func (p *fakePolicy) change(handle string, b Peer) {
	p.mu.Lock()
	p.bindings[handle] = b
	p.mu.Unlock()
}
func (p *fakePolicy) deny(b Peer, deny bool) { p.mu.Lock(); p.denied[b] = deny; p.mu.Unlock() }
func fixturePeer(id, address string) Peer {
	return Peer{ID: id, Endpoint: netip.MustParseAddrPort(address), Fingerprint: sha256.Sum256([]byte(id))}
}

var sender = fixturePeer("sender", "192.168.10.2:50100")
var receiver = fixturePeer("receiver", "192.168.10.3:50101")
var third = fixturePeer("third", "192.168.10.4:50102")
var meta = Metadata{Files: 2, Bytes: 123456, ManifestSHA256: sha256.Sum256([]byte("synthetic canonical manifest"))}
var ctx = context.Background()

func fixture(t *testing.T, opt Options) (*Manager, *fakePolicy, *time.Time) {
	t.Helper()
	if opt.LANPrefixes == nil {
		opt.LANPrefixes = []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24"), netip.MustParsePrefix("10.2.0.0/24"), netip.MustParsePrefix("fd00:1::/64")}
	}
	p := &fakePolicy{bindings: map[string]Peer{"s": sender, "r": receiver, "t": third}, denied: make(map[Peer]bool)}
	m, e := New(opt, p)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return now }
	// Deterministic synthetic fixtures only. Production New uses crypto/rand.
	m.random = mathrand.New(mathrand.NewSource(42))
	return m, p, &now
}
func wantErr(t *testing.T, e, want error) {
	t.Helper()
	if !errors.Is(e, want) {
		t.Fatalf("err=%v want %v", e, want)
	}
}
func makeInvite(t *testing.T, m *Manager, handle string) Invitation {
	t.Helper()
	i, e := m.Create(ctx, handle, meta, 2*time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	return i
}
func acceptInvite(t *testing.T, m *Manager, i Invitation, handle string) Pending {
	t.Helper()
	p, e := m.Accept(ctx, handle, i.Token, i.Details, true)
	if e != nil {
		t.Fatal(e)
	}
	return p
}
func confirmInvite(t *testing.T, m *Manager, p Pending, handle string) Confirmed {
	t.Helper()
	f, e := m.Confirm(ctx, handle, p.ID, p.Receiver, p.ComparisonCode, true)
	if e != nil {
		t.Fatal(e)
	}
	return f
}

func TestExplicitMutualConsentAndOneTimeCapabilities(t *testing.T) {
	m, _, now := fixture(t, Options{})
	i := makeInvite(t, m, "s")
	if len(i.Token) != 43 || !validPairID(i.ID) || i.ID == i.Token || i.Details.Sender != sender ||
		i.Details.Metadata != meta || !i.Details.ExpiresAt.Equal(now.Add(2*time.Minute)) {
		t.Fatal("invalid invitation")
	}
	if digest, ok := tokenDigest(i.Token); !ok || digest != i.ID {
		t.Fatal("offer digest not used")
	}
	if _, e := m.PendingForSender(ctx, "s", i.ID); !errors.Is(e, ErrUnavailable) {
		t.Fatal("preaccept status exposed")
	}
	_, e := m.Accept(ctx, "r", i.Token, i.Details, false)
	wantErr(t, e, ErrConsent)
	_, e = m.Confirm(ctx, "s", i.ID, receiver, "12345678", true)
	wantErr(t, e, ErrUnavailable)
	_, e = m.ConsumeGrant(ctx, "r", i.Token, sender, meta)
	wantErr(t, e, ErrUnavailable)
	p := acceptInvite(t, m, i, "r")
	if p.Receiver != receiver || p.Sender != sender || p.Metadata != meta || len(p.ComparisonCode) != 8 {
		t.Fatal("invalid pending binding")
	}
	_, e = m.Accept(ctx, "t", i.Token, i.Details, true)
	wantErr(t, e, ErrUnavailable)
	_, e = m.PendingForSender(ctx, "r", i.ID)
	wantErr(t, e, ErrUnavailable)
	_, e = m.PendingForSender(ctx, "t", i.ID)
	wantErr(t, e, ErrUnavailable)
	q, e := m.PendingForSender(ctx, "s", i.ID)
	wantErr(t, e, nil)
	if q != p {
		t.Fatal("counterparty code/details differ")
	}
	_, e = m.Confirm(ctx, "s", i.ID, receiver, p.ComparisonCode, false)
	wantErr(t, e, ErrConsent)
	_, e = m.Confirm(ctx, "r", i.ID, receiver, p.ComparisonCode, true)
	wantErr(t, e, ErrUnavailable)
	_, e = m.Confirm(ctx, "s", i.ID, third, p.ComparisonCode, true)
	wantErr(t, e, ErrUnavailable)
	_, e = m.Confirm(ctx, "s", i.ID, receiver, "BAD", true)
	wantErr(t, e, ErrUnavailable)
	g := confirmInvite(t, m, p, "s")
	if g.GrantToken == i.Token || len(g.GrantToken) != 43 || !g.ExpiresAt.Equal(i.Details.ExpiresAt) {
		t.Fatal("grant secret/deadline")
	}
	hash, _ := tokenDigest(g.GrantToken)
	if m.grants[hash] != i.ID || m.grants[g.GrantToken] != "" {
		t.Fatal("grant not digest indexed")
	}
	_, e = m.Confirm(ctx, "s", i.ID, receiver, p.ComparisonCode, true)
	wantErr(t, e, ErrUnavailable)
	_, e = m.ConsumeGrant(ctx, "s", g.GrantToken, sender, meta)
	wantErr(t, e, ErrUnavailable)
	_, e = m.ConsumeGrant(ctx, "t", g.GrantToken, sender, meta)
	wantErr(t, e, ErrUnavailable)
	altered := meta
	altered.Bytes++
	_, e = m.ConsumeGrant(ctx, "r", g.GrantToken, sender, altered)
	wantErr(t, e, ErrUnavailable)
	permit, e := m.ConsumeGrant(ctx, "r", g.GrantToken, sender, meta)
	wantErr(t, e, nil)
	if permit.ID != i.ID || permit.Sender != sender || permit.Receiver != receiver || permit.Metadata != meta || !permit.ExpiresAt.Equal(i.Details.ExpiresAt) {
		t.Fatal("invalid permit")
	}
	_, e = m.ConsumeGrant(ctx, "r", g.GrantToken, sender, meta)
	wantErr(t, e, ErrUnavailable)
	if len(m.grants) != 0 {
		t.Fatal("consumed capability retained")
	}
}
func TestPreviewMetadataEndpointAndRegistryMismatch(t *testing.T) {
	m, p, _ := fixture(t, Options{})
	i := makeInvite(t, m, "s")
	for _, change := range []func(*Details){
		func(d *Details) { d.Sender.Endpoint = netip.MustParseAddrPort("192.168.10.2:50111") },
		func(d *Details) { d.Sender.Fingerprint = sha256.Sum256([]byte("other key")) },
		func(d *Details) { d.Metadata.Files++ },
		func(d *Details) { d.Metadata.ManifestSHA256 = sha256.Sum256([]byte("different manifest")) },
		func(d *Details) { d.ExpiresAt = d.ExpiresAt.Add(time.Second) },
	} {
		d := i.Details
		change(&d)
		_, e := m.Accept(ctx, "r", i.Token, d, true)
		wantErr(t, e, ErrUnavailable)
	}
	p.deny(sender, true)
	_, e := m.Accept(ctx, "r", i.Token, i.Details, true)
	wantErr(t, e, ErrUnavailable)
	p.deny(sender, false)
	pending := acceptInvite(t, m, i, "r")
	changed := receiver
	changed.Endpoint = netip.MustParseAddrPort("192.168.10.3:50109")
	p.change("r", changed)
	_, e = m.PendingForSender(ctx, "s", i.ID)
	wantErr(t, e, ErrUnavailable)
	_, e = m.Confirm(ctx, "s", i.ID, receiver, pending.ComparisonCode, true)
	wantErr(t, e, ErrUnavailable)
	p.change("r", receiver)
	g := confirmInvite(t, m, pending, "s")
	p.deny(sender, true)
	_, e = m.ConsumeGrant(ctx, "r", g.GrantToken, sender, meta)
	wantErr(t, e, ErrUnavailable)
	p.deny(sender, false)
	changed = receiver
	changed.Fingerprint = sha256.Sum256([]byte("rotated key"))
	p.change("r", changed)
	_, e = m.ConsumeGrant(ctx, "r", g.GrantToken, sender, meta)
	wantErr(t, e, ErrUnavailable)
	p.change("r", receiver)
	_, e = m.ConsumeGrant(ctx, "r", g.GrantToken, sender, meta)
	wantErr(t, e, nil)
}
func TestStrictLocalLANEndpointAndPortBinding(t *testing.T) {
	m, p, _ := fixture(t, Options{})
	for _, a := range []string{"127.0.0.1:50100", "0.0.0.0:50100", "169.254.1.1:50100", "100.64.1.1:50100", "8.8.8.8:50100",
		"[::1]:50100", "[fe80::1%eth0]:50100", "[2001:4860::1]:50100", "[::ffff:192.168.10.4]:50100",
		"192.168.11.3:50100", "192.168.10.4:80", "192.168.10.4:40000"} {
		p.change("bad", fixturePeer("bad", a))
		_, e := m.Create(ctx, "bad", meta, time.Minute)
		wantErr(t, e, ErrUnavailable)
	}
	i := makeInvite(t, m, "s")
	for _, other := range []Peer{
		fixturePeer("other", "10.2.0.2:50100"),
		fixturePeer("other", "192.168.10.2:50150"), // same IP/self
		{ID: sender.ID, Endpoint: receiver.Endpoint, Fingerprint: receiver.Fingerprint},
		{ID: receiver.ID, Endpoint: receiver.Endpoint, Fingerprint: sender.Fingerprint},
	} {
		p.change("bad", other)
		_, e := m.Accept(ctx, "bad", i.Token, i.Details, true)
		wantErr(t, e, ErrUnavailable)
	}
	// Explicitly configured private ULA on the same prefix can pair; no public IPv6.
	a, b := fixturePeer("ula-a", "[fd00:1::2]:50201"), fixturePeer("ula-b", "[fd00:1::3]:50202")
	p.change("u1", a)
	p.change("u2", b)
	u := makeInvite(t, m, "u1")
	q := acceptInvite(t, m, u, "u2")
	g := confirmInvite(t, m, q, "u1")
	permit, e := m.ConsumeGrant(ctx, "u2", g.GrantToken, a, meta)
	wantErr(t, e, nil)
	if permit.Receiver != b {
		t.Fatal("ULA endpoint not bound")
	}
}
func TestExpiryRevocationAndRestartFailClosed(t *testing.T) {
	m, _, now := fixture(t, Options{})
	i := makeInvite(t, m, "s")
	*now = i.Details.ExpiresAt
	_, e := m.Accept(ctx, "r", i.Token, i.Details, true)
	wantErr(t, e, ErrUnavailable)
	i = makeInvite(t, m, "s")
	p := acceptInvite(t, m, i, "r")
	*now = i.Details.ExpiresAt
	_, e = m.Confirm(ctx, "s", i.ID, receiver, p.ComparisonCode, true)
	wantErr(t, e, ErrUnavailable)
	i = makeInvite(t, m, "s")
	p = acceptInvite(t, m, i, "r")
	g := confirmInvite(t, m, p, "s")
	*now = i.Details.ExpiresAt
	_, e = m.ConsumeGrant(ctx, "r", g.GrantToken, sender, meta)
	wantErr(t, e, ErrUnavailable)
	i = makeInvite(t, m, "s")
	wantErr(t, m.Revoke(ctx, "t", i.ID), ErrUnavailable)
	wantErr(t, m.Revoke(ctx, "s", i.ID), nil)
	_, e = m.Accept(ctx, "r", i.Token, i.Details, true)
	wantErr(t, e, ErrUnavailable)
	i = makeInvite(t, m, "s")
	p = acceptInvite(t, m, i, "r")
	wantErr(t, m.Revoke(ctx, "r", i.ID), nil)
	_, e = m.Confirm(ctx, "s", i.ID, receiver, p.ComparisonCode, true)
	wantErr(t, e, ErrUnavailable)
	i = makeInvite(t, m, "s")
	p = acceptInvite(t, m, i, "r")
	g = confirmInvite(t, m, p, "s")
	wantErr(t, m.Revoke(ctx, "s", i.ID), nil)
	_, e = m.ConsumeGrant(ctx, "r", g.GrantToken, sender, meta)
	wantErr(t, e, ErrUnavailable)
	i = makeInvite(t, m, "s")
	p = acceptInvite(t, m, i, "r")
	g = confirmInvite(t, m, p, "s")
	other, _, _ := fixture(t, Options{}) // restart: no durable tokens or grants
	_, e = other.ConsumeGrant(ctx, "r", g.GrantToken, sender, meta)
	wantErr(t, e, ErrUnavailable)
	_, e = other.Accept(ctx, "r", i.Token, i.Details, true)
	wantErr(t, e, ErrUnavailable)
}
func TestMetadataAndConfigurationBounds(t *testing.T) {
	m, p, _ := fixture(t, Options{})
	for _, data := range []Metadata{{0, 1, meta.ManifestSHA256}, {maxFiles + 1, 1, meta.ManifestSHA256}, {1, -1, meta.ManifestSHA256},
		{1, maxBytes + 1, meta.ManifestSHA256}, {1, 1, [32]byte{}}} {
		_, e := m.Create(ctx, "s", data, time.Minute)
		wantErr(t, e, ErrInvalid)
	}
	for _, ttl := range []time.Duration{0, -time.Second, maxTTL + time.Second} {
		_, e := m.Create(ctx, "s", meta, ttl)
		wantErr(t, e, ErrInvalid)
	}
	_, e := m.Create(ctx, "s", Metadata{Files: 1, Bytes: 0, ManifestSHA256: meta.ManifestSHA256}, maxTTL)
	wantErr(t, e, nil)
	for _, prefix := range []string{"0.0.0.0/0", "8.8.8.0/24", "127.0.0.0/8", "100.64.0.0/10", "10.0.0.0/7", "192.168.10.1/24", "::/0", "fe80::/10"} {
		_, e := New(Options{LANPrefixes: []netip.Prefix{netip.MustParsePrefix(prefix)}}, p)
		wantErr(t, e, ErrInvalid)
	}
	_, e = New(Options{}, p)
	wantErr(t, e, ErrInvalid)
	_, e = New(Options{LANPrefixes: m.opts.LANPrefixes, MinPort: 80, MaxPort: 80}, p)
	wantErr(t, e, ErrInvalid)
	_, e = New(Options{LANPrefixes: m.opts.LANPrefixes, MaxPairs: 513}, p)
	wantErr(t, e, ErrInvalid)
	// Changing caller's prefix slice after New does not widen existing policy.
	pref := []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24")}
	bound, e := New(Options{LANPrefixes: pref}, p)
	wantErr(t, e, nil)
	pref[0] = netip.MustParsePrefix("8.8.8.0/24")
	p.change("bad", fixturePeer("bad", "8.8.8.8:50100"))
	_, e = bound.Create(ctx, "bad", meta, time.Minute)
	wantErr(t, e, ErrUnavailable)
}
func TestConcurrentAcceptanceAndGrantConsumptionSingleWinner(t *testing.T) {
	m, _, _ := fixture(t, Options{})
	i := makeInvite(t, m, "s")
	type result struct {
		who string
		p   Pending
		e   error
	}
	ch := make(chan result, 2)
	var wg sync.WaitGroup
	for _, who := range []string{"r", "t"} {
		wg.Add(1)
		go func(h string) {
			defer wg.Done()
			p, e := m.Accept(ctx, h, i.Token, i.Details, true)
			ch <- result{h, p, e}
		}(who)
	}
	wg.Wait()
	close(ch)
	success := 0
	var winner result
	for res := range ch {
		if res.e == nil {
			success++
			winner = res
		} else {
			wantErr(t, res.e, ErrUnavailable)
		}
	}
	if success != 1 {
		t.Fatalf("accept wins=%d", success)
	}
	grant := confirmInvite(t, m, winner.p, "s")
	results := make(chan error, 2)
	for j := 0; j < 2; j++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, e := m.ConsumeGrant(ctx, winner.who, grant.GrantToken, sender, meta)
			results <- e
		}()
	}
	wg.Wait()
	close(results)
	success = 0
	for e := range results {
		if e == nil {
			success++
		} else {
			wantErr(t, e, ErrUnavailable)
		}
	}
	if success != 1 {
		t.Fatalf("grant consumption wins=%d", success)
	}
}
func TestPairCapsAndRecipientActiveLimit(t *testing.T) {
	m, _, now := fixture(t, Options{MaxPairs: 2, MaxActivePerPeer: 1, AttemptsPerPeer: 100, AttemptsPerIP: 100})
	i := makeInvite(t, m, "s")
	_, e := m.Create(ctx, "s", meta, time.Minute)
	wantErr(t, e, ErrCapacity)
	r := makeInvite(t, m, "r")
	_, e = m.Create(ctx, "t", meta, time.Minute)
	wantErr(t, e, ErrCapacity)
	_, e = m.Accept(ctx, "r", i.Token, i.Details, true)
	wantErr(t, e, ErrCapacity)
	wantErr(t, m.Revoke(ctx, "r", r.ID), nil)
	// Revocation frees the receiver's active slot, not the bounded tombstone.
	q := acceptInvite(t, m, i, "r")
	wantErr(t, m.Revoke(ctx, "r", q.ID), nil)
	_, e = m.Create(ctx, "t", meta, time.Minute)
	wantErr(t, e, ErrCapacity)
	*now = i.Details.ExpiresAt
	_, e = m.Create(ctx, "t", meta, time.Minute)
	wantErr(t, e, nil)
	if len(m.records) != 1 {
		t.Fatal("expired state not reclaimed")
	}
}
func TestBoundedRateAdmissionAndNoKeyChurnBypass(t *testing.T) {
	m, p, now := fixture(t, Options{MaxPairs: 8, MaxActivePerPeer: 4, AttemptsPerIP: 2, AttemptsPerPeer: 4, MaxRateKeys: 2, RateWindow: time.Minute})
	makeInvite(t, m, "s")
	// Different authenticated fingerprint claiming another port on the same
	// IP still consumes the same address budget.
	alt := fixturePeer("alt", "192.168.10.2:50199")
	p.change("alt", alt)
	makeInvite(t, m, "alt")
	_, e := m.Create(ctx, "s", meta, time.Minute)
	wantErr(t, e, ErrRate)
	_, e = m.Create(ctx, "r", meta, time.Minute)
	wantErr(t, e, ErrRate) // fingerprint table full
	_, e = m.Create(ctx, "t", meta, time.Minute)
	wantErr(t, e, ErrRate) // address table full
	if len(m.ips) > 2 || len(m.peers) > 2 {
		t.Fatal("rate table exceeded bound")
	}
	*now = now.Add(time.Minute)
	makeInvite(t, m, "t")
	if len(m.ips) > 2 || len(m.peers) > 2 {
		t.Fatal("expiry key recovery exceeded bound")
	}
	// Device-key budget cannot reset by changing verified endpoint address.
	m2, p2, _ := fixture(t, Options{AttemptsPerPeer: 1, AttemptsPerIP: 10})
	makeInvite(t, m2, "s")
	changed := sender
	changed.Endpoint = netip.MustParseAddrPort("192.168.10.8:50100")
	p2.change("s", changed)
	_, e = m2.Create(ctx, "s", meta, time.Minute)
	wantErr(t, e, ErrRate)
}
func TestCanceledOrMissingPolicyCallbackNeverGrants(t *testing.T) {
	m, p, _ := fixture(t, Options{})
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	_, e := m.Create(canceled, "s", meta, time.Minute)
	wantErr(t, e, context.Canceled)
	p.skip = true
	_, e = m.Create(ctx, "s", meta, time.Minute)
	wantErr(t, e, ErrUnavailable)
	if len(m.records) != 0 {
		t.Fatal("transition without policy callback")
	}
	p.skip = false
	i := makeInvite(t, m, "s")
	p.skip = true
	_, e = m.Accept(ctx, "r", i.Token, i.Details, true)
	wantErr(t, e, ErrUnavailable)
	if m.records[i.ID].phase != offered {
		t.Fatal("acceptance without callback")
	}
}
