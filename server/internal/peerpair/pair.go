// Package peerpair is a local, ephemeral pairing capability state machine.
// It creates no listener, discovery traffic, relay, dial or file transfer.
// Trust/endpoint proof and explicit human consent are integration requirements;
// the package exposes only explicit state transitions and one-use permits.
package peerpair

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/netip"
	"strings"
	"sync"
	"time"
)

var (
	ErrInvalid     = errors.New("invalid pairing request")
	ErrUnavailable = errors.New("pairing unavailable")
	ErrRate        = errors.New("pairing limited")
	ErrCapacity    = errors.New("pairing capacity exhausted")
	ErrConsent     = errors.New("explicit pairing consent required")
)

const (
	maxTTL   = 10 * time.Minute
	maxFiles = 10000
	maxBytes = int64(16) << 40
)

type Peer struct {
	ID          string
	Endpoint    netip.AddrPort
	Fingerprint [32]byte
}
type Metadata struct {
	Files          int64
	Bytes          int64
	ManifestSHA256 [32]byte
}
type Details struct {
	Sender    Peer
	Metadata  Metadata
	ExpiresAt time.Time
}
type Invitation struct {
	ID, Token string
	Details   Details
}
type Pending struct {
	ID, ComparisonCode string
	Sender, Receiver   Peer
	Metadata           Metadata
	ExpiresAt          time.Time
}
type Confirmed struct {
	ID, GrantToken string
	ExpiresAt      time.Time
}

// Permit is not a network credential or a socket. It is returned only to the
// intended recipient at one-use consumption. A future transfer layer must
// immediately bind the actual authenticated connection to both peer
// fingerprints and exact endpoints; verify the manifest digest/count/bytes,
// enforce safe names/quotas and abort if authorization or LAN state changes.
type Permit struct {
	ID               string
	Sender, Receiver Peer
	Metadata         Metadata
	ExpiresAt        time.Time
	seal             string // process-local non-exported capability witness
}

// Policy is mandatory. Resolve derives the registered endpoint and pinned
// public-key fingerprint from an authenticated local actor (not an untrusted
// request IP/ID field). It must verify the advertised listener endpoint is
// controlled by that same peer. WithTrustedBindings revalidates the exact
// registered, currently trusted local bindings, holding the trust registry
// lock through one synchronous invocation of transition. Do not retain or
// invoke transition asynchronously or reenter Manager. No DNS, forwarded
// headers or caller-supplied destination addresses may substitute for proof.
// The outer caller invokes Accept/Confirm only on explicit human consent.
type Policy interface {
	Resolve(context.Context, string) (Peer, error)
	WithTrustedBindings(context.Context, []Peer, func() error) error
}

type Options struct {
	LANPrefixes                                 []netip.Prefix // mandatory explicitly approved private LANs
	MinPort, MaxPort                            uint16         // zero values default to 49152..65535
	MaxPairs, MaxActivePerPeer                  int
	RateWindow                                  time.Duration
	AttemptsPerIP, AttemptsPerPeer, MaxRateKeys int
}
type phase uint8

const (
	offered phase = iota
	accepted
	confirmed
	consumed
	completed
	revoked
)

type record struct {
	detail      Details
	deadline    time.Time // monotonic where available; ExpiresAt is external UTC
	recipient   Peer
	phase       phase
	code        string
	grantDigest string
	permitSeal  string
}
type rateEntry struct {
	started time.Time
	count   int
}
type Manager struct {
	mu         sync.Mutex
	policy     Policy
	opts       Options
	records    map[string]*record
	grants     map[string]string // grant digest -> pairing ID
	ips, peers map[string]rateEntry
	now        func() time.Time
	random     io.Reader
}

var privateRanges = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
}

func privatePrefix(p netip.Prefix) bool {
	if !p.IsValid() || p != p.Masked() || p.Addr().Is4In6() || p.Addr().Zone() != "" {
		return false
	}
	for _, r := range privateRanges {
		if r.Contains(p.Addr()) && p.Bits() >= r.Bits() {
			return true
		}
	}
	return false
}
func New(opt Options, policy Policy) (*Manager, error) {
	if policy == nil || len(opt.LANPrefixes) == 0 || len(opt.LANPrefixes) > 16 {
		return nil, ErrInvalid
	}
	pfx := append([]netip.Prefix(nil), opt.LANPrefixes...)
	for _, p := range pfx {
		if !privatePrefix(p) {
			return nil, ErrInvalid
		}
	}
	opt.LANPrefixes = pfx
	if opt.MinPort == 0 && opt.MaxPort == 0 {
		opt.MinPort, opt.MaxPort = 49152, 65535
	}
	if opt.MaxPairs == 0 {
		opt.MaxPairs = 128
	}
	if opt.MaxActivePerPeer == 0 {
		opt.MaxActivePerPeer = 4
		if opt.MaxPairs < 4 {
			opt.MaxActivePerPeer = opt.MaxPairs
		}
	}
	if opt.RateWindow == 0 {
		opt.RateWindow = time.Minute
	}
	if opt.AttemptsPerIP == 0 {
		opt.AttemptsPerIP = 30
	}
	if opt.AttemptsPerPeer == 0 {
		opt.AttemptsPerPeer = 30
	}
	if opt.MaxRateKeys == 0 {
		opt.MaxRateKeys = 512
	}
	if opt.MinPort < 1024 || opt.MaxPort < opt.MinPort ||
		opt.MaxPairs < 1 || opt.MaxPairs > 512 || opt.MaxActivePerPeer < 1 || opt.MaxActivePerPeer > opt.MaxPairs ||
		opt.RateWindow < time.Second || opt.RateWindow > time.Hour ||
		opt.AttemptsPerIP < 1 || opt.AttemptsPerIP > 1000 || opt.AttemptsPerPeer < 1 || opt.AttemptsPerPeer > 1000 ||
		opt.MaxRateKeys < 1 || opt.MaxRateKeys > 2048 {
		return nil, ErrInvalid
	}
	return &Manager{policy: policy, opts: opt, records: make(map[string]*record), grants: make(map[string]string),
		ips: make(map[string]rateEntry), peers: make(map[string]rateEntry), now: time.Now, random: rand.Reader}, nil
}

func validID(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	for i := range s {
		b := s[i]
		if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_' || b == '-' || b == '.') {
			return false
		}
	}
	return s != "." && s != ".."
}
func (m *Manager) validPeer(p Peer) bool {
	a := p.Endpoint.Addr()
	if !validID(p.ID) || p.Fingerprint == ([32]byte{}) || !p.Endpoint.IsValid() || a.Is4In6() || a.Zone() != "" ||
		p.Endpoint.Port() < m.opts.MinPort || p.Endpoint.Port() > m.opts.MaxPort {
		return false
	}
	for _, prefix := range m.opts.LANPrefixes {
		if prefix.Contains(a) {
			return true
		}
	}
	return false
}
func (m *Manager) compatible(a, b Peer) bool {
	if !m.validPeer(a) || !m.validPeer(b) || a.ID == b.ID || a.Fingerprint == b.Fingerprint ||
		a.Endpoint.Addr() == b.Endpoint.Addr() {
		return false
	}
	for _, p := range m.opts.LANPrefixes {
		if p.Contains(a.Endpoint.Addr()) && p.Contains(b.Endpoint.Addr()) {
			return true
		}
	}
	return false
}
func validMetadata(v Metadata) bool {
	return v.Files >= 1 && v.Files <= maxFiles && v.Bytes >= 0 && v.Bytes <= maxBytes && v.ManifestSHA256 != ([32]byte{})
}
func digest(raw []byte) string { h := sha256.Sum256(raw); return hex.EncodeToString(h[:]) }
func tokenDigest(s string) (string, bool) {
	if len(s) != 43 {
		return "", false
	}
	b, e := base64.RawURLEncoding.DecodeString(s)
	if e != nil || len(b) != 32 || base64.RawURLEncoding.EncodeToString(b) != s {
		return "", false
	}
	return digest(b), true
}
func validPairID(s string) bool {
	if len(s) != 64 {
		return false
	}
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == s
}

// randomSecret is called only under Manager.mu. The RNG is deliberately not
// a public option; production New always uses the operating-system CSPRNG.
func (m *Manager) randomSecret() (token, hash string, err error) {
	var b [32]byte
	if _, e := io.ReadFull(m.random, b[:]); e != nil {
		return "", "", ErrUnavailable
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), digest(b[:]), nil
}
func (m *Manager) newCode() (string, error) {
	var b [4]byte
	if _, e := io.ReadFull(m.random, b[:]); e != nil {
		return "", ErrUnavailable
	}
	return strings.ToUpper(hex.EncodeToString(b[:])), nil
}
func (m *Manager) pruneLocked(now time.Time) {
	for id, r := range m.records {
		if !now.Before(r.deadline) {
			delete(m.grants, r.grantDigest)
			delete(m.records, id)
		}
	}
}
func (m *Manager) activeLocked(p Peer) int {
	count := 0
	for _, r := range m.records {
		if r.phase == completed || r.phase == revoked {
			continue
		}
		// Rate/cap identity follows the trusted device key, not replaceable port.
		if r.detail.Sender.Fingerprint == p.Fingerprint ||
			(r.phase != offered && r.recipient.Fingerprint == p.Fingerprint) {
			count++
		}
	}
	return count
}
func (m *Manager) take(table map[string]rateEntry, key string, limit int, now time.Time) bool {
	e, ok := table[key]
	expired := ok && !now.Before(e.started.Add(m.opts.RateWindow))
	if !ok || expired {
		if !ok && len(table) >= m.opts.MaxRateKeys {
			for k, v := range table {
				if !now.Before(v.started.Add(m.opts.RateWindow)) {
					delete(table, k)
				}
			}
			if len(table) >= m.opts.MaxRateKeys {
				return false
			}
		}
		e = rateEntry{started: now}
	}
	if e.count >= limit {
		return false
	}
	e.count++
	table[key] = e
	return true
}
func (m *Manager) actor(ctx context.Context, handle string) (Peer, error) {
	if ctx.Err() != nil {
		return Peer{}, ctx.Err()
	}
	// Handles may be credential-like. Never store or echo them.
	if handle == "" || len(handle) > 512 {
		return Peer{}, ErrUnavailable
	}
	p, e := m.policy.Resolve(ctx, handle)
	if ctx.Err() != nil {
		return Peer{}, ctx.Err()
	}
	if e != nil || !m.validPeer(p) {
		return Peer{}, ErrUnavailable
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	m.pruneLocked(now)
	if !m.take(m.ips, p.Endpoint.Addr().String(), m.opts.AttemptsPerIP, now) ||
		!m.take(m.peers, hex.EncodeToString(p.Fingerprint[:]), m.opts.AttemptsPerPeer, now) {
		return Peer{}, ErrRate
	}
	return p, nil
}
func (m *Manager) trusted(ctx context.Context, bindings []Peer, transition func() error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var gate sync.Mutex
	accepting, called, multiple := true, false, false
	var ownErr error
	e := m.policy.WithTrustedBindings(ctx, bindings, func() error {
		gate.Lock()
		defer gate.Unlock()
		if !accepting {
			return ErrUnavailable
		}
		if called {
			multiple = true
			return ErrUnavailable
		}
		called = true
		if ctx.Err() != nil {
			ownErr = ctx.Err()
			return ownErr
		}
		ownErr = transition()
		return ownErr
	})
	gate.Lock()
	defer gate.Unlock()
	accepting = false
	if !called || multiple {
		return ErrUnavailable
	}
	if ownErr != nil {
		return ownErr
	}
	if e != nil {
		return ErrUnavailable
	}
	return nil
}
func (m *Manager) currentLocked(id string) *record {
	r := m.records[id]
	if r == nil || !m.now().Before(r.deadline) {
		return nil
	}
	return r
}
func matches(a, b Details) bool {
	return a.Sender == b.Sender && a.Metadata == b.Metadata && a.ExpiresAt.Equal(b.ExpiresAt)
}
func sameCode(a, b string) bool {
	return len(a) == 8 && len(b) == 8 && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// Create returns the bearer once. Creating an offer is not final sender
// consent: after a recipient explicitly accepts, the sender must Confirm.
func (m *Manager) Create(ctx context.Context, actor string, metadata Metadata, ttl time.Duration) (Invitation, error) {
	p, e := m.actor(ctx, actor)
	if e != nil {
		return Invitation{}, e
	}
	if !validMetadata(metadata) || ttl <= 0 || ttl > maxTTL {
		return Invitation{}, ErrInvalid
	}
	var out Invitation
	e = m.trusted(ctx, []Peer{p}, func() error {
		m.mu.Lock()
		defer m.mu.Unlock()
		now := m.now()
		m.pruneLocked(now)
		if len(m.records) >= m.opts.MaxPairs || m.activeLocked(p) >= m.opts.MaxActivePerPeer {
			return ErrCapacity
		}
		token, id, e := m.randomSecret()
		if e != nil {
			return e
		}
		if m.records[id] != nil || m.grants[id] != "" {
			return ErrUnavailable
		}
		deadline := now.Add(ttl)
		d := Details{Sender: p, Metadata: metadata, ExpiresAt: deadline.UTC()}
		m.records[id] = &record{detail: d, deadline: deadline, phase: offered}
		out = Invitation{ID: id, Token: token, Details: d}
		return nil
	})
	if e != nil {
		return Invitation{}, e
	}
	return out, nil
}

// Accept is explicit recipient consent to the exact QR preview details. It
// consumes the invitation token on successful transition, returns one shared
// comparison code, and DOES NOT authorize a transfer.
func (m *Manager) Accept(ctx context.Context, actor, token string, expected Details, approved bool) (Pending, error) {
	receiver, e := m.actor(ctx, actor)
	if e != nil {
		return Pending{}, e
	}
	if !approved {
		return Pending{}, ErrConsent
	}
	id, ok := tokenDigest(token)
	if !ok {
		return Pending{}, ErrUnavailable
	}
	m.mu.Lock()
	r := m.currentLocked(id)
	if r == nil || r.phase != offered || !matches(r.detail, expected) || !m.compatible(r.detail.Sender, receiver) {
		m.mu.Unlock()
		return Pending{}, ErrUnavailable
	}
	sender := r.detail.Sender
	m.mu.Unlock()
	var out Pending
	e = m.trusted(ctx, []Peer{sender, receiver}, func() error {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.pruneLocked(m.now())
		r := m.currentLocked(id)
		if r == nil || r.phase != offered || !matches(r.detail, expected) {
			return ErrUnavailable
		}
		if m.activeLocked(receiver) >= m.opts.MaxActivePerPeer {
			return ErrCapacity
		}
		code, e := m.newCode()
		if e != nil {
			return e
		}
		r.recipient, r.code, r.phase = receiver, code, accepted
		out = pending(id, r)
		return nil
	})
	if e != nil {
		return Pending{}, e
	}
	return out, nil
}
func pending(id string, r *record) Pending {
	return Pending{ID: id, ComparisonCode: r.code, Sender: r.detail.Sender, Receiver: r.recipient,
		Metadata: r.detail.Metadata, ExpiresAt: r.detail.ExpiresAt}
}

// PendingForSender is the only preview after acceptance. Only the exact
// still-trusted sender can read the counterpart binding/comparison code;
// scanning a token or guessing an ID gives no status or transfer authority.
func (m *Manager) PendingForSender(ctx context.Context, actor, id string) (Pending, error) {
	sender, e := m.actor(ctx, actor)
	if e != nil {
		return Pending{}, e
	}
	if !validPairID(id) {
		return Pending{}, ErrUnavailable
	}
	m.mu.Lock()
	r := m.currentLocked(id)
	if r == nil || r.phase != accepted || r.detail.Sender != sender {
		m.mu.Unlock()
		return Pending{}, ErrUnavailable
	}
	receiver := r.recipient
	m.mu.Unlock()
	var out Pending
	e = m.trusted(ctx, []Peer{sender, receiver}, func() error {
		m.mu.Lock()
		defer m.mu.Unlock()
		r := m.currentLocked(id)
		if r == nil || r.phase != accepted || r.detail.Sender != sender || r.recipient != receiver {
			return ErrUnavailable
		}
		out = pending(id, r)
		return nil
	})
	if e != nil {
		return Pending{}, e
	}
	return out, nil
}

// Confirm requires a second, explicit consent action by the exact sender
// after comparing the recipient's binding and shared code. Its one-use grant
// token is returned once and can be consumed only by that exact recipient.
func (m *Manager) Confirm(ctx context.Context, actor, id string, receiver Peer, code string, approved bool) (Confirmed, error) {
	sender, e := m.actor(ctx, actor)
	if e != nil {
		return Confirmed{}, e
	}
	if !approved {
		return Confirmed{}, ErrConsent
	}
	if !validPairID(id) || !m.compatible(sender, receiver) {
		return Confirmed{}, ErrUnavailable
	}
	m.mu.Lock()
	r := m.currentLocked(id)
	if r == nil || r.phase != accepted || r.detail.Sender != sender || r.recipient != receiver || !sameCode(r.code, code) {
		m.mu.Unlock()
		return Confirmed{}, ErrUnavailable
	}
	m.mu.Unlock()
	var out Confirmed
	e = m.trusted(ctx, []Peer{sender, receiver}, func() error {
		m.mu.Lock()
		defer m.mu.Unlock()
		r := m.currentLocked(id)
		if r == nil || r.phase != accepted || r.detail.Sender != sender || r.recipient != receiver || !sameCode(r.code, code) {
			return ErrUnavailable
		}
		token, hash, e := m.randomSecret()
		if e != nil {
			return e
		}
		if m.records[hash] != nil || m.grants[hash] != "" {
			return ErrUnavailable
		}
		r.grantDigest, r.code, r.phase = hash, "", confirmed
		m.grants[hash] = id
		out = Confirmed{ID: id, GrantToken: token, ExpiresAt: r.detail.ExpiresAt}
		return nil
	})
	if e != nil {
		return Confirmed{}, e
	}
	return out, nil
}

// ConsumeGrant requires the recipient to verify the exact sender identity,
// listener address/key and agreed metadata again. No download, discovery or
// network socket is created; one local transfer admission permit is returned.
func (m *Manager) ConsumeGrant(ctx context.Context, actor, grant string, expectedSender Peer, metadata Metadata) (Permit, error) {
	return m.consumeGrant(ctx, actor, grant, expectedSender, metadata, "")
}

// ConsumeGrantFor binds consumption to the exact locally approved pairing ID,
// preventing unrelated grants with identical peers and metadata being burned.
func (m *Manager) ConsumeGrantFor(ctx context.Context, id, actor, grant string, expectedSender Peer, metadata Metadata) (Permit, error) {
	if !validPairID(id) {
		return Permit{}, ErrUnavailable
	}
	return m.consumeGrant(ctx, actor, grant, expectedSender, metadata, id)
}
func (m *Manager) consumeGrant(ctx context.Context, actor, grant string, expectedSender Peer, metadata Metadata, expectedID string) (Permit, error) {
	receiver, e := m.actor(ctx, actor)
	if e != nil {
		return Permit{}, e
	}
	hash, ok := tokenDigest(grant)
	if !ok || !m.compatible(expectedSender, receiver) || !validMetadata(metadata) {
		return Permit{}, ErrUnavailable
	}
	m.mu.Lock()
	id := m.grants[hash]
	r := m.currentLocked(id)
	if (expectedID != "" && id != expectedID) || r == nil || r.phase != confirmed || r.recipient != receiver || r.detail.Sender != expectedSender || r.detail.Metadata != metadata {
		m.mu.Unlock()
		return Permit{}, ErrUnavailable
	}
	m.mu.Unlock()
	var out Permit
	e = m.trusted(ctx, []Peer{expectedSender, receiver}, func() error {
		m.mu.Lock()
		defer m.mu.Unlock()
		id := m.grants[hash]
		r := m.currentLocked(id)
		if (expectedID != "" && id != expectedID) || r == nil || r.phase != confirmed || r.grantDigest != hash || r.recipient != receiver ||
			r.detail.Sender != expectedSender || r.detail.Metadata != metadata {
			return ErrUnavailable
		}
		delete(m.grants, hash)
		r.grantDigest, r.permitSeal, r.phase = "", hash, consumed
		out = Permit{ID: id, Sender: r.detail.Sender, Receiver: receiver, Metadata: metadata, ExpiresAt: r.detail.ExpiresAt, seal: hash}
		return nil
	})
	if e != nil {
		return Permit{}, e
	}
	return out, nil
}

// Revoke is available to either exact trusted participant before atomic
// publication/finalization, including an active consumed permit. It never
// removes an already published transfer. Terminal records remain bounded.
func (m *Manager) Revoke(ctx context.Context, actor, id string) error {
	p, e := m.actor(ctx, actor)
	if e != nil {
		return e
	}
	if !validPairID(id) {
		return ErrUnavailable
	}
	return m.trusted(ctx, []Peer{p}, func() error {
		m.mu.Lock()
		defer m.mu.Unlock()
		r := m.currentLocked(id)
		if r == nil || r.phase == completed || r.phase == revoked ||
			(r.detail.Sender != p && (r.phase == offered || r.recipient != p)) {
			return ErrUnavailable
		}
		delete(m.grants, r.grantDigest)
		r.grantDigest, r.permitSeal, r.code, r.phase = "", "", "", revoked
		return nil
	})
}
