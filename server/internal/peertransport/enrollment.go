package peertransport

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/peerpair"
)

var ErrEnrollmentDenied = errors.New("peer enrollment denied")
var ErrEnrollmentQuota = errors.New("peer enrollment capacity")

const enrollmentQRPrefix = "mounvix-enroll-v1."
const maxEnrollmentTTL = 30 * 24 * time.Hour
const maxInvitationTTL = 5 * time.Minute

type EnrollmentAction uint8

const (
	EnrollmentIssue EnrollmentAction = iota + 1
	EnrollmentAccept
	EnrollmentUse
	EnrollmentRevoke
	EnrollmentViewAction
)

// ConsentRequest contains exact, independently verifiable public identities.
// The caller must authenticate Actor independently of these strings and prove
// BOTH key possession and advertised listener ownership out-of-band. A scan,
// certificate self-signature or user-provided boolean alone is never proof.
// Issue and Accept are separate explicit local consent actions; Use rechecks
// current trust, Revoke authenticates local administrator even after peer loss.
type ConsentRequest struct {
	Action        EnrollmentAction
	Actor         string
	Local, Remote Enrollment
}
type EnrollmentAuthority interface {
	WithConsent(context.Context, ConsentRequest, func() error) error
}
type EnrollmentOptions struct {
	Enabled                                   bool
	Local                                     Enrollment
	Prefixes                                  []netip.Prefix
	MaxRecords, MaxPending, RequestsPerMinute int
	Now                                       func() time.Time
	Authority                                 EnrollmentAuthority
}
type EnrollmentRecord struct {
	Local, Remote peerpair.Peer
	ExpiresAt     time.Time
}
type enrollmentEntry struct {
	record EnrollmentRecord
	remote Enrollment
}
type pendingEnrollment struct {
	entry   enrollmentEntry
	expires time.Time
}

// EnrollmentPreview is never serializable as a bearer secret or URL. Explicit
// DisplayPayload is only for the authenticated local QR rendering surface.
// The peer details are a separate human-visible comparison, not auto-trust.
type EnrollmentPreview struct {
	Record        EnrollmentRecord
	ScanExpiresAt time.Time
	payload       string
}

func (p EnrollmentPreview) DisplayPayload() string { return p.payload }
func (EnrollmentPreview) String() string           { return "[redacted enrollment QR]" }
func (EnrollmentPreview) GoString() string         { return "[redacted enrollment QR]" }

// EnrollmentRegistry is an opt-in bounded in-memory configuration foundation.
// Restart clears all pending and accepted state; no persisted trust fallback.
// Does not generate a key, contact a device, convert a QR to URL, dial/listen,
// resolve DNS, expose WAN/relay or register a route.
type EnrollmentRegistry struct {
	mu                            sync.Mutex
	local                         Enrollment
	prefixes                      []netip.Prefix
	authority                     EnrollmentAuthority
	now                           func() time.Time
	maxRecords, maxPending, limit int
	since                         time.Time
	requests                      int
	pending                       map[[32]byte]pendingEnrollment
	records                       map[string]enrollmentEntry
	closed                        bool
}

func snapshot(e Enrollment) Enrollment { e.CertificateDER = bytes.Clone(e.CertificateDER); return e }
func sameEnrollment(a, b Enrollment) bool {
	return a.Peer == b.Peer && bytes.Equal(a.CertificateDER, b.CertificateDER)
}
func validActor(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}
func NewEnrollmentRegistry(o EnrollmentOptions) (*EnrollmentRegistry, error) {
	if !o.Enabled || o.Authority == nil || o.MaxRecords < 1 || o.MaxRecords > 32 || o.MaxPending < 1 || o.MaxPending > 32 || o.RequestsPerMinute < 1 || o.RequestsPerMinute > 120 || !validActor(o.Local.Peer.ID) || len(o.Prefixes) < 1 || len(o.Prefixes) > 16 {
		return nil, ErrEnrollmentDenied
	}
	if len(o.Local.CertificateDER) < 1 || len(o.Local.CertificateDER) > 16384 {
		return nil, ErrEnrollmentDenied
	}
	local := snapshot(o.Local)
	if _, e := enrollmentCert(local); e != nil {
		return nil, ErrEnrollmentDenied
	}
	prefixes := append([]netip.Prefix(nil), o.Prefixes...)
	contains := false
	for _, p := range prefixes {
		if !privatePrefix(p) {
			return nil, ErrEnrollmentDenied
		}
		contains = contains || p.Contains(local.Peer.Endpoint.Addr())
	}
	if !contains || local.Peer.Endpoint.Port() < 1024 || local.Peer.Endpoint.Addr().Zone() != "" || local.Peer.Endpoint.Addr().Is4In6() {
		return nil, ErrEnrollmentDenied
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &EnrollmentRegistry{local: local, prefixes: prefixes, authority: o.Authority, now: o.Now, maxRecords: o.MaxRecords, maxPending: o.MaxPending, limit: o.RequestsPerMinute, pending: map[[32]byte]pendingEnrollment{}, records: map[string]enrollmentEntry{}}, nil
}
func enrollmentCert(e Enrollment) (*x509.Certificate, error) {
	c, err := parse(e)
	if err != nil || c.IsCA || c.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, ErrEnrollmentDenied
	}
	roots := x509.NewCertPool()
	roots.AddCert(c)
	for _, use := range []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth} {
		if _, err = c.Verify(x509.VerifyOptions{Roots: roots, DNSName: e.Peer.Endpoint.Addr().String(), KeyUsages: []x509.ExtKeyUsage{use}}); err != nil {
			return nil, ErrEnrollmentDenied
		}
	}
	return c, nil
}
func (m *EnrollmentRegistry) valid(remote Enrollment, until time.Time) bool {
	if !validActor(remote.Peer.ID) || remote.Peer.ID == m.local.Peer.ID || remote.Peer.Fingerprint == m.local.Peer.Fingerprint || !validLAN(m.local.Peer.Endpoint, remote.Peer.Endpoint, m.prefixes) {
		return false
	}
	l, e := enrollmentCert(m.local)
	if e != nil {
		return false
	}
	r, e := enrollmentCert(remote)
	if e != nil {
		return false
	}
	return !until.After(l.NotAfter) && !until.After(r.NotAfter) && m.now().Before(until)
}
func (m *EnrollmentRegistry) prune(now time.Time) {
	for k, p := range m.pending {
		if !now.Before(p.expires) || !now.Before(p.entry.record.ExpiresAt) {
			delete(m.pending, k)
		}
	}
	for id, r := range m.records {
		if !now.Before(r.record.ExpiresAt) {
			delete(m.records, id)
		}
	}
}
func (m *EnrollmentRegistry) take(now time.Time) bool {
	if m.since.IsZero() || !now.Before(m.since.Add(time.Minute)) {
		m.since = now
		m.requests = 0
	}
	if m.requests >= m.limit {
		return false
	}
	m.requests++
	return true
}

// Authority must execute exactly one synchronous callback while current
// consent is held. No callback reentry. A denial or skipped callback makes no
// new trust; caller must never treat an uncertain external change as approval.
func (m *EnrollmentRegistry) consent(ctx context.Context, act EnrollmentAction, actor string, remote Enrollment, fn func() error) error {
	if ctx == nil || ctx.Err() != nil || !validActor(actor) {
		return ErrEnrollmentDenied
	}
	calls := 0
	var result error
	e := m.authority.WithConsent(ctx, ConsentRequest{act, actor, snapshot(m.local), snapshot(remote)}, func() error {
		calls++
		if calls != 1 || ctx.Err() != nil {
			return ErrEnrollmentDenied
		}
		result = fn()
		return result
	})
	if calls != 1 || e != nil || result != nil {
		return ErrEnrollmentDenied
	}
	return nil
}
func collides(a, b peerpair.Peer) bool {
	return a.ID == b.ID || a.Endpoint.Addr() == b.Endpoint.Addr() || a.Fingerprint == b.Fingerprint
}
func (m *EnrollmentRegistry) Issue(ctx context.Context, actor string, remote Enrollment, scanTTL, trustTTL time.Duration) (EnrollmentPreview, error) {
	if m == nil || ctx == nil || ctx.Err() != nil || !validActor(actor) || scanTTL <= 0 || scanTTL > maxInvitationTTL || trustTTL < scanTTL || trustTTL > maxEnrollmentTTL {
		return EnrollmentPreview{}, ErrEnrollmentDenied
	}
	// Bound copies before allocation.
	if len(remote.CertificateDER) < 1 || len(remote.CertificateDER) > 16384 {
		return EnrollmentPreview{}, ErrEnrollmentDenied
	}
	remote = snapshot(remote)
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	m.prune(now)
	if m.closed || !m.take(now) {
		return EnrollmentPreview{}, ErrEnrollmentDenied
	}
	until := now.Add(trustTTL)
	if !m.valid(remote, until) {
		return EnrollmentPreview{}, ErrEnrollmentDenied
	}
	if len(m.pending) >= m.maxPending || len(m.records) >= m.maxRecords {
		return EnrollmentPreview{}, ErrEnrollmentQuota
	}
	for _, r := range m.records {
		if collides(r.remote.Peer, remote.Peer) {
			return EnrollmentPreview{}, ErrEnrollmentDenied
		}
	}
	for _, p := range m.pending {
		if collides(p.entry.remote.Peer, remote.Peer) {
			return EnrollmentPreview{}, ErrEnrollmentDenied
		}
	}

	// Generate only an ephemeral random invitation token, NEVER a certificate.
	var raw [32]byte
	if _, e := rand.Read(raw[:]); e != nil {
		return EnrollmentPreview{}, ErrEnrollmentDenied
	}
	h := sha256.Sum256(raw[:])
	if _, ok := m.pending[h]; ok {
		return EnrollmentPreview{}, ErrEnrollmentDenied
	}
	entry := enrollmentEntry{EnrollmentRecord{m.local.Peer, remote.Peer, until}, remote}
	expires := now.Add(scanTTL)
	if e := m.consent(ctx, EnrollmentIssue, actor, remote, func() error {
		if !m.valid(remote, until) || !m.now().Before(expires) {
			return ErrEnrollmentDenied
		}
		m.pending[h] = pendingEnrollment{entry, expires}
		return nil
	}); e != nil || ctx.Err() != nil || !m.now().Before(expires) {
		// The outer authority may finish after the callback's deadline.
		// Do not return or retain a tentative invitation in that case.
		delete(m.pending, h)
		return EnrollmentPreview{}, ErrEnrollmentDenied
	}
	return EnrollmentPreview{Record: entry.record, ScanExpiresAt: expires, payload: enrollmentQRPrefix + base64.RawURLEncoding.EncodeToString(raw[:])}, nil
}
func enrollmentToken(payload string) ([32]byte, bool) {
	if len(payload) != len(enrollmentQRPrefix)+43 || !strings.HasPrefix(payload, enrollmentQRPrefix) {
		return [32]byte{}, false
	}
	v := payload[len(enrollmentQRPrefix):]
	raw, e := base64.RawURLEncoding.DecodeString(v)
	if e != nil || len(raw) != 32 || base64.RawURLEncoding.EncodeToString(raw) != v {
		return [32]byte{}, false
	}
	return sha256.Sum256(raw), true
}

// Accept requires a separately verified exact candidate certificate and
// independent explicit accept consent, no TOFU based on QR content.
func (m *EnrollmentRegistry) Accept(ctx context.Context, actor, payload string, candidate Enrollment) (EnrollmentRecord, error) {
	if m == nil || ctx == nil || ctx.Err() != nil || !validActor(actor) || len(candidate.CertificateDER) > 16384 {
		return EnrollmentRecord{}, ErrEnrollmentDenied
	}
	h, ok := enrollmentToken(payload)
	if !ok {
		return EnrollmentRecord{}, ErrEnrollmentDenied
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	m.prune(now)
	if m.closed || !m.take(now) {
		return EnrollmentRecord{}, ErrEnrollmentDenied
	}
	p, ok := m.pending[h]
	if !ok || !sameEnrollment(p.entry.remote, candidate) || !m.valid(p.entry.remote, p.entry.record.ExpiresAt) || len(m.records) >= m.maxRecords {
		return EnrollmentRecord{}, ErrEnrollmentDenied
	}
	// Consume only an exactly matching invitation; denied consent never grants.
	// A second acceptance cannot replay even when external policy declines.
	delete(m.pending, h)

	for _, r := range m.records {
		if collides(r.remote.Peer, candidate.Peer) {
			return EnrollmentRecord{}, ErrEnrollmentDenied
		}
	}
	if e := m.consent(ctx, EnrollmentAccept, actor, p.entry.remote, func() error {
		if !m.now().Before(p.expires) || !m.valid(p.entry.remote, p.entry.record.ExpiresAt) {
			return ErrEnrollmentDenied
		}
		m.records[candidate.Peer.ID] = p.entry
		return nil
	}); e != nil || ctx.Err() != nil || !m.now().Before(p.expires) {
		// The mutex still hides tentative activation. Recheck the invitation
		// after the outer consent grant returns, without restoring its token.
		delete(m.records, candidate.Peer.ID)
		return EnrollmentRecord{}, ErrEnrollmentDenied
	}
	return p.entry.record, nil
}

// WithPair revalidates exact accepted record and external trust, constructs
// existing strict mutual TLS config with caller-held signer, and presents it
// for one synchronous local use. Do not retain Pair or its configs beyond the
// granted callback; transport/peerpair must recheck actual trust per action.
func (m *EnrollmentRegistry) WithPair(ctx context.Context, actor string, expected EnrollmentRecord, key tls.Certificate, fn func(*Pair) error) error {
	if m == nil || ctx == nil || ctx.Err() != nil || fn == nil {
		return ErrEnrollmentDenied
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.prune(m.now())
	entry, ok := m.records[expected.Remote.ID]
	if m.closed || !ok || entry.record != expected || !m.valid(entry.remote, entry.record.ExpiresAt) {
		return ErrEnrollmentDenied
	}
	return m.consent(ctx, EnrollmentUse, actor, entry.remote, func() error {
		pair, e := NewPair(m.local, entry.remote, key, m.prefixes)
		if e != nil {
			return ErrEnrollmentDenied
		}
		if !m.now().Before(entry.record.ExpiresAt) {
			return ErrEnrollmentDenied
		}
		return fn(pair)
	})
}

// Revocation removes exact accepted record AND matching pending invitations;
// only authenticated local administrator may revoke, no route/remote request.
func (m *EnrollmentRegistry) Revoke(ctx context.Context, actor string, remote peerpair.Peer) error {
	if m == nil || ctx == nil || ctx.Err() != nil {
		return ErrEnrollmentDenied
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.prune(m.now())
	if m.closed {
		return ErrEnrollmentDenied
	}
	var candidate Enrollment
	if r, ok := m.records[remote.ID]; ok && r.remote.Peer == remote {
		candidate = r.remote
	}
	for _, p := range m.pending {
		if p.entry.remote.Peer == remote {
			candidate = p.entry.remote
		}
	}
	if !validActor(remote.ID) || candidate.Peer != remote {
		return ErrEnrollmentDenied
	}
	return m.consent(ctx, EnrollmentRevoke, actor, candidate, func() error {
		delete(m.records, remote.ID)
		for h, p := range m.pending {
			if p.entry.remote.Peer == remote {
				delete(m.pending, h)
			}
		}
		return nil
	})
}
func (m *EnrollmentRegistry) Close() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	clear(m.pending)
	clear(m.records)
}

// EnrollmentView contains only public peer metadata and expiry, never tokens
// or raw certificate material. Local admin route additionally holds current ACL.
type EnrollmentView struct {
	Record        EnrollmentRecord
	ScanExpiresAt time.Time
	Pending       bool
}

func (m *EnrollmentRegistry) List(ctx context.Context, actor string) ([]EnrollmentView, error) {
	if m == nil || ctx == nil || ctx.Err() != nil || !validActor(actor) {
		return nil, ErrEnrollmentDenied
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.prune(m.now())
	if m.closed {
		return nil, ErrEnrollmentDenied
	}
	rows := make([]EnrollmentView, 0, len(m.records)+len(m.pending))
	for _, r := range m.records {
		if m.consent(ctx, EnrollmentViewAction, actor, r.remote, func() error { return nil }) == nil {
			rows = append(rows, EnrollmentView{Record: r.record})
		}
	}
	for _, p := range m.pending {
		if m.consent(ctx, EnrollmentViewAction, actor, p.entry.remote, func() error { return nil }) == nil {
			rows = append(rows, EnrollmentView{p.entry.record, p.expires, true})
		}
	}
	return rows, nil
}

// RevokeID resolves the exact already-pinned record, not a browser supplied
// endpoint/certificate; current admin authority may revoke after peer loss.
func (m *EnrollmentRegistry) RevokeID(ctx context.Context, actor, id string) error {
	if m == nil || ctx == nil || ctx.Err() != nil || !validActor(id) {
		return ErrEnrollmentDenied
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.prune(m.now())
	if m.closed {
		return ErrEnrollmentDenied
	}
	var candidate Enrollment
	if r, ok := m.records[id]; ok {
		candidate = r.remote
	}
	for _, p := range m.pending {
		if p.entry.remote.Peer.ID == id {
			candidate = p.entry.remote
		}
	}
	if candidate.Peer.ID != id {
		return ErrEnrollmentDenied
	}
	return m.consent(ctx, EnrollmentRevoke, actor, candidate, func() error {
		delete(m.records, id)
		for h, p := range m.pending {
			if p.entry.remote.Peer.ID == id {
				delete(m.pending, h)
			}
		}
		return nil
	})
}
