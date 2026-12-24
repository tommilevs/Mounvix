package peertransport

import (
	"context"
	"crypto/tls"
	"net/netip"
	"os"
	"sync"
	"time"
)

type DurableTrustAction uint8

const (
	DurablePersistConsent DurableTrustAction = iota + 1
	DurableRestoreConsent
	DurableRevokeConsent
	DurableViewConsent
)

// DurableConsentRequest contains public metadata/receipt, plus exact provisioned
// certificates on Persist/Restore ONLY. Authority must independently verify
// current local actor, both endpoint/key ownership and receipt proof. A prior
// receipt is historical evidence, NEVER bearer authorization or TOFU.
// Revoke/View authenticate local administrator even after peer loss.
type DurableConsentRequest struct {
	Action        DurableTrustAction
	Actor         string
	Entry         DurableTrustRecord
	Local, Remote Enrollment
}
type DurableConsentAuthority interface {
	WithDurableConsent(context.Context, DurableConsentRequest, func(DurableConsentReceipt) error) error
}
type DurableEnrollmentOptions struct {
	Enabled    bool
	Enrollment EnrollmentOptions
	Authority  DurableConsentAuthority
	Witness    TrustWitness
}
type DurableEnrollmentRegistry struct {
	mu                sync.Mutex
	core              *EnrollmentRegistry
	store             *durableTrustStore
	authority         DurableConsentAuthority
	closed, uncertain bool
}

// NewDurableEnrollmentRegistry is an isolated opt-in wrapper; no trust becomes
// active at startup. No token, key, certificate DER, pending invitation or
// permission is persisted. Caller owns the private pinned root and external
// durable witness, and both authorities must use a current independent trust
// source. No dial/listener, default route, credential generation or auto-restore.
func NewDurableEnrollmentRegistry(ctx context.Context, root *os.Root, o DurableEnrollmentOptions) (*DurableEnrollmentRegistry, error) {
	if ctx == nil || ctx.Err() != nil || !o.Enabled || !o.Enrollment.Enabled || o.Authority == nil || o.Witness == nil || root == nil || !witnessMatchesRegistry(o.Witness, root) {
		return nil, ErrDurableTrustUncertain
	}
	core, e := NewEnrollmentRegistry(o.Enrollment)
	if e != nil {
		return nil, e
	}
	lock, fi, e := lockDurableTrust(root)
	if e != nil {
		core.Close()
		return nil, e
	}
	s := &durableTrustStore{root: root, lock: lock, identity: fi, witness: o.Witness, local: snapshot(core.local), prefixes: append([]netip.Prefix(nil), core.prefixes...), limit: core.maxRecords}
	stamp, records, e := s.read()
	if e != nil || o.Witness.Verify(ctx, stamp) != nil {
		_ = lock.Close()
		core.Close()
		return nil, ErrDurableTrustUncertain
	}
	s.stamp = stamp
	s.records = records
	return &DurableEnrollmentRegistry{core: core, store: s, authority: o.Authority}, nil
}
func (m *DurableEnrollmentRegistry) quarantine() { m.uncertain = true; m.core.Close() }
func (m *DurableEnrollmentRegistry) check(ctx context.Context) error {
	if m.closed || m.uncertain {
		return ErrDurableTrustUncertain
	}
	if ctx == nil || ctx.Err() != nil {
		return ErrEnrollmentDenied
	}
	if m.store.check(ctx) != nil {
		m.quarantine()
		return ErrDurableTrustUncertain
	}
	return nil
}
func (m *DurableEnrollmentRegistry) receipt(ctx context.Context, action DurableTrustAction, actor string, entry DurableTrustRecord, remote Enrollment) (DurableConsentReceipt, error) {
	if ctx == nil || ctx.Err() != nil || !validActor(actor) {
		return DurableConsentReceipt{}, ErrEnrollmentDenied
	}
	r := DurableConsentRequest{action, actor, entry, snapshot(m.core.local), snapshot(remote)}
	calls := 0
	var out DurableConsentReceipt
	e := m.authority.WithDurableConsent(ctx, r, func(v DurableConsentReceipt) error {
		calls++
		if calls != 1 || ctx.Err() != nil || !validDurableReceipt(v) {
			return ErrEnrollmentDenied
		}
		out = v
		return nil
	})
	if calls != 1 || e != nil || !validDurableReceipt(out) {
		return DurableConsentReceipt{}, ErrEnrollmentDenied
	}
	if action != DurablePersistConsent && !sameReceipt(out, entry.Receipt) {
		return DurableConsentReceipt{}, ErrEnrollmentDenied
	}
	return out, nil
}
func (m *DurableEnrollmentRegistry) find(id string) (DurableTrustRecord, int, bool) {
	for i, r := range m.store.records {
		if r.Record.Remote.ID == id {
			return r, i, true
		}
	}
	return DurableTrustRecord{}, -1, false
}
func (m *DurableEnrollmentRegistry) dropActive(id string) {
	m.core.mu.Lock()
	defer m.core.mu.Unlock()
	delete(m.core.records, id)
}
func (m *DurableEnrollmentRegistry) Issue(ctx context.Context, actor string, remote Enrollment, scanTTL, trustTTL time.Duration) (EnrollmentPreview, error) {
	if m == nil {
		return EnrollmentPreview{}, ErrEnrollmentDenied
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.check(ctx); e != nil {
		return EnrollmentPreview{}, e
	}
	// Expired persisted entries remain until explicitly revoked. Never silently
	// replace a dormant/expired record or rewrite state during a read or scan.
	if len(m.store.records) >= m.store.limit {
		return EnrollmentPreview{}, ErrEnrollmentQuota
	}
	for _, r := range m.store.records {
		if collides(r.Record.Remote, remote.Peer) {
			return EnrollmentPreview{}, ErrEnrollmentDenied
		}
	}
	return m.core.Issue(ctx, actor, remote, scanTTL, trustTTL)
}
func (m *DurableEnrollmentRegistry) Accept(ctx context.Context, actor, payload string, candidate Enrollment) (EnrollmentRecord, error) {
	if m == nil {
		return EnrollmentRecord{}, ErrEnrollmentDenied
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.check(ctx); e != nil {
		return EnrollmentRecord{}, e
	}
	if len(m.store.records) >= m.store.limit {
		return EnrollmentRecord{}, ErrEnrollmentQuota
	}
	for _, r := range m.store.records {
		if collides(r.Record.Remote, candidate.Peer) {
			return EnrollmentRecord{}, ErrEnrollmentDenied
		}
	}
	if len(candidate.CertificateDER) > 16384 {
		return EnrollmentRecord{}, ErrEnrollmentDenied
	}
	candidate = snapshot(candidate)
	record, e := m.core.Accept(ctx, actor, payload, candidate)
	if e != nil {
		return EnrollmentRecord{}, e
	}
	// Core is private and not externally accessible while the wrapper mutex is
	// held. Tentative activation is discarded if independent durable consent
	// fails. Historical receipt persisted only after outer grant confirms.
	entry := DurableTrustRecord{Record: record, LocalCertificateSHA256: certDigest(m.core.local), RemoteCertificateSHA256: certDigest(candidate)}
	receipt, e := m.receipt(ctx, DurablePersistConsent, actor, entry, candidate)
	now := m.core.now()
	if e != nil || receipt.AcceptedAt.After(now.Add(time.Second)) || receipt.AcceptedAt.Before(now.Add(-5*time.Minute)) || !now.Before(record.ExpiresAt) {
		m.dropActive(record.Remote.ID)
		return EnrollmentRecord{}, ErrEnrollmentDenied
	}
	entry.Receipt = receipt
	next := append(append([]DurableTrustRecord{}, m.store.records...), entry)
	if !m.store.validRecords(orderedTrustRecords(next)) {
		m.dropActive(record.Remote.ID)
		return EnrollmentRecord{}, ErrEnrollmentDenied
	}
	if ctx.Err() != nil {
		m.dropActive(record.Remote.ID)
		return EnrollmentRecord{}, ErrEnrollmentDenied
	}
	if e = m.store.save(ctx, next); e != nil {
		m.quarantine()
		return EnrollmentRecord{}, e
	}
	return record, nil
}
func orderedTrustRecords(records []DurableTrustRecord) []DurableTrustRecord {
	// Keep state canonical through the store; validation of tentative records
	// should use same order without mutating caller state.
	out := append([]DurableTrustRecord{}, records...)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].Record.Remote.ID < out[j-1].Record.Remote.ID; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// Restore never writes state. Independently prove current exact candidate and
// receipt; on restart no cached certificate is accepted from a local file.
func (m *DurableEnrollmentRegistry) Restore(ctx context.Context, actor string, candidate Enrollment) (EnrollmentRecord, error) {
	if m == nil || len(candidate.CertificateDER) < 1 || len(candidate.CertificateDER) > 16384 {
		return EnrollmentRecord{}, ErrEnrollmentDenied
	}
	candidate = snapshot(candidate)
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.check(ctx); e != nil {
		return EnrollmentRecord{}, e
	}
	entry, _, ok := m.find(candidate.Peer.ID)
	if !ok || candidate.Peer != entry.Record.Remote || certDigest(candidate) != entry.RemoteCertificateSHA256 || !m.core.valid(candidate, entry.Record.ExpiresAt) {
		return EnrollmentRecord{}, ErrEnrollmentDenied
	}
	if _, e := m.receipt(ctx, DurableRestoreConsent, actor, entry, candidate); e != nil {
		return EnrollmentRecord{}, e
	}
	if ctx.Err() != nil {
		return EnrollmentRecord{}, ErrEnrollmentDenied
	}
	if m.store.check(ctx) != nil {
		m.quarantine()
		return EnrollmentRecord{}, ErrDurableTrustUncertain
	}
	m.core.mu.Lock()
	defer m.core.mu.Unlock()
	if m.core.closed || !m.core.valid(candidate, entry.Record.ExpiresAt) {
		return EnrollmentRecord{}, ErrEnrollmentDenied
	}
	m.core.records[candidate.Peer.ID] = enrollmentEntry{entry.Record, candidate}
	return entry.Record, nil
}

// WithPair checks witness, active exact record and live core trust on every
// synchronous use. Core EnrollmentAuthority must perform current independent
// proof (same trust source as durable authority), not cached receipt trust.
func (m *DurableEnrollmentRegistry) WithPair(ctx context.Context, actor string, expected EnrollmentRecord, key tls.Certificate, fn func(*Pair) error) error {
	if m == nil {
		return ErrEnrollmentDenied
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.check(ctx); e != nil {
		return e
	}
	entry, _, ok := m.find(expected.Remote.ID)
	if !ok || !sameRecord(entry.Record, expected) {
		return ErrEnrollmentDenied
	}
	m.core.mu.Lock()
	active, ok := m.core.records[expected.Remote.ID]
	m.core.mu.Unlock()
	if !ok || !sameRecord(active.record, entry.Record) {
		return ErrEnrollmentDenied
	}
	return m.core.WithPair(ctx, actor, active.record, key, fn)
}

// Revoke explicitly updates witnessed durable state; a dormant record requires
// no remote DER or reachable endpoint. Pending-only revocation is in-memory.
func (m *DurableEnrollmentRegistry) RevokeID(ctx context.Context, actor, id string) error {
	if m == nil || !validActor(id) {
		return ErrEnrollmentDenied
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.check(ctx); e != nil {
		return e
	}
	entry, i, ok := m.find(id)
	if !ok {
		return m.core.RevokeID(ctx, actor, id)
	}
	if _, e := m.receipt(ctx, DurableRevokeConsent, actor, entry, Enrollment{}); e != nil {
		return e
	}
	next := append([]DurableTrustRecord{}, m.store.records[:i]...)
	next = append(next, m.store.records[i+1:]...)
	if ctx.Err() != nil {
		return ErrEnrollmentDenied
	}
	if e := m.store.save(ctx, next); e != nil {
		m.quarantine()
		return e
	}
	m.dropActive(id)
	return nil
}

type DurableTrustView struct {
	Entry  DurableTrustRecord
	Active bool
}

// List returns authorized public evidence only; it never restores/writes.
func (m *DurableEnrollmentRegistry) List(ctx context.Context, actor string) ([]DurableTrustView, error) {
	if m == nil {
		return nil, ErrEnrollmentDenied
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.check(ctx); e != nil {
		return nil, e
	}
	out := make([]DurableTrustView, 0, len(m.store.records))
	for _, entry := range m.store.records {
		if _, e := m.receipt(ctx, DurableViewConsent, actor, entry, Enrollment{}); e != nil {
			continue
		}
		m.core.mu.Lock()
		active, ok := m.core.records[entry.Record.Remote.ID]
		m.core.mu.Unlock()
		out = append(out, DurableTrustView{entry, ok && sameRecord(active.record, entry.Record) && m.core.now().Before(entry.Record.ExpiresAt)})
	}
	return out, nil
}
func (m *DurableEnrollmentRegistry) Close() error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.uncertain {
		return ErrDurableTrustUncertain
	}
	if m.closed {
		return nil
	}
	m.closed = true
	m.core.Close()
	if m.store.lock.Close() != nil {
		m.uncertain = true
		return ErrDurableTrustUncertain
	}
	return nil
}
