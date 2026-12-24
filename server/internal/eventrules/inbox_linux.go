//go:build linux

package eventrules

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sync"
	"syscall"
	"time"
)

var (
	ErrInboxDenied      = errors.New("admin inbox authorization denied or unavailable")
	ErrInboxConflict    = errors.New("admin inbox intent conflicts with a prior receipt")
	ErrInboxUnsupported = errors.New("admin inbox supports only local admin notifications")
)

type InboxConfig struct {
	Policy                         Policy
	ConfigDigest, TargetRevision   string
	Capacity                       int
	Retention, AuthorizationMaxAge time.Duration
}

func (c InboxConfig) valid() bool {
	return c.Policy.valid() && hexDigest(c.ConfigDigest) && hexDigest(c.TargetRevision) && c.Capacity > 0 && c.Capacity <= 1024 && c.Retention >= c.Policy.MaxCorrelationAge && c.Retention <= 30*24*time.Hour && c.AuthorizationMaxAge > 0 && c.AuthorizationMaxAge <= 5*time.Second
}

type InboxOperation string

const (
	InboxLookup InboxOperation = "lookup"
	InboxInsert InboxOperation = "insert"
	InboxRead   InboxOperation = "read"
)

type InboxAccess struct {
	Operation                             InboxOperation
	ActorID, TargetRevision, ConfigDigest string
	Intent                                Intent // present only for lookup/insert, never raw event payload
}

// Trusted server control must resolve current ACL, admin role, current local
// target and policy and hold a policy/ACL read lease until Release.
// No callback may invoke this store recursively.
type InboxAuthority interface {
	AcquireInbox(context.Context, InboxAccess) (InboxGrant, error)
}
type InboxGrant struct {
	Authorization Authorization
	Admin         bool
	Release       func()
}

// No actor, paths, command, summary, user text, trigger ID, event payload or
// external destination is exposed.
type InboxItem struct {
	Seq              uint64
	RecordID, RuleID string
	CreatedAt        time.Time
}
type inboxRecord struct {
	Item                    InboxItem
	IntentID, RequestDigest string
}
type inboxData struct {
	Version                   int
	SettingsDigest            string
	Watermark                 time.Time
	LatestSeq, TrimmedThrough uint64
	Records                   []inboxRecord
}
type inboxEnvelope struct {
	Data   inboxData
	Digest string
}
type InboxPage struct {
	Items              []InboxItem
	NextSeq, LatestSeq uint64
	Reset, HasMore     bool
}

// Bounded standalone durable local ledger. Implements LocalDispatcher for
// NotifyAdmin only; unsupported actions fail closed. No route or delivery.
type AdminInbox struct {
	mu        sync.Mutex
	dir, lock *os.File
	cfg       InboxConfig
	authority InboxAuthority
	now       func() time.Time
	state     inboxData
	observed  time.Time
	closed    bool
}

func CreateAdminInbox(path string, c InboxConfig, a InboxAuthority, now func() time.Time) (*AdminInbox, error) {
	return openInbox(path, c, a, now, true)
}
func OpenAdminInbox(path string, c InboxConfig, a InboxAuthority, now func() time.Time) (*AdminInbox, error) {
	return openInbox(path, c, a, now, false)
}
func openInbox(path string, c InboxConfig, a InboxAuthority, now func() time.Time, create bool) (s *AdminInbox, err error) {
	if !c.valid() || a == nil || now == nil {
		return nil, ErrInvalidConfig
	}
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	dir := os.NewFile(uintptr(fd), "admin-inbox-directory")
	if !privateFile(dir, true) {
		dir.Close()
		return nil, ErrInvalidState
	}
	l, e := fdOpen(dir, "inbox.lock", syscall.O_RDWR|syscall.O_CREAT)
	if e != nil {
		dir.Close()
		return nil, e
	}
	if e = syscall.Flock(int(l.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		l.Close()
		dir.Close()
		return nil, ErrOutboxBusy
	}
	defer func() {
		if err != nil {
			l.Close()
			dir.Close()
		}
	}()
	s = &AdminInbox{dir: dir, lock: l, cfg: c, authority: a, now: now}
	f, e := fdOpen(dir, "inbox.json", syscall.O_RDONLY|syscall.O_NONBLOCK)
	if e == nil {
		defer f.Close()
		if create {
			return nil, os.ErrExist
		}
		b, e := io.ReadAll(io.LimitReader(f, MaxStateJSONBytes+1))
		if e != nil {
			return nil, e
		}
		var v inboxEnvelope
		if strictDecode(b, MaxStateJSONBytes, &v) != nil {
			return nil, ErrInvalidState
		}
		h, e := hashJSON(v.Data)
		if e != nil || h != v.Digest || s.validate(v.Data) != nil {
			return nil, ErrInvalidState
		}
		s.state = v.Data
		s.observed = v.Data.Watermark
		return s, nil
	}
	if !errors.Is(e, syscall.ENOENT) {
		return nil, e
	}
	if !create {
		return nil, ErrOutboxMissing
	}
	h, _ := hashJSON(c)
	if e = s.persist(inboxData{Version: 1, SettingsDigest: h, Records: []inboxRecord{}}); e != nil {
		return nil, e
	}
	return s, nil
}
func (s *AdminInbox) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lock == nil {
		return nil
	}
	s.closed = true
	e := s.lock.Close()
	s.lock = nil
	return errors.Join(e, s.dir.Close())
}
func inboxRecordID(intent string) string {
	h, _ := hashJSON(intent)
	return "inbox-" + h
}
func requestDigest(q DispatchRequest) string {
	q.Intent.PlannedAt = q.Intent.PlannedAt.UTC()
	q.Intent.NextLineage = cloneLineage(q.Intent.NextLineage)
	h, _ := hashJSON(q)
	return h
}
func (s *AdminInbox) validate(d inboxData) error {
	h, _ := hashJSON(s.cfg)
	if d.Version != 1 || d.SettingsDigest != h || d.Records == nil || len(d.Records) > s.cfg.Capacity || d.TrimmedThrough > d.LatestSeq || d.LatestSeq-d.TrimmedThrough != uint64(len(d.Records)) || d.LatestSeq > 0 && d.Watermark.IsZero() {
		return ErrInvalidState
	}
	seen := map[string]bool{}
	var last time.Time
	for n, r := range d.Records {
		i := r.Item
		if !intentID(r.IntentID) || !hexDigest(r.RequestDigest) || seen[r.IntentID] || i.RecordID != inboxRecordID(r.IntentID) || !token(i.RuleID, 64) || i.Seq != d.TrimmedThrough+uint64(n)+1 || i.CreatedAt.IsZero() || i.CreatedAt.After(d.Watermark) || i.CreatedAt.Before(last) {
			return ErrInvalidState
		}
		seen[r.IntentID] = true
		last = i.CreatedAt
	}
	return nil
}
func (s *AdminInbox) persist(next inboxData) error {
	if s.validate(next) != nil {
		return ErrInvalidState
	}
	h, e := hashJSON(next)
	if e != nil {
		return e
	}
	b, e := json.Marshal(inboxEnvelope{next, h})
	if e != nil || len(b) > MaxStateJSONBytes || jsonShape(b) != nil {
		return ErrStateFull
	}
	if e = syscall.Unlinkat(int(s.dir.Fd()), "inbox.tmp"); e != nil && !errors.Is(e, syscall.ENOENT) {
		return e
	}
	f, e := fdOpen(s.dir, "inbox.tmp", syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL)
	if e != nil {
		return e
	}
	defer syscall.Unlinkat(int(s.dir.Fd()), "inbox.tmp")
	n, e := f.Write(b)
	if e == nil && n != len(b) {
		e = io.ErrShortWrite
	}
	if e == nil {
		e = f.Sync()
	}
	e = errors.Join(e, f.Close())
	if e != nil {
		return e
	}
	if e = syscall.Renameat(int(s.dir.Fd()), "inbox.tmp", int(s.dir.Fd()), "inbox.json"); e != nil {
		return e
	}
	if e = s.dir.Sync(); e != nil {
		s.closed = true
		return ErrOutboxClosed
	}
	s.state = next
	return nil
}
func (s *AdminInbox) clock() (time.Time, error) {
	if s.closed {
		return time.Time{}, ErrOutboxClosed
	}
	now := s.now()
	if now.IsZero() || now.Before(s.state.Watermark) || now.Before(s.observed) {
		return time.Time{}, ErrClock
	}
	s.observed = now.UTC()
	return s.observed, nil
}
func (s *AdminInbox) validRequest(q DispatchRequest, now time.Time) bool {
	return q.Intent.Action == (Action{Kind: NotifyAdmin}) && token(q.ActorID, 64) && q.TargetRevision == s.cfg.TargetRevision && validIntent(q.Intent, s.cfg.Policy, now) && now.Before(deadline(q.Intent, s.cfg.Policy))
}

// Authority lease spans current policy/ACL validation and the entire commit.
func (s *AdminInbox) authorize(ctx context.Context, op InboxOperation, actor string, in Intent) (InboxGrant, time.Time, error) {
	if s.closed {
		return InboxGrant{}, time.Time{}, ErrOutboxClosed
	}
	if ctx == nil || ctx.Err() != nil || !token(actor, 64) {
		return InboxGrant{}, time.Time{}, ErrInboxDenied
	}
	grant, e := s.authority.AcquireInbox(ctx, InboxAccess{op, actor, s.cfg.TargetRevision, s.cfg.ConfigDigest, in})
	now, clockErr := s.clock()
	a := grant.Authorization
	if e != nil || clockErr != nil || ctx.Err() != nil || grant.Release == nil || !grant.Admin || !a.PolicyCurrent || !a.ACLAllowed || !a.LocalOnly || !a.TargetVerified || a.ActorID != actor || a.TargetRevision != s.cfg.TargetRevision || a.ConfigDigest != s.cfg.ConfigDigest || a.CheckedAt.IsZero() || a.CheckedAt.After(now) || now.Sub(a.CheckedAt) > s.cfg.AuthorizationMaxAge {
		if grant.Release != nil {
			grant.Release()
		}
		if clockErr != nil {
			return InboxGrant{}, time.Time{}, clockErr
		}
		return InboxGrant{}, time.Time{}, ErrInboxDenied
	}
	return grant, now, nil
}
func (s *AdminInbox) pruned(now time.Time) inboxData {
	n := s.state
	n.Watermark = now
	n.Records = make([]inboxRecord, 0, len(s.state.Records))
	for _, r := range s.state.Records {
		if now.After(r.Item.CreatedAt.Add(s.cfg.Retention)) {
			n.TrimmedThrough = r.Item.Seq
			continue
		}
		n.Records = append(n.Records, r)
	}
	return n
}
func inboxReceipt(q DispatchRequest, status ReceiptStatus, record string) DurableReceipt {
	return DurableReceipt{IntentID: q.Intent.ID, ActorID: q.ActorID, TargetRevision: q.TargetRevision, Action: q.Intent.Action, Status: status, RecordID: record, Verified: true}
}
func (s *AdminInbox) transact(ctx context.Context, q DispatchRequest, insert bool) (DurableReceipt, error) {
	if s == nil {
		return DurableReceipt{}, ErrOutboxClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now, e := s.clock()
	if e != nil {
		return DurableReceipt{}, e
	}
	if !s.validRequest(q, now) {
		return DurableReceipt{}, ErrInboxDenied
	}
	op := InboxLookup
	if insert {
		op = InboxInsert
	}
	grant, now, e := s.authorize(ctx, op, q.ActorID, q.Intent)
	if e != nil {
		return DurableReceipt{}, e
	}
	defer grant.Release()
	if !s.validRequest(q, now) {
		return DurableReceipt{}, ErrInboxDenied
	}
	// Valid lineage cannot collide with a pruned record; retention is at least
	// the maximum correlation age. Never evict live records under pressure.
	digest := requestDigest(q)
	for _, r := range s.state.Records {
		if r.IntentID == q.Intent.ID {
			if r.RequestDigest != digest {
				return DurableReceipt{}, ErrInboxConflict
			}
			return inboxReceipt(q, ReceiptCommitted, r.Item.RecordID), nil
		}
	}
	if !insert {
		return inboxReceipt(q, ReceiptAbsent, ""), nil
	}
	next := s.pruned(now)
	if len(next.Records) >= s.cfg.Capacity || next.LatestSeq == ^uint64(0) {
		return inboxReceipt(q, ReceiptRetryableNoEffect, ""), nil
	}
	next.LatestSeq++
	rec := inboxRecord{Item: InboxItem{next.LatestSeq, inboxRecordID(q.Intent.ID), q.Intent.RuleID, now}, IntentID: q.Intent.ID, RequestDigest: digest}
	next.Records = append(next.Records, rec)
	if ctx.Err() != nil {
		return DurableReceipt{}, ErrInboxDenied
	}
	if e = s.persist(next); e != nil {
		return DurableReceipt{}, e
	}
	return inboxReceipt(q, ReceiptCommitted, rec.Item.RecordID), nil
}
func (s *AdminInbox) Lookup(ctx context.Context, q DispatchRequest) (DurableReceipt, error) {
	return s.transact(ctx, q, false)
}
func (s *AdminInbox) NotifyAdmin(ctx context.Context, q DispatchRequest) (DurableReceipt, error) {
	return s.transact(ctx, q, true)
}
func (s *AdminInbox) QueueLocalBackup(context.Context, DispatchRequest) (DurableReceipt, error) {
	return DurableReceipt{}, ErrInboxUnsupported
}
func (s *AdminInbox) QueueLocalIndex(context.Context, DispatchRequest) (DurableReceipt, error) {
	return DurableReceipt{}, ErrInboxUnsupported
}

var _ LocalDispatcher = (*AdminInbox)(nil)

// Page reads ascending durable admin-only receipts with explicit stale
// cursor reset and bounded result size. No route or delivery.
func (s *AdminInbox) Page(ctx context.Context, actor string, after uint64, limit int) (InboxPage, error) {
	if s == nil {
		return InboxPage{}, ErrOutboxClosed
	}
	if limit < 1 || limit > 100 {
		return InboxPage{}, ErrInvalidConfig
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	grant, now, e := s.authorize(ctx, InboxRead, actor, Intent{})
	if e != nil {
		return InboxPage{}, e
	}
	defer grant.Release()
	next := s.pruned(now)
	if after > next.LatestSeq {
		return InboxPage{}, ErrInvalidState
	}
	if next.TrimmedThrough != s.state.TrimmedThrough {
		if e = s.persist(next); e != nil {
			return InboxPage{}, e
		}
	}
	page := InboxPage{Items: make([]InboxItem, 0, limit), NextSeq: after, LatestSeq: next.LatestSeq}
	if after < next.TrimmedThrough {
		page.Reset = true
		after = next.TrimmedThrough
		page.NextSeq = after
	}
	for _, r := range next.Records {
		if r.Item.Seq <= after {
			continue
		}
		if len(page.Items) == limit {
			page.HasMore = true
			break
		}
		page.Items = append(page.Items, r.Item)
		page.NextSeq = r.Item.Seq
	}
	return page, nil
}

// ConfigurationDigest exposes the immutable planner/delivery configuration
// fingerprint for binding a local backend. It is not an authorization token.
func (o *Outbox) ConfigurationDigest() (string, error) {
	if o == nil {
		return "", ErrOutboxClosed
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		return "", ErrOutboxClosed
	}
	return o.state.ConfigDigest, nil
}
