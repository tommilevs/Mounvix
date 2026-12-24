//go:build linux

package eventrules

// The outbox admits plans, not side effects. One process owns the private
// checkpoint directory via flock; consumers must deduplicate by Intent.ID
// across crash/retry. No dispatcher is installed by this package.
import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"syscall"
	"time"
)

var (
	ErrOutboxBusy    = errors.New("automation checkpoint already owned")
	ErrOutboxClosed  = errors.New("automation checkpoint closed or uncertain")
	ErrOutboxCAS     = errors.New("automation outbox claim or revision no longer current")
	ErrOutboxMissing = errors.New("automation checkpoint missing")
)

type DeliveryStatus string

const (
	Pending           DeliveryStatus = "pending"
	Claimed           DeliveryStatus = "claimed"
	Acknowledged      DeliveryStatus = "acknowledged"
	DeliveryCancelled DeliveryStatus = "cancelled"
	Expired           DeliveryStatus = "expired"
	Exhausted         DeliveryStatus = "exhausted"
	Quarantined       DeliveryStatus = "quarantined"
)

type DeliveryPolicy struct {
	Lease       time.Duration
	MaxAttempts int
	MaxRetry    time.Duration
}

func (d DeliveryPolicy) valid() bool {
	return d.Lease >= time.Second && d.Lease <= 5*time.Minute && d.MaxAttempts > 0 && d.MaxAttempts <= 10 && d.MaxRetry >= time.Second && d.MaxRetry <= time.Hour
}

// Delivery is the latest bounded receipt; terminal receipts remain until the
// evaluator's dedup/quota retention ends. Revision is a per-intent CAS token.
type Delivery struct {
	IntentID                       string
	Status                         DeliveryStatus
	Revision                       uint64
	Attempts                       int
	UpdatedAt, ReadyAt, LeaseUntil time.Time
	ActorID                        string           `json:",omitempty"`
	TargetRevision                 string           `json:",omitempty"`
	ReceiptID                      string           `json:",omitempty"`
	QuarantineReason               QuarantineReason `json:",omitempty"`
}
type Claim struct {
	Intent   Intent
	Delivery Delivery
}
type checkpoint struct {
	Version      int
	ConfigDigest string
	State        State
	Outbox       []Delivery
}
type envelope struct {
	Data   checkpoint
	Digest string
}
type Outbox struct {
	mu         sync.Mutex
	dispatchMu sync.Mutex
	dir, lock  *os.File
	state      checkpoint
	p          Policy
	rules      []Rule
	catalog    Catalog
	delivery   DeliveryPolicy
	closed     bool
}

func configDigest(p Policy, r []Rule, c Catalog, d DeliveryPolicy) string {
	h, _ := hashJSON(struct {
		Policy   Policy
		Rules    []Rule
		Catalog  Catalog
		Delivery DeliveryPolicy
	}{p, r, c, d})
	return h
}
func privateFile(f *os.File, dir bool) bool {
	st, e := f.Stat()
	if e != nil {
		return false
	}
	raw, ok := st.Sys().(*syscall.Stat_t)
	if !ok || raw.Uid != uint32(os.Geteuid()) || st.Mode().Perm()&0077 != 0 {
		return false
	}
	if dir {
		return st.IsDir()
	}
	return st.Mode().IsRegular() && raw.Nlink == 1
}
func fdOpen(dir *os.File, name string, flags int) (*os.File, error) {
	fd, e := syscall.Openat(int(dir.Fd()), name, flags|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), name)
	if !privateFile(f, false) {
		f.Close()
		return nil, ErrInvalidState
	}
	return f, nil
}

// CreateOutbox requires an existing owner-only directory and refuses to replace
// a checkpoint. OpenOutbox never recreates missing/corrupt state.
func CreateOutbox(path string, p Policy, r []Rule, c Catalog, d DeliveryPolicy) (*Outbox, error) {
	return openOutbox(path, p, r, c, d, true)
}
func OpenOutbox(path string, p Policy, r []Rule, c Catalog, d DeliveryPolicy) (*Outbox, error) {
	return openOutbox(path, p, r, c, d, false)
}
func openOutbox(path string, p Policy, r []Rule, c Catalog, d DeliveryPolicy, create bool) (o *Outbox, err error) {
	if validateRules(p, r, c) != nil || !d.valid() {
		return nil, ErrInvalidConfig
	}
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	dir := os.NewFile(uintptr(fd), "automation-directory")
	if !privateFile(dir, true) {
		dir.Close()
		return nil, ErrInvalidState
	}
	l, e := fdOpen(dir, "checkpoint.lock", syscall.O_RDWR|syscall.O_CREAT)
	if e != nil {
		dir.Close()
		return nil, e
	}
	if e = syscall.Flock(int(l.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		l.Close()
		dir.Close()
		return nil, ErrOutboxBusy
	}
	o = &Outbox{dir: dir, lock: l, p: p, rules: append([]Rule(nil), r...), catalog: Catalog{append([]string(nil), c.LocalBackupIDs...), append([]string(nil), c.LocalIndexIDs...)}, delivery: d}
	defer func() {
		if err != nil {
			l.Close()
			dir.Close()
		}
	}()
	f, e := fdOpen(dir, "checkpoint.json", syscall.O_RDONLY|syscall.O_NONBLOCK)
	if e == nil {
		defer f.Close()
		if create {
			return nil, os.ErrExist
		}
		b, e := io.ReadAll(io.LimitReader(f, MaxStateJSONBytes+1))
		if e != nil {
			return nil, e
		}
		var v envelope
		if strictDecode(b, MaxStateJSONBytes, &v) != nil {
			return nil, ErrInvalidState
		}
		h, e := hashJSON(v.Data)
		if e != nil || h != v.Digest || o.validate(v.Data) != nil {
			return nil, ErrInvalidState
		}
		o.state = v.Data
		return o, nil
	}
	if !errors.Is(e, syscall.ENOENT) {
		return nil, e
	}
	if !create {
		return nil, ErrOutboxMissing
	}
	s, _ := NewState(p)
	if e = o.persist(checkpoint{1, configDigest(p, o.rules, o.catalog, d), s, []Delivery{}}); e != nil {
		return nil, e
	}
	return o, nil
}
func (o *Outbox) Close() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.lock == nil {
		return nil
	}
	o.closed = true
	e := o.lock.Close()
	o.lock = nil
	return errors.Join(e, o.dir.Close())
}
func deadline(i Intent, p Policy) time.Time { return i.NextLineage.RootAt.Add(p.MaxCorrelationAge) }
func terminal(s DeliveryStatus) bool {
	return s == Acknowledged || s == DeliveryCancelled || s == Expired || s == Exhausted || s == Quarantined
}
func (o *Outbox) validate(c checkpoint) error {
	if c.Version != 1 || c.ConfigDigest != configDigest(o.p, o.rules, o.catalog, o.delivery) || validateState(c.State, o.p) != nil || c.Outbox == nil || len(c.Outbox) != len(c.State.Intents) {
		return ErrInvalidState
	}
	ids := map[string]Intent{}
	for _, i := range c.State.Intents {
		ids[i.Intent.ID] = i.Intent
	}
	for _, d := range c.Outbox {
		i, ok := ids[d.IntentID]
		if !ok || d.Revision == 0 || d.Revision > uint64(3*o.delivery.MaxAttempts+3) || d.Attempts < 0 || d.Attempts > o.delivery.MaxAttempts || d.UpdatedAt.Before(i.PlannedAt) || d.UpdatedAt.After(c.State.Watermark) {
			return ErrInvalidState
		}
		delete(ids, d.IntentID)
		if (d.ActorID == "") != (d.TargetRevision == "") || d.ActorID != "" && (!token(d.ActorID, 64) || !hexDigest(d.TargetRevision) || d.Attempts == 0) ||
			d.ReceiptID != "" && (!token(d.ReceiptID, 128) || d.Status != Acknowledged || d.ActorID == "") ||
			d.Status == Acknowledged && d.ActorID != "" && d.ReceiptID == "" ||
			(d.Status == Quarantined) != validQuarantine(d.QuarantineReason) ||
			d.Status != Quarantined && d.QuarantineReason != "" {
			return ErrInvalidState
		}
		switch d.Status {
		case Pending:
			if d.Attempts >= o.delivery.MaxAttempts || !d.LeaseUntil.IsZero() || d.ReadyAt.Before(d.UpdatedAt) || !d.ReadyAt.Before(deadline(i, o.p)) {
				return ErrInvalidState
			}
		case Claimed:
			if d.Attempts == 0 || !d.ReadyAt.IsZero() || !d.LeaseUntil.After(d.UpdatedAt) || d.LeaseUntil.After(d.UpdatedAt.Add(o.delivery.Lease)) || d.LeaseUntil.After(deadline(i, o.p)) {
				return ErrInvalidState
			}
		case Acknowledged, DeliveryCancelled, Expired, Exhausted, Quarantined:
			if !d.ReadyAt.IsZero() || !d.LeaseUntil.IsZero() || d.Status == Acknowledged && d.Attempts == 0 || d.Status == Exhausted && d.Attempts != o.delivery.MaxAttempts {
				return ErrInvalidState
			}
		default:
			return ErrInvalidState
		}
	}
	return nil
}
func (o *Outbox) persist(next checkpoint) error {
	if o.validate(next) != nil {
		return ErrInvalidState
	}
	h, e := hashJSON(next)
	if e != nil {
		return e
	}
	b, e := json.Marshal(envelope{next, h})
	if e != nil || len(b) > MaxStateJSONBytes || jsonShape(b) != nil {
		return ErrStateFull
	}
	// Unique ownership allows cleanup of the fixed staging path after a crash.
	if e = syscall.Unlinkat(int(o.dir.Fd()), "checkpoint.tmp"); e != nil && !errors.Is(e, syscall.ENOENT) {
		return e
	}
	f, e := fdOpen(o.dir, "checkpoint.tmp", syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL)
	if e != nil {
		return e
	}
	defer syscall.Unlinkat(int(o.dir.Fd()), "checkpoint.tmp")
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
	if e = syscall.Renameat(int(o.dir.Fd()), "checkpoint.tmp", int(o.dir.Fd()), "checkpoint.json"); e != nil {
		return e
	}
	// After rename, a failed directory sync makes persistence uncertain. Do
	// not retry against stale memory or expose any successful receipt.
	if e = o.dir.Sync(); e != nil {
		o.closed = true
		return fmt.Errorf("%w: %v", ErrOutboxClosed, e)
	}
	o.state = next
	return nil
}
func (o *Outbox) transition(now time.Time) (checkpoint, error) {
	if o.closed {
		return checkpoint{}, ErrOutboxClosed
	}
	if now.IsZero() || now.Before(o.state.State.Watermark) {
		return checkpoint{}, ErrClock
	}
	s := copyState(o.state.State)
	s.Watermark = now.UTC()
	s = pruneState(s, now)
	next := checkpoint{o.state.Version, o.state.ConfigDigest, s, make([]Delivery, 0, len(s.Intents))}
	entries := map[string]Intent{}
	for _, i := range s.Intents {
		entries[i.Intent.ID] = i.Intent
	}
	for _, d := range o.state.Outbox {
		i, ok := entries[d.IntentID]
		if !ok {
			continue
		}
		if !terminal(d.Status) {
			if d.Status == Claimed && d.ActorID != "" && (!now.Before(deadline(i, o.p)) || !now.Before(d.LeaseUntil) && d.Attempts >= o.delivery.MaxAttempts) {
				d = finish(d, Quarantined, now)
				d.QuarantineReason = OutcomeUnknown
			} else if !now.Before(deadline(i, o.p)) {
				d = finish(d, Expired, now)
			} else if d.Status == Claimed && !now.Before(d.LeaseUntil) {
				if d.Attempts >= o.delivery.MaxAttempts {
					d = finish(d, Exhausted, now)
				} else {
					d = finish(d, Pending, now)
					d.ReadyAt = now.UTC()
				}
			}
		}
		next.Outbox = append(next.Outbox, d)
	}
	return next, nil
}
func finish(d Delivery, status DeliveryStatus, now time.Time) Delivery {
	d.Status = status
	d.Revision++
	d.UpdatedAt = now.UTC()
	d.ReadyAt = time.Time{}
	d.LeaseUntil = time.Time{}
	return d
}
func locate(c checkpoint, id string) (int, Intent, bool) {
	for n, d := range c.Outbox {
		if d.IntentID == id {
			for _, i := range c.State.Intents {
				if i.Intent.ID == id {
					return n, i.Intent, true
				}
			}
		}
	}
	return 0, Intent{}, false
}

// EvaluateAndCommit atomically saves evaluator state and all admitted plans.
// DryRun is read-only. Derived events require an acknowledged parent delivery.
func (o *Outbox) EvaluateAndCommit(now time.Time, e Event, mode Mode) (Result, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	next, err := o.transition(now)
	if err != nil {
		return Result{}, err
	}
	if e.Lineage.Depth > 0 {
		n, _, ok := locate(next, e.Lineage.ParentIntentID)
		if !ok || next.Outbox[n].Status != Acknowledged {
			return Result{}, ErrInvalidEvent
		}
	}
	if mode == DryRun {
		return Evaluate(now, o.p, o.rules, o.catalog, o.state.State, e, mode)
	}
	r, err := Evaluate(now, o.p, o.rules, o.catalog, next.State, e, mode)
	if err != nil {
		return Result{}, err
	}
	next.State = r.NextState
	for _, i := range r.Intents {
		if !now.Before(deadline(i, o.p)) {
			return Result{}, ErrInvalidEvent
		}
		next.Outbox = append(next.Outbox, Delivery{IntentID: i.ID, Status: Pending, Revision: 1, UpdatedAt: now.UTC(), ReadyAt: now.UTC()})
	}
	if err = o.persist(next); err != nil {
		return Result{}, err
	}
	// No slices alias the live checkpoint.
	r.NextState = copyState(r.NextState)
	return r, nil
}

// ClaimNext persists the claim before returning. A timed-out lease can be
// reissued with the same stable Intent.ID but a new revision. Execution must
// be idempotent; never infer exactly-once effect from this claim.
func (o *Outbox) ClaimNext(now time.Time) (Claim, bool, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	next, e := o.transition(now)
	if e != nil {
		return Claim{}, false, e
	}
	for n, d := range next.Outbox {
		if d.Status != Pending || now.Before(d.ReadyAt) {
			continue
		}
		_, i, ok := locate(next, d.IntentID)
		if !ok {
			return Claim{}, false, ErrInvalidState
		}
		d = finish(d, Claimed, now)
		d.Attempts++
		d.LeaseUntil = earliest(now.Add(o.delivery.Lease), deadline(i, o.p)).UTC()
		next.Outbox[n] = d
		if e = o.persist(next); e != nil {
			return Claim{}, false, e
		}
		i.NextLineage = cloneLineage(i.NextLineage)
		return Claim{i, d}, true, nil
	}
	if e = o.persist(next); e != nil {
		return Claim{}, false, e
	}
	return Claim{}, false, nil
}
func (o *Outbox) resolve(now time.Time, id string, revision uint64, status DeliveryStatus, retry time.Duration) (Delivery, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	next, e := o.transition(now)
	if e != nil {
		return Delivery{}, e
	}
	n, i, ok := locate(next, id)
	if !ok {
		return Delivery{}, ErrOutboxCAS
	}
	d := next.Outbox[n]
	if d.Revision != revision || terminal(d.Status) || status != DeliveryCancelled && d.Status != Claimed {
		return Delivery{}, ErrOutboxCAS
	}
	if status == Acknowledged && d.ActorID != "" {
		return Delivery{}, ErrOutboxCAS
	}
	if status == Pending {
		if retry < time.Second || retry > o.delivery.MaxRetry {
			return Delivery{}, ErrInvalidConfig
		}
		if d.Attempts >= o.delivery.MaxAttempts {
			status = Exhausted
		} else if !now.Add(retry).Before(deadline(i, o.p)) {
			status = Expired
		}
	}
	if status == DeliveryCancelled && d.Status == Claimed && d.ActorID != "" {
		status = Quarantined
		d.QuarantineReason = OutcomeUnknown
	}
	d = finish(d, status, now)
	if status == Pending {
		d.ReadyAt = now.Add(retry).UTC()
	}
	next.Outbox[n] = d
	if e = o.persist(next); e != nil {
		return Delivery{}, e
	}
	return d, nil
}
func (o *Outbox) Ack(now time.Time, id string, revision uint64) (Delivery, error) {
	return o.resolve(now, id, revision, Acknowledged, 0)
}
func (o *Outbox) Retry(now time.Time, id string, revision uint64, delay time.Duration) (Delivery, error) {
	return o.resolve(now, id, revision, Pending, delay)
}

// Cancel invalidates an outstanding claim. It cannot undo external effects;
// a future dispatcher must enforce its own cancellation contract.
func (o *Outbox) Cancel(now time.Time, id string, revision uint64) (Delivery, error) {
	return o.resolve(now, id, revision, DeliveryCancelled, 0)
}
func (o *Outbox) Snapshot(now time.Time) ([]Delivery, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	next, e := o.transition(now)
	if e != nil {
		return nil, e
	}
	if e = o.persist(next); e != nil {
		return nil, e
	}
	return append([]Delivery(nil), next.Outbox...), nil
}
