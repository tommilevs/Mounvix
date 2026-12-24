// Package offdevice is a bounded durable queue for explicitly trusted external
// compute workers. It performs no computation or network calls and has no
// local heavy-execution fallback. Transport, enrollment, input ACL validation,
// result publication and actual worker execution belong to later integration.
package offdevice

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const stateName = "offdevice-queue-v1.json"
const tempName = "offdevice-queue-v1.next"
const maxStateBytes = 512 << 10
const maxPersisted = 512

var (
	ErrInvalid      = errors.New("invalid off-device request")
	ErrForbidden    = errors.New("off-device access forbidden")
	ErrUnavailable  = errors.New("off-device queue unavailable")
	ErrNotFound     = errors.New("off-device job not found")
	ErrConflict     = errors.New("off-device request conflict")
	ErrQuota        = errors.New("off-device queue full")
	ErrBusy         = errors.New("off-device queue busy")
	ErrNoWork       = errors.New("no authorized worker jobs available")
	ErrLeaseExpired = errors.New("off-device lease expired")
	ErrCorrupt      = errors.New("off-device queue state invalid")
)

type Capability string

const (
	OCR   Capability = "ocr"
	Face  Capability = "face"
	AI    Capability = "ai"
	Video Capability = "video"
)

func validCapability(c Capability) bool { return c == OCR || c == Face || c == AI || c == Video }

// Binding refers to a pre-enrolled trusted endpoint by opaque local registry
// ID, NEVER a caller-supplied URL, password, token or network address. The
// transport owner must authenticate endpoint and actor before authorizing.
type Binding struct {
	OwnerID      string
	WorkerID     string
	EndpointID   string
	Capabilities []Capability
}
type WorkerIdentity struct{ OwnerID, WorkerID, EndpointID string }
type Request struct {
	OwnerID    string
	WorkerID   string
	EndpointID string
	Capability Capability
	InputRef   string // opaque authorized object reference, not a path or bearer token
	RequestKey string // idempotency key, only a one-way digest persists
}
type Status string

const (
	Queued    Status = "queued"
	Leased    Status = "leased"
	Succeeded Status = "succeeded"
	Failed    Status = "failed"
	Cancelled Status = "cancelled"
	Expired   Status = "expired"
)

type Outcome string

const (
	Success Outcome = "success"
	Retry   Outcome = "retry"
	Failure Outcome = "failure"
)

type ReceiptCode string

const (
	CodeOK                ReceiptCode = "ok"
	CodeWorkerFailed      ReceiptCode = "worker_failed"
	CodeAttemptsExhausted ReceiptCode = "attempts_exhausted"
	CodeCancelled         ReceiptCode = "cancelled"
	CodeExpired           ReceiptCode = "expired"
)

type Receipt struct {
	Code         ReceiptCode
	ResultRef    string // opaque result object ID, not content/path/token
	ResultSHA256 string `json:",omitempty"`
	ResultBytes  int64  `json:",omitempty"`
	FinishedAt   time.Time
}
type Job struct {
	ID            string
	OwnerID       string
	WorkerID      string
	EndpointID    string
	Capability    Capability
	InputRef      string
	Status        Status
	Attempts      int
	CreatedAt     time.Time
	ExpiresAt     time.Time
	NextAttemptAt time.Time
	LeaseUntil    time.Time
	Receipt       *Receipt
}

// Lease is returned only to an authenticated worker. The raw token is not
// serialized by ordinary JSON/logging and never persisted. A later protected
// transport must intentionally return it to the authenticated bound worker.
type LeaseToken struct{ value string }

func (t LeaseToken) RevealToAuthenticatedWorker() string { return t.value }
func (LeaseToken) String() string                        { return "[redacted lease token]" }
func (LeaseToken) GoString() string                      { return "[redacted lease token]" }

type Lease struct {
	Job   Job
	Token LeaseToken `json:"-"`
}

func (l Lease) String() string   { return "offdevice lease " + l.Job.ID + " [redacted]" }
func (l Lease) GoString() string { return l.String() }

type Completion struct {
	Outcome   Outcome
	ResultRef string
}

type Operation string

const (
	OpEnqueue     Operation = "enqueue"
	OpClaim       Operation = "claim"
	OpHeartbeat   Operation = "heartbeat"
	OpComplete    Operation = "complete"
	OpInspect     Operation = "inspect"
	OpCancel      Operation = "cancel"
	OpSweep       Operation = "sweep"
	OpReadObject  Operation = "read_object"
	OpWriteObject Operation = "write_object"
)

type Access struct {
	Operation    Operation
	OwnerID      string
	WorkerID     string
	EndpointID   string
	Capability   Capability
	InputRef     string
	ResultRef    string
	ResultSHA256 string
	ResultBytes  int64
	JobID        string
	Attempt      int
}
type Limits struct {
	MaxRecords         int
	MaxActive          int
	MaxLeases          int
	MaxPerWorkerLeases int
	MaxAttempts        int
	LeaseTTL           time.Duration
	JobTTL             time.Duration
	BaseBackoff        time.Duration
	MaxBackoff         time.Duration
	ReceiptTTL         time.Duration
}
type Options struct {
	Limits   Limits
	Bindings []Binding
	Now      func() time.Time
	// Required: verify the authenticated caller/worker in ctx as well as exact
	// binding, operation and authorized input/result object scope. IDs are not
	// credentials. A missing or denying callback never authorizes a request.
	Authorize func(context.Context, Access) error
}
type record struct {
	Seq          uint64
	Job          Job
	RequestHash  string
	LeaseHash    string
	AckHash      string
	AckOutcome   Outcome
	AckResult    string
	AckSHA256    string   `json:",omitempty"`
	AckBytes     int64    `json:",omitempty"`
	ClaimHashes  []string `json:",omitempty"`
	HeartbeatSeq uint32   `json:",omitempty"`
}
type diskState struct {
	Version int
	NextSeq uint64
	Records []record
}
type Queue struct {
	root     *os.Root
	rootInfo os.FileInfo
	opts     Options
	bindings map[string]Binding
	mu       sync.Mutex
}

func validOpaque(v string) bool {
	if len(v) < 1 || len(v) > 64 {
		return false
	}
	for i := range v {
		c := v[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}
func hexString(v string, n int) bool {
	if len(v) != 2*n || strings.ToLower(v) != v {
		return false
	}
	b, e := hex.DecodeString(v)
	return e == nil && len(b) == n
}
func validOutcome(c Completion) bool {
	switch c.Outcome {
	case Success:
		return validOpaque(c.ResultRef)
	case Retry, Failure:
		return c.ResultRef == ""
	default:
		return false
	}
}
func validLimits(l Limits) bool {
	return l.MaxRecords > 0 && l.MaxRecords <= maxPersisted && l.MaxActive > 0 && l.MaxActive <= l.MaxRecords &&
		l.MaxLeases > 0 && l.MaxLeases <= l.MaxActive && l.MaxPerWorkerLeases > 0 && l.MaxPerWorkerLeases <= l.MaxLeases &&
		l.MaxAttempts > 0 && l.MaxAttempts <= 16 && l.LeaseTTL > 0 && l.LeaseTTL <= time.Hour &&
		l.JobTTL >= l.LeaseTTL && l.JobTTL <= 30*24*time.Hour &&
		l.BaseBackoff > 0 && l.MaxBackoff >= l.BaseBackoff && l.MaxBackoff <= 24*time.Hour &&
		l.ReceiptTTL > 0 && l.ReceiptTTL <= 90*24*time.Hour
}
func bindingKey(owner, worker, endpoint string) string {
	return owner + "\x00" + worker + "\x00" + endpoint
}
func supports(b Binding, c Capability) bool {
	for _, v := range b.Capabilities {
		if c == v {
			return true
		}
	}
	return false
}

// Open validates a dedicated private, anchored application state directory.
// No worker calls, expiry cleanup or automatic job execution occur at startup.
// One Queue/writer process may manage this private state file. Root ownership
// stays with the caller; no secrets or user media are accepted here.
func Open(root *os.Root, opts Options) (*Queue, error) {
	if root == nil || opts.Authorize == nil || !validLimits(opts.Limits) || len(opts.Bindings) > 64 {
		return nil, ErrInvalid
	}
	ri, e := root.Stat(".")
	if e != nil || !ri.IsDir() || ri.Mode().Perm()&0077 != 0 {
		return nil, ErrUnavailable
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	q := &Queue{root: root, rootInfo: ri, opts: opts, bindings: map[string]Binding{}}
	endpoints := map[string]bool{}
	workers := map[string]bool{}
	for _, b := range opts.Bindings {
		if !validOpaque(b.OwnerID) || !validOpaque(b.WorkerID) || !validOpaque(b.EndpointID) || endpoints[b.EndpointID] || workers[b.WorkerID] || len(b.Capabilities) == 0 || len(b.Capabilities) > 4 {
			return nil, ErrInvalid
		}
		caps := map[Capability]bool{}
		for _, c := range b.Capabilities {
			if !validCapability(c) || caps[c] {
				return nil, ErrInvalid
			}
			caps[c] = true
		}
		b.Capabilities = append([]Capability(nil), b.Capabilities...)
		q.bindings[bindingKey(b.OwnerID, b.WorkerID, b.EndpointID)] = b
		endpoints[b.EndpointID] = true
		workers[b.WorkerID] = true
	}
	if _, e = q.load(); e != nil {
		return nil, e
	}
	return q, nil
}
func (q *Queue) lock() error {
	if !q.mu.TryLock() {
		return ErrBusy
	}
	return nil
}
func (q *Queue) authorize(ctx context.Context, a Access) error {
	if ctx == nil || ctx.Err() != nil {
		return ErrUnavailable
	}
	if e := q.opts.Authorize(ctx, a); e != nil {
		return ErrForbidden
	}
	return nil
}
func (q *Queue) validBinding(owner, worker, endpoint string, c Capability) bool {
	b, ok := q.bindings[bindingKey(owner, worker, endpoint)]
	return ok && supports(b, c)
}
func access(j Job, op Operation) Access {
	return Access{Operation: op, OwnerID: j.OwnerID, WorkerID: j.WorkerID, EndpointID: j.EndpointID, Capability: j.Capability, InputRef: j.InputRef, JobID: j.ID, Attempt: j.Attempts}
}
func (q *Queue) rootOK() bool {
	ri, e := q.root.Stat(".")
	return e == nil && ri.IsDir() && ri.Mode().Perm()&0077 == 0 && os.SameFile(ri, q.rootInfo)
}
func (q *Queue) regular(name string) (os.FileInfo, error) {
	st, e := q.root.Lstat(name)
	if errors.Is(e, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return nil, ErrCorrupt
	}
	return st, nil
}
func (q *Queue) load() (diskState, error) {
	if !q.rootOK() {
		return diskState{}, ErrUnavailable
	}
	info, e := q.regular(stateName)
	if errors.Is(e, ErrNotFound) {
		// If first publication was interrupted, don't mistake unknown temp state
		// for an empty queue. Operator recovery is explicit.
		if _, e = q.root.Lstat(tempName); !errors.Is(e, os.ErrNotExist) {
			return diskState{}, ErrCorrupt
		}
		return diskState{Version: 1, NextSeq: 1, Records: []record{}}, nil
	}
	if e != nil {
		return diskState{}, e
	}
	f, e := q.root.Open(stateName)
	if e != nil {
		return diskState{}, ErrUnavailable
	}
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || !os.SameFile(info, st) {
		f.Close()
		return diskState{}, ErrCorrupt
	}
	b, e := io.ReadAll(io.LimitReader(f, maxStateBytes+1))
	f.Close()
	if e != nil || len(b) > maxStateBytes {
		return diskState{}, ErrCorrupt
	}
	var ds diskState
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if e = dec.Decode(&ds); e != nil {
		return diskState{}, ErrCorrupt
	}
	var trailing any
	if !errors.Is(dec.Decode(&trailing), io.EOF) || !validState(ds) {
		return diskState{}, ErrCorrupt
	}
	return ds, nil
}
func validState(ds diskState) bool {
	if ds.Version != 1 || ds.NextSeq == 0 || len(ds.Records) > maxPersisted {
		return false
	}
	seen := map[string]bool{}
	keys := map[string]bool{}
	seqs := map[uint64]bool{}
	claims := map[string]bool{}
	for _, r := range ds.Records {
		j := r.Job
		if !hexString(j.ID, 16) || seen[j.ID] || !hexString(r.RequestHash, 32) || keys[r.RequestHash] ||
			r.Seq == 0 || r.Seq >= ds.NextSeq || seqs[r.Seq] ||
			!validOpaque(j.OwnerID) || !validOpaque(j.WorkerID) || !validOpaque(j.EndpointID) || !validCapability(j.Capability) || !validOpaque(j.InputRef) ||
			j.CreatedAt.IsZero() || !j.ExpiresAt.After(j.CreatedAt) || j.Attempts < 0 || j.Attempts > 16 {
			return false
		}
		seen[j.ID] = true
		keys[r.RequestHash] = true
		seqs[r.Seq] = true
		if len(r.ClaimHashes) > j.Attempts || r.HeartbeatSeq > maxHeartbeatSeq || (j.Status != Leased && r.HeartbeatSeq != 0) {
			return false
		}
		for _, h := range r.ClaimHashes {
			if !hexString(h, 32) || claims[h] {
				return false
			}
			claims[h] = true
		}
		if !validResultDigest(r.AckOutcome, r.AckSHA256, r.AckBytes) {
			return false
		}
		if r.AckHash != "" {
			if !hexString(r.AckHash, 32) || !validOutcome(Completion{r.AckOutcome, r.AckResult}) {
				return false
			}
		} else if r.AckOutcome != "" || r.AckResult != "" || r.AckSHA256 != "" || r.AckBytes != 0 {
			return false
		}
		switch j.Status {
		case Queued:
			if j.Receipt != nil || r.LeaseHash != "" || !j.LeaseUntil.IsZero() || j.NextAttemptAt.IsZero() || (r.AckHash != "" && r.AckOutcome != Retry) {
				return false
			}
		case Leased:
			if j.Receipt != nil || !hexString(r.LeaseHash, 32) || j.LeaseUntil.IsZero() || j.LeaseUntil.After(j.ExpiresAt) || j.Attempts == 0 || !j.NextAttemptAt.IsZero() || r.AckHash != "" {
				return false
			}
		case Succeeded, Failed, Cancelled, Expired:
			if j.Receipt == nil || j.Receipt.FinishedAt.IsZero() || r.LeaseHash != "" || !j.LeaseUntil.IsZero() || !j.NextAttemptAt.IsZero() {
				return false
			}
			if j.Status == Succeeded {
				if j.Receipt.Code != CodeOK || !validOpaque(j.Receipt.ResultRef) || r.AckHash == "" || r.AckOutcome != Success || r.AckResult != j.Receipt.ResultRef || r.AckSHA256 != j.Receipt.ResultSHA256 || r.AckBytes != j.Receipt.ResultBytes {
					return false
				}
			} else {
				if j.Receipt.ResultRef != "" || j.Receipt.ResultSHA256 != "" || j.Receipt.ResultBytes != 0 {
					return false
				}
				if j.Status == Failed {
					if j.Receipt.Code != CodeWorkerFailed && j.Receipt.Code != CodeAttemptsExhausted {
						return false
					}
					if j.Receipt.Code == CodeWorkerFailed && (r.AckHash == "" || r.AckOutcome != Failure) {
						return false
					}
					if j.Receipt.Code == CodeAttemptsExhausted && r.AckHash != "" && r.AckOutcome != Retry {
						return false
					}
				}
				if j.Status == Cancelled && (j.Receipt.Code != CodeCancelled || r.AckHash != "") {
					return false
				}
				if j.Status == Expired && (j.Receipt.Code != CodeExpired || r.AckHash != "") {
					return false
				}
			}
		default:
			return false
		}
	}
	return true
}
func (q *Queue) save(ds diskState) error {
	if !q.rootOK() {
		return ErrUnavailable
	}
	if !validState(ds) {
		return ErrCorrupt
	}
	b, e := json.Marshal(ds)
	if e != nil || len(b) > maxStateBytes {
		return ErrQuota
	}
	// A leftover private metadata temp from an interrupted replacement is
	// safe to retire only when the authoritative state was already loaded.
	if _, e = q.regular(tempName); e == nil {
		if e = q.root.Remove(tempName); e != nil {
			return ErrUnavailable
		}
	} else if !errors.Is(e, ErrNotFound) {
		return e
	}
	f, e := q.root.OpenFile(tempName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return ErrUnavailable
	}
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return ErrUnavailable
	}
	if e = q.root.Rename(tempName, stateName); e != nil {
		return ErrUnavailable
	}
	d, e := q.root.Open(".")
	if e != nil {
		return ErrUnavailable
	}
	defer d.Close()
	if e = d.Sync(); e != nil {
		return ErrUnavailable
	}
	return nil
}
func digest(v string) string { b := sha256.Sum256([]byte(v)); return hex.EncodeToString(b[:]) }
func sameDigest(a, b string) bool {
	return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
func copyJob(j Job) Job {
	if j.Receipt != nil {
		r := *j.Receipt
		j.Receipt = &r
	}
	return j
}
func terminal(r *record, status Status, code ReceiptCode, out string, now time.Time) {
	r.Job.Status = status
	r.Job.LeaseUntil = time.Time{}
	r.Job.NextAttemptAt = time.Time{}
	r.LeaseHash = ""
	r.Job.Receipt = &Receipt{Code: code, ResultRef: out, FinishedAt: now}
	r.AckHash = ""
	r.AckOutcome = ""
	r.AckResult = ""
	r.AckSHA256 = ""
	r.AckBytes = 0
	r.HeartbeatSeq = 0
}
func (q *Queue) now() time.Time { return q.opts.Now().UTC() }
func (q *Queue) backoff(j Job) time.Duration {
	d := q.opts.Limits.BaseBackoff
	cap := q.opts.Limits.MaxBackoff
	for i := 1; i < j.Attempts && d < cap; i++ {
		if d > cap/2 {
			d = cap
			break
		}
		d *= 2
	}
	// Deterministic bounded jitter avoids synchronized retries after restart.
	hash := sha256.Sum256([]byte(j.ID + ":" + strconv.Itoa(j.Attempts)))
	room := cap - d
	jitter := d / 4
	if jitter > room {
		jitter = room
	}
	if jitter > 0 {
		v := uint64(hash[0])<<24 | uint64(hash[1])<<16 | uint64(hash[2])<<8 | uint64(hash[3])
		d += time.Duration(v % uint64(jitter+1))
	}
	return d
}
func (q *Queue) requeue(r *record, base time.Time) {
	r.Job.Status = Queued
	r.Job.NextAttemptAt = base.Add(q.backoff(r.Job))
	r.Job.LeaseUntil = time.Time{}
	r.LeaseHash = ""
	r.AckHash = ""
	r.AckOutcome = ""
	r.AckResult = ""
	r.AckSHA256 = ""
	r.AckBytes = 0
	r.HeartbeatSeq = 0
}
func isActive(j Job) bool { return j.Status == Queued || j.Status == Leased }
func (q *Queue) advance(r *record, now time.Time) bool {
	j := r.Job
	if !isActive(j) {
		return false
	}
	if !now.Before(j.ExpiresAt) {
		terminal(r, Expired, CodeExpired, "", now)
		return true
	}
	if j.Status == Leased && !now.Before(j.LeaseUntil) {
		if j.Attempts >= q.opts.Limits.MaxAttempts {
			terminal(r, Failed, CodeAttemptsExhausted, "", now)
		} else {
			q.requeue(r, j.LeaseUntil)
		}
		return true
	}
	if j.Status == Queued && j.Attempts >= q.opts.Limits.MaxAttempts {
		terminal(r, Failed, CodeAttemptsExhausted, "", now)
		return true
	}
	return false
}

// Enqueue binds the job to exactly one currently enrolled worker endpoint.
// There is no automatic reassignment, routing fallback, or local execution.
func (q *Queue) Enqueue(ctx context.Context, req Request) (Job, error) {
	if !validOpaque(req.OwnerID) || !validOpaque(req.WorkerID) || !validOpaque(req.EndpointID) || !validCapability(req.Capability) || !validOpaque(req.InputRef) || !validOpaque(req.RequestKey) {
		return Job{}, ErrInvalid
	}
	if !q.validBinding(req.OwnerID, req.WorkerID, req.EndpointID, req.Capability) {
		return Job{}, ErrForbidden
	}
	a := Access{Operation: OpEnqueue, OwnerID: req.OwnerID, WorkerID: req.WorkerID, EndpointID: req.EndpointID, Capability: req.Capability, InputRef: req.InputRef}
	if e := q.authorize(ctx, a); e != nil {
		return Job{}, e
	}
	if e := q.lock(); e != nil {
		return Job{}, e
	}
	defer q.mu.Unlock()
	ds, e := q.load()
	if e != nil {
		return Job{}, e
	}
	key := digest(req.OwnerID + "\x00" + req.RequestKey)
	active := 0
	for _, r := range ds.Records {
		j := r.Job
		if r.RequestHash == key {
			if j.OwnerID != req.OwnerID || j.WorkerID != req.WorkerID || j.EndpointID != req.EndpointID || j.Capability != req.Capability || j.InputRef != req.InputRef {
				return Job{}, ErrConflict
			}
			return copyJob(j), nil
		}
		if isActive(j) {
			active++
		}
	}
	if len(ds.Records) >= q.opts.Limits.MaxRecords || active >= q.opts.Limits.MaxActive || ds.NextSeq == ^uint64(0) {
		return Job{}, ErrQuota
	}
	var raw [16]byte
	if _, e = rand.Read(raw[:]); e != nil {
		return Job{}, ErrUnavailable
	}
	id := hex.EncodeToString(raw[:])
	for _, r := range ds.Records {
		if r.Job.ID == id {
			return Job{}, ErrConflict
		}
	}
	now := q.now()
	j := Job{ID: id, OwnerID: req.OwnerID, WorkerID: req.WorkerID, EndpointID: req.EndpointID, Capability: req.Capability, InputRef: req.InputRef,
		Status: Queued, CreatedAt: now, ExpiresAt: now.Add(q.opts.Limits.JobTTL), NextAttemptAt: now}
	ds.Records = append(ds.Records, record{Seq: ds.NextSeq, Job: j, RequestHash: key})
	ds.NextSeq++
	if e = q.save(ds); e != nil {
		return Job{}, e
	}
	return copyJob(j), nil
}
func matches(j Job, w WorkerIdentity, c Capability) bool {
	return j.OwnerID == w.OwnerID && j.WorkerID == w.WorkerID && j.EndpointID == w.EndpointID && j.Capability == c
}

// Claim leases one FIFO job to the exact authenticated worker and capability.
// A lease expiry only schedules bounded retry; no execution occurs here.
func (q *Queue) Claim(ctx context.Context, w WorkerIdentity, c Capability) (Lease, error) {
	return q.claim(ctx, w, c, "")
}
func (q *Queue) claim(ctx context.Context, w WorkerIdentity, c Capability, key string) (Lease, error) {
	if !q.validBinding(w.OwnerID, w.WorkerID, w.EndpointID, c) {
		return Lease{}, ErrForbidden
	}
	if e := q.authorize(ctx, Access{Operation: OpClaim, OwnerID: w.OwnerID, WorkerID: w.WorkerID, EndpointID: w.EndpointID, Capability: c}); e != nil {
		return Lease{}, e
	}
	if e := q.lock(); e != nil {
		return Lease{}, e
	}
	defer q.mu.Unlock()
	ds, e := q.load()
	if e != nil {
		return Lease{}, e
	}
	claimHash := ""
	if key != "" {
		if !validOpaque(key) {
			return Lease{}, ErrInvalid
		}
		claimHash = digest(w.OwnerID + "\x00" + w.WorkerID + "\x00" + w.EndpointID + "\x00" + key)
		for _, rec := range ds.Records {
			for _, h := range rec.ClaimHashes {
				if sameDigest(h, claimHash) {
					return Lease{}, ErrConflict
				}
			}
		}
	}
	now := q.now()
	changed := false
	chosen := -1
	for i := range ds.Records {
		r := &ds.Records[i]
		if !matches(r.Job, w, c) || !isActive(r.Job) {
			continue
		}
		if e = q.authorize(ctx, access(r.Job, OpClaim)); e != nil {
			continue
		}
		if q.advance(r, now) {
			changed = true
		}
		if r.Job.Status == Queued && !now.Before(r.Job.NextAttemptAt) && (chosen < 0 || r.Seq < ds.Records[chosen].Seq) {
			chosen = i
		}
	}
	var count, mine int
	for _, r := range ds.Records {
		j := r.Job
		if j.Status == Leased && now.Before(j.LeaseUntil) && now.Before(j.ExpiresAt) {
			count++
			if j.WorkerID == w.WorkerID && j.OwnerID == w.OwnerID && j.EndpointID == w.EndpointID {
				mine++
			}
		}
	}
	if chosen < 0 || count >= q.opts.Limits.MaxLeases || mine >= q.opts.Limits.MaxPerWorkerLeases {
		if changed {
			if e = q.save(ds); e != nil {
				return Lease{}, e
			}
		}
		if chosen >= 0 {
			return Lease{}, ErrBusy
		}
		return Lease{}, ErrNoWork
	}
	r := &ds.Records[chosen]
	if e = q.authorize(ctx, access(r.Job, OpClaim)); e != nil {
		return Lease{}, e
	}
	var raw [32]byte
	if _, e = rand.Read(raw[:]); e != nil {
		return Lease{}, ErrUnavailable
	}
	token := hex.EncodeToString(raw[:])
	r.Job.Status = Leased
	r.Job.Attempts++
	if claimHash != "" {
		r.ClaimHashes = append(r.ClaimHashes, claimHash)
	}
	r.Job.NextAttemptAt = time.Time{}
	r.Job.LeaseUntil = now.Add(q.opts.Limits.LeaseTTL)
	if r.Job.LeaseUntil.After(r.Job.ExpiresAt) {
		r.Job.LeaseUntil = r.Job.ExpiresAt
	}
	r.LeaseHash = digest(token)
	r.AckHash = ""
	r.AckOutcome = ""
	r.AckResult = ""
	r.AckSHA256 = ""
	r.AckBytes = 0
	r.HeartbeatSeq = 0
	if e = q.save(ds); e != nil {
		return Lease{}, e
	}
	return Lease{Job: copyJob(r.Job), Token: LeaseToken{value: token}}, nil
}

// Complete accepts an outcome only from the current bound worker holding the
// unexpired lease. A matching duplicate acknowledgement is idempotent until
// the next lease or receipt expiry. No raw diagnostics, content or URL is stored.
func (q *Queue) Complete(ctx context.Context, w WorkerIdentity, id, token string, c Capability, result Completion) (Job, error) {
	return q.complete(ctx, w, id, token, c, result, "", 0, nil)
}
func (q *Queue) complete(ctx context.Context, w WorkerIdentity, id, token string, c Capability, result Completion, sha string, size int64, verify func(context.Context, Access) error) (Job, error) {
	if !validResultDigest(result.Outcome, sha, size) {
		return Job{}, ErrInvalid
	}
	if !hexString(id, 16) || !hexString(token, 32) || !validOutcome(result) {
		return Job{}, ErrInvalid
	}
	if !q.validBinding(w.OwnerID, w.WorkerID, w.EndpointID, c) {
		return Job{}, ErrForbidden
	}
	if e := q.lock(); e != nil {
		return Job{}, e
	}
	defer q.mu.Unlock()
	ds, e := q.load()
	if e != nil {
		return Job{}, e
	}
	for i := range ds.Records {
		r := &ds.Records[i]
		if r.Job.ID != id {
			continue
		}
		if !matches(r.Job, w, c) {
			return Job{}, ErrNotFound
		}
		a := access(r.Job, OpComplete)
		a.ResultRef = result.ResultRef
		a.ResultSHA256 = sha
		a.ResultBytes = size
		if e = q.authorize(ctx, a); e != nil {
			return Job{}, e
		}
		hash := digest(token)
		if sameDigest(r.AckHash, hash) {
			if r.AckOutcome != result.Outcome || r.AckResult != result.ResultRef || r.AckSHA256 != sha || r.AckBytes != size {
				return Job{}, ErrConflict
			}
			return copyJob(r.Job), nil
		}
		if r.Job.Status != Leased || !sameDigest(r.LeaseHash, hash) {
			return Job{}, ErrNotFound
		}
		now := q.now()
		if !now.Before(r.Job.LeaseUntil) || !now.Before(r.Job.ExpiresAt) {
			return Job{}, ErrLeaseExpired
		}
		if result.Outcome == Success && verify != nil {
			if e = verify(ctx, a); e != nil {
				return Job{}, ErrForbidden
			}
			// Verification may consume the remainder of the lease. The queue
			// lock still pins this job and attempt; recheck the temporal fence
			// before publishing the receipt, and use the fresh completion time.
			if ctx.Err() != nil {
				return Job{}, ErrUnavailable
			}
			now = q.now()
			if !now.Before(r.Job.LeaseUntil) || !now.Before(r.Job.ExpiresAt) {
				return Job{}, ErrLeaseExpired
			}
		}
		switch result.Outcome {
		case Success:
			terminal(r, Succeeded, CodeOK, result.ResultRef, now)
			r.Job.Receipt.ResultSHA256 = sha
			r.Job.Receipt.ResultBytes = size
		case Failure:
			terminal(r, Failed, CodeWorkerFailed, "", now)
		case Retry:
			if r.Job.Attempts >= q.opts.Limits.MaxAttempts {
				terminal(r, Failed, CodeAttemptsExhausted, "", now)
			} else {
				q.requeue(r, now)
			}
		}
		r.AckHash = hash
		r.AckOutcome = result.Outcome
		r.AckResult = result.ResultRef
		r.AckSHA256 = sha
		r.AckBytes = size
		if e = q.save(ds); e != nil {
			return Job{}, e
		}
		return copyJob(r.Job), nil
	}
	return Job{}, ErrNotFound
}

func (q *Queue) Inspect(ctx context.Context, owner, id string) (Job, error) {
	if !validOpaque(owner) || !hexString(id, 16) {
		return Job{}, ErrInvalid
	}
	if e := q.lock(); e != nil {
		return Job{}, e
	}
	defer q.mu.Unlock()
	ds, e := q.load()
	if e != nil {
		return Job{}, e
	}
	for _, r := range ds.Records {
		if r.Job.ID != id {
			continue
		}
		if r.Job.OwnerID != owner {
			return Job{}, ErrNotFound
		}
		if e = q.authorize(ctx, access(r.Job, OpInspect)); e != nil {
			return Job{}, e
		}
		return copyJob(r.Job), nil
	}
	return Job{}, ErrNotFound
}
func (q *Queue) List(ctx context.Context, owner string) ([]Job, error) {
	if !validOpaque(owner) {
		return nil, ErrInvalid
	}
	if e := q.authorize(ctx, Access{Operation: OpInspect, OwnerID: owner}); e != nil {
		return nil, e
	}
	if e := q.lock(); e != nil {
		return nil, e
	}
	defer q.mu.Unlock()
	ds, e := q.load()
	if e != nil {
		return nil, e
	}
	out := []Job{}
	for _, r := range ds.Records {
		if r.Job.OwnerID != owner {
			continue
		}
		if e = q.authorize(ctx, access(r.Job, OpInspect)); e != nil {
			return nil, e
		}
		out = append(out, copyJob(r.Job))
	}
	return out, nil
}
func (q *Queue) Cancel(ctx context.Context, owner, id string) (Job, error) {
	if !validOpaque(owner) || !hexString(id, 16) {
		return Job{}, ErrInvalid
	}
	if e := q.lock(); e != nil {
		return Job{}, e
	}
	defer q.mu.Unlock()
	ds, e := q.load()
	if e != nil {
		return Job{}, e
	}
	for i := range ds.Records {
		r := &ds.Records[i]
		if r.Job.ID != id {
			continue
		}
		if r.Job.OwnerID != owner {
			return Job{}, ErrNotFound
		}
		if e = q.authorize(ctx, access(r.Job, OpCancel)); e != nil {
			return Job{}, e
		}
		if r.Job.Status == Cancelled {
			return copyJob(r.Job), nil
		}
		if !isActive(r.Job) {
			return Job{}, ErrConflict
		}
		terminal(r, Cancelled, CodeCancelled, "", q.now())
		if e = q.save(ds); e != nil {
			return Job{}, e
		}
		return copyJob(r.Job), nil
	}
	return Job{}, ErrNotFound
}

type SweepResult struct{ Advanced, Pruned int }

// Sweep explicitly advances only the authenticated owner's expired work and
// retires terminal queue metadata after ReceiptTTL. No user media/output
// objects are deleted. Other owners' records and revoked endpoints are not
// reassigned. No implicit background execution or cleanup is started.
func (q *Queue) Sweep(ctx context.Context, owner string) (SweepResult, error) {
	if !validOpaque(owner) {
		return SweepResult{}, ErrInvalid
	}
	if e := q.authorize(ctx, Access{Operation: OpSweep, OwnerID: owner}); e != nil {
		return SweepResult{}, e
	}
	if e := q.lock(); e != nil {
		return SweepResult{}, e
	}
	defer q.mu.Unlock()
	ds, e := q.load()
	if e != nil {
		return SweepResult{}, e
	}
	now := q.now()
	var result SweepResult
	out := make([]record, 0, len(ds.Records))
	for _, r := range ds.Records {
		if r.Job.OwnerID != owner {
			out = append(out, r)
			continue
		}
		if e = q.authorize(ctx, access(r.Job, OpSweep)); e != nil {
			return SweepResult{}, e
		}
		if q.advance(&r, now) {
			result.Advanced++
		}
		if r.Job.Receipt != nil && !now.Before(r.Job.Receipt.FinishedAt.Add(q.opts.Limits.ReceiptTTL)) {
			result.Pruned++
			continue
		}
		out = append(out, r)
	}
	if result.Advanced > 0 || result.Pruned > 0 {
		ds.Records = out
		if e = q.save(ds); e != nil {
			return SweepResult{}, e
		}
	}
	return result, nil
}
