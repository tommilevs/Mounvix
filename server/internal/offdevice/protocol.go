package offdevice

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"
)

// No file payload or network endpoint is accepted. Result objects are verified
// by trusted caller storage, which must enforce immutable object versions and
// an independent hard size bound. The protocol does not execute any jobs.
const maxControlBody = 2048
const maxResultBytes = 16 << 20
const maxHeartbeatSeq = 10000

func validResultDigest(out Outcome, sha string, n int64) bool {
	if sha == "" {
		return n == 0
	} // legacy core API/receipts
	return out == Success && hexString(sha, 32) && n >= 0 && n <= maxResultBytes
}

// Heartbeats use monotonic sequence per lease; duplicate last accepted sequence
// returns the existing deadline, without extending it again. Expired leases
// cannot be renewed, and renewals never exceed the original job expiry.
func (q *Queue) heartbeat(ctx context.Context, w WorkerIdentity, id, token string, c Capability, seq uint32) (Job, error) {
	if !hexString(id, 16) || !hexString(token, 32) || seq == 0 || seq > maxHeartbeatSeq {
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
		j := r.Job
		if j.ID != id {
			continue
		}
		if !matches(j, w, c) {
			return Job{}, ErrNotFound
		}
		if e = q.authorize(ctx, access(j, OpHeartbeat)); e != nil {
			return Job{}, e
		}
		if j.Status != Leased || !sameDigest(r.LeaseHash, digest(token)) {
			return Job{}, ErrNotFound
		}
		now := q.now()
		if !now.Before(j.LeaseUntil) || !now.Before(j.ExpiresAt) {
			return Job{}, ErrLeaseExpired
		}
		if seq == r.HeartbeatSeq {
			return copyJob(j), nil
		}
		if seq != r.HeartbeatSeq+1 {
			return Job{}, ErrConflict
		}
		until := now.Add(q.opts.Limits.LeaseTTL)
		if until.After(j.ExpiresAt) {
			until = j.ExpiresAt
		}
		if until.After(j.LeaseUntil) {
			r.Job.LeaseUntil = until
		}
		r.HeartbeatSeq = seq
		if e = q.save(ds); e != nil {
			return Job{}, e
		}
		return copyJob(r.Job), nil
	}
	return Job{}, ErrNotFound
}

// ProtocolOptions callbacks must authenticate worker endpoint identity and
// verify result object ACL, digest, exact bytes and immutable version. No
// identity is trusted from the body; authentication context must also satisfy
// Queue.Authorize. VerifyResult must be bounded, side-effect-free, and never
// return or log payloads. Register only behind authenticated encrypted transport;
// the handler does not itself configure TLS/enrollment or production routing.
type ProtocolOptions struct {
	Authenticate func(*http.Request) (WorkerIdentity, error)
	VerifyResult func(context.Context, Access) error
	BodyTimeout  time.Duration
}
type protocol struct {
	q    *Queue
	opts ProtocolOptions
}

func NewProtocol(q *Queue, o ProtocolOptions) (http.Handler, error) {
	if q == nil || o.Authenticate == nil || o.VerifyResult == nil || o.BodyTimeout <= 0 || o.BodyTimeout > 15*time.Second {
		return nil, ErrInvalid
	}
	return &protocol{q, o}, nil
}

// Strict scalar-only, exact-key JSON decode: reject duplicate, unknown,
// case-variant and nested fields. No ambient headers/query identity or tokens.
type wireRequest struct {
	Capability Capability
	ClaimKey   string
	JobID      string
	Token      string
	Sequence   uint32
	Outcome    Outcome
	ResultRef  string
	SHA256     string
	Bytes      *int64
}

func decodeControl(r io.Reader) (wireRequest, error) {
	var v wireRequest
	d := json.NewDecoder(r)
	t, e := d.Token()
	if e != nil || t != json.Delim('{') {
		return v, ErrInvalid
	}
	seen := map[string]bool{}
	for d.More() {
		t, e = d.Token()
		if e != nil {
			return v, ErrInvalid
		}
		k, ok := t.(string)
		if !ok || seen[k] {
			return v, ErrInvalid
		}
		seen[k] = true
		var target any
		switch k {
		case "capability":
			target = &v.Capability
		case "claim_key":
			target = &v.ClaimKey
		case "job_id":
			target = &v.JobID
		case "lease_token":
			target = &v.Token
		case "sequence":
			target = &v.Sequence
		case "outcome":
			target = &v.Outcome
		case "result_ref":
			target = &v.ResultRef
		case "sha256":
			target = &v.SHA256
		case "bytes":
			target = &v.Bytes
		default:
			return v, ErrInvalid
		}
		var raw json.RawMessage
		if e = d.Decode(&raw); e != nil || string(raw) == "null" {
			return v, ErrInvalid
		}
		if e = json.Unmarshal(raw, target); e != nil {
			return v, ErrInvalid
		}
	}
	if t, e = d.Token(); e != nil || t != json.Delim('}') {
		return v, ErrInvalid
	}
	if _, e = d.Token(); !errors.Is(e, io.EOF) {
		return v, ErrInvalid
	}
	if !validCapability(v.Capability) {
		return v, ErrInvalid
	}
	return v, nil
}

type controlReply struct {
	JobID      string     `json:"job_id,omitempty"`
	Capability Capability `json:"capability,omitempty"`
	InputRef   string     `json:"input_ref,omitempty"`
	Status     Status     `json:"status,omitempty"`
	LeaseUntil *time.Time `json:"lease_until,omitempty"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	Sequence   uint32     `json:"sequence,omitempty"`
	Token      string     `json:"lease_token,omitempty"`
	Receipt    *Receipt   `json:"receipt,omitempty"`
}

func replyJob(j Job) controlReply {
	v := controlReply{JobID: j.ID, Capability: j.Capability, Status: j.Status}
	if !j.LeaseUntil.IsZero() {
		v.LeaseUntil = &j.LeaseUntil
	}
	if !j.ExpiresAt.IsZero() {
		v.ExpiresAt = &j.ExpiresAt
	}
	return v
}
func safeError(w http.ResponseWriter, e error) {
	code, msg := 503, "unavailable"
	switch {
	case errors.Is(e, ErrInvalid):
		code, msg = 400, "invalid"
	case errors.Is(e, ErrForbidden):
		code, msg = 403, "forbidden"
	case errors.Is(e, ErrNotFound):
		code, msg = 404, "not_found"
	case errors.Is(e, ErrConflict):
		code, msg = 409, "conflict"
	case errors.Is(e, ErrLeaseExpired):
		code, msg = 409, "lease_expired"
	case errors.Is(e, ErrNoWork):
		w.Header().Set("Retry-After", "5")
		w.WriteHeader(204)
		return
	case errors.Is(e, ErrBusy) || errors.Is(e, ErrQuota):
		code, msg = 429, "busy"
		w.Header().Set("Retry-After", "5")
	}
	writeSafe(w, code, map[string]string{"error": msg})
}
func writeSafe(w http.ResponseWriter, code int, v any) {
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
func (p *protocol) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != "POST" {
		w.Header().Set("Allow", "POST")
		writeSafe(w, 405, map[string]string{"error": "method"})
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.EscapedPath() != r.URL.Path {
		safeError(w, ErrInvalid)
		return
	}
	if r.URL.Path != "/claim" && r.URL.Path != "/heartbeat" && r.URL.Path != "/result" {
		safeError(w, ErrNotFound)
		return
	}
	actor, e := p.opts.Authenticate(r)
	if e != nil || !validOpaque(actor.OwnerID) || !validOpaque(actor.WorkerID) || !validOpaque(actor.EndpointID) {
		safeError(w, ErrForbidden)
		return
	}
	media, params, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if e != nil || media != "application/json" || len(params) != 0 || r.Header.Get("Content-Encoding") != "" {
		writeSafe(w, 415, map[string]string{"error": "media_type"})
		return
	}
	if r.ContentLength < 0 {
		writeSafe(w, 411, map[string]string{"error": "length_required"})
		return
	}
	if r.ContentLength > maxControlBody {
		writeSafe(w, 413, map[string]string{"error": "too_large"})
		return
	}
	rc := http.NewResponseController(w)
	if e = rc.SetReadDeadline(time.Now().Add(p.opts.BodyTimeout)); e != nil {
		safeError(w, ErrUnavailable)
		return
	}
	defer rc.SetReadDeadline(time.Time{})
	b, e := io.ReadAll(io.LimitReader(r.Body, maxControlBody+1))
	if e != nil {
		writeSafe(w, 408, map[string]string{"error": "body_read"})
		return
	}
	if len(b) > maxControlBody {
		writeSafe(w, 413, map[string]string{"error": "too_large"})
		return
	}
	if int64(len(b)) != r.ContentLength {
		safeError(w, ErrInvalid)
		return
	}
	v, e := decodeControl(strings.NewReader(string(b)))
	if e != nil {
		safeError(w, e)
		return
	}
	switch r.URL.Path {
	case "/claim":
		if !validOpaque(v.ClaimKey) || v.JobID != "" || v.Token != "" || v.Sequence != 0 || v.Outcome != "" || v.ResultRef != "" || v.SHA256 != "" || v.Bytes != nil {
			safeError(w, ErrInvalid)
			return
		}
		l, e := p.q.claim(r.Context(), actor, v.Capability, v.ClaimKey)
		if e != nil {
			safeError(w, e)
			return
		}
		// Never reissue a lost raw token. A retry of the same claim key returns
		// conflict while its durable record is retained, and the lease expires.
		out := replyJob(l.Job)
		out.Token = l.Token.RevealToAuthenticatedWorker()
		out.InputRef = l.Job.InputRef
		writeSafe(w, 200, out)
	case "/heartbeat":
		if v.ClaimKey != "" || v.Outcome != "" || v.ResultRef != "" || v.SHA256 != "" || v.Bytes != nil {
			safeError(w, ErrInvalid)
			return
		}
		j, e := p.q.heartbeat(r.Context(), actor, v.JobID, v.Token, v.Capability, v.Sequence)
		if e != nil {
			safeError(w, e)
			return
		}
		out := replyJob(j)
		out.Sequence = v.Sequence
		writeSafe(w, 200, out)
	case "/result":
		if v.ClaimKey != "" || v.Sequence != 0 {
			safeError(w, ErrInvalid)
			return
		}
		c := Completion{Outcome: v.Outcome, ResultRef: v.ResultRef}
		var n int64
		if c.Outcome == Success {
			if v.Bytes == nil || !hexString(v.SHA256, 32) {
				safeError(w, ErrInvalid)
				return
			}
			n = *v.Bytes
		} else if v.Bytes != nil || v.SHA256 != "" {
			safeError(w, ErrInvalid)
			return
		}
		j, e := p.q.complete(r.Context(), actor, v.JobID, v.Token, v.Capability, c, v.SHA256, n, p.opts.VerifyResult)
		if e != nil {
			safeError(w, e)
			return
		}
		out := replyJob(j)
		out.Receipt = j.Receipt
		writeSafe(w, 200, out)
	}
}
