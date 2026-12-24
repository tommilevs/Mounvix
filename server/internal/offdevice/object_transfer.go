package offdevice

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"strconv"
	"time"
)

// ObjectDescriptor comes solely from a trusted local immutable-object registry.
// Ref is an opaque reference, never a path. Version is an immutable version ID.
type ObjectDescriptor struct {
	Ref, Version, SHA256 string
	Bytes                int64
}

func (d ObjectDescriptor) valid() bool {
	return validOpaque(d.Ref) && validOpaque(d.Version) && hexString(d.SHA256, 32) && d.Bytes >= 0 && d.Bytes <= maxResultBytes
}

// ObjectGrant identifies the exact current job attempt. No bearer secret is
// passed to object storage. Lease digest is not exposed either.
type ObjectGrant struct {
	JobID      string
	Identity   WorkerIdentity
	Capability Capability
	Attempt    int
	InputRef   string
}

// ObjectStage is a private bounded quota reservation. Commit must atomically
// publish only this immutable version, never overwrite, verify authoritative
// reserve and destination, and fail closed on uncertainty. Abort releases only
// private staging; it must never remove an already published object.
type ObjectStage interface {
	io.Writer
	Commit(context.Context, ObjectGrant, ObjectDescriptor) error
	Abort() error
}

// ObjectAuthority is explicitly provisioned by trusted local owner. No request
// can create descriptors or select a path. OpenInput returns an immutable,
// pinned and already independently verified handle. BeginResult reserves exact
// provisioned bytes for this attempt; duplicate/committed versions are denied.
// All methods under granted ctx must be prompt and never reenter route/queue.
// Reader/Writer operations must respect ctx cancellation and use bounded IO.
// A nil handle on failed Open/Begin guarantees no retained resource; otherwise
// return the handle for cleanup. Commit error is treated as uncertain publication.
type ObjectAuthority interface {
	OpenInput(context.Context, ObjectGrant) (ObjectDescriptor, io.ReadCloser, error)
	BeginResult(context.Context, ObjectGrant) (ObjectDescriptor, ObjectStage, error)
	VerifyCommitted(context.Context, Access) error
}

const objectChunk = 64 << 10

// queue proof is read-only, no renewal and no replay acceptance after expiry.
func (q *Queue) objectLease(ctx context.Context, w WorkerIdentity, id, token string, c Capability, op Operation) (Job, error) {
	if !hexString(id, 16) || !hexString(token, 32) || !q.validBinding(w.OwnerID, w.WorkerID, w.EndpointID, c) {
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
	for _, r := range ds.Records {
		j := r.Job
		if j.ID != id {
			continue
		}
		if !matches(j, w, c) || j.Status != Leased || !sameDigest(r.LeaseHash, digest(token)) || !q.now().Before(j.LeaseUntil) || !q.now().Before(j.ExpiresAt) {
			return Job{}, ErrForbidden
		}
		if e = q.authorize(ctx, access(j, op)); e != nil {
			return Job{}, e
		}
		return copyJob(j), nil
	}
	return Job{}, ErrForbidden
}
func (g *DedicatedWorkerRoute) serveObject(w http.ResponseWriter, r *http.Request) {
	deny := func() { denyWorker(w, r, ErrForbidden) }
	if g.objects == nil || (r.URL.Path == "/input" && r.Method != http.MethodGet) || (r.URL.Path == "/output" && r.Method != http.MethodPut) {
		deny()
		return
	}
	for _, h := range []string{"Authorization", "Cookie", "Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Content-Encoding", "Range", "If-Range", "Expect"} {
		if len(r.Header.Values(h)) != 0 {
			deny()
			return
		}
	}
	one := func(k string) string {
		v := r.Header.Values(k)
		if len(v) != 1 {
			return ""
		}
		return v[0]
	}
	id, token, c := one("X-Mounvix-Job"), one("X-Mounvix-Lease"), Capability(one("X-Mounvix-Capability"))
	if !hexString(id, 16) || !hexString(token, 32) || !g.enrollment.allows(c) || len(r.TransferEncoding) != 0 || r.ContentLength < 0 || r.ContentLength > maxResultBytes {
		deny()
		return
	}
	input := r.URL.Path == "/input"
	if (input && r.ContentLength != 0) || (!input && (one("Content-Type") != "application/octet-stream" || r.Body == nil)) {
		deny()
		return
	}
	if e := g.enter(true); e != nil {
		denyWorker(w, r, e)
		return
	}
	g.mu.Lock()
	g.objectActive = true
	g.mu.Unlock()
	defer func() { g.mu.Lock(); g.objectActive = false; g.busy = false; g.mu.Unlock() }()
	binding, e := g.auth(r)
	en := g.enrollment
	if e != nil || binding.Remote != en.Worker || binding.Local != en.Local || binding.Actor != en.Identity.WorkerID || binding.Batch != en.Identity.EndpointID {
		deny()
		return
	}
	rc := http.NewResponseController(w)
	deadline := time.Now().Add(g.bodyTimeout)
	if rc.SetReadDeadline(deadline) != nil || rc.SetWriteDeadline(deadline) != nil {
		deny()
		return
	}
	defer rc.SetReadDeadline(time.Time{})
	defer rc.SetWriteDeadline(time.Time{})
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	op := OpReadObject
	if !input {
		op = OpWriteObject
	}
	var grant ObjectGrant
	var d ObjectDescriptor
	// Recheck identity, live ACL and exact current lease before each bounded
	// chunk, and hold fresh grant through final publication. No socket IO under
	// ACL lock. Route serializes other queue writes until this bounded transfer
	// drains; cancel/revocation on policy or context stops at next boundary.
	check := func(fn func(context.Context, ObjectGrant) error) error {
		g.mu.Lock()
		closing := g.closing
		g.mu.Unlock()
		if closing || ctx.Err() != nil {
			return ErrForbidden
		}
		calls := 0
		var result error
		e := g.policy.WithWorkerGrant(ctx, en.copy(), func(granted context.Context) error {
			calls++
			if calls != 1 || granted == nil || granted.Err() != nil {
				return ErrForbidden
			}
			a := context.WithValue(granted, workerContextKey{}, workerContext{route: g, identity: en.Identity})
			j, e := g.q.objectLease(a, en.Identity, id, token, c, op)
			if e != nil {
				result = e
				return e
			}
			next := ObjectGrant{j.ID, en.Identity, c, j.Attempts, j.InputRef}
			if grant.JobID != "" && grant != next {
				result = ErrForbidden
				return result
			}
			grant = next
			if d.Ref != "" {
				proof := access(j, op)
				if !input {
					proof.ResultRef = d.Ref
					proof.ResultSHA256 = d.SHA256
					proof.ResultBytes = d.Bytes
				}
				if g.authorize(a, proof) != nil {
					result = ErrForbidden
					return result
				}
			}
			if fn != nil {
				result = fn(a, next)
			}
			return result
		})
		if calls != 1 || e != nil || result != nil {
			return ErrForbidden
		}
		return nil
	}
	// No dirty marker for a request without a valid lease. Fence BEFORE any
	// object authority method can acquire private handles/reservations.
	if check(nil) != nil {
		deny()
		return
	}
	marker, markErr := g.beginObjectFence()
	if markErr != nil {
		g.quarantineObject(nil)
		denyWorker(w, r, ErrUnavailable)
		return
	}
	var src io.ReadCloser
	var stage ObjectStage
	var uncertainPublication, finished bool
	var finishErr error
	finish := func() error {
		if finished {
			return finishErr
		}
		finished = true
		// An attempted but unconfirmed commit may already have published.
		// Preserve ALL unknown private state; never call destructive Abort.
		if uncertainPublication {
			g.quarantineObject(stage)
			finishErr = ErrObjectCleanupUncertain
			return finishErr
		}
		if src != nil && src.Close() != nil {
			finishErr = ErrObjectCleanupUncertain
		}
		if stage != nil && stage.Abort() != nil {
			finishErr = ErrObjectCleanupUncertain
		}
		if finishErr == nil {
			finishErr = g.clearObjectFence(marker)
		}
		if finishErr != nil {
			g.quarantineObject(stage)
		}
		return finishErr
	}
	defer finish()
	e = check(func(a context.Context, j ObjectGrant) error {
		if input {
			d, src, e = g.objects.OpenInput(a, j)
		} else {
			d, stage, e = g.objects.BeginResult(a, j)
		}
		if e != nil || !d.valid() || (input && (src == nil || d.Ref != j.InputRef)) || (!input && (stage == nil || d.Bytes != r.ContentLength)) {
			return ErrForbidden
		}
		return nil
	})

	if e != nil {
		deny()
		return
	}
	sum := sha256.New()
	buf := make([]byte, objectChunk)
	left := d.Bytes
	if input {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.FormatInt(d.Bytes, 10))
		w.Header().Set("X-Content-SHA256", d.SHA256)
	}
	for left > 0 {
		n := int64(len(buf))
		if left < n {
			n = left
		}
		if check(nil) != nil {
			if input {
				panic(http.ErrAbortHandler)
			}
			deny()
			return
		}
		var count int
		if input {
			count, e = io.ReadFull(src, buf[:n])
		} else {
			count, e = io.ReadFull(r.Body, buf[:n])
		}
		if e != nil || int64(count) != n || ctx.Err() != nil {
			if input {
				panic(http.ErrAbortHandler)
			}
			deny()
			return
		}
		_, _ = sum.Write(buf[:count])
		left -= n
		if input {
			if check(nil) != nil {
				panic(http.ErrAbortHandler)
			}
			// Do not release the last chunk until the exact complete digest matches.
			if left == 0 {
				var extra [1]byte
				if hex.EncodeToString(sum.Sum(nil)) != d.SHA256 {
					panic(http.ErrAbortHandler)
				}
				if n, e := src.Read(extra[:]); n != 0 || e != io.EOF {
					panic(http.ErrAbortHandler)
				}
				if finish() != nil {
					panic(http.ErrAbortHandler)
				}
			}
			if check(nil) != nil {
				panic(http.ErrAbortHandler)
			}
			if _, e = w.Write(buf[:count]); e != nil {
				return
			}
		} else if check(func(context.Context, ObjectGrant) error {
			m, x := stage.Write(buf[:count])
			if x != nil || m != count {
				return ErrUnavailable
			}
			return nil
		}) != nil {
			deny()
			return
		}
	}
	if hex.EncodeToString(sum.Sum(nil)) != d.SHA256 {
		if input {
			panic(http.ErrAbortHandler)
		}
		deny()
		return
	}
	if input {
		if d.Bytes == 0 {
			var extra [1]byte
			if n, e := src.Read(extra[:]); n != 0 || e != io.EOF {
				panic(http.ErrAbortHandler)
			}
		}
		if finish() != nil {
			panic(http.ErrAbortHandler)
		}
		if check(nil) != nil {
			panic(http.ErrAbortHandler)
		}
		return
	}
	var extra [1]byte
	if n, e := r.Body.Read(extra[:]); n != 0 || e != io.EOF {
		deny()
		return
	}
	attempted := false
	if check(func(a context.Context, j ObjectGrant) error { attempted = true; return stage.Commit(a, j, d) }) != nil {
		if attempted {
			uncertainPublication = true
			_ = finish()
			denyWorker(w, r, ErrUnavailable)
		} else {
			deny()
		}
		return
	}
	// Commit returned success under current authority. Abort now only
	// releases private staging; do not make a 201 visible before cleanup.
	if finish() != nil {
		denyWorker(w, r, ErrUnavailable)
		return
	}
	w.WriteHeader(http.StatusCreated)
}
