// Package peerprotocol is an unrouted adapter for an authenticated direct LAN
// transport. It never opens a listener, dials, discovers peers or relays traffic.
package peerprotocol

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/peerpair"
	"github.com/tommilevs/Mounvix/server/internal/peertransfer"
)

const (
	maxManifest = 128 << 10
	maxFiles    = 1024
	maxBytes    = int64(16) << 40
)

var ErrDenied = errors.New("peer protocol denied")

// Binding is derived only from authenticated transport and local peer registry.
// Remote must be the pinned sender and Local the pinned recipient. Actor and
// Batch are local authenticated selections, not sender-provided fields.
// Auth must verify actual TLS fingerprints, LAN endpoints and current local
// consent (including recipient actor and destination), not HTTP headers,
// remote address alone, or advertised peer IDs. No transport is installed here.
type Binding struct {
	Remote, Local peerpair.Peer
	Actor, Batch  string
}
type Auth func(*http.Request) (Binding, error)
type Receive func(context.Context, string, string, peerpair.Peer, string, []peertransfer.FileSpec, peertransfer.Source) (peertransfer.Receipt, error)
type Handler struct {
	auth    Auth
	receive Receive
	timeout time.Duration
	slots   chan struct{}
}

func New(auth Auth, receive Receive, timeout time.Duration) (*Handler, error) {
	if auth == nil || receive == nil || timeout <= 0 || timeout > 10*time.Minute {
		return nil, ErrDenied
	}
	return &Handler{auth: auth, receive: receive, timeout: timeout, slots: make(chan struct{}, 2)}, nil
}

// ConfirmLocal is a typed local UI operation, not a network route. Consent
// must be derived from an authenticated human action showing this exact
// pending peer/key/endpoint/comparison code. The currently authenticated
// sender actor is supplied by the UI, never an HTTP request field.
type Consent func(context.Context, peerpair.Pending) bool

func ConfirmLocal(ctx context.Context, m *peerpair.Manager, actor string, expected peerpair.Pending, consent Consent) (peerpair.Confirmed, error) {
	if m == nil || consent == nil {
		return peerpair.Confirmed{}, ErrDenied
	}
	actual, e := m.PendingForSender(ctx, actor, expected.ID)
	if e != nil || actual != expected || !consent(ctx, actual) {
		return peerpair.Confirmed{}, ErrDenied
	}
	return m.Confirm(ctx, actor, actual.ID, actual.Receiver, actual.ComparisonCode, true)
}

// The wire manifest is canonical encoding/json of []FileSpec. Sender commits
// the independent canonical digest from ManifestMetadata in pairing, and
// repeats it in X-Mounvix-Manifest-SHA256. Transfer body is the manifest bytes
// followed by exactly one big-endian uint64 length and exact bytes per file.
// The manifest length and grant are single headers, never URL parameters.
// The receiver controls final batch name through local policy; no sender path.
func one(h http.Header, k string) string {
	v := h.Values(k)
	if len(v) != 1 {
		return ""
	}
	return v[0]
}
func canonicalInt(s string) (int64, bool) {
	n, e := strconv.ParseInt(s, 10, 64)
	return n, e == nil && n >= 0 && strconv.FormatInt(n, 10) == s
}
func grantOK(s string) bool {
	b, e := base64.RawURLEncoding.DecodeString(s)
	return e == nil && len(b) == 32 && base64.RawURLEncoding.EncodeToString(b) == s
}
func deny(w http.ResponseWriter) { w.WriteHeader(http.StatusBadRequest) }
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// Unrouted; embedding must keep this handler separate from all public routers.
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if r.URL.Path != "/receive" || r.URL.RawQuery != "" || r.URL.RawPath != "" || r.URL.ForceQuery {
		deny(w)
		return
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	b, e := h.auth(r)
	if e != nil || b.Actor == "" || b.Batch == "" || b.Remote == b.Local || b.Remote.ID == "" || b.Local.ID == "" {
		deny(w)
		return
	}
	grant := one(r.Header, "X-Mounvix-Grant")
	n, ok := canonicalInt(one(r.Header, "X-Mounvix-Manifest-Length"))
	digest := one(r.Header, "X-Mounvix-Manifest-SHA256")
	if !grantOK(grant) || !ok || n <= 0 || n > maxManifest || len(digest) != 64 || one(r.Header, "Content-Type") != "application/octet-stream" || len(r.TransferEncoding) != 0 || r.ContentLength < n || r.ContentLength > maxBytes+maxManifest+8*maxFiles || r.Body == nil || len(r.Header.Values("Content-Encoding")) != 0 {
		deny(w)
		return
	}
	rc := http.NewResponseController(w)
	deadline := time.Now().Add(h.timeout)
	// Fail closed on writers which cannot enforce a blocked socket read deadline.
	if err := rc.SetReadDeadline(deadline); err != nil {
		deny(w)
		return
	}
	defer rc.SetReadDeadline(time.Time{})
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	body := http.MaxBytesReader(w, r.Body, r.ContentLength)
	defer body.Close()
	raw := make([]byte, n)
	if _, e = io.ReadFull(body, raw); e != nil {
		deny(w)
		return
	}
	var files []peertransfer.FileSpec
	if e = json.Unmarshal(raw, &files); e != nil || len(files) == 0 || len(files) > maxFiles {
		deny(w)
		return
	}
	// Canonical representation rejects duplicate/unknown fields, noncanonical
	// numbers and alternative array representations without a second parser.
	canonical, e := json.Marshal(files)
	if e != nil || !bytes.Equal(raw, canonical) {
		deny(w)
		return
	}
	meta, e := peertransfer.ManifestMetadata(files)
	if e != nil || hex.EncodeToString(meta.ManifestSHA256[:]) != digest || meta.Bytes > maxBytes || r.ContentLength != n+8*int64(len(files))+meta.Bytes {
		deny(w)
		return
	}
	source := &frames{body: body, binding: b, files: files, meta: meta}
	receipt, e := h.receive(ctx, b.Actor, grant, b.Remote, b.Batch, files, source)
	// Generic failure, never leak identifiers or raw error. Published uncertainty
	// is terminal and must never trigger automatic retry (including lost response).
	if receipt.Published {
		if e != nil || !receipt.DurabilityConfirmed || !source.finished {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.WriteHeader(http.StatusCreated)
		return
	}
	deny(w)
}

type frames struct {
	body     io.Reader
	binding  Binding
	files    []peertransfer.FileSpec
	meta     peerpair.Metadata
	next     int
	current  *io.LimitedReader
	finished bool
}

func (s *frames) matches(p peerpair.Permit) bool {
	return p.Sender == s.binding.Remote && p.Receiver == s.binding.Local && p.Metadata == s.meta
}
func (s *frames) Open(ctx context.Context, p peerpair.Permit, index int, spec peertransfer.FileSpec) (io.ReadCloser, error) {
	if ctx.Err() != nil || s.finished || !s.matches(p) || index != s.next || index >= len(s.files) || s.files[index] != spec || s.current != nil && s.current.N != 0 {
		return nil, ErrDenied
	}
	var head [8]byte
	if _, e := io.ReadFull(s.body, head[:]); e != nil || binary.BigEndian.Uint64(head[:]) != uint64(spec.Size) {
		return nil, ErrDenied
	}
	s.current = &io.LimitedReader{R: s.body, N: spec.Size}
	s.next++
	return io.NopCloser(s.current), nil
}
func (s *frames) Finish(ctx context.Context, p peerpair.Permit) error {
	if ctx.Err() != nil || s.finished || !s.matches(p) || s.next != len(s.files) || s.current == nil || s.current.N != 0 {
		return ErrDenied
	}
	var extra [1]byte
	n, e := io.ReadFull(s.body, extra[:])
	if n != 0 || !errors.Is(e, io.EOF) {
		return ErrDenied
	}
	s.finished = true
	return nil
}
