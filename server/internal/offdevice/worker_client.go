package offdevice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/peertransport"
)

var ErrWorkerClient = errors.New("off-device fixture client denied")
var ErrWorkerUncertain = errors.New("off-device publication uncertain; do not retry output")

// WorkerManifest must come from independently provisioned disposable fixture
// registry, never from a network-supplied job or arbitrary file/path. This
// client implements ONLY a deterministic SHA256/length report, not any actual
// OCR, AI, face or video processing. No fallback to router computation.
type WorkerManifest struct {
	JobID         string
	Capability    Capability
	Input, Output ObjectDescriptor
}

func fixtureReport(input ObjectDescriptor) []byte {
	return []byte(fmt.Sprintf("sha256=%s\nbytes=%d\n", input.SHA256, input.Bytes))
}
func validFixtureManifest(m WorkerManifest) bool {
	if !hexString(m.JobID, 16) || !validCapability(m.Capability) || !m.Input.valid() || !m.Output.valid() || m.Input.Ref == m.Output.Ref {
		return false
	}
	report := fixtureReport(m.Input)
	h := sha256.Sum256(report)
	return m.Output.Bytes == int64(len(report)) && m.Output.SHA256 == hex.EncodeToString(h[:])
}

// WorkerFixtureAuthority independently verifies the current enrolled worker
// and exact provisioned disposable manifest on every operation. No automatic
// trust or execution based on claim response. It must not reenter this client.
type WorkerFixtureAuthority interface {
	VerifyFixture(context.Context, WorkerEnrollment, WorkerManifest) error
}

// WorkerDial is explicit caller-provided direct LAN socket acquisition. It
// receives only the immutable registered endpoint. The client itself performs
// pinned TLS and verifies exact local/remote socket before sending any bytes.
// No default dial function, DNS, proxy, relay or external endpoint.
type WorkerDial func(context.Context, netip.AddrPort) (net.Conn, error)
type WorkerClientOptions struct {
	Enabled, SyntheticFixture bool
	Enrollment                WorkerEnrollment
	Transport                 *peertransport.Pair
	Dial                      WorkerDial
	Authority                 WorkerFixtureAuthority
	Timeout                   time.Duration
	Now                       func() time.Time
}
type WorkerClient struct {
	mu        sync.Mutex
	closed    bool
	opt       WorkerClientOptions
	http      *http.Client
	transport *http.Transport
	origin    string
	active    *WorkerClientLease
}
type WorkerClientLease struct {
	owner                                               *WorkerClient
	manifest                                            WorkerManifest
	token                                               string
	until, expiry                                       time.Time
	seq                                                 uint32
	read, putAttempted, uploaded, resultAttempted, done bool
}

func (*WorkerClientLease) String() string   { return "[redacted worker lease]" }
func (*WorkerClientLease) GoString() string { return "[redacted worker lease]" }
func NewWorkerClient(o WorkerClientOptions) (*WorkerClient, error) {
	if o.Transport == nil {
		return nil, ErrWorkerClient
	}
	return newWorkerClient(o, o.Transport.CheckClientConn)
}

// Private fixture hook: production always checks registered direct socket;
// test-only loopback mapping still uses real pinned mutual TLS.
func newWorkerClient(o WorkerClientOptions, check func(*tls.Conn) error) (*WorkerClient, error) {
	e := o.Enrollment.copy()
	w := e.Identity
	if !o.Enabled || !o.SyntheticFixture || o.Transport == nil || o.Dial == nil || o.Authority == nil || check == nil || o.Timeout <= 0 || o.Timeout > 15*time.Second || !validOpaque(w.OwnerID) || !validOpaque(w.WorkerID) || !validOpaque(w.EndpointID) || e.Worker.ID != w.WorkerID || !o.Transport.MatchesPeers(e.Worker, e.Local) || len(e.Capabilities) < 1 || len(e.Capabilities) > 4 {
		return nil, ErrWorkerClient
	}
	seen := map[Capability]bool{}
	for _, c := range e.Capabilities {
		if !validCapability(c) || seen[c] {
			return nil, ErrWorkerClient
		}
		seen[c] = true
	}
	o.Enrollment = e
	if o.Now == nil {
		o.Now = time.Now
	}
	endpoint := e.Local.Endpoint
	config := o.Transport.ClientConfig()
	tr := &http.Transport{DisableKeepAlives: true, DisableCompression: true, MaxConnsPerHost: 1, MaxResponseHeaderBytes: 8192, ResponseHeaderTimeout: o.Timeout, TLSHandshakeTimeout: o.Timeout, TLSClientConfig: config.Clone()}
	tr.DialContext = func(context.Context, string, string) (net.Conn, error) { return nil, ErrWorkerClient }
	tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network != "tcp" || addr != endpoint.String() || ctx.Err() != nil {
			return nil, ErrWorkerClient
		}
		raw, e := o.Dial(ctx, endpoint)
		if e != nil || raw == nil {
			if raw != nil {
				_ = raw.Close()
			}
			return nil, ErrWorkerClient
		}
		conn := tls.Client(raw, config.Clone())
		if e = conn.HandshakeContext(ctx); e != nil || check(conn) != nil {
			_ = conn.Close()
			return nil, ErrWorkerClient
		}
		return conn, nil
	}
	client := &http.Client{Transport: tr, Timeout: o.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &WorkerClient{opt: o, http: client, transport: tr, origin: "https://" + endpoint.String()}, nil
}
func (c *WorkerClient) Close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	if c.active != nil {
		c.active.token = ""
		c.active = nil
	}
	c.transport.CloseIdleConnections()
}
func (c *WorkerClient) verify(ctx context.Context, m WorkerManifest) error {
	if c == nil || c.closed || ctx == nil || ctx.Err() != nil || !validFixtureManifest(m) || !c.opt.Enrollment.allows(m.Capability) || c.opt.Authority.VerifyFixture(ctx, c.opt.Enrollment.copy(), m) != nil {
		return ErrWorkerClient
	}
	return nil
}
func (c *WorkerClient) lock() error {
	if c == nil || !c.mu.TryLock() {
		return ErrBusy
	}
	return nil
}
func (c *WorkerClient) leaseOK(ctx context.Context, l *WorkerClientLease, receiptRetry bool) error {
	if l == nil || l.owner != c || c.active != l || !hexString(l.token, 32) || c.verify(ctx, l.manifest) != nil {
		return ErrWorkerClient
	}
	now := c.opt.Now()
	if !now.Before(l.expiry) || (!receiptRetry && !now.Before(l.until)) {
		return ErrLeaseExpired
	}
	return nil
}
func (c *WorkerClient) deadline(ctx context.Context, l *WorkerClientLease, receiptRetry bool) (context.Context, context.CancelFunc) {
	ttl := c.opt.Timeout
	if l != nil {
		until := l.until
		if receiptRetry {
			until = l.expiry
		}
		if d := until.Sub(c.opt.Now()); d < ttl {
			ttl = d
		}
	}
	return context.WithTimeout(ctx, ttl)
}
func clientStatus(code int) error {
	switch code {
	case 204:
		return ErrNoWork
	case 403:
		return ErrForbidden
	case 404:
		return ErrNotFound
	case 409:
		return ErrConflict
	case 429:
		return ErrBusy
	default:
		return ErrWorkerClient
	}
}
func (c *WorkerClient) request(ctx context.Context, method, path string, body []byte, l *WorkerClientLease) (*http.Response, error) {
	var r *http.Request
	var e error
	if body == nil {
		r, e = http.NewRequestWithContext(ctx, method, c.origin+path, nil)
	} else {
		r, e = http.NewRequestWithContext(ctx, method, c.origin+path, bytes.NewReader(body))
	}
	if e != nil {
		return nil, ErrWorkerClient
	}
	// Never recreate a request body or retry an uncertain socket publication.
	r.GetBody = nil
	if method == "POST" {
		r.Header.Set("Content-Type", "application/json")
	}
	if method == "PUT" {
		r.Header.Set("Content-Type", "application/octet-stream")
	}
	if l != nil && (method == "GET" || method == "PUT") {
		r.Header.Set("X-Mounvix-Job", l.manifest.JobID)
		r.Header.Set("X-Mounvix-Lease", l.token)
		r.Header.Set("X-Mounvix-Capability", string(l.manifest.Capability))
	}
	resp, e := c.http.Do(r)
	if e != nil || resp == nil {
		if resp != nil {
			_ = resp.Body.Close()
		}
		return nil, ErrWorkerClient
	}
	if resp.TLS == nil || !resp.TLS.HandshakeComplete || resp.TLS.Version != tls.VersionTLS13 || len(resp.Header.Values("Content-Encoding")) != 0 || resp.Header.Get("Cache-Control") != "no-store" {
		resp.Body.Close()
		return nil, ErrWorkerClient
	}
	return resp, nil
}

// Strict unique exact fields including nested receipt. Never return raw
// response or transport errors; tokens remain private and unlogged.
func strictFields(raw []byte, targets map[string]any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	t, e := d.Token()
	if e != nil || t != json.Delim('{') {
		return ErrWorkerClient
	}
	seen := map[string]bool{}
	for d.More() {
		t, e = d.Token()
		key, ok := t.(string)
		target, allowed := targets[key]
		if e != nil || !ok || !allowed || seen[key] {
			return ErrWorkerClient
		}
		seen[key] = true
		var value json.RawMessage
		if e = d.Decode(&value); e != nil || string(value) == "null" {
			return ErrWorkerClient
		}
		if e = json.Unmarshal(value, target); e != nil {
			return ErrWorkerClient
		}
	}
	if t, e = d.Token(); e != nil || t != json.Delim('}') {
		return ErrWorkerClient
	}
	if _, e = d.Token(); !errors.Is(e, io.EOF) {
		return ErrWorkerClient
	}
	return nil
}
func decodeWorkerReply(raw []byte) (controlReply, error) {
	var v controlReply
	var receipt json.RawMessage
	if e := strictFields(raw, map[string]any{"job_id": &v.JobID, "capability": &v.Capability, "input_ref": &v.InputRef, "status": &v.Status, "lease_until": &v.LeaseUntil, "expires_at": &v.ExpiresAt, "sequence": &v.Sequence, "lease_token": &v.Token, "receipt": &receipt}); e != nil {
		return controlReply{}, e
	}
	if len(receipt) > 0 {
		var r Receipt
		if e := strictFields(receipt, map[string]any{"Code": &r.Code, "ResultRef": &r.ResultRef, "ResultSHA256": &r.ResultSHA256, "ResultBytes": &r.ResultBytes, "FinishedAt": &r.FinishedAt}); e != nil {
			return controlReply{}, e
		}
		v.Receipt = &r
	}
	return v, nil
}
func (c *WorkerClient) control(ctx context.Context, path string, fields map[string]any) (controlReply, error) {
	b, e := json.Marshal(fields)
	if e != nil || len(b) > maxControlBody {
		return controlReply{}, ErrWorkerClient
	}
	resp, e := c.request(ctx, "POST", path, b, nil)
	if e != nil {
		return controlReply{}, e
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return controlReply{}, clientStatus(resp.StatusCode)
	}
	if resp.Header.Get("Content-Type") != "application/json" || resp.ContentLength > 8192 {
		return controlReply{}, ErrWorkerClient
	}
	body, e := io.ReadAll(io.LimitReader(resp.Body, 8193))
	if e != nil || len(body) > 8192 {
		return controlReply{}, ErrWorkerClient
	}
	return decodeWorkerReply(body)
}
func (c *WorkerClient) Claim(ctx context.Context, m WorkerManifest, key string) (*WorkerClientLease, error) {
	if e := c.lock(); e != nil {
		return nil, e
	}
	defer c.mu.Unlock()
	if c.verify(ctx, m) != nil || !validOpaque(key) {
		return nil, ErrWorkerClient
	}
	if c.active != nil {
		if !c.active.done && c.active.putAttempted {
			return nil, ErrWorkerUncertain
		}
		if !c.active.done && c.opt.Now().Before(c.active.until) {
			return nil, ErrBusy
		}
		c.active.token = ""
		c.active = nil
	}
	req, cancel := c.deadline(ctx, nil, false)
	defer cancel()
	v, e := c.control(req, "/claim", map[string]any{"capability": m.Capability, "claim_key": key})
	if e != nil {
		return nil, e
	}
	now := c.opt.Now()
	if v.JobID != m.JobID || v.Capability != m.Capability || v.InputRef != m.Input.Ref || v.Status != Leased || !hexString(v.Token, 32) || v.LeaseUntil == nil || v.ExpiresAt == nil || v.Receipt != nil || v.Sequence != 0 || !now.Before(*v.LeaseUntil) || v.LeaseUntil.After(*v.ExpiresAt) || v.LeaseUntil.After(now.Add(time.Hour)) || v.ExpiresAt.After(now.Add(30*24*time.Hour)) {
		return nil, ErrWorkerClient
	}
	l := &WorkerClientLease{owner: c, manifest: m, token: v.Token, until: *v.LeaseUntil, expiry: *v.ExpiresAt}
	c.active = l
	return l, nil
}
func (c *WorkerClient) Heartbeat(ctx context.Context, l *WorkerClientLease, seq uint32) error {
	if e := c.lock(); e != nil {
		return e
	}
	defer c.mu.Unlock()
	if e := c.leaseOK(ctx, l, false); e != nil {
		return e
	}
	if l.done || l.putAttempted || seq == 0 || seq > maxHeartbeatSeq || (seq != l.seq && seq != l.seq+1) {
		return ErrWorkerClient
	}
	req, cancel := c.deadline(ctx, l, false)
	defer cancel()
	v, e := c.control(req, "/heartbeat", map[string]any{"capability": l.manifest.Capability, "job_id": l.manifest.JobID, "lease_token": l.token, "sequence": seq})
	if e != nil {
		return e
	}
	if v.JobID != l.manifest.JobID || v.Capability != l.manifest.Capability || v.Status != Leased || v.Token != "" || v.InputRef != "" || v.Receipt != nil || v.Sequence != seq || v.ExpiresAt == nil || !v.ExpiresAt.Equal(l.expiry) || v.LeaseUntil == nil || v.LeaseUntil.Before(l.until) || v.LeaseUntil.After(l.expiry) || !c.opt.Now().Before(*v.LeaseUntil) || (seq == l.seq && !v.LeaseUntil.Equal(l.until)) {
		return ErrWorkerClient
	}
	l.until = *v.LeaseUntil
	l.seq = seq
	return nil
}

// ReadFixture streams and verifies only digest/length. No local file creation,
// no input retained, no processing. Failure does not enable output.
func (c *WorkerClient) ReadFixture(ctx context.Context, l *WorkerClientLease) error {
	if e := c.lock(); e != nil {
		return e
	}
	defer c.mu.Unlock()
	if e := c.leaseOK(ctx, l, false); e != nil {
		return e
	}
	if l.done || l.putAttempted {
		return ErrWorkerClient
	}
	l.read = false
	req, cancel := c.deadline(ctx, l, false)
	defer cancel()
	resp, e := c.request(req, "GET", "/input", nil, l)
	if e != nil {
		return e
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return clientStatus(resp.StatusCode)
	}
	d := l.manifest.Input
	hashes := resp.Header.Values("X-Content-SHA256")
	if resp.Header.Get("Content-Type") != "application/octet-stream" || len(hashes) != 1 || hashes[0] != d.SHA256 || resp.ContentLength != d.Bytes || len(resp.TransferEncoding) != 0 {
		return ErrWorkerClient
	}
	h := sha256.New()
	n, e := io.CopyBuffer(h, io.LimitReader(resp.Body, d.Bytes+1), make([]byte, objectChunk))
	if e != nil || n != d.Bytes || hex.EncodeToString(h.Sum(nil)) != d.SHA256 || c.leaseOK(ctx, l, false) != nil {
		return ErrWorkerClient
	}
	l.read = true
	return nil
}

// UploadFixture sends only the independently expected deterministic report.
// Mark attempt before sending: any uncertain result permanently disallows a
// second PUT for this lease; use owner reconciliation instead of silent retry.
func (c *WorkerClient) UploadFixture(ctx context.Context, l *WorkerClientLease) error {
	if e := c.lock(); e != nil {
		return e
	}
	defer c.mu.Unlock()
	if e := c.leaseOK(ctx, l, false); e != nil {
		return e
	}
	if !l.read && !l.putAttempted {
		return ErrWorkerClient
	}
	if l.done || l.putAttempted {
		return ErrWorkerUncertain
	}
	l.putAttempted = true
	req, cancel := c.deadline(ctx, l, false)
	defer cancel()
	resp, e := c.request(req, "PUT", "/output", fixtureReport(l.manifest.Input), l)
	if e != nil {
		return ErrWorkerUncertain
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		return ErrWorkerUncertain
	}
	b, e := io.ReadAll(io.LimitReader(resp.Body, 1))
	if e != nil || len(b) != 0 {
		return ErrWorkerUncertain
	}
	l.uploaded = true
	return nil
}

// CompleteFixture permits explicit same-metadata idempotent receipt retry
// after known PUT success. No retry of claim or upload occurs automatically.
func (c *WorkerClient) CompleteFixture(ctx context.Context, l *WorkerClientLease) (Receipt, error) {
	if e := c.lock(); e != nil {
		return Receipt{}, e
	}
	defer c.mu.Unlock()
	retry := l != nil && l.resultAttempted
	if e := c.leaseOK(ctx, l, retry); e != nil {
		return Receipt{}, e
	}
	if !l.uploaded {
		return Receipt{}, ErrWorkerUncertain
	}
	l.resultAttempted = true
	req, cancel := c.deadline(ctx, l, retry)
	defer cancel()
	d := l.manifest.Output
	v, e := c.control(req, "/result", map[string]any{"capability": l.manifest.Capability, "job_id": l.manifest.JobID, "lease_token": l.token, "outcome": Success, "result_ref": d.Ref, "sha256": d.SHA256, "bytes": d.Bytes})
	if e != nil {
		return Receipt{}, e
	}
	if v.JobID != l.manifest.JobID || v.Capability != l.manifest.Capability || v.Status != Succeeded || v.Token != "" || v.InputRef != "" || v.Sequence != 0 || v.LeaseUntil != nil || v.ExpiresAt == nil || !v.ExpiresAt.Equal(l.expiry) || v.Receipt == nil || v.Receipt.Code != CodeOK || v.Receipt.ResultRef != d.Ref || v.Receipt.ResultSHA256 != d.SHA256 || v.Receipt.ResultBytes != d.Bytes || v.Receipt.FinishedAt.IsZero() {
		return Receipt{}, ErrWorkerClient
	}
	l.done = true
	return *v.Receipt, nil
}
