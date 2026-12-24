//go:build linux

package offdevice

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"github.com/tommilevs/Mounvix/server/internal/peerprotocol"
	"github.com/tommilevs/Mounvix/server/internal/peertransport"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestWorkerClientEndToEndTLSFixture(t *testing.T) {
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	root, e := os.OpenRoot(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	worker, wk := workerTLSCert(t, "worker-a", "192.168.10.2:50100")
	local, lk := workerTLSCert(t, "coordinator", "192.168.10.3:50101")
	prefixes := []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24")}
	serverPair, e := peertransport.NewPair(local, worker, lk, prefixes)
	if e != nil {
		t.Fatal(e)
	}
	clientPair, e := peertransport.NewPair(worker, local, wk, prefixes)
	if e != nil {
		t.Fatal(e)
	}
	var now atomic.Int64
	now.Store(1000)
	p := &routeFixturePolicy{expected: WorkerIdentity{OwnerID: "owner", WorkerID: "worker-a", EndpointID: "endpoint-a"}, input: "fixture_input", result: []byte("synthetic disposable result")}
	p.workerAllowed.Store(true)
	p.aclAllowed.Store(true)
	opt := WorkerRouteOptions{Enabled: true, Enrollment: WorkerEnrollment{Identity: p.expected, Local: local.Peer, Worker: worker.Peer, Capabilities: []Capability{OCR}}, Transport: serverPair, Policy: p, BodyTimeout: 4 * time.Second, RequestsPerWindow: 40, Limits: Limits{MaxRecords: 8, MaxActive: 4, MaxLeases: 1, MaxPerWorkerLeases: 1, MaxAttempts: 2, LeaseTTL: 5 * time.Second, JobTTL: time.Minute, BaseBackoff: time.Second, MaxBackoff: 4 * time.Second, ReceiptTTL: 20 * time.Second}, Now: func() time.Time { return time.Unix(now.Load(), 0) }}
	srv := httptest.NewUnstartedServer(nil)
	defer srv.Close()
	srv.TLS = serverPair.ServerConfig()
	endpoint := srv.Listener.Addr().String()
	// Actual TLS connection only, with synthetic private registered addresses.
	// Production direct socket proof MUST reject fixture address mismatch.
	// No production path accepts this test-only mapping.
	factory := func(selection peertransport.Selection) peerprotocol.Auth {
		return func(r *http.Request) (peerprotocol.Binding, error) {
			if _, e := serverPair.ServerAuth(selection)(r); e == nil {
				t.Error("production socket auth accepted mismatched fixture")
				return peerprotocol.Binding{}, ErrForbidden
			}
			if r.TLS == nil || !r.TLS.HandshakeComplete || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.VerifiedChains) != 1 || len(r.TLS.VerifiedChains[0]) != 1 || !bytes.Equal(r.TLS.VerifiedChains[0][0].Raw, worker.CertificateDER) || len(r.TLS.PeerCertificates) != 1 || !bytes.Equal(r.TLS.PeerCertificates[0].Raw, worker.CertificateDER) {
				return peerprotocol.Binding{}, ErrForbidden
			}
			addr, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
			remote, e := netip.ParseAddrPort(r.RemoteAddr)
			if !ok || addr.String() != endpoint || e != nil || !remote.Addr().IsLoopback() {
				return peerprotocol.Binding{}, ErrForbidden
			}
			actor, batch, e := selection(r.Context(), worker.Peer, local.Peer)
			return peerprotocol.Binding{Local: local.Peer, Remote: worker.Peer, Actor: actor, Batch: batch}, e
		}
	}

	objects := &fixtureObjects{input: bytes.Repeat([]byte("disposable"), 9000), path: dir + "/worker-client-result", revoked: &p.aclAllowed}
	report := fixtureReport(objectDesc(p.input, objects.input))
	objects.result = report
	p.result = report
	probe := &clientInputProbe{fixtureObjects: objects, entered: make(chan struct{}), release: make(chan struct{})}
	opt.Objects = probe
	route, e := newDedicatedWorkerRoute(root, opt, factory)
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		srv.Close()
		if e := route.Close(); e != nil {
			t.Error("route not drained at fixture cleanup", e)
		}
	}()
	var releaseOnce sync.Once
	releaseInput := func() { releaseOnce.Do(func() { close(probe.release) }) }
	defer releaseInput()
	type requestEnd struct {
		method, path             string
		aborted, unexpectedPanic bool
	}
	ends := make(chan requestEnd, opt.RequestsPerWindow)
	await := func(method, path string, aborted bool) {
		t.Helper()
		select {
		case got := <-ends:
			// A successful GET may still hit the final post-body context
			// check after the client reads its verified Content-Length and
			// closes. The route has already verified the full digest and
			// finished cleanup before writing the last chunk. Only the
			// certified-body helper below permits this specific terminal abort.
			if got.method != method || got.path != path || got.unexpectedPanic ||
				(aborted && !got.aborted) ||
				(!aborted && got.aborted && method != http.MethodGet) {
				t.Fatalf("unexpected terminal fixture request: %+v", got)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("fixture handler did not return", method, path)
		}
	}
	awaitRead := func(l *WorkerClientLease) {
		t.Helper()
		await("GET", "/input", false)
		if !l.read || !workerObjectClean(root) {
			t.Fatal("successful GET lacked certified input or completed cleanup")
		}
	}
	var drop, hold, held atomic.Bool
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A TLS response or transport error does not imply the route's deferred
		// object cleanup and single-active-request release have completed.
		// Observe exact handler termination, including http.ErrAbortHandler.
		defer func() {
			x := recover()
			ends <- requestEnd{r.Method, r.URL.Path, x == http.ErrAbortHandler, x != nil && x != http.ErrAbortHandler}
			if x != nil {
				panic(x)
			}
		}()
		if hold.Load() && r.URL.Path == "/claim" {
			held.Store(true)
			select {
			case <-r.Context().Done():
			case <-time.After(2 * time.Second):
			}
			return
		}
		if r.Method == "PUT" && drop.Load() {
			capture := &dropWorkerReply{ResponseWriter: w}
			route.ServeHTTP(capture, r)
			if capture.status != 201 {
				t.Error("uncertain fixture not published")
			}
			h, ok := w.(http.Hijacker)
			if !ok {
				t.Error("no hijack")
				return
			}
			conn, _, e := h.Hijack()
			if e != nil {
				t.Error(e)
				return
			}
			_ = conn.Close()
			return
		}
		route.ServeHTTP(w, r)
	})
	srv.StartTLS()
	owner := context.WithValue(context.Background(), localOwnerKey{}, p)
	enqueue := func(key, path string) WorkerManifest {
		t.Helper()
		j, e := route.Enqueue(owner, Request{OwnerID: p.expected.OwnerID, WorkerID: p.expected.WorkerID, EndpointID: p.expected.EndpointID, Capability: OCR, InputRef: p.input, RequestKey: key})
		if e != nil {
			t.Fatal(e)
		}
		p.mu.Lock()
		objects.job = j.ID
		objects.path = dir + "/" + path
		p.mu.Unlock()
		return WorkerManifest{j.ID, OCR, objectDesc(p.input, objects.input), objectDesc("fixture_result", report)}
	}
	m := enqueue("client_one", "worker-client-result")
	authority := &clientFixtureAuthority{manifest: m, enrollment: opt.Enrollment}
	var dials atomic.Int32
	clientOpt := WorkerClientOptions{Enabled: true, SyntheticFixture: true, Enrollment: opt.Enrollment, Transport: clientPair, Authority: authority, Timeout: 3 * time.Second, Now: opt.Now, Dial: func(ctx context.Context, ep netip.AddrPort) (net.Conn, error) {
		if ep != local.Peer.Endpoint {
			return nil, ErrWorkerClient
		}
		dials.Add(1)
		return (&net.Dialer{}).DialContext(ctx, "tcp", endpoint)
	}}
	check := func(conn *tls.Conn) error {
		if clientPair.CheckClientConn(conn) == nil {
			t.Error("real production accepted mismatched loopback endpoint")
			return ErrWorkerClient
		}
		remote, e := netip.ParseAddrPort(conn.RemoteAddr().String())
		if e != nil || remote.String() != endpoint {
			return ErrWorkerClient
		}
		here, e := netip.ParseAddrPort(conn.LocalAddr().String())
		st := conn.ConnectionState()
		if e != nil || !here.Addr().IsLoopback() || !st.HandshakeComplete || st.Version != tls.VersionTLS13 || len(st.VerifiedChains) != 1 || len(st.VerifiedChains[0]) != 1 || !bytes.Equal(st.VerifiedChains[0][0].Raw, local.CertificateDER) {
			return ErrWorkerClient
		}
		return nil
	}
	for _, mut := range []func(*WorkerClientOptions){func(o *WorkerClientOptions) { o.Enabled = false }, func(o *WorkerClientOptions) { o.SyntheticFixture = false }, func(o *WorkerClientOptions) { o.Dial = nil }, func(o *WorkerClientOptions) { o.Authority = nil }, func(o *WorkerClientOptions) { o.Enrollment.Worker.Fingerprint[0] ^= 1 }} {
		x := clientOpt
		mut(&x)
		if _, e := NewWorkerClient(x); e == nil {
			t.Fatal("unsafe client accepted")
		}
	}
	realClient, e := NewWorkerClient(clientOpt)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = realClient.Claim(context.Background(), m, "wrong_socket"); e == nil {
		t.Fatal("accepted wrong production socket")
	}
	realClient.Close()
	short := clientOpt
	short.Timeout = 500 * time.Millisecond
	timeoutClient, e := newWorkerClient(short, check)
	if e != nil {
		t.Fatal(e)
	}
	hold.Store(true)
	started := time.Now()
	if _, e = timeoutClient.Claim(context.Background(), m, "deadline_claim"); e == nil || !held.Load() || time.Since(started) > 2*time.Second {
		t.Fatal("actual socket deadline not enforced")
	}
	await("POST", "/claim", false)
	hold.Store(false)
	timeoutClient.Close()
	stillQueued, e := route.Inspect(owner, m.JobID)
	if e != nil || stillQueued.Status != Queued {
		t.Fatal("timed out claim mutated queue")
	}
	client, e := newWorkerClient(clientOpt, check)
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	before := dials.Load()
	if _, e = client.Claim(cancelled, m, "cancelled"); e == nil || dials.Load() != before {
		t.Fatal("cancelled dial")
	}
	wrong := m
	wrong.Output.SHA256 = strings.Repeat("a", 64)
	if _, e = client.Claim(context.Background(), wrong, "bad_manifest"); e == nil {
		t.Fatal("bad manifest")
	}
	l, e := client.Claim(context.Background(), m, "claim_one")
	if e != nil {
		t.Fatal(e)
	}
	await("POST", "/claim", false)
	if strings.Contains(fmt.Sprintf("%+v %#v", l, l), l.token) {
		t.Fatal("lease redaction")
	}
	duplicate, e := newWorkerClient(clientOpt, check)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = duplicate.Claim(context.Background(), m, "claim_one"); !errors.Is(e, ErrConflict) {
		t.Fatal("claim token reissued")
	}
	await("POST", "/claim", false)
	defer duplicate.Close()
	now.Store(1001)
	if e = client.Heartbeat(context.Background(), l, 1); e != nil {
		t.Fatal(e)
	}
	await("POST", "/heartbeat", false)
	until := l.until
	now.Store(1002)
	if e = client.Heartbeat(context.Background(), l, 1); e != nil || !l.until.Equal(until) {
		t.Fatal("duplicate heartbeat renewed")
	}
	await("POST", "/heartbeat", false)
	if e = client.UploadFixture(context.Background(), l); e == nil {
		t.Fatal("upload before verified input")
	}
	authority.denied.Store(true)
	before = dials.Load()
	if e = client.ReadFixture(context.Background(), l); e == nil || dials.Load() != before {
		t.Fatal("revoked client policy dial")
	}
	authority.denied.Store(false)
	beforeJob, e := route.Inspect(owner, m.JobID)
	if e != nil {
		t.Fatal(e)
	}
	probe.corrupt.Store(true)
	readDone := make(chan error, 1)
	go func() { readDone <- client.ReadFixture(context.Background(), l) }()
	defer releaseInput()
	select {
	case <-probe.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("mismatch did not reach actual input reader")
	}
	// Deliberate concurrent request, not an accidental busy retry. It must
	// reach the route and refuse before claim/queue/receipt mutation.
	route.mu.Lock()
	admitted, active := route.requests, route.busy && route.objectActive
	limit := route.limit
	route.mu.Unlock()
	if !active || admitted >= limit {
		t.Fatal("fixture did not hold an active object request below the rate limit")
	}
	if _, e = duplicate.Claim(context.Background(), m, "busy_during_input"); !errors.Is(e, ErrBusy) {
		t.Fatal("concurrent route was not busy", e)
	}
	await("POST", "/claim", false)
	route.mu.Lock()
	unchanged := route.requests == admitted && route.busy && route.objectActive
	route.mu.Unlock()
	if !unchanged {
		t.Fatal("busy request mutated active admission")
	}
	releaseInput()
	select {
	case e = <-readDone:
		if !errors.Is(e, ErrWorkerClient) {
			t.Fatal("wrong mismatch failure", e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("mismatched input did not finish")
	}
	await("GET", "/input", true)
	probe.corrupt.Store(false)
	afterJob, e := route.Inspect(owner, m.JobID)
	if e != nil || !reflect.DeepEqual(beforeJob, afterJob) ||
		probe.opened.Load() != 1 || probe.closed.Load() != 1 ||
		probe.readBytes.Load() != int64(len(objects.input)) || l.read ||
		!workerObjectClean(root) {
		t.Fatal("mismatch or busy request changed queue, certified bytes, or retained authority")
	}
	for _, path := range []string{objects.path, objects.path + ".stage"} {
		if _, e := os.Lstat(path); !os.IsNotExist(e) {
			t.Fatal("mismatch published or staged output")
		}
	}
	before = dials.Load()
	if e = client.UploadFixture(context.Background(), l); !errors.Is(e, ErrWorkerClient) || dials.Load() != before {
		t.Fatal("mismatch permitted upload")
	}
	if e = client.ReadFixture(context.Background(), l); e != nil {
		t.Fatal(e)
	}
	awaitRead(l)
	if e = client.UploadFixture(context.Background(), l); e != nil {
		t.Fatal(e)
	}
	await("PUT", "/output", false)
	before = dials.Load()
	if e = client.UploadFixture(context.Background(), l); !errors.Is(e, ErrWorkerUncertain) || dials.Load() != before {
		t.Fatal("duplicate PUT attempted")
	}
	receipt, e := client.CompleteFixture(context.Background(), l)
	if e != nil || receipt.ResultSHA256 != m.Output.SHA256 {
		t.Fatal("receipt")
	}
	await("POST", "/result", false)
	again, e := client.CompleteFixture(context.Background(), l)
	if e != nil || again != receipt {
		t.Fatal("receipt retry not idempotent")
	}
	await("POST", "/result", false)
	b, e := os.ReadFile(objects.path)
	if e != nil || !bytes.Equal(b, report) {
		t.Fatal("output mismatch")
	}
	m2 := enqueue("client_two", "worker-client-uncertain")
	authority.manifest = m2
	l2, e := client.Claim(context.Background(), m2, "claim_two")
	if e != nil {
		t.Fatal(e)
	}
	await("POST", "/claim", false)
	if e = client.ReadFixture(context.Background(), l2); e != nil {
		t.Fatal(e)
	}
	awaitRead(l2)
	drop.Store(true)
	if e = client.UploadFixture(context.Background(), l2); !errors.Is(e, ErrWorkerUncertain) {
		t.Fatal("missing uncertainty")
	}
	await("PUT", "/output", false)
	drop.Store(false)
	before = dials.Load()
	if e = client.UploadFixture(context.Background(), l2); !errors.Is(e, ErrWorkerUncertain) || dials.Load() != before {
		t.Fatal("uncertain output retried")
	}
	if _, e = client.CompleteFixture(context.Background(), l2); !errors.Is(e, ErrWorkerUncertain) {
		t.Fatal("uncertain output completed")
	}
	b, e = os.ReadFile(objects.path)
	if e != nil || !bytes.Equal(b, report) {
		t.Fatal("uncertain published sentinel missing")
	}
	if _, e = route.Cancel(owner, m2.JobID); e != nil {
		t.Fatal(e)
	}
	client.Close()
	m3 := enqueue("client_three", "worker-client-expiry")
	authority.manifest = m3
	second, e := newWorkerClient(clientOpt, check)
	if e != nil {
		t.Fatal(e)
	}
	defer second.Close()
	l3, e := second.Claim(context.Background(), m3, "claim_three")
	if e != nil {
		t.Fatal(e)
	}
	await("POST", "/claim", false)
	now.Store(1015)
	before = dials.Load()
	if e = second.ReadFixture(context.Background(), l3); !errors.Is(e, ErrLeaseExpired) || dials.Load() != before {
		t.Fatal("expired input dial")
	}
	if e = second.Heartbeat(context.Background(), l3, 1); !errors.Is(e, ErrLeaseExpired) {
		t.Fatal("expired heartbeat")
	}
	if e = second.UploadFixture(context.Background(), l3); !errors.Is(e, ErrLeaseExpired) {
		t.Fatal("expired output")
	}
	oldToken := l3.token
	l4, e := second.Claim(context.Background(), m3, "claim_three_retry")
	if e != nil || l4 == l3 || l4.token == oldToken {
		t.Fatal("explicit expired lease retry")
	}
	await("POST", "/claim", false)
}

type clientInputProbe struct {
	*fixtureObjects
	corrupt          atomic.Bool
	entered, release chan struct{}
	opened, closed   atomic.Int32
	readBytes        atomic.Int64
}

func (a *clientInputProbe) OpenInput(ctx context.Context, grant ObjectGrant) (ObjectDescriptor, io.ReadCloser, error) {
	d, src, e := a.fixtureObjects.OpenInput(ctx, grant)
	if e != nil || !a.corrupt.Load() {
		return d, src, e
	}
	a.opened.Add(1)
	// Preserve the expected descriptor, but corrupt the actual bounded stream.
	// This exercises the server's full-digest abort, not merely a bad header.
	return d, &clientCorruptInput{ReadCloser: src, probe: a, ctx: ctx}, nil
}

type clientCorruptInput struct {
	io.ReadCloser
	probe *clientInputProbe
	ctx   context.Context
	reads int
}

func (r *clientCorruptInput) Read(p []byte) (int, error) {
	r.reads++
	if r.reads == 2 {
		close(r.probe.entered)
		select {
		case <-r.probe.release:
		case <-r.ctx.Done():
			return 0, r.ctx.Err()
		}
	}
	n, e := r.ReadCloser.Read(p)
	for i := 0; i < n; i++ {
		p[i] = 'x'
	}
	r.probe.readBytes.Add(int64(n))
	return n, e
}
func (r *clientCorruptInput) Close() error {
	defer r.probe.closed.Add(1)
	return r.ReadCloser.Close()
}

type clientFixtureAuthority struct {
	manifest   WorkerManifest
	enrollment WorkerEnrollment
	denied     atomic.Bool
}

func (p *clientFixtureAuthority) VerifyFixture(ctx context.Context, e WorkerEnrollment, m WorkerManifest) error {
	if ctx.Err() != nil || p.denied.Load() || m != p.manifest || e.Identity != p.enrollment.Identity || e.Local != p.enrollment.Local || e.Worker != p.enrollment.Worker {
		return ErrWorkerClient
	}
	return nil
}

type dropWorkerReply struct {
	http.ResponseWriter
	status int
}

func (w *dropWorkerReply) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *dropWorkerReply) WriteHeader(n int)           { w.status = n }
func (w *dropWorkerReply) Write(b []byte) (int, error) { return len(b), nil }
func TestWorkerClientStrictReply(t *testing.T) {
	for _, raw := range []string{
		"{\"job_id\":\"a\",\"job_id\":\"b\"}",
		"{\"JobID\":\"a\"}",
		"{\"receipt\":{\"Code\":\"ok\",\"Code\":\"ok\"}}",
		"{\"receipt\":{\"unknown\":\"a\"}}",
		"{\"lease_token\":null}",
		"{}{}",
	} {
		if _, e := decodeWorkerReply([]byte(raw)); e == nil {
			t.Fatal("malformed reply accepted")
		}
	}
}
