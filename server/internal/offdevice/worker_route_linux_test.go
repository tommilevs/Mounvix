//go:build linux

package offdevice

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/peerpair"
	"github.com/tommilevs/Mounvix/server/internal/peerprotocol"
	"github.com/tommilevs/Mounvix/server/internal/peertransport"
)

type localOwnerKey struct{}
type workerGrantKey struct{}
type ownerGrantKey struct{}
type routeFixturePolicy struct {
	mu                        sync.Mutex
	workerAllowed, aclAllowed atomic.Bool
	verifyCalls               atomic.Int32
	expected                  WorkerIdentity
	input                     string
	result                    []byte
}

func (p *routeFixturePolicy) VerifyWorker(_ context.Context, e WorkerEnrollment) error {
	if !p.workerAllowed.Load() || e.Identity != p.expected {
		return ErrForbidden
	}
	return nil
}
func (p *routeFixturePolicy) WithWorkerGrant(ctx context.Context, e WorkerEnrollment, fn func(context.Context) error) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.VerifyWorker(ctx, e) != nil {
		return ErrForbidden
	}
	return fn(context.WithValue(ctx, workerGrantKey{}, p))
}
func (p *routeFixturePolicy) WithOwnerGrant(ctx context.Context, fn func(context.Context) error) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if ctx.Value(localOwnerKey{}) != p {
		return ErrForbidden
	}
	return fn(context.WithValue(ctx, ownerGrantKey{}, p))
}
func (p *routeFixturePolicy) AuthorizeWorker(ctx context.Context, a Access) error {
	if p.mu.TryLock() {
		p.mu.Unlock()
		return ErrForbidden
	}
	if ctx.Value(workerGrantKey{}) != p || !p.aclAllowed.Load() || a.OwnerID != p.expected.OwnerID || a.WorkerID != p.expected.WorkerID || a.EndpointID != p.expected.EndpointID || a.Capability != OCR || a.InputRef != "" && a.InputRef != p.input || a.ResultRef != "" && a.ResultRef != "fixture_result" {
		return ErrForbidden
	}
	return nil
}
func (p *routeFixturePolicy) AuthorizeOwner(ctx context.Context, a Access) error {
	if p.mu.TryLock() {
		p.mu.Unlock()
		return ErrForbidden
	}
	if ctx.Value(ownerGrantKey{}) != p || a.OwnerID != p.expected.OwnerID || a.InputRef != p.input {
		return ErrForbidden
	}
	return nil
}
func (p *routeFixturePolicy) VerifyResult(ctx context.Context, a Access) error {
	if p.AuthorizeWorker(ctx, a) != nil {
		return ErrForbidden
	}
	p.verifyCalls.Add(1)
	sum := sha256.Sum256(p.result)
	if a.ResultRef != "fixture_result" || a.ResultSHA256 != hex.EncodeToString(sum[:]) || a.ResultBytes != int64(len(p.result)) {
		return ErrForbidden
	}
	return nil
}
func workerTLSCert(t *testing.T, name, endpoint string) (peertransport.Enrollment, tls.Certificate) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	pub, e := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if e != nil {
		t.Fatal(e)
	}
	peer := peerpair.Peer{ID: name, Endpoint: netip.MustParseAddrPort(endpoint), Fingerprint: sha256.Sum256(pub)}
	uri, e := url.Parse(peertransport.IdentityURI(peer))
	if e != nil {
		t.Fatal(e)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IP(peer.Endpoint.Addr().AsSlice())}, URIs: []*url.URL{uri}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	der, e := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	return peertransport.Enrollment{Peer: peer, CertificateDER: der}, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
func TestDedicatedWorkerRouteTLSFixture(t *testing.T) {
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
	opt := WorkerRouteOptions{Enabled: true, Enrollment: WorkerEnrollment{Identity: p.expected, Local: local.Peer, Worker: worker.Peer, Capabilities: []Capability{OCR}}, Transport: serverPair, Policy: p, BodyTimeout: time.Second, RequestsPerWindow: 40, Limits: Limits{MaxRecords: 8, MaxActive: 4, MaxLeases: 1, MaxPerWorkerLeases: 1, MaxAttempts: 2, LeaseTTL: 5 * time.Second, JobTTL: time.Minute, BaseBackoff: time.Second, MaxBackoff: 4 * time.Second, ReceiptTTL: 20 * time.Second}, Now: func() time.Time { return time.Unix(now.Load(), 0) }}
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
	off := opt
	off.Enabled = false
	if _, e = NewDedicatedWorkerRoute(root, off); e == nil {
		t.Fatal("default enabled")
	}
	absent := opt
	absent.Policy = nil
	if _, e = NewDedicatedWorkerRoute(root, absent); e == nil {
		t.Fatal("missing ACL accepted")
	}
	route, e := newDedicatedWorkerRoute(root, opt, factory)
	if e != nil {
		t.Fatal(e)
	}
	defer route.Close()
	if _, e = newDedicatedWorkerRoute(root, opt, factory); !errors.Is(e, ErrBusy) {
		t.Fatal("duplicate queue owner accepted")
	}
	srv.Config.Handler = route
	srv.StartTLS()
	tr := &http.Transport{TLSClientConfig: clientPair.ClientConfig()}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 3 * time.Second}
	owner := context.WithValue(context.Background(), localOwnerKey{}, p)
	req := Request{OwnerID: p.expected.OwnerID, WorkerID: p.expected.WorkerID, EndpointID: p.expected.EndpointID, Capability: OCR, InputRef: p.input, RequestKey: "fixture_one"}
	if _, e = route.Enqueue(context.Background(), req); e == nil {
		t.Fatal("anonymous enqueue")
	}
	j, e := route.Enqueue(owner, req)
	if e != nil {
		t.Fatal(e)
	}
	call := func(path, body string, want int) controlReply {
		t.Helper()
		r, e := http.NewRequest("POST", srv.URL+path, strings.NewReader(body))
		if e != nil {
			t.Fatal(e)
		}
		r.Header.Set("Content-Type", "application/json")
		resp, e := client.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer resp.Body.Close()
		data, e := io.ReadAll(io.LimitReader(resp.Body, 8192))
		if e != nil {
			t.Fatal(e)
		}
		if resp.StatusCode != want || resp.Header.Get("Cache-Control") != "no-store" || bytes.Contains(data, []byte(dir)) {
			t.Fatalf("status %d expected %d or unsafe response", resp.StatusCode, want)
		}
		var v controlReply
		if want == 200 {
			if e = json.Unmarshal(data, &v); e != nil {
				t.Fatal(e)
			}
		} else if bytes.Contains(data, []byte("lease_token")) {
			t.Fatal("unexpected credential")
		}
		return v
	}
	plain := httptest.NewRequest("POST", "http://fixture/claim", strings.NewReader("{}"))
	plain.Header.Set("X-Forwarded-Proto", "https")
	rec := httptest.NewRecorder()
	route.ServeHTTP(rec, plain)
	if rec.Code != 403 {
		t.Fatal("forwarded TLS spoof")
	}
	// A real unauthenticated TLS client must not reach route.
	noClient := clientPair.ClientConfig()
	noClient.Certificates = nil
	badTransport := &http.Transport{TLSClientConfig: noClient}
	defer badTransport.CloseIdleConnections()
	bad := &http.Client{Transport: badTransport, Timeout: 3 * time.Second}
	badResponse, e := bad.Post(srv.URL+"/claim", "application/json", strings.NewReader("{}"))
	if badResponse != nil {
		badResponse.Body.Close()
	}
	if e == nil {
		t.Fatal("no-client handshake accepted")
	}
	claimBody := "{\"capability\":\"ocr\",\"claim_key\":\"fixture-claim\"}"
	call("/claim", "{\"capability\":\"ai\",\"claim_key\":\"wrong\"}", 403)
	call("/claim", "{\"capability\":\"ocr\",\"claim_key\":\"x\",\"worker_id\":\"fake\"}", 400)
	p.workerAllowed.Store(false)
	call("/claim", claimBody, 403)
	p.workerAllowed.Store(true)
	l := call("/claim", claimBody, 200)
	if l.JobID != j.ID || l.InputRef != p.input || !hexString(l.Token, 32) {
		t.Fatal("invalid lease")
	}
	call("/claim", claimBody, 409)
	hb := func(seq int) string {
		return fmt.Sprintf("{\"capability\":\"ocr\",\"job_id\":%q,\"lease_token\":%q,\"sequence\":%d}", j.ID, l.Token, seq)
	}
	p.aclAllowed.Store(false)
	call("/heartbeat", hb(1), 403)
	p.aclAllowed.Store(true)
	call("/heartbeat", hb(1), 200)
	sum := sha256.Sum256(p.result)
	digest := hex.EncodeToString(sum[:])
	result := func(sha string, n int) string {
		return fmt.Sprintf("{\"capability\":\"ocr\",\"job_id\":%q,\"lease_token\":%q,\"outcome\":\"success\",\"result_ref\":\"fixture_result\",\"sha256\":%q,\"bytes\":%d}", j.ID, l.Token, sha, n)
	}
	call("/result", result(strings.Repeat("a", 64), len(p.result)), 403)
	p.aclAllowed.Store(false)
	call("/result", result(digest, len(p.result)), 403)
	p.aclAllowed.Store(true)
	first := call("/result", result(digest, len(p.result)), 200)
	if first.Receipt == nil || first.Receipt.ResultSHA256 != digest || first.Receipt.ResultBytes != int64(len(p.result)) {
		t.Fatal("unverified result")
	}
	again := call("/result", result(digest, len(p.result)), 200)
	if again.Receipt == nil || !again.Receipt.FinishedAt.Equal(first.Receipt.FinishedAt) || p.verifyCalls.Load() != 2 {
		t.Fatal("not idempotent")
	}
	call("/result", result(strings.Repeat("b", 64), len(p.result)), 409)
	p.aclAllowed.Store(false)
	call("/result", result(digest, len(p.result)), 403)
	p.aclAllowed.Store(true)
	// Second claim expires; lease cannot renew or complete.
	req.RequestKey = "fixture_two"
	next, e := route.Enqueue(owner, req)
	if e != nil {
		t.Fatal(e)
	}
	l2 := call("/claim", "{\"capability\":\"ocr\",\"claim_key\":\"fixture-claim-two\"}", 200)
	if l2.JobID != next.ID {
		t.Fatal("wrong job")
	}
	now.Store(1006)
	call("/heartbeat", fmt.Sprintf("{\"capability\":\"ocr\",\"job_id\":%q,\"lease_token\":%q,\"sequence\":1}", next.ID, l2.Token), 409)
	call("/result", fmt.Sprintf("{\"capability\":\"ocr\",\"job_id\":%q,\"lease_token\":%q,\"outcome\":\"failure\"}", next.ID, l2.Token), 409)
	// Only hashes persist, never raw bearer tokens or object bytes.
	disk, e := os.ReadFile(dir + "/" + stateName)
	if e != nil || bytes.Contains(disk, []byte(l.Token)) || bytes.Contains(disk, []byte(l2.Token)) || bytes.Contains(disk, p.result) {
		t.Fatal("raw data persisted")
	}
	route.mu.Lock()
	route.busy = true
	route.mu.Unlock()
	if e = route.Close(); !errors.Is(e, ErrBusy) {
		t.Fatal("busy close")
	}
	call("/claim", "{\"capability\":\"ocr\",\"claim_key\":\"closed\"}", 503)
	route.mu.Lock()
	route.busy = false
	route.mu.Unlock()
	if e = route.Close(); e != nil {
		t.Fatal(e)
	}
	call("/claim", "{\"capability\":\"ocr\",\"claim_key\":\"closed\"}", 503)
	// Reopen state only after close, no active writer clash.
	reopened, e := newDedicatedWorkerRoute(root, opt, factory)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	known, e := reopened.Inspect(owner, j.ID)
	if e != nil || known.Status != Succeeded || known.Receipt == nil || known.Receipt.ResultSHA256 != digest {
		t.Fatal("durable receipt lost")
	}
}

func TestDedicatedQueueLockRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	sentinel := dir + "/sentinel"
	if e := os.WriteFile(sentinel, []byte("fixture"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink("sentinel", dir+"/"+workerRouteLock); e != nil {
		t.Fatal(e)
	}
	root, e := os.OpenRoot(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	if f, e := lockWorkerRoute(root); e == nil {
		f.Close()
		t.Fatal("symlink lock accepted")
	}
	data, e := os.ReadFile(sentinel)
	if e != nil || string(data) != "fixture" {
		t.Fatal("sentinel changed")
	}
}

func TestDedicatedWorkerObjectTransferTLSFixture(t *testing.T) {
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

	objects := &fixtureObjects{input: bytes.Repeat([]byte("disposable"), 9000), result: []byte("synthetic disposable result"), path: dir + "/fixed-result", revoked: &p.aclAllowed}
	opt.Objects = objects
	route, e := newDedicatedWorkerRoute(root, opt, factory)
	if e != nil {
		t.Fatal(e)
	}
	defer route.Close()
	srv.Config.Handler = route
	srv.StartTLS()
	tr := &http.Transport{TLSClientConfig: clientPair.ClientConfig()}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 6 * time.Second}
	owner := context.WithValue(context.Background(), localOwnerKey{}, p)
	j, e := route.Enqueue(owner, Request{OwnerID: p.expected.OwnerID, WorkerID: p.expected.WorkerID, EndpointID: p.expected.EndpointID, Capability: OCR, InputRef: p.input, RequestKey: "object_test"})
	if e != nil {
		t.Fatal(e)
	}
	objects.job = j.ID
	r, e := client.Post(srv.URL+"/claim", "application/json", strings.NewReader("{\"capability\":\"ocr\",\"claim_key\":\"object_claim\"}"))
	if e != nil {
		t.Fatal(e)
	}
	var l controlReply
	e = json.NewDecoder(r.Body).Decode(&l)
	r.Body.Close()
	if e != nil || r.StatusCode != 200 || !hexString(l.Token, 32) {
		t.Fatal("claim failed")
	}
	call := func(method, path, token string, b []byte, want int) []byte {
		t.Helper()
		r, e := http.NewRequest(method, srv.URL+path, bytes.NewReader(b))
		if e != nil {
			t.Fatal(e)
		}
		r.Header.Set("X-Mounvix-Job", j.ID)
		r.Header.Set("X-Mounvix-Lease", token)
		r.Header.Set("X-Mounvix-Capability", "ocr")
		if method == "PUT" {
			r.Header.Set("Content-Type", "application/octet-stream")
		}
		res, e := client.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		got, e := io.ReadAll(res.Body)
		if e != nil || res.StatusCode != want {
			t.Fatalf("status=%d want=%d err=%v", res.StatusCode, want, e)
		}
		if res.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("cache header")
		}
		return got
	}
	d0 := objectDesc("fixture_result", objects.result)
	premature := fmt.Sprintf("{\"capability\":\"ocr\",\"job_id\":%q,\"lease_token\":%q,\"outcome\":\"success\",\"result_ref\":\"fixture_result\",\"sha256\":%q,\"bytes\":%d}", j.ID, l.Token, d0.SHA256, d0.Bytes)
	early, e := client.Post(srv.URL+"/result", "application/json", strings.NewReader(premature))
	if e != nil {
		t.Fatal(e)
	}
	early.Body.Close()
	if early.StatusCode != 403 {
		t.Fatalf("uncommitted receipt %d", early.StatusCode)
	}
	call("GET", "/input", strings.Repeat("a", 64), nil, 403)
	if !bytes.Equal(call("GET", "/input", l.Token, nil, 200), objects.input) {
		t.Fatal("input mismatch")
	}
	call("GET", "/input?ref=anything", l.Token, nil, 403)
	call("PUT", "/output", l.Token, bytes.Repeat([]byte("x"), len(objects.result)), 403)
	if _, e = os.Stat(objects.path); !os.IsNotExist(e) {
		t.Fatal("bad digest published")
	}
	objects.revokeOnWrite.Store(true)
	call("PUT", "/output", l.Token, objects.result, 403)
	if _, e = os.Stat(objects.path); !os.IsNotExist(e) {
		t.Fatal("revoked published")
	}
	if _, e = os.Stat(objects.path + ".stage"); !os.IsNotExist(e) {
		t.Fatal("staging leaked")
	}
	objects.revokeOnWrite.Store(false)
	p.aclAllowed.Store(true)
	call("PUT", "/output", l.Token, objects.result, 201)
	call("PUT", "/output", l.Token, objects.result, 403)
	b, e := os.ReadFile(objects.path)
	if e != nil || !bytes.Equal(b, objects.result) {
		t.Fatal("overwrite")
	}
	d := objectDesc("fixture_result", objects.result)
	result := fmt.Sprintf("{\"capability\":\"ocr\",\"job_id\":%q,\"lease_token\":%q,\"outcome\":\"success\",\"result_ref\":\"fixture_result\",\"sha256\":%q,\"bytes\":%d}", j.ID, l.Token, d.SHA256, d.Bytes)
	r, e = client.Post(srv.URL+"/result", "application/json", strings.NewReader(result))
	if e != nil {
		t.Fatal(e)
	}
	r.Body.Close()
	if r.StatusCode != 200 {
		t.Fatalf("receipt %d", r.StatusCode)
	}
	call("GET", "/input", l.Token, nil, 403)
	call("PUT", "/output", l.Token, objects.result, 403)
	// An uncommitted receipt is denied even when the expected digest matches.
	// The next lease expires without an object operation renewing it.
	enqueueClaim := func(key string) (Job, controlReply) {
		t.Helper()
		q, e := route.Enqueue(owner, Request{OwnerID: p.expected.OwnerID, WorkerID: p.expected.WorkerID, EndpointID: p.expected.EndpointID, Capability: OCR, InputRef: p.input, RequestKey: key})
		if e != nil {
			t.Fatal(e)
		}
		rr, e := client.Post(srv.URL+"/claim", "application/json", strings.NewReader(fmt.Sprintf("{\"capability\":\"ocr\",\"claim_key\":%q}", key)))
		if e != nil {
			t.Fatal(e)
		}
		var v controlReply
		e = json.NewDecoder(rr.Body).Decode(&v)
		rr.Body.Close()
		if e != nil || rr.StatusCode != 200 {
			t.Fatal("second lease")
		}
		return q, v
	}
	j, l = enqueueClaim("object_expiry")
	now.Store(1006)
	call("GET", "/input", l.Token, nil, 403)
	call("PUT", "/output", l.Token, objects.result, 403)
	// Explicit owner cancel while PUT waits for data; no published output.
	j, l = enqueueClaim("object_cancel")
	p.mu.Lock()
	objects.job = j.ID
	objects.path = dir + "/cancelled-result"
	objects.began = make(chan struct{}, 1)
	began := objects.began
	p.mu.Unlock()
	pr, pw := io.Pipe()
	req2, e := http.NewRequest("PUT", srv.URL+"/output", pr)
	if e != nil {
		t.Fatal(e)
	}
	req2.ContentLength = int64(len(objects.result))
	req2.Header.Set("X-Mounvix-Job", j.ID)
	req2.Header.Set("X-Mounvix-Lease", l.Token)
	req2.Header.Set("X-Mounvix-Capability", "ocr")
	req2.Header.Set("Content-Type", "application/octet-stream")
	outcome := make(chan int, 1)
	go func() {
		res, e := client.Do(req2)
		if e != nil {
			outcome <- 0
			return
		}
		defer res.Body.Close()
		_, _ = io.Copy(io.Discard, res.Body)
		outcome <- res.StatusCode
	}()
	go func() { _, _ = pw.Write(objects.result[:1]) }()
	select {
	case <-began:
	case <-time.After(2 * time.Second):
		_ = pw.Close()
		t.Fatal("stage not admitted")
	}
	stopped, e := route.Cancel(owner, j.ID)
	if e != nil || stopped.Status != Cancelled {
		_ = pw.Close()
		t.Fatal("owner cancel during transfer")
	}
	_, _ = pw.Write(objects.result[1:])
	_ = pw.Close()
	select {
	case status := <-outcome:
		if status != 403 {
			t.Fatalf("cancel result %d", status)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancel timeout")
	}
	if _, e = os.Stat(objects.path); !os.IsNotExist(e) {
		t.Fatal("cancel published")
	}
}

type fixtureObjects struct {
	input         []byte
	path          string
	result        []byte
	job           string
	revoked       *atomic.Bool
	revokeOnWrite atomic.Bool
	began         chan struct{}
}

func objectDesc(ref string, b []byte) ObjectDescriptor {
	h := sha256.Sum256(b)
	return ObjectDescriptor{ref, "version_one", hex.EncodeToString(h[:]), int64(len(b))}
}
func (a *fixtureObjects) OpenInput(_ context.Context, j ObjectGrant) (ObjectDescriptor, io.ReadCloser, error) {
	if j.JobID != a.job || j.Attempt != 1 {
		return ObjectDescriptor{}, nil, ErrForbidden
	}
	return objectDesc(j.InputRef, a.input), io.NopCloser(bytes.NewReader(a.input)), nil
}
func (a *fixtureObjects) BeginResult(_ context.Context, j ObjectGrant) (ObjectDescriptor, ObjectStage, error) {
	if j.JobID != a.job || j.Attempt != 1 {
		return ObjectDescriptor{}, nil, ErrForbidden
	}
	if _, e := os.Lstat(a.path); !os.IsNotExist(e) {
		return ObjectDescriptor{}, nil, ErrConflict
	}
	f, e := os.OpenFile(a.path+".stage", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return ObjectDescriptor{}, nil, e
	}
	if a.began != nil {
		a.began <- struct{}{}
	}
	return objectDesc("fixture_result", a.result), &fixtureStage{f: f, a: a}, nil
}
func (a *fixtureObjects) VerifyCommitted(_ context.Context, v Access) error {
	if v.JobID != a.job || v.Attempt != 1 || v.ResultRef != "fixture_result" {
		return ErrForbidden
	}
	b, e := os.ReadFile(a.path)
	if e != nil {
		return e
	}
	d := objectDesc(v.ResultRef, b)
	if d.SHA256 != v.ResultSHA256 || d.Bytes != v.ResultBytes {
		return ErrForbidden
	}
	return nil
}

type fixtureStage struct {
	f *os.File
	a *fixtureObjects
}

func (s *fixtureStage) Write(b []byte) (int, error) {
	n, e := s.f.Write(b)
	if s.a.revokeOnWrite.Load() {
		s.a.revoked.Store(false)
	}
	return n, e
}
func (s *fixtureStage) Commit(_ context.Context, j ObjectGrant, d ObjectDescriptor) error {
	if j.JobID != s.a.job || d != objectDesc("fixture_result", s.a.result) {
		return ErrForbidden
	}
	if e := s.f.Sync(); e != nil {
		return e
	}
	if e := s.f.Close(); e != nil {
		return e
	}
	return os.Link(s.a.path+".stage", s.a.path)
}
func (s *fixtureStage) Abort() error {
	_ = s.f.Close()
	e := os.Remove(s.a.path + ".stage")
	if os.IsNotExist(e) {
		return nil
	}
	return e
}
