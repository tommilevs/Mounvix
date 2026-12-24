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
