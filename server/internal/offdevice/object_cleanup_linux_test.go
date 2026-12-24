//go:build linux

package offdevice

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"github.com/tommilevs/Mounvix/server/internal/peerprotocol"
	"github.com/tommilevs/Mounvix/server/internal/peertransport"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestObjectCleanupFenceTLSFixture(t *testing.T) {
	for _, mode := range []string{"clean", "abort_after_commit", "commit_uncertain", "abort_precommit", "input_close"} {
		t.Run(mode, func(t *testing.T) {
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

			objects := &fixtureObjects{input: bytes.Repeat([]byte("disposable"), 9000), result: []byte("synthetic disposable result"), path: dir + "/cleanup-result", revoked: &p.aclAllowed}
			fault := &cleanupFaultAuthority{fixtureObjects: objects, mode: mode}
			opt.Objects = fault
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
			j, e := route.Enqueue(owner, Request{OwnerID: p.expected.OwnerID, WorkerID: p.expected.WorkerID, EndpointID: p.expected.EndpointID, Capability: OCR, InputRef: p.input, RequestKey: "cleanup_test"})
			if e != nil {
				t.Fatal(e)
			}
			objects.job = j.ID
			res, e := client.Post(srv.URL+"/claim", "application/json", strings.NewReader("{\"capability\":\"ocr\",\"claim_key\":\"cleanup_claim\"}"))
			if e != nil {
				t.Fatal(e)
			}
			var l controlReply
			e = json.NewDecoder(res.Body).Decode(&l)
			res.Body.Close()
			if e != nil || res.StatusCode != 200 {
				t.Fatal("claim")
			}
			method, path := "PUT", "/output"
			payload := objects.result
			if mode == "input_close" {
				method, path = "GET", "/input"
				payload = nil
			}
			if mode == "abort_precommit" {
				payload = bytes.Repeat([]byte("x"), len(objects.result))
			}
			req, e := http.NewRequest(method, srv.URL+path, bytes.NewReader(payload))
			if e != nil {
				t.Fatal(e)
			}
			req.Header.Set("X-Mounvix-Job", j.ID)
			req.Header.Set("X-Mounvix-Lease", l.Token)
			req.Header.Set("X-Mounvix-Capability", "ocr")
			if method == "PUT" {
				req.Header.Set("Content-Type", "application/octet-stream")
			}
			res, e = client.Do(req)
			if mode == "input_close" {
				if e == nil {
					b, readErr := io.ReadAll(res.Body)
					res.Body.Close()
					if readErr == nil && bytes.Equal(b, objects.input) {
						t.Fatal("input cleanup failure released last bytes")
					}
				}
			} else {
				if e != nil {
					t.Fatal(e)
				}
				res.Body.Close()
				want := 503
				if mode == "abort_precommit" {
					want = 403
				}
				if mode == "clean" {
					want = 201
				}
				if res.StatusCode != want {
					t.Fatalf("status=%d want=%d", res.StatusCode, want)
				}
			}
			// A failed cleanup may happen in a defer after a rejected response. Close
			// deliberately drains outstanding call before checking sticky uncertainty.
			var closeErr error
			for n := 0; n < 100; n++ {
				closeErr = route.Close()
				if !errors.Is(closeErr, ErrBusy) {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if mode == "clean" {
				if closeErr != nil || !workerObjectClean(root) {
					t.Fatal("clean fence not released")
				}
				if fault.aborts.Load() != 1 {
					t.Fatal("normal cleanup did not run exactly once")
				}
				if b, e := os.ReadFile(objects.path); e != nil || !bytes.Equal(b, objects.result) {
					t.Fatal("clean commit")
				}
				if _, e = os.Stat(objects.path + ".stage"); !os.IsNotExist(e) {
					t.Fatal("clean stage retained")
				}
				again, e := newDedicatedWorkerRoute(root, opt, factory)
				if e != nil {
					t.Fatal("clean reopen")
				}
				if e = again.Close(); e != nil {
					t.Fatal(e)
				}
				return
			}
			if !errors.Is(closeErr, ErrObjectCleanupUncertain) || !errors.Is(route.Close(), ErrObjectCleanupUncertain) {
				t.Fatal("sticky cleanup not retained")
			}
			if _, e = route.Inspect(owner, j.ID); !errors.Is(e, ErrUnavailable) {
				t.Fatal("quarantine admitted control")
			}
			marker, e := os.ReadFile(dir + "/" + workerObjectPending)
			if e != nil || string(marker) != "v1\n" {
				t.Fatal("durable nonsecret fence absent")
			}
			if mode == "commit_uncertain" {
				if fault.aborts.Load() != 0 {
					t.Fatal("uncertain commit destructively aborted")
				}
			} else if mode != "input_close" && fault.aborts.Load() != 1 {
				t.Fatal("cleanup attempted more than once")
			}
			if mode == "abort_after_commit" || mode == "commit_uncertain" {
				b, e := os.ReadFile(objects.path)
				if e != nil || !bytes.Equal(b, objects.result) {
					t.Fatal("known/uncertain publication removed")
				}
				b, e = os.ReadFile(objects.path + ".stage")
				if e != nil || !bytes.Equal(b, objects.result) {
					t.Fatal("unknown stage removed")
				}
			}
			if mode == "abort_precommit" {
				if _, e = os.Stat(objects.path); !os.IsNotExist(e) {
					t.Fatal("bad digest published")
				}
				if _, e = os.Stat(objects.path + ".stage"); e != nil {
					t.Fatal("failed abort stage removed")
				}
			}
			if _, e = newDedicatedWorkerRoute(root, opt, factory); !errors.Is(e, ErrBusy) {
				t.Fatal("route lock released on uncertainty")
			}
			// Test-owned process-loss simulation ONLY: release the test flock to prove
			// durable marker blocks restart; do not invoke any automatic cleanup.
			if e = route.lock.Close(); e != nil {
				t.Fatal(e)
			}
			if _, e = newDedicatedWorkerRoute(root, opt, factory); !errors.Is(e, ErrObjectCleanupUncertain) {
				t.Fatal("restart bypassed durable fence")
			}
			if b, e := os.ReadFile(dir + "/" + workerObjectPending); e != nil || !bytes.Equal(b, marker) {
				t.Fatal("unknown marker modified")
			}
		})
	}
}

type cleanupFaultAuthority struct {
	*fixtureObjects
	mode   string
	aborts atomic.Int32
}

func (a *cleanupFaultAuthority) OpenInput(ctx context.Context, j ObjectGrant) (ObjectDescriptor, io.ReadCloser, error) {
	d, r, e := a.fixtureObjects.OpenInput(ctx, j)
	if e == nil && a.mode == "input_close" {
		r = &cleanupFaultReader{r}
	}
	return d, r, e
}
func (a *cleanupFaultAuthority) BeginResult(ctx context.Context, j ObjectGrant) (ObjectDescriptor, ObjectStage, error) {
	d, s, e := a.fixtureObjects.BeginResult(ctx, j)
	if s != nil {
		s = &cleanupFaultStage{ObjectStage: s, a: a}
	}
	return d, s, e
}

type cleanupFaultReader struct{ io.ReadCloser }

func (r *cleanupFaultReader) Close() error { _ = r.ReadCloser.Close(); return ErrUnavailable }

type cleanupFaultStage struct {
	ObjectStage
	a *cleanupFaultAuthority
}

func (s *cleanupFaultStage) Commit(ctx context.Context, j ObjectGrant, d ObjectDescriptor) error {
	e := s.ObjectStage.Commit(ctx, j, d)
	if e == nil && s.a.mode == "commit_uncertain" {
		return ErrUnavailable
	}
	return e
}
func (s *cleanupFaultStage) Abort() error {
	s.a.aborts.Add(1)
	if s.a.mode == "abort_after_commit" || s.a.mode == "abort_precommit" {
		return ErrUnavailable
	}
	return s.ObjectStage.Abort()
}
func TestWorkerObjectFenceRefusesUnknownMarker(t *testing.T) {
	dir := t.TempDir()
	root, e := os.OpenRoot(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	if e = os.WriteFile(dir+"/sentinel", []byte("unchanged"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink("sentinel", dir+"/"+workerObjectPending); e != nil {
		t.Fatal(e)
	}
	if workerObjectClean(root) {
		t.Fatal("symlink marker treated as clear")
	}
	if b, e := os.ReadFile(dir + "/sentinel"); e != nil || string(b) != "unchanged" {
		t.Fatal("unknown marker followed")
	}
}
