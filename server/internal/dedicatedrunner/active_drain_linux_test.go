//go:build linux

package dedicatedrunner

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// drainObservedServer retains the real HTTP server behavior, exposing lifecycle
// boundaries only so the test can revoke exactly during graceful shutdown.
type drainObservedServer struct {
	*http.Server
	shutdownEntered, shutdownReturned, forced chan struct{}
	forceOnce                                 sync.Once
}

func (s *drainObservedServer) Shutdown(ctx context.Context) error {
	close(s.shutdownEntered)
	defer close(s.shutdownReturned)
	return s.Server.Shutdown(ctx)
}

func (s *drainObservedServer) Close() error {
	s.forceOnce.Do(func() { close(s.forced) })
	return s.Server.Close()
}

func awaitDrainSignal(t *testing.T, ch <-chan struct{}, label string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", label)
	}
}

// Exercise a real TLS connection and the authenticated inherited lease
// transport without mounts or elevated privileges. This proves only
// child-side failure/drain ordering, NOT an independent host fence or
// process-tree reconciliation.
func TestLeaseLossDuringActiveGracefulDrain(t *testing.T) {
	b := fixtureBinding()
	key := [32]byte{1, 2, 3}
	f, peer := socketFixture(t)
	defer f.Close()
	defer peer.Close()
	lease, err := newLeaseClient(f, int32(os.Getpid()), uint32(os.Geteuid()), key, b)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Abort()

	// Synthetic authority signs only matching messages. Closing its exact
	// endpoint during Shutdown models an actual connection loss.
	var drainMessages atomic.Int32
	peerDone := make(chan struct{})
	go func() {
		defer close(peerDone)
		for seq := uint64(1); ; seq++ {
			if peer.SetDeadline(time.Now().Add(5*time.Second)) != nil {
				return
			}
			env, e := readPacket(peer)
			if e != nil {
				return
			}
			msg := env.Message
			if !verifyEnvelope(key, env) || msg.Version != 1 || msg.Sequence != seq ||
				msg.Binding != b.digest() || msg.Challenge == "" {
				return
			}
			if seq == 1 && msg.Kind != "acquire" || seq > 1 && msg.Kind != "verify" && msg.Kind != "drain" {
				return
			}
			msg.Kind += "_ack"
			msg.OK = true
			msg.TTLMS = 3000
			if msg.Kind == "drain_ack" {
				drainMessages.Add(1)
				msg.TTLMS = 0
			}
			if writePacket(peer, sign(key, msg)) != nil {
				return
			}
			if msg.Kind == "drain_ack" {
				return
			}
		}
	}()
	defer func() {
		_ = peer.Close()
		awaitDrainSignal(t, peerDone, "lease peer exit")
	}()
	if _, err = lease.AcquireDedicatedRuntime(b.State, b.Content); err != nil {
		t.Fatal(err)
	}

	certBytes, keyBytes, pool := fixtureCertificate(t)
	cert, err := tls.X509KeyPair(certBytes, keyBytes)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	entered, canceled, release, handlerReturned := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	releaseHandler := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseHandler()
	server := &drainObservedServer{
		Server: &http.Server{
			TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}},
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				close(entered)
				defer close(handlerReturned)
				<-r.Context().Done()
				close(canceled)
				// Cancellation alone is not handler completion. Keep the
				// runtime resource alive until the test releases this barrier.
				<-release
			}),
		},
		shutdownEntered: make(chan struct{}), shutdownReturned: make(chan struct{}), forced: make(chan struct{}),
	}
	shutdownBegan := make(chan struct{})
	server.Server.RegisterOnShutdown(func() { close(shutdownBegan) })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type receipt struct {
		uncertain        error
		shutdownReturned bool
	}
	closing := make(chan receipt, 1)
	finished := make(chan struct{})
	var result error
	go func() {
		defer close(finished)
		result = serveSupervised(ctx, server, listener,
			func() error { return lease.VerifyDedicatedRuntime(b.State, b.Content) },
			func(uncertain error) error {
				r := receipt{uncertain: uncertain}
				select {
				case <-server.shutdownReturned:
					r.shutdownReturned = true
				default:
				}
				closing <- r
				// Model the existing runtime close barrier, which waits for
				// the admitted request before invoking CloseAfterDrain.
				select {
				case <-handlerReturned:
				case <-time.After(5 * time.Second):
					return ErrUnavailable
				}
				return lease.CloseAfterDrain(uncertain)
			})
	}()
	defer func() {
		cancel()
		_ = peer.Close()
		_ = server.Server.Close()
		releaseHandler()
		awaitDrainSignal(t, finished, "runner exit")
	}()

	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}
	clientDone := make(chan error, 1)
	go func() {
		resp, e := client.Get("https://" + listener.Addr().String())
		if resp != nil {
			_ = resp.Body.Close()
		}
		clientDone <- e
	}()
	awaitDrainSignal(t, entered, "active TLS handler")
	cancel()
	awaitDrainSignal(t, server.shutdownEntered, "graceful Shutdown entry")
	awaitDrainSignal(t, shutdownBegan, "actual HTTP shutdown callback")
	// With an active handler, graceful shutdown is still pending. Trigger
	// loss only now, not in the ordinary serving phase.
	select {
	case <-server.shutdownReturned:
		t.Fatal("graceful shutdown returned before active handler drained")
	case <-canceled:
		t.Fatal("graceful shutdown unexpectedly canceled active handler")
	default:
	}
	_ = peer.Close()
	awaitDrainSignal(t, server.forced, "forced server Close after lease loss")
	awaitDrainSignal(t, canceled, "active connection cancellation")
	select {
	case rec := <-closing:
		if !rec.shutdownReturned || rec.uncertain == nil {
			t.Fatal("runner reported clean or unordered drain after lease loss")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("runtime close not reached after forced shutdown")
	}
	select {
	case <-finished:
		t.Fatal("runner exited before active handler actually drained")
	default:
	}
	releaseHandler()
	awaitDrainSignal(t, handlerReturned, "actual handler exit")
	awaitDrainSignal(t, finished, "runner exit after drain")
	if !errors.Is(result, ErrUnavailable) || !errors.Is(lease.CloseAfterDrain(nil), ErrUnavailable) || drainMessages.Load() != 0 {
		t.Fatal("authority loss falsely acknowledged or uncertainty erased")
	}
	select {
	case e := <-clientDone:
		if e == nil {
			t.Fatal("interrupted client received a successful response")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("client did not terminate after forced shutdown")
	}
}
