//go:build linux

package dedicatedrunner

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"golang.org/x/sys/unix"
)

func fixtureBinding() Binding {
	marker := "0123456789abcdef0123456789abcdef"
	return Binding{State: volumeguard.Identity{MountPoint: "/state-fixture", UUID: "11111111-1111-1111-1111-111111111111", Marker: marker}, Content: []volumeguard.Identity{{MountPoint: "/content-fixture", UUID: "22222222-2222-2222-2222-222222222222", Marker: marker}}}
}
func socketFixture(t *testing.T) (*os.File, *net.UnixConn) {
	t.Helper()
	pair, e := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if e != nil {
		t.Fatal(e)
	}
	f := os.NewFile(uintptr(pair[0]), "child")
	other := os.NewFile(uintptr(pair[1]), "supervisor")
	c, e := net.FileConn(other)
	other.Close()
	if e != nil {
		f.Close()
		t.Fatal(e)
	}
	return f, c.(*net.UnixConn)
}

// Synthetic host supervisor only: authenticates protocol messages but does
// NOT establish any real namespace or disk isolation.
func TestInheritedLeaseProtocol(t *testing.T) {
	b := fixtureBinding()
	key := [32]byte{1, 2, 3}
	for _, mode := range []string{"normal", "disconnect", "wrong-binding", "bad-mac", "expiry", "uncertain"} {
		t.Run(mode, func(t *testing.T) {
			f, peer := socketFixture(t)
			defer f.Close()
			defer peer.Close()
			if bad, e := newLeaseClient(f, int32(os.Getpid()+1), uint32(os.Geteuid()), key, b); e == nil {
				bad.Abort()
				t.Fatal("wrong peer PID accepted")
			}
			c, e := newLeaseClient(f, int32(os.Getpid()), uint32(os.Geteuid()), key, b)
			if e != nil {
				t.Fatal(e)
			}
			defer c.Abort()
			done := make(chan error, 1)
			go func() {
				defer peer.Close()
				for seq := uint64(1); ; seq++ {
					_ = peer.SetDeadline(time.Now().Add(time.Second))
					env, e := readPacket(peer)
					if e != nil {
						done <- e
						return
					}
					m := env.Message
					if !verifyEnvelope(key, env) || m.Sequence != seq || m.Binding != b.digest() || m.Challenge == "" {
						done <- ErrUnavailable
						return
					}
					if seq == 2 && mode == "disconnect" {
						done <- nil
						return
					}
					reply := m
					reply.Kind = m.Kind + "_ack"
					reply.OK = true
					reply.TTLMS = 3000
					if mode == "wrong-binding" && seq == 2 {
						reply.Binding = "other"
					}
					if mode == "expiry" && seq == 2 {
						reply.TTLMS = 1
					}
					if m.Kind == "drain" {
						reply.TTLMS = 0
						if (mode == "uncertain") != m.Uncertain {
							done <- ErrUnavailable
							return
						}
					}
					out := sign(key, reply)
					if mode == "bad-mac" && seq == 2 {
						out.MAC = strings.Repeat("0", 64)
					}
					if e = writePacket(peer, out); e != nil {
						done <- e
						return
					}
					if m.Kind == "drain" || seq == 2 && mode != "normal" && mode != "uncertain" {
						done <- nil
						return
					}
				}
			}()
			lease, e := c.AcquireDedicatedRuntime(b.State, b.Content)
			if e != nil {
				t.Fatal(e)
			}
			e = lease.VerifyDedicatedRuntime(b.State, b.Content)
			if mode == "normal" || mode == "uncertain" {
				if e != nil {
					t.Fatal(e)
				}
				var uncertain error
				if mode == "uncertain" {
					uncertain = ErrUnavailable
				}
				e = lease.CloseAfterDrain(uncertain)
				if mode == "normal" && (e != nil || lease.CloseAfterDrain(nil) != nil) {
					t.Fatal("normal close failed")
				}
				if mode == "uncertain" && (!errors.Is(e, ErrUnavailable) || !errors.Is(lease.CloseAfterDrain(nil), ErrUnavailable)) {
					t.Fatal("uncertainty erased")
				}
			} else {
				if e == nil {
					t.Fatal("supervisor change accepted")
				}
				if lease.VerifyDedicatedRuntime(b.State, b.Content) == nil {
					t.Fatal("failed lease recovered")
				}
				if lease.CloseAfterDrain(nil) == nil || lease.CloseAfterDrain(nil) == nil {
					t.Fatal("uncertain drain falsely acknowledged")
				}
			}
			if e = <-done; e != nil {
				t.Fatal(e)
			}
		})
	}
}
func TestInheritedManifestAndListener(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	cert := ts.TLS.Certificates[0]
	ts.Close()
	priv, e := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if e != nil {
		t.Fatal(e)
	}
	m := Manifest{Version: 1, Binding: fixtureBinding(), SupervisorPID: int32(os.Getpid()), LeaseKey: strings.Repeat("01", 32), TLSCertificate: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), TLSPrivateKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv})}
	b, _ := json.Marshal(m)
	r, w, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	go func() { _, _ = w.Write(b); _ = w.Close() }()
	if e = r.SetReadDeadline(time.Now().Add(time.Second)); e != nil {
		t.Fatal(e)
	}
	decoded, key, _, e := parseManifest(r)
	if e != nil || decoded.LeaseKey != "" || decoded.TLSPrivateKey != nil || key[0] != 1 {
		t.Fatal("manifest contract")
	}
	if _, _, _, e = parseManifest(bytes.NewReader(append(b, []byte("{}")...))); e == nil {
		t.Fatal("trailing data accepted")
	}
	m.Binding.Content = append(m.Binding.Content, m.Binding.Content[0])
	bad, _ := json.Marshal(m)
	if _, _, _, e = parseManifest(bytes.NewReader(bad)); e == nil {
		t.Fatal("duplicate content accepted")
	}
	for _, addr := range []string{"127.0.0.1:0", "0.0.0.0:0"} {
		original, e := net.Listen("tcp4", addr)
		if e != nil {
			t.Fatal(e)
		}
		f, e := original.(*net.TCPListener).File()
		original.Close()
		if e != nil {
			t.Fatal(e)
		}
		l, e := loopbackListener(f)
		f.Close()
		if strings.HasPrefix(addr, "127.") {
			if e != nil {
				t.Fatal(e)
			}
			l.Close()
		} else {
			if e == nil {
				l.Close()
				t.Fatal("wildcard listener accepted")
			}
		}
	}
}

func TestRejectInheritedAncillaryRights(t *testing.T) {
	f, peer := socketFixture(t)
	defer f.Close()
	defer peer.Close()
	c, e := net.FileConn(f)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	u := c.(*net.UnixConn)
	fd, e := os.Open("/dev/null")
	if e != nil {
		t.Fatal(e)
	}
	defer fd.Close()
	rights := unix.UnixRights(int(fd.Fd()))
	if _, _, e = peer.WriteMsgUnix([]byte("{}"), rights, nil); e != nil {
		t.Fatal(e)
	}
	if _, e = readPacket(u); e == nil {
		t.Fatal("ancillary rights accepted")
	}
}

func TestConservativeLeaseTTLAndAbortSticky(t *testing.T) {
	b := fixtureBinding()
	key := [32]byte{1}
	f, peer := socketFixture(t)
	defer f.Close()
	defer peer.Close()
	c, e := newLeaseClient(f, int32(os.Getpid()), uint32(os.Geteuid()), key, b)
	if e != nil {
		t.Fatal(e)
	}
	received := make(chan time.Time, 1)
	done := make(chan error, 1)
	go func() {
		req, e := readPacket(peer)
		if e != nil {
			done <- e
			return
		}
		received <- time.Now()
		time.Sleep(150 * time.Millisecond)
		m := req.Message
		m.Kind = "acquire_ack"
		m.OK = true
		m.TTLMS = 3000
		done <- writePacket(peer, sign(key, m))
	}()
	if _, e = c.AcquireDedicatedRuntime(b.State, b.Content); e != nil {
		t.Fatal(e)
	}
	at := <-received
	if e = <-done; e != nil {
		t.Fatal(e)
	}
	if c.expiry.After(at.Add(3*time.Second + 20*time.Millisecond)) {
		t.Fatal("RPC latency extended lease")
	}
	c.Abort()
	if !errors.Is(c.CloseAfterDrain(nil), ErrUnavailable) || !errors.Is(c.CloseAfterDrain(nil), ErrUnavailable) {
		t.Fatal("abort uncertainty erased")
	}
}
func TestStrictInheritedJSON(t *testing.T) {
	// encoding/json's Unicode SimpleFold accepts long-s as an alias
	// of ASCII s; lowercasing alone fails to detect this duplicate.
	for _, raw := range []string{`{"state":1,"\u017ftate":2}`, `{"binding":{"\u017ftate":1}}`, `{"\u212aind":"verify"}`} {
		if strictObjectJSON([]byte(raw)) {
			t.Fatal("Unicode alias field accepted")
		}
	}
	for _, raw := range []string{" ", "[]", `{"version":1,"version":2}`, `{"version":1,"Version":2}`, `{"binding":{"state":1,"state":2}}`, `{}{}`} {
		if strictObjectJSON([]byte(raw)) {
			t.Fatal("invalid/duplicate JSON accepted")
		}
	}
	if !strictObjectJSON([]byte(`{"version":1,"binding":{"state":1,"content":[{"uuid":"x"}]}}`)) {
		t.Fatal("valid JSON denied")
	}
}

func TestInheritedManifestPipeChild(t *testing.T) {
	if os.Getenv("MOUNVIX_PIPE_FIXTURE_CHILD") != "1" {
		return
	}
	f, e := OpenManifestPipeFD(3)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if e = f.SetReadDeadline(time.Now().Add(60 * time.Millisecond)); e != nil {
		t.Fatal(e)
	}
	var b [1]byte
	if _, e = f.Read(b[:]); !errors.Is(e, os.ErrDeadlineExceeded) {
		t.Fatal("inherited blocking pipe did not time out")
	}
}
func TestActualInheritedBlockingPipe(t *testing.T) {
	var pair [2]int
	if e := unix.Pipe2(pair[:], unix.O_CLOEXEC); e != nil {
		t.Fatal(e)
	}
	reader := os.NewFile(uintptr(pair[0]), "fixture-reader")
	writer := os.NewFile(uintptr(pair[1]), "fixture-writer")
	defer reader.Close()
	defer writer.Close()
	// Ensure read end is genuinely blocking before crossing exec.
	if e := unix.SetNonblock(pair[0], false); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestInheritedManifestPipeChild$")
	cmd.Env = append(os.Environ(), "MOUNVIX_PIPE_FIXTURE_CHILD=1")
	cmd.ExtraFiles = []*os.File{reader}
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("inherited pipe fixture failed: %v %s", e, out)
	}
	fifo := t.TempDir() + "/named"
	if e := unix.Mkfifo(fifo, 0600); e != nil {
		t.Fatal(e)
	}
	fd, e := unix.Open(fifo, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer unix.Close(fd)
	if f, e := OpenManifestPipeFD(fd); e == nil {
		f.Close()
		t.Fatal("named FIFO accepted")
	}
}

type supervisedFixture struct {
	serve    func() error
	close    func() error
	shutdown func() error
}

func (s *supervisedFixture) ServeTLS(net.Listener, string, string) error { return s.serve() }
func (s *supervisedFixture) Close() error                                { return s.close() }
func (s *supervisedFixture) Shutdown(context.Context) error              { return s.shutdown() }
func TestSupervisedServerLifecycle(t *testing.T) {
	t.Run("unexpected serve exit drains", func(t *testing.T) {
		shutdown := false
		closed := false
		s := &supervisedFixture{serve: func() error { return ErrUnavailable }, shutdown: func() error { shutdown = true; return nil }, close: func() error { t.Fatal("unexpected force close"); return nil }}
		e := serveSupervised(context.Background(), s, nil, func() error { return nil }, func(uncertain error) error {
			closed = true
			if !shutdown || uncertain != nil {
				t.Fatal("drain order")
			}
			return nil
		})
		if !errors.Is(e, ErrUnavailable) || !closed || !shutdown {
			t.Fatal("unexpected exit ignored")
		}
	})
	t.Run("cancel before serve", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		s := &supervisedFixture{serve: func() error { t.Fatal("canceled serve"); return nil }, shutdown: func() error { return nil }, close: func() error { return nil }}
		closed := false
		if e := serveSupervised(ctx, s, nil, func() error { t.Fatal("canceled verify"); return nil }, func(error) error { closed = true; return nil }); !errors.Is(e, ErrUnavailable) || !closed {
			t.Fatal("canceled invocation not closed")
		}
	})
	t.Run("authority loss forces close first", func(t *testing.T) {
		ended := make(chan struct{})
		forced := false
		calls := 0
		s := &supervisedFixture{serve: func() error { <-ended; return http.ErrServerClosed }, shutdown: func() error { t.Fatal("graceful shutdown on revoked authority"); return nil }, close: func() error { forced = true; close(ended); return nil }}
		e := serveSupervised(context.Background(), s, nil, func() error {
			calls++
			if calls > 1 {
				return ErrUnavailable
			}
			return nil
		}, func(uncertain error) error {
			if !forced || uncertain == nil {
				t.Fatal("false clean drain")
			}
			return nil
		})
		if !errors.Is(e, ErrUnavailable) || !forced {
			t.Fatal("revocation not forced")
		}
	})
}
