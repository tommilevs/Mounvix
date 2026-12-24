//go:build linux

package dedicatedrunner

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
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
				if e = lease.CloseAfterDrain(uncertain); e != nil {
					t.Fatal(e)
				}
			} else {
				if e == nil {
					t.Fatal("supervisor change accepted")
				}
				if lease.VerifyDedicatedRuntime(b.State, b.Content) == nil {
					t.Fatal("failed lease recovered")
				}
				if lease.CloseAfterDrain(nil) == nil {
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
