//go:build linux

package dedicatedrunner

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/app"
	"golang.org/x/sys/unix"
)

const manifestMax = 32 << 10
const heartbeatInterval = 500 * time.Millisecond

// Manifest is supplied only by the external provisioner through a private
// inherited pipe. Secrets must never appear in flags, filenames or logs.
type Manifest struct {
	Version        int     `json:"version"`
	Binding        Binding `json:"binding"`
	SupervisorPID  int32   `json:"supervisor_pid"`
	LeaseKey       string  `json:"lease_key"`
	TLSCertificate []byte  `json:"tls_certificate"`
	TLSPrivateKey  []byte  `json:"tls_private_key"`
}

func parseManifest(r io.Reader) (Manifest, [32]byte, tls.Certificate, error) {
	var zero Manifest
	var key [32]byte
	var cert tls.Certificate
	if r == nil {
		return zero, key, cert, ErrUnavailable
	}
	b, e := io.ReadAll(io.LimitReader(r, manifestMax+1))
	if e != nil || len(b) > manifestMax {
		return zero, key, cert, ErrUnavailable
	}
	if !strictObjectJSON(b) {
		return zero, key, cert, ErrUnavailable
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var m Manifest
	if e = dec.Decode(&m); e != nil {
		return zero, key, cert, ErrUnavailable
	}
	if e = dec.Decode(new(any)); e != io.EOF {
		return zero, key, cert, ErrUnavailable
	}
	if m.Version != 1 || m.SupervisorPID <= 1 || !m.Binding.valid() || len(m.LeaseKey) != 64 || len(m.TLSCertificate) == 0 || len(m.TLSPrivateKey) == 0 {
		return zero, key, cert, ErrUnavailable
	}
	k, e := hex.DecodeString(m.LeaseKey)
	if e != nil || len(k) != len(key) || hex.EncodeToString(k) != m.LeaseKey {
		return zero, key, cert, ErrUnavailable
	}
	copy(key[:], k)
	if key == ([32]byte{}) {
		return zero, key, cert, ErrUnavailable
	}
	cert, e = tls.X509KeyPair(m.TLSCertificate, m.TLSPrivateKey)
	if e != nil {
		return zero, key, tls.Certificate{}, ErrUnavailable
	}
	m.LeaseKey = ""
	m.TLSCertificate = nil
	m.TLSPrivateKey = nil
	return m, key, cert, nil
}

// OpenManifestPipeFD verifies a read-only inherited pipe and makes the
// descriptor nonblocking BEFORE os.NewFile registers it with the poller.
// A blocking inherited pipe cannot be assumed to support read deadlines.
func anonymousPipe(fd int) bool {
	if fd < 3 {
		return false
	}
	name, e := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
	if e != nil || !strings.HasPrefix(name, "pipe:[") || !strings.HasSuffix(name, "]") {
		return false
	}
	n := strings.TrimSuffix(strings.TrimPrefix(name, "pipe:["), "]")
	id, e := strconv.ParseUint(n, 10, 64)
	return e == nil && id > 0 && strconv.FormatUint(id, 10) == n
}
func OpenManifestPipeFD(fd int) (*os.File, error) {
	if !anonymousPipe(fd) {
		return nil, ErrUnavailable
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFIFO {
		return nil, ErrUnavailable
	}
	flags, e := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	if e != nil || flags&unix.O_ACCMODE != unix.O_RDONLY {
		return nil, ErrUnavailable
	}
	if unix.SetNonblock(fd, true) != nil {
		return nil, ErrUnavailable
	}
	f := os.NewFile(uintptr(fd), "manifest")
	if f == nil {
		return nil, ErrUnavailable
	}
	return f, nil
}

func loopbackListener(f *os.File) (net.Listener, error) {
	if f == nil {
		return nil, ErrUnavailable
	}
	l, e := net.FileListener(f)
	if e != nil {
		return nil, ErrUnavailable
	}
	a, ok := l.Addr().(*net.TCPAddr)
	if !ok || a.Port <= 0 || !a.IP.IsLoopback() {
		_ = l.Close()
		return nil, ErrUnavailable
	}
	return l, nil
}

// ServeInherited is explicit: all FDs must have been provisioned and passed by
// the trusted supervisor. It never binds a socket, reads ambient config,
// creates state, starts legacy App, or implements host isolation. No caller
// should activate it until a real external supervisor is independently tested.
func ServeInherited(ctx context.Context, manifestFD, leaseFD, listenerFD *os.File) error {
	if ctx == nil || ctx.Err() != nil || manifestFD == nil || leaseFD == nil || listenerFD == nil {
		return ErrUnavailable
	}
	if manifestFD.Fd() < 3 || leaseFD.Fd() < 3 || listenerFD.Fd() < 3 || manifestFD.Fd() == leaseFD.Fd() || manifestFD.Fd() == listenerFD.Fd() || leaseFD.Fd() == listenerFD.Fd() {
		return ErrUnavailable
	}
	// Manifest must be an inherited pipe, not an arbitrary regular file.
	st, e := manifestFD.Stat()
	if e != nil || st.Mode()&os.ModeNamedPipe == 0 || !anonymousPipe(int(manifestFD.Fd())) {
		return ErrUnavailable
	}
	if e = manifestFD.SetReadDeadline(time.Now().Add(2 * time.Second)); e != nil {
		return ErrUnavailable
	}
	m, key, cert, e := parseManifest(manifestFD)
	if e != nil {
		return e
	}
	if e = manifestFD.Close(); e != nil {
		return ErrUnavailable
	}
	lease, e := NewLeaseClient(leaseFD, m.SupervisorPID, key, m.Binding)
	if e != nil {
		return e
	}
	defer lease.Abort()
	if e = leaseFD.Close(); e != nil {
		return ErrUnavailable
	}
	l, e := loopbackListener(listenerFD)
	if e != nil {
		return e
	}
	defer l.Close()
	if e = listenerFD.Close(); e != nil {
		return ErrUnavailable
	}
	if ctx.Err() != nil {
		return ErrUnavailable
	}
	runtime, e := app.OpenDedicatedRuntime(lease, m.Binding.State, m.Binding.Content)
	if e != nil {
		return ErrUnavailable
	}
	server, e := app.NewDedicatedServer(runtime)
	if e != nil {
		_ = runtime.Close()
		return ErrUnavailable
	}
	server.TLSConfig.Certificates = []tls.Certificate{cert}
	// The external supervisor must retain the fence across expiry/disconnect
	// until actual drain or independent reconciliation; loopback Addr alone
	// does not attest the listener belongs to the intended network namespace.
	return serveSupervised(ctx, server, l, func() error { return lease.VerifyDedicatedRuntime(m.Binding.State, m.Binding.Content) }, runtime.CloseWithUncertainty)
}

// Small seam for lifecycle regression tests; production passes *http.Server.
type supervisedServer interface {
	ServeTLS(net.Listener, string, string) error
	Shutdown(context.Context) error
	Close() error
}

func serveSupervised(ctx context.Context, server supervisedServer, l net.Listener, verify func() error, closeRuntime func(error) error) error {
	if ctx.Err() != nil || verify() != nil {
		_ = closeRuntime(nil) // no listener was served
		return ErrUnavailable
	}
	served := make(chan error, 1)
	go func() {
		if ctx.Err() != nil {
			served <- ctx.Err()
			return
		}
		served <- server.ServeTLS(l, "", "")
	}()
	ticker := time.NewTicker(heartbeatInterval)
	defer ticker.Stop()
	var cause, drainErr error
	var serveReturned, force bool
waitStart:
	for {
		select {
		case <-ctx.Done():
			break waitStart
		case e := <-served:
			serveReturned = true
			if e != nil && !errors.Is(e, http.ErrServerClosed) && !errors.Is(e, context.Canceled) {
				cause = ErrUnavailable
			}
			break waitStart
		case <-ticker.C:
			if verify() != nil {
				cause = ErrUnavailable
				drainErr = ErrUnavailable
				force = true
				break waitStart
			}
		}
	}
	if force {
		// Revoked authority must not keep writing already staged bytes during a
		// graceful shutdown. Sever connections immediately, then wait actual drain.
		_ = server.Close()
	} else {
		stop, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		shutdown := make(chan error, 1)
		go func() { shutdown <- server.Shutdown(stop) }()
	waitDrain:
		for {
			select {
			case e := <-shutdown:
				if e != nil {
					_ = server.Close()
					cause = ErrUnavailable
					drainErr = ErrUnavailable
				}
				break waitDrain
			case <-ticker.C:
				if verify() != nil {
					_ = server.Close()
					cause = ErrUnavailable
					drainErr = ErrUnavailable
					cancel()
					<-shutdown
					break waitDrain
				}
			}
		}
		cancel()
	}
	if !serveReturned {
		<-served
	}
	if closeRuntime(drainErr) != nil {
		return ErrUnavailable
	}
	if cause != nil {
		return ErrUnavailable
	}
	return nil
}
