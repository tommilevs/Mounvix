//go:build linux

package dedicatedrunner

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/app"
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
	if ctx == nil || manifestFD == nil || leaseFD == nil || listenerFD == nil {
		return ErrUnavailable
	}
	if manifestFD.Fd() < 3 || leaseFD.Fd() < 3 || listenerFD.Fd() < 3 || manifestFD.Fd() == leaseFD.Fd() || manifestFD.Fd() == listenerFD.Fd() || leaseFD.Fd() == listenerFD.Fd() {
		return ErrUnavailable
	}
	// Manifest must be an inherited pipe, not an arbitrary regular file.
	st, e := manifestFD.Stat()
	if e != nil || st.Mode()&os.ModeNamedPipe == 0 {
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
	// Exactly one heartbeat supervisor drives orderly shutdown on revocation,
	// expiry, disconnect or caller cancellation. No automatic reconnect/retry.
	done := make(chan struct{})
	result := make(chan error, 1)
	go func() {
		ticker := time.NewTicker(heartbeatInterval)
		defer ticker.Stop()
		var why error
		for {
			select {
			case <-done:
				result <- nil
				return
			case <-ctx.Done():
				why = ctx.Err()
			case <-ticker.C:
				if lease.VerifyDedicatedRuntime(m.Binding.State, m.Binding.Content) != nil {
					why = ErrUnavailable
				}
			}
			if why != nil {
				break
			}
		}
		stop, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		e := server.Shutdown(stop)
		cancel()
		if e != nil {
			_ = server.Close()
			why = ErrUnavailable
		}
		result <- why
	}()
	e = server.ServeTLS(l, "", "")
	close(done)
	stopErr := <-result
	closeErr := runtime.Close() // drain acknowledgement only after actual close
	if closeErr != nil || stopErr != nil && !errors.Is(stopErr, context.Canceled) || e != nil && !errors.Is(e, http.ErrServerClosed) {
		return ErrUnavailable
	}
	return nil
}
