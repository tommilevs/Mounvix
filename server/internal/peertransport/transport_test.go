package peertransport

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"github.com/tommilevs/Mounvix/server/internal/peerpair"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"testing"
	"time"
)

func cert(t *testing.T, id, endpoint string, expiry time.Time) (Enrollment, tls.Certificate) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	spki, e := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if e != nil {
		t.Fatal(e)
	}
	p := peerpair.Peer{ID: id, Endpoint: netip.MustParseAddrPort(endpoint), Fingerprint: sha256.Sum256(spki)}
	u, e := url.Parse(IdentityURI(p))
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: id}, NotBefore: now.Add(-time.Hour), NotAfter: expiry, IPAddresses: []net.IP{net.IP(p.Endpoint.Addr().AsSlice())}, URIs: []*url.URL{u}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	der, e := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	return Enrollment{Peer: p, CertificateDER: der}, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
func TestPrivateEnrollment(t *testing.T) {
	a, k := cert(t, "a", "192.168.2.2:50100", time.Now().Add(time.Hour))
	b, _ := cert(t, "b", "192.168.2.3:50101", time.Now().Add(time.Hour))
	approved := []netip.Prefix{netip.MustParsePrefix("192.168.2.0/24")}
	if _, e := NewPair(a, b, k, approved); e != nil {
		t.Fatal(e)
	}
	for _, mode := range []string{"fingerprint", "port", "id", "subnet", "public", "loopback", "expired", "same-peer", "key-mismatch"} {
		t.Run(mode, func(t *testing.T) {
			bad := b
			prefix := approved
			key := k
			switch mode {
			case "fingerprint":
				bad.Peer.Fingerprint[0] ^= 1
			case "port":
				bad.Peer.Endpoint = netip.MustParseAddrPort("192.168.2.3:50102")
			case "id":
				bad.Peer.ID = "other"
			case "subnet":
				prefix = []netip.Prefix{netip.MustParsePrefix("192.168.2.2/32"), netip.MustParsePrefix("192.168.2.3/32")}
			case "public":
				prefix = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
			case "loopback":
				bad.Peer.Endpoint = netip.MustParseAddrPort("127.0.0.1:50102")
				prefix = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
			case "expired":
				bad, _ = cert(t, "b", "192.168.2.3:50101", time.Now().Add(-time.Minute))
			case "same-peer":
				bad = a
			case "key-mismatch":
				_, other := cert(t, "other", "192.168.2.2:50100", time.Now().Add(time.Hour))
				key.PrivateKey = other.PrivateKey
			}
			if _, e := NewPair(a, bad, key, prefix); e == nil {
				t.Fatal("unexpected enrollment")
			}
		})
	}
}
func TestLoopbackMutual(t *testing.T) {
	srv := httptest.NewUnstartedServer(nil)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	localAddr := srv.Listener.Addr().String()
	server, sk := cert(t, "receiver", localAddr, time.Now().Add(time.Hour))
	// Fixture only: actual server port and source IP, separate advertised
	// client listener port. No production NewPair path allows loopback.
	client, ck := cert(t, "sender", "127.0.0.1:50100", time.Now().Add(time.Hour))
	serverPair, e := constructPair(server, client, sk)
	if e != nil {
		t.Fatal(e)
	}
	clientPair, e := constructPair(client, server, ck)
	if e != nil {
		t.Fatal(e)
	}
	srv.TLS = serverPair.ServerConfig()
	auth := serverPair.ServerAuth(func(_ context.Context, s, r peerpair.Peer) (string, string, error) {
		if s != client.Peer || r != server.Peer {
			return "", "", ErrDenied
		}
		return "local actor", "local batch", nil
	})
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, e := auth(r)
		if e != nil || b.Remote != client.Peer || b.Local != server.Peer || b.Actor != "local actor" || b.Batch != "local batch" {
			w.WriteHeader(403)
			return
		}
		// Verify exact local port, socket IP and live consent, even with valid TLS.
		wrong := r.Clone(context.WithValue(r.Context(), http.LocalAddrContextKey, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}))
		if _, e = auth(wrong); e == nil {
			t.Error("wrong port accepted")
		}
		wrong = r.Clone(r.Context())
		wrong.RemoteAddr = "192.168.2.9:50100"
		if _, e = auth(wrong); e == nil {
			t.Error("wrong source accepted")
		}
		denied := serverPair.ServerAuth(func(context.Context, peerpair.Peer, peerpair.Peer) (string, string, error) { return "", "", ErrDenied })
		if _, e = denied(r); e == nil {
			t.Error("revoked consent accepted")
		}
		w.WriteHeader(204)
	})
	srv.StartTLS()
	defer srv.Close()
	// No client dial helper exists in production. Test only direct loopback.
	tlsConf := clientPair.ClientConfig()
	conn, e := tls.Dial("tcp", localAddr, tlsConf)
	if e != nil {
		t.Fatal(e)
	}
	if e = clientPair.CheckClientConn(conn); e != nil {
		t.Fatal(e)
	}
	conn.Close()
	tr := &http.Transport{TLSClientConfig: tlsConf}
	defer tr.CloseIdleConnections()
	c := &http.Client{Transport: tr, Timeout: 3 * time.Second}
	req, e := http.NewRequest("GET", srv.URL, nil)
	if e != nil {
		t.Fatal(e)
	}
	req.Header.Set("X-Forwarded-For", "8.8.8.8")
	resp, e := c.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	resp.Body.Close()
	if resp.StatusCode != 204 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	for _, mode := range []string{"no-client", "wrong-client", "wrong-server-pin", "expired-client"} {
		t.Run(mode, func(t *testing.T) {
			conf := clientPair.ClientConfig()
			switch mode {
			case "no-client":
				conf.Certificates = nil
			case "wrong-client":
				_, k := cert(t, "other", "127.0.0.1:50100", time.Now().Add(time.Hour))
				conf.Certificates = []tls.Certificate{k}
			case "wrong-server-pin":
				other, _ := cert(t, "receiver", localAddr, time.Now().Add(time.Hour))
				p, e := constructPair(client, other, ck)
				if e != nil {
					t.Fatal(e)
				}
				conf = p.ClientConfig()
			case "expired-client":
				_, k := cert(t, "sender", "127.0.0.1:50100", time.Now().Add(-time.Minute))
				conf.Certificates = []tls.Certificate{k}
			}
			transport := &http.Transport{TLSClientConfig: conf}
			defer transport.CloseIdleConnections()
			other := &http.Client{Transport: transport, Timeout: 3 * time.Second}
			result, e := other.Get(srv.URL)
			if result != nil {
				result.Body.Close()
			}
			if e == nil {
				t.Fatal("unauthenticated handshake")
			}
		})
	}
}
