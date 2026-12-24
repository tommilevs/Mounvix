// Package peertransport supplies TLS configuration and direct socket proof for
// a pair of explicitly enrolled peers. It never dials, listens or registers a route.
package peertransport

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/peerpair"
	"github.com/tommilevs/Mounvix/server/internal/peerprotocol"
)

var ErrDenied = errors.New("direct peer transport denied")

// Enrollment is the certificate and exact registry binding confirmed through
// independent, explicit enrollment. Creation does not establish that a device
// controls its advertised listener; enrollment must already have proven that.
type Enrollment struct {
	Peer           peerpair.Peer
	CertificateDER []byte
}
type Pair struct {
	local, remote         Enrollment
	credential            tls.Certificate
	localCert, remoteCert *x509.Certificate
}

func privatePrefix(p netip.Prefix) bool {
	if !p.IsValid() || p != p.Masked() {
		return false
	}
	for _, a := range []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("fc00::/7")} {
		if p.Bits() >= a.Bits() && a.Contains(p.Addr()) {
			return true
		}
	}
	return false
}
func validLAN(a, b netip.AddrPort, prefixes []netip.Prefix) bool {
	if !a.IsValid() || !b.IsValid() || a.Addr() == b.Addr() || a.Port() < 1024 || b.Port() < 1024 || a.Addr().Zone() != "" || b.Addr().Zone() != "" || a.Addr().Is4In6() || b.Addr().Is4In6() {
		return false
	}
	if len(prefixes) < 1 || len(prefixes) > 32 {
		return false
	}
	pass := false
	for _, p := range prefixes {
		if !privatePrefix(p) {
			return false
		}
		if p.Contains(a.Addr()) && p.Contains(b.Addr()) {
			pass = true
		}
	}
	return pass
}

// IdentityURI is the exact advertised endpoint and peer ID in certificate SAN.
// Key fingerprint is SHA-256 of SubjectPublicKeyInfo, not a string or CN.
func IdentityURI(p peerpair.Peer) string {
	return "urn:mounvix:peer:" + base64.RawURLEncoding.EncodeToString([]byte(p.ID)) + ":" + base64.RawURLEncoding.EncodeToString([]byte(p.Endpoint.String()))
}
func parse(e Enrollment) (*x509.Certificate, error) {
	if e.Peer.ID == "" || len(e.Peer.ID) > 128 || len(e.CertificateDER) == 0 || len(e.CertificateDER) > 16384 {
		return nil, ErrDenied
	}
	c, err := x509.ParseCertificate(e.CertificateDER)
	if err != nil || sha256.Sum256(c.RawSubjectPublicKeyInfo) != e.Peer.Fingerprint || c.VerifyHostname(e.Peer.Endpoint.Addr().String()) != nil || len(c.URIs) != 1 || c.URIs[0].String() != IdentityURI(e.Peer) || !bytes.Equal(c.RawIssuer, c.RawSubject) || c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) != nil {
		return nil, ErrDenied
	}
	now := time.Now()
	if now.Before(c.NotBefore) || !now.Before(c.NotAfter) {
		return nil, ErrDenied
	}
	return c, nil
}

// NewPair is immutable explicit one-pair trust, no discovery/DNS, no dynamic
// trust-on-first-use, no arbitrary public CAs. Both registered peer addresses
// must belong to one explicitly approved RFC1918/ULA subnet.
func NewPair(local, remote Enrollment, credential tls.Certificate, prefixes []netip.Prefix) (*Pair, error) {
	if !validLAN(local.Peer.Endpoint, remote.Peer.Endpoint, prefixes) {
		return nil, ErrDenied
	}
	return constructPair(local, remote, credential)
}

// constructPair separates cryptographic validation so tests can run loopback
// without exposing any public alternate network policy.
func constructPair(local, remote Enrollment, credential tls.Certificate) (*Pair, error) {
	if local.Peer.ID == remote.Peer.ID || local.Peer.Fingerprint == remote.Peer.Fingerprint || len(credential.Certificate) != 1 || credential.PrivateKey == nil || !bytes.Equal(credential.Certificate[0], local.CertificateDER) {
		return nil, ErrDenied
	}
	// Snapshot certificates; private key object remains a caller-owned signer.
	local.CertificateDER = bytes.Clone(local.CertificateDER)
	remote.CertificateDER = bytes.Clone(remote.CertificateDER)
	credential.Certificate = [][]byte{bytes.Clone(credential.Certificate[0])}
	l, e := parse(local)
	if e != nil {
		return nil, e
	}
	r, e := parse(remote)
	if e != nil {
		return nil, e
	}
	signer, ok := credential.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, ErrDenied
	}
	public, e := x509.MarshalPKIXPublicKey(signer.Public())
	if e != nil || !bytes.Equal(public, l.RawSubjectPublicKeyInfo) {
		return nil, ErrDenied
	}
	credential.Leaf = l
	return &Pair{local: local, remote: remote, credential: credential, localCert: l, remoteCert: r}, nil
}
func (p *Pair) verify(state tls.ConnectionState) error {
	if state.Version != tls.VersionTLS13 || state.NegotiatedProtocol != "http/1.1" || len(state.PeerCertificates) != 1 || len(state.VerifiedChains) != 1 || len(state.VerifiedChains[0]) != 1 || !bytes.Equal(state.VerifiedChains[0][0].Raw, p.remote.CertificateDER) || !bytes.Equal(state.PeerCertificates[0].Raw, p.remote.CertificateDER) {
		return ErrDenied
	}
	c := state.PeerCertificates[0]
	now := time.Now()
	if now.Before(p.localCert.NotBefore) || !now.Before(p.localCert.NotAfter) {
		return ErrDenied
	}
	if sha256.Sum256(c.RawSubjectPublicKeyInfo) != p.remote.Peer.Fingerprint || time.Now().Before(c.NotBefore) || !time.Now().Before(c.NotAfter) {
		return ErrDenied
	}
	return nil
}
func (p *Pair) base() *tls.Config {
	pool := x509.NewCertPool()
	pool.AddCert(p.remoteCert)
	credential := p.credential
	credential.Certificate = [][]byte{bytes.Clone(p.local.CertificateDER)}
	credential.Leaf, _ = x509.ParseCertificate(credential.Certificate[0])
	return &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}, Certificates: []tls.Certificate{credential}, SessionTicketsDisabled: true, VerifyConnection: p.verify, RootCAs: pool, ClientCAs: pool}
}
func (p *Pair) ClientConfig() *tls.Config {
	c := p.base()
	c.ServerName = p.remote.Peer.Endpoint.Addr().String()
	return c
}
func (p *Pair) ServerConfig() *tls.Config {
	c := p.base()
	c.ClientAuth = tls.RequireAndVerifyClientCert
	return c
}
func socket(a net.Addr) (netip.AddrPort, error) {
	if a == nil || a.Network() != "tcp" {
		return netip.AddrPort{}, ErrDenied
	}
	v, e := netip.ParseAddrPort(a.String())
	if e != nil || !v.IsValid() || v.Addr().Zone() != "" || v.Addr().Is4In6() {
		return netip.AddrPort{}, ErrDenied
	}
	return v, nil
}

// CheckClientConn validates an already established direct connection before
// any request is sent. The remote destination must be the exact enrolled
// listener IP AND port; the local source IP must be the enrolled device IP.
// Client source port is ephemeral, not the device's enrolled listener port.
func (p *Pair) CheckClientConn(c *tls.Conn) error {
	if c == nil {
		return ErrDenied
	}
	st := c.ConnectionState()
	remote, e := socket(c.RemoteAddr())
	if e != nil {
		return ErrDenied
	}
	local, e := socket(c.LocalAddr())
	if e != nil {
		return ErrDenied
	}
	if !st.HandshakeComplete || p.verify(st) != nil || remote != p.remote.Peer.Endpoint || local.Addr() != p.local.Peer.Endpoint.Addr() {
		return ErrDenied
	}
	return nil
}

// Selection must independently verify current trust and explicit local
// recipient consent, authenticated actor and destination. It sees only
// immutable registered peers. The transport does not treat an HTTP request
// header as identity proof, nor does it allow a caller to choose a destination.
type Selection func(context.Context, peerpair.Peer, peerpair.Peer) (actor, batch string, err error)

// ServerAuth is only for a standard direct net/http TLS server; no reverse
// proxy, TLS termination elsewhere, header-based auth or mutable request
// context middleware. The registered listener port of the remote client is
// authenticated by SAN+enrollment; the client TCP source port is ephemeral.
func (p *Pair) ServerAuth(selectLocal Selection) peerprotocol.Auth {
	return func(r *http.Request) (peerprotocol.Binding, error) {
		if selectLocal == nil || r == nil || r.TLS == nil || !r.TLS.HandshakeComplete || p.verify(*r.TLS) != nil {
			return peerprotocol.Binding{}, ErrDenied
		}
		addr, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
		if !ok {
			return peerprotocol.Binding{}, ErrDenied
		}
		local, e := socket(addr)
		if e != nil || local != p.local.Peer.Endpoint {
			return peerprotocol.Binding{}, ErrDenied
		}
		remote, e := netip.ParseAddrPort(r.RemoteAddr)
		if e != nil || remote.Addr() != p.remote.Peer.Endpoint.Addr() || remote.Port() == 0 {
			return peerprotocol.Binding{}, ErrDenied
		}
		actor, batch, e := selectLocal(r.Context(), p.remote.Peer, p.local.Peer)
		if e != nil || actor == "" || batch == "" {
			return peerprotocol.Binding{}, ErrDenied
		}
		return peerprotocol.Binding{Local: p.local.Peer, Remote: p.remote.Peer, Actor: actor, Batch: batch}, nil
	}
}
