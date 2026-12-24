//go:build linux && (amd64 || arm64)

package app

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
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/peerpair"
	"github.com/tommilevs/Mounvix/server/internal/peerprotocol"
	"github.com/tommilevs/Mounvix/server/internal/peertransfer"
	"github.com/tommilevs/Mounvix/server/internal/peertransport"
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"github.com/tommilevs/Mounvix/server/internal/volumewriter"
)

type peerFixtureTrust struct{ sender, receiver peerpair.Peer }

func (t peerFixtureTrust) Resolve(_ context.Context, a string) (peerpair.Peer, error) {
	if a == "sender" {
		return t.sender, nil
	}
	if a == "recipient" {
		return t.receiver, nil
	}
	return peerpair.Peer{}, peerpair.ErrUnavailable
}
func (t peerFixtureTrust) WithTrustedBindings(_ context.Context, peers []peerpair.Peer, fn func() error) error {
	for _, p := range peers {
		if p != t.sender && p != t.receiver {
			return peerpair.ErrUnavailable
		}
	}
	return fn()
}

type peerFixtureApproval struct{ ok atomic.Bool }

func (a *peerFixtureApproval) Verify(PeerReceiveApproval) error {
	if !a.ok.Load() {
		return peertransfer.ErrUnavailable
	}
	return nil
}
func peerCert(t *testing.T, name, endpoint string) (peertransport.Enrollment, tls.Certificate) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	pub, e := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if e != nil {
		t.Fatal(e)
	}
	p := peerpair.Peer{ID: name, Endpoint: netip.MustParseAddrPort(endpoint), Fingerprint: sha256.Sum256(pub)}
	uri, e := url.Parse(peertransport.IdentityURI(p))
	if e != nil {
		t.Fatal(e)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IP(p.Endpoint.Addr().AsSlice())}, URIs: []*url.URL{uri}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	der, e := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	return peertransport.Enrollment{Peer: p, CertificateDER: der}, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
func TestGuardedPeerReceiverTLSFixture(t *testing.T) {
	ctx := context.Background()
	mount := t.TempDir()
	state, e := os.MkdirTemp("/dev/shm", "mounvix-peer-fixture-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(state)
	marker := strings.Repeat("a", 32)
	id := volumeguard.Identity{MountPoint: mount, UUID: "11111111-2222-3333-4444-555555555556", Marker: marker}
	if e = os.WriteFile(filepath.Join(mount, volumeguard.MarkerName), []byte(marker), 0600); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"destination", ".mounvix-peer-staging"} {
		if e = os.Mkdir(filepath.Join(mount, name), 0700); e != nil {
			t.Fatal(e)
		}
	}
	a := &App{cfg: Config{DataDir: state, PluginDir: filepath.Join(state, "plugins"), Roots: []Root{{Name: "share", Path: mount, VolumeGuard: &id}}}, cfgPath: filepath.Join(state, "config.json"), store: &Store{users: []*User{{Name: "owner", Role: "user", ACL: map[string]string{"share": "rw"}}}}}
	coordinator, authority := newRouteWriterFixture(t, id)
	guard := a.newGuardedGuestPolicy()
	guard.open = func(got volumeguard.Identity) (*volumeguard.PinnedRoot, error) {
		if got != id {
			return nil, volumeguard.ErrUnavailable
		}
		d, e := os.Open(mount)
		if e != nil {
			return nil, e
		}
		pin, e := volumeguard.PinDirectory(d, marker)
		if e != nil {
			d.Close()
		}
		return pin, e
	}
	// No privileged network or mount changes: actual mTLS socket loopback
	// with private synthetic enrollment addresses. Production socket proof must
	// reject the mismatch, and test-only factory verifies exact observed socket
	// and TLS leaf before mapping to the synthetic registered endpoint.
	sender, sk := peerCert(t, "sender", "192.168.10.2:50100")
	recipient, rk := peerCert(t, "recipient", "192.168.10.3:50101")
	prefixes := []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24")}
	serverPair, e := peertransport.NewPair(recipient, sender, rk, prefixes)
	if e != nil {
		t.Fatal(e)
	}
	clientPair, e := peertransport.NewPair(sender, recipient, sk, prefixes)
	if e != nil {
		t.Fatal(e)
	}
	payload := []byte("peer fixture")
	specs := []peertransfer.FileSpec{{Name: "a.txt", Size: int64(len(payload)), SHA256: sha256.Sum256(payload)}}
	meta, e := peertransfer.ManifestMetadata(specs)
	if e != nil {
		t.Fatal(e)
	}
	for _, mode := range []string{"success", "collision", "wrong-grant", "revoked", "expired", "acl", "lease", "capacity", "approval", "dir-reuse", "stage-reuse", "stage-hidden"} {
		t.Run(mode, func(t *testing.T) {
			manager, e := peerpair.New(peerpair.Options{LANPrefixes: prefixes}, peerFixtureTrust{sender.Peer, recipient.Peer})
			if e != nil {
				t.Fatal(e)
			}
			makePair := func(ttl time.Duration) (peerpair.Pending, peerpair.Confirmed) {
				t.Helper()
				inv, e := manager.Create(ctx, "sender", meta, ttl)
				if e != nil {
					t.Fatal(e)
				}
				pending, e := manager.Accept(ctx, "recipient", inv.Token, inv.Details, true)
				if e != nil {
					t.Fatal(e)
				}
				confirmed, e := peerprotocol.ConfirmLocal(ctx, manager, "sender", pending, func(context.Context, peerpair.Pending) bool { return true })
				if e != nil {
					t.Fatal(e)
				}
				return pending, confirmed
			}
			ttl := time.Minute
			if mode == "expired" {
				ttl = 2 * time.Second
			}
			pending, confirmed := makePair(ttl)
			batch := "batch-" + mode
			if mode == "collision" {
				batch = "batch-success"
			}
			directory := "destination"
			if mode == "dir-reuse" {
				directory = "destination-reuse"
				if e = os.Mkdir(filepath.Join(mount, directory), 0700); e != nil {
					t.Fatal(e)
				}
			}
			approval := PeerReceiveApproval{PairID: pending.ID, Sender: pending.Sender, Receiver: pending.Receiver, Metadata: pending.Metadata, ExpiresAt: pending.ExpiresAt, Actor: "recipient", Owner: "owner", Root: "share", Directory: directory, Batch: batch}
			consent := &peerFixtureApproval{}
			consent.ok.Store(true)
			opt := GuardedPeerOptions{Enabled: true, Approval: approval, LocalApproval: consent, Manager: manager, Transport: serverPair, Timeout: 3 * time.Second}
			if mode == "capacity" {
				opt.Receiver.ReserveBytes = uint64(16) << 40
			}
			srv := httptest.NewUnstartedServer(nil)
			defer srv.Close()
			srv.TLS = serverPair.ServerConfig()
			endpoint := srv.Listener.Addr().String()
			factory := func(selection peertransport.Selection) peerprotocol.Auth {
				return func(r *http.Request) (peerprotocol.Binding, error) {
					if _, e := serverPair.ServerAuth(selection)(r); e == nil {
						t.Error("real production auth accepted loopback mismatch")
						return peerprotocol.Binding{}, peertransfer.ErrUnavailable
					}
					if r.TLS == nil || !r.TLS.HandshakeComplete || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.VerifiedChains) != 1 || len(r.TLS.VerifiedChains[0]) != 1 || !bytes.Equal(r.TLS.VerifiedChains[0][0].Raw, sender.CertificateDER) || len(r.TLS.PeerCertificates) != 1 || !bytes.Equal(r.TLS.PeerCertificates[0].Raw, sender.CertificateDER) {
						return peerprotocol.Binding{}, peertransfer.ErrUnavailable
					}
					local, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
					remote, e := netip.ParseAddrPort(r.RemoteAddr)
					if !ok || local.String() != endpoint || e != nil || !remote.Addr().IsLoopback() {
						return peerprotocol.Binding{}, peertransfer.ErrUnavailable
					}
					actor, batch, e := selection(r.Context(), sender.Peer, recipient.Peer)
					return peerprotocol.Binding{Local: recipient.Peer, Remote: sender.Peer, Actor: actor, Batch: batch}, e
				}
			}
			if mode == "success" {
				wrong, e := coordinator.Acquire(ctx, id, volumewriter.GuestUpload)
				if e != nil {
					t.Fatal(e)
				}
				opt.Lease = wrong
				if _, e = a.newGuardedPeerReceiver(opt, guard, factory); e == nil {
					t.Fatal("wrong-feature lease accepted")
				}
				if e = wrong.Release(); e != nil {
					t.Fatal(e)
				}
				prod, e := coordinator.Acquire(ctx, id, volumewriter.PeerUpload)
				if e != nil {
					t.Fatal(e)
				}
				opt.Lease = prod
				if _, e = a.NewGuardedPeerReceiver(opt); e == nil {
					t.Fatal("ordinary directory accepted by production")
				}
				if e = prod.Release(); e != nil {
					t.Fatal("failed readonly constructor did not drain claim", e)
				}
			}
			lease, e := coordinator.Acquire(ctx, id, volumewriter.PeerUpload)
			if e != nil {
				t.Fatal(e)
			}
			defer lease.Release()
			opt.Lease = lease
			if mode == "stage-hidden" {
				// Normal guard cannot open the reserved stage even with exact marker.
				pin, e := guard.open(id)
				if e != nil {
					t.Fatal(e)
				}
				defer pin.Close()
				if _, e = pin.OpenDirectoryRoot(".mounvix-peer-staging"); e == nil {
					t.Fatal("normal path exposes peer stage")
				}
				// Missing/weak private stage never auto-created by the route.
				stage := filepath.Join(mount, ".mounvix-peer-staging")
				if e = os.Chmod(stage, 0755); e != nil {
					t.Fatal(e)
				}
				defer os.Chmod(stage, 0700)
				if _, e = a.newGuardedPeerReceiver(opt, guard, factory); e == nil {
					t.Fatal("weak stage accepted")
				}
				if e = lease.Release(); e != nil {
					t.Fatal("failed stage validation retained active claim", e)
				}
				return
			}
			if mode == "success" {
				off := opt
				off.Enabled = false
				if _, e = a.newGuardedPeerReceiver(off, guard, factory); e == nil {
					t.Fatal("enabled by default")
				}
				noLease := opt
				noLease.Lease = nil
				if _, e = a.newGuardedPeerReceiver(noLease, guard, factory); e == nil {
					t.Fatal("missing lease")
				}
				a.mux = http.NewServeMux()
				if _, e = a.newGuardedPeerReceiver(opt, guard, factory); e == nil {
					t.Fatal("normal app accepted")
				}
				a.mux = nil
				a.cfg.Roots = append(a.cfg.Roots, Root{Name: "other", Path: mount, VolumeGuard: &id})
				if _, e = a.newGuardedPeerReceiver(opt, guard, factory); e == nil {
					t.Fatal("multi-root dedicated mode accepted")
				}
				a.cfg.Roots = a.cfg.Roots[:1]
			}
			route, e := a.newGuardedPeerReceiver(opt, guard, factory)
			if e != nil {
				t.Fatal(e)
			}
			defer route.Close()
			if mode == "success" {
				if _, e = a.newGuardedPeerReceiver(opt, guard, factory); e == nil {
					t.Fatal("same lease reused")
				}
				if e = lease.Release(); !errors.Is(e, volumewriter.ErrBusy) {
					t.Fatal("released active claim")
				}
			}
			srv.Config.Handler = route
			srv.StartTLS()
			tr := &http.Transport{TLSClientConfig: clientPair.ClientConfig()}
			defer tr.CloseIdleConnections()
			client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
			grant := confirmed.GrantToken
			var other peerpair.Confirmed
			switch mode {
			case "wrong-grant":
				_, other = makePair(time.Minute)
				grant = other.GrantToken
			case "revoked":
				if e = manager.Revoke(ctx, "recipient", pending.ID); e != nil {
					t.Fatal(e)
				}
			case "expired":
				time.Sleep(time.Until(pending.ExpiresAt) + 20*time.Millisecond)
			case "acl":
				a.store.mu.Lock()
				a.store.users[0].ACL["share"] = "r"
				a.store.mu.Unlock()
				defer func() { a.store.mu.Lock(); a.store.users[0].ACL["share"] = "rw"; a.store.mu.Unlock() }()
			case "lease":
				authority.valid.Store(false)
				defer authority.valid.Store(true)
			case "approval":
				consent.ok.Store(false)
			case "dir-reuse", "stage-reuse":
				stageMode := mode == "stage-reuse"
				leaf := directory
				if stageMode {
					leaf = ".mounvix-peer-staging"
				}
				path := filepath.Join(mount, leaf)
				currentStamp := func() volumeguard.DirectoryStamp {
					t.Helper()
					pin, e := guard.open(id)
					if e != nil {
						t.Fatal(e)
					}
					defer pin.Close()
					var root *os.Root
					if stageMode {
						root, e = pin.OpenPeerStagingRoot()
					} else {
						root, e = pin.OpenDirectoryRoot(leaf)
					}
					if e != nil {
						t.Fatal(e)
					}
					defer root.Close()
					var s volumeguard.DirectoryStamp
					if stageMode {
						s, e = pin.VerifyPeerStagingStamp(root)
					} else {
						s, e = pin.VerifyDirectoryStamp(leaf, root)
					}
					if e != nil {
						t.Fatal(e)
					}
					return s
				}
				initial := currentStamp()
				if e = os.Remove(path); e != nil {
					t.Fatal(e)
				}
				observed := false
				for i := 0; i < 128; i++ {
					if e = os.Mkdir(path, 0700); e != nil {
						t.Fatal(e)
					}
					next := currentStamp()
					if next.Inode == initial.Inode {
						if next.Generation == initial.Generation {
							t.Fatal("generation reused")
						}
						observed = true
						t.Logf("same-inode recreation attempt %d", i+1)
						break
					}
					if e = os.Remove(path); e != nil {
						t.Fatal(e)
					}
				}
				if !observed {
					if e = os.Mkdir(path, 0700); e != nil {
						t.Fatal(e)
					}
					t.Skip("no inode reuse in bounded fixture")
				}

			}
			request := func(grant string) int {
				t.Helper()
				manifest, e := json.Marshal(specs)
				if e != nil {
					t.Fatal(e)
				}
				body := bytes.NewBuffer(nil)
				body.Write(manifest)
				binary.Write(body, binary.BigEndian, uint64(len(payload)))
				body.Write(payload)
				r, e := http.NewRequest("POST", srv.URL+"/receive", body)
				if e != nil {
					t.Fatal(e)
				}
				r.Header.Set("X-Mounvix-Grant", grant)
				r.Header.Set("X-Mounvix-Manifest-Length", strconv.Itoa(len(manifest)))
				r.Header.Set("X-Mounvix-Manifest-SHA256", hex.EncodeToString(meta.ManifestSHA256[:]))
				r.Header.Set("Content-Type", "application/octet-stream")
				resp, e := client.Do(r)
				if e != nil {
					t.Fatal(e)
				}
				defer resp.Body.Close()
				io.Copy(io.Discard, resp.Body)
				return resp.StatusCode
			}
			status := request(grant)
			final := filepath.Join(mount, directory, batch, "a.txt")
			if mode == "success" {
				if status != 201 {
					t.Fatalf("successful E2E status %d", status)
				}
				if status = request(grant); status != 400 {
					t.Fatalf("replayed grant status %d", status)
				}
			} else if status != 400 {
				t.Fatalf("denied status %d", status)
			}
			if mode == "success" || mode == "collision" {
				data, e := os.ReadFile(final)
				if e != nil || !bytes.Equal(data, payload) {
					t.Fatal("missing or overwritten batch")
				}
			} else if _, e = os.Stat(final); !os.IsNotExist(e) {
				t.Fatal("denied transfer published")
			}
			if mode == "wrong-grant" {
				permit, e := manager.ConsumeGrant(ctx, "recipient", other.GrantToken, sender.Peer, meta)
				if e != nil {
					t.Fatal("different pairing grant burned")
				}
				manager.AbortPermit(permit)
			}
			stage, e := os.ReadDir(filepath.Join(mount, ".mounvix-peer-staging"))
			if e != nil || len(stage) != 0 {
				t.Fatal("private partial staging retained")
			}
			if mode == "success" {
				route.mu.Lock()
				route.busy = true
				route.mu.Unlock()
				if e = route.Close(); !errors.Is(e, peertransfer.ErrBusy) {
					t.Fatal("busy close")
				}
				if e = lease.Release(); !errors.Is(e, volumewriter.ErrBusy) {
					t.Fatal("busy claim released")
				}
				if status = request(grant); status != 503 {
					t.Fatal("closing route accepts requests")
				}
				route.mu.Lock()
				route.busy = false
				route.mu.Unlock()
				if e = route.Close(); e != nil {
					t.Fatal(e)
				}
				if status = request(grant); status != 503 {
					t.Fatal("closed route accepts requests")
				}
				if e = lease.Release(); e != nil {
					t.Fatal("drained claim did not release", e)
				}
			}
		})
	}
}
