package peerprotocol

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/tommilevs/Mounvix/server/internal/peerpair"
	"github.com/tommilevs/Mounvix/server/internal/peertransfer"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"testing"
	"time"
)

var remote = peerpair.Peer{ID: "sender", Endpoint: netip.MustParseAddrPort("192.168.10.2:50100"), Fingerprint: sha256.Sum256([]byte("sender"))}
var local = peerpair.Peer{ID: "receiver", Endpoint: netip.MustParseAddrPort("192.168.10.3:50101"), Fingerprint: sha256.Sum256([]byte("receiver"))}
var payload = []byte("fixture")
var specs = []peertransfer.FileSpec{{Name: "a.txt", Size: int64(len(payload)), SHA256: sha256.Sum256(payload)}}

func fixture(t *testing.T, mode string) *http.Request {
	t.Helper()
	raw, _ := json.Marshal(specs)
	if mode == "noncanonical" {
		raw = append(raw, ' ')
	}
	body := bytes.NewBuffer(nil)
	body.Write(raw)
	size := uint64(len(payload))
	if mode == "frame" {
		size++
	}
	binary.Write(body, binary.BigEndian, size)
	body.Write(payload)
	if mode == "extra" {
		body.WriteByte(0)
	}
	if mode == "short" {
		body.Truncate(body.Len() - 1)
	}
	r := httptest.NewRequest("POST", "http://fixture/receive", body)
	meta, _ := peertransfer.ManifestMetadata(specs)
	r.Header.Set("X-Mounvix-Grant", base64.RawURLEncoding.EncodeToString(make([]byte, 32)))
	r.Header.Set("X-Mounvix-Manifest-Length", strconv.Itoa(len(raw)))
	r.Header.Set("X-Mounvix-Manifest-SHA256", hex.EncodeToString(meta.ManifestSHA256[:]))
	r.Header.Set("Content-Type", "application/octet-stream")
	if mode == "hash" {
		r.Header.Set("X-Mounvix-Manifest-SHA256", hex.EncodeToString(make([]byte, 32)))
	}
	if mode == "encoding" {
		r.Header.Add("Content-Encoding", "gzip")
		r.Header.Add("Content-Encoding", "foo")
	}
	if mode == "duplicate" {
		r.Header.Add("X-Mounvix-Grant", r.Header.Get("X-Mounvix-Grant"))
	}
	return r
}

type recorder struct {
	*httptest.ResponseRecorder
	deadline    time.Time
	unsupported bool
}

func (w *recorder) SetReadDeadline(d time.Time) error {
	w.deadline = d
	if w.unsupported {
		return http.ErrNotSupported
	}
	return nil
}
func auth(*http.Request) (Binding, error) {
	return Binding{remote, local, "local actor", "local batch"}, nil
}
func TestTransfer(t *testing.T) {
	for _, mode := range []string{"good", "uncertain", "noncanonical", "frame", "extra", "short", "hash", "duplicate", "encoding", "wrong-peer", "wrong-endpoint", "unsupported", "get", "query", "denied"} {
		t.Run(mode, func(t *testing.T) {
			calls := 0
			a := auth
			if mode == "denied" {
				a = func(*http.Request) (Binding, error) { return Binding{}, ErrDenied }
			}
			h, e := New(a, func(ctx context.Context, actor, grant string, sender peerpair.Peer, batch string, files []peertransfer.FileSpec, s peertransfer.Source) (peertransfer.Receipt, error) {
				calls++
				if actor != "local actor" || batch != "local batch" || sender != remote || !grantOK(grant) {
					t.Fatal("untrusted arguments")
				}
				meta, _ := peertransfer.ManifestMetadata(files)
				p := peerpair.Permit{Sender: remote, Receiver: local, Metadata: meta}
				if mode == "wrong-peer" {
					p.Receiver = remote
				}
				if mode == "wrong-endpoint" {
					p.Sender.Endpoint = netip.MustParseAddrPort("192.168.10.4:50100")
				}
				in, e := s.Open(ctx, p, 0, files[0])
				if e != nil {
					return peertransfer.Receipt{}, e
				}
				data, e := io.ReadAll(in)
				in.Close()
				if e != nil || !bytes.Equal(data, payload) {
					return peertransfer.Receipt{}, ErrDenied
				}
				if e = s.Finish(ctx, p); e != nil {
					return peertransfer.Receipt{}, e
				}
				if mode == "uncertain" {
					return peertransfer.Receipt{Published: true}, peertransfer.ErrCommitUncertain
				}
				return peertransfer.Receipt{Published: true, DurabilityConfirmed: true}, nil
			}, time.Second)
			if e != nil {
				t.Fatal(e)
			}
			r := fixture(t, mode)
			if mode == "get" {
				r.Method = "GET"
			}
			if mode == "query" {
				r.URL.RawQuery = "secret=bad"
			}
			w := &recorder{ResponseRecorder: httptest.NewRecorder(), unsupported: mode == "unsupported"}
			h.ServeHTTP(w, r)
			want := 400
			if mode == "good" {
				want = 201
			}
			if mode == "uncertain" {
				want = 202
			}
			if mode == "get" {
				want = 405
			}
			if w.Code != want {
				t.Fatalf("status %d != %d", w.Code, want)
			}
			if mode == "good" || mode == "uncertain" || mode == "frame" || mode == "wrong-peer" || mode == "wrong-endpoint" {
				if calls != 1 {
					t.Fatalf("calls=%d", calls)
				}
			} else if calls != 0 {
				t.Fatalf("unexpected call %d", calls)
			}
			if w.Body.Len() != 0 || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("leaky response")
			}
		})
	}
}
func TestLoopback(t *testing.T) {
	h, e := New(auth, func(ctx context.Context, _, _ string, _ peerpair.Peer, _ string, files []peertransfer.FileSpec, s peertransfer.Source) (peertransfer.Receipt, error) {
		meta, _ := peertransfer.ManifestMetadata(files)
		p := peerpair.Permit{Sender: remote, Receiver: local, Metadata: meta}
		in, e := s.Open(ctx, p, 0, files[0])
		if e != nil {
			return peertransfer.Receipt{}, e
		}
		d, e := io.ReadAll(in)
		in.Close()
		if e != nil || !bytes.Equal(d, payload) {
			return peertransfer.Receipt{}, ErrDenied
		}
		if e = s.Finish(ctx, p); e != nil {
			return peertransfer.Receipt{}, e
		}
		return peertransfer.Receipt{Published: true, DurabilityConfirmed: true}, nil
	}, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	f := fixture(t, "good")
	r, e := http.NewRequest("POST", srv.URL+"/receive", f.Body)
	if e != nil {
		t.Fatal(e)
	}
	r.Header = f.Header
	r.ContentLength = f.ContentLength
	response, e := srv.Client().Do(r)
	if e != nil {
		t.Fatal(e)
	}
	defer response.Body.Close()
	if response.StatusCode != 201 {
		t.Fatalf("status %d", response.StatusCode)
	}
}

type fixtureTrust struct{}

func (fixtureTrust) Resolve(_ context.Context, id string) (peerpair.Peer, error) {
	if id == "s" {
		return remote, nil
	}
	if id == "r" {
		return local, nil
	}
	return peerpair.Peer{}, ErrDenied
}
func (fixtureTrust) WithTrustedBindings(_ context.Context, p []peerpair.Peer, fn func() error) error {
	for _, v := range p {
		if v != remote && v != local {
			return ErrDenied
		}
	}
	return fn()
}
func TestConfirmLocal(t *testing.T) {
	ctx := context.Background()
	m, e := peerpair.New(peerpair.Options{LANPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24")}}, fixtureTrust{})
	if e != nil {
		t.Fatal(e)
	}
	meta, _ := peertransfer.ManifestMetadata(specs)
	inv, e := m.Create(ctx, "s", meta, time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	pending, e := m.Accept(ctx, "r", inv.Token, inv.Details, true)
	if e != nil {
		t.Fatal(e)
	}
	bad := pending
	bad.Receiver.Fingerprint[0] ^= 1
	allow := func(context.Context, peerpair.Pending) bool { return true }
	if _, e = ConfirmLocal(ctx, m, "s", bad, allow); e == nil {
		t.Fatal("mismatch")
	}
	if _, e = ConfirmLocal(ctx, m, "s", pending, func(context.Context, peerpair.Pending) bool { return false }); e == nil {
		t.Fatal("no consent")
	}
	if _, e = ConfirmLocal(ctx, m, "r", pending, allow); e == nil {
		t.Fatal("wrong actor")
	}
	result, e := ConfirmLocal(ctx, m, "s", pending, allow)
	if e != nil || !grantOK(result.GrantToken) {
		t.Fatal("confirmation failed")
	}
	if _, e = ConfirmLocal(ctx, m, "s", pending, allow); e == nil {
		t.Fatal("confirmation replay")
	}
}
func TestSocketReadDeadline(t *testing.T) {
	h, e := New(auth, func(context.Context, string, string, peerpair.Peer, string, []peertransfer.FileSpec, peertransfer.Source) (peertransfer.Receipt, error) {
		t.Error("short body invoked receiver")
		return peertransfer.Receipt{}, ErrDenied
	}, 150*time.Millisecond)
	if e != nil {
		t.Fatal(e)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	conn, e := net.Dial("tcp", srv.Listener.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	r := fixture(t, "good")
	fmt.Fprintf(conn, "POST /receive HTTP/1.1\r\nHost: fixture\r\nConnection: close\r\nContent-Length: %d\r\n", r.ContentLength)
	r.Header.Write(conn)
	io.WriteString(conn, "\r\n[")
	started := time.Now()
	resp, e := http.ReadResponse(bufio.NewReader(conn), nil)
	if e != nil {
		t.Fatal(e)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 400 || time.Since(started) > 2*time.Second {
		t.Fatalf("status %d or late", resp.StatusCode)
	}
}
