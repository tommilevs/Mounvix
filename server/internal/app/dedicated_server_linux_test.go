//go:build linux

package app

import (
	"bufio"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"golang.org/x/crypto/bcrypt"
)

func dedicatedServerFixture(t *testing.T) (*DedicatedRuntime, *runtimeFixtureLease) {
	t.Helper()
	id := volumeguard.Identity{MountPoint: "/content-fixture", UUID: "11111111-1111-1111-1111-111111111111", Marker: "0123456789abcdef0123456789abcdef"}
	sid := volumeguard.Identity{MountPoint: "/private-fixture", UUID: "22222222-2222-2222-2222-222222222222", Marker: id.Marker}
	f := &receiptFixture{files: map[string][]byte{}, ids: []volumeguard.Identity{id}}
	state := &DedicatedState{io: f}
	cfg := DefaultConfig()
	cfg.Roots = []Root{{Name: "content", Path: id.MountPoint, VolumeGuard: &id}}
	cfg.Feeds.Enabled = false
	cfg.DataDir = "/private"
	if e := state.SaveConfig(cfg); e != nil {
		t.Fatal(e)
	}
	hash, _ := bcrypt.GenerateFromPassword([]byte("fixture-password"), bcrypt.MinCost)
	f.files["users.json"], _ = json.Marshal([]User{{Name: "admin", Role: "admin", PassHash: string(hash)}})
	f.files["shares.json"] = []byte("[]")
	lease := &runtimeFixtureLease{state: sid, content: id}
	gate := &dedicatedRuntimeGate{state: sid, content: []volumeguard.Identity{id}, lease: lease}
	r, e := composeDedicatedRuntime(f, gate, nil, NewDedicatedShareHTTP)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r, lease
}

func TestDedicatedServerLoopback(t *testing.T) {
	r, lease := dedicatedServerFixture(t)
	srv, e := NewDedicatedServer(r)
	if e != nil {
		t.Fatal(e)
	}
	if srv.ReadHeaderTimeout != dedicatedHeaderTimeout || srv.ReadTimeout != dedicatedReadTimeout || srv.WriteTimeout != dedicatedWriteTimeout || srv.IdleTimeout != dedicatedIdleTimeout || srv.MaxHeaderBytes != dedicatedMaxHeaders || srv.TLSConfig.MinVersion != tls.VersionTLS12 || srv.TLSNextProto == nil {
		t.Fatal("server limits missing")
	}
	// Shorten the actual socket deadline only for this disposable fixture.
	srv.ReadTimeout = 400 * time.Millisecond
	ts := httptest.NewUnstartedServer(srv.Handler)
	ts.Config = srv
	ts.StartTLS()
	defer ts.Close()
	client := ts.Client()
	client.Timeout = 2 * time.Second
	request := func(path, method, body, forwarded string) (int, []*http.Cookie) {
		t.Helper()
		q, e := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		if e != nil {
			t.Fatal(e)
		}
		q.Header.Set("Origin", ts.URL)
		q.Header.Set("Content-Type", "application/json")
		if forwarded != "" {
			q.Header.Set("X-Forwarded-For", forwarded)
		}
		res, e := client.Do(q)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		_, _ = io.Copy(io.Discard, res.Body)
		return res.StatusCode, res.Cookies()
	}
	if code, c := request("/session/login", "POST", `{"Name":"admin","Password":"fixture-password"}`, ""); code != 204 || len(c) != 1 {
		t.Fatal("actual TLS login failed")
	}
	// Genuine slow incomplete body through the loopback TLS socket, not a
	// fake reader. The configured read deadline must terminate the request.
	tc := client.Transport.(*http.Transport).TLSClientConfig.Clone()
	conn, e := tls.Dial("tcp", ts.Listener.Addr().String(), tc)
	if e != nil {
		t.Fatal(e)
	}
	start := time.Now()
	_ = conn.SetDeadline(start.Add(2 * time.Second))
	host := strings.TrimPrefix(ts.URL, "https://")
	_, e = fmt.Fprintf(conn, "POST /session/login HTTP/1.1\r\nHost: %s\r\nOrigin: %s\r\nContent-Type: application/json\r\nContent-Length: 50\r\nConnection: close\r\n\r\n{", host, ts.URL)
	if e != nil {
		conn.Close()
		t.Fatal(e)
	}
	response, e := http.ReadResponse(bufio.NewReader(conn), nil)
	if e == nil {
		if response.StatusCode < 400 || len(response.Cookies()) != 0 {
			t.Fatal("slow body accepted")
		}
		response.Body.Close()
	}
	_ = conn.Close()
	if time.Since(start) > 1500*time.Millisecond {
		t.Fatal("slow body escaped configured read deadline")
	}
	for i := 0; i < 3; i++ {
		code, c := request("/session/login", "POST", `{"Name":"admin","Password":"bad"}`, fmt.Sprintf("192.0.2.%d", i))
		if code != 401 || len(c) != 0 {
			t.Fatalf("expected invalid authentication, got %d", code)
		}
	}
	if code, c := request("/share/unlock", "POST", `{"Token":"bad","Password":"bad"}`, "203.0.113.99"); code != 429 || len(c) != 0 {
		t.Fatal("shared IP limit bypassed by forwarded header")
	}
	if code, _ := request("/health", "GET", "", ""); code != 200 {
		t.Fatal("rate gate affected health")
	}
	lease.denied.Store(true)
	if code, c := request("/session/login", "POST", `{"Name":"admin","Password":"fixture-password"}`, ""); code != 503 || len(c) != 0 {
		t.Fatal("revocation not fail closed")
	}
}

func TestDedicatedRateAndDeadline(t *testing.T) {
	l := newDedicatedRateLimiter()
	now := time.Now()
	session := sha256.Sum256([]byte("fixture"))
	for i := 0; i < dedicatedSessionAttempts; i++ {
		ip := netip.MustParseAddr(fmt.Sprintf("192.0.2.%d", i+1))
		if !l.allow(ip, &session, now) {
			t.Fatal("session admission")
		}
	}
	if l.allow(netip.MustParseAddr("198.51.100.1"), &session, now) {
		t.Fatal("session limit bypass")
	}
	if !l.allow(netip.MustParseAddr("198.51.100.1"), &session, now.Add(dedicatedRateWindow)) {
		t.Fatal("expired window not released")
	}
	l = newDedicatedRateLimiter()
	for i := 0; i < dedicatedGlobalAttempts; i++ {
		if !l.allow(netip.MustParseAddr(fmt.Sprintf("192.0.2.%d", i+1)), nil, now) {
			t.Fatal("global admission")
		}
	}
	if l.allow(netip.MustParseAddr("198.51.100.1"), nil, now) {
		t.Fatal("global limit bypass")
	}
	if len(l.ips) > dedicatedRateEntries || len(l.sessions) > dedicatedRateEntries {
		t.Fatal("unbounded state")
	}
	r, _ := dedicatedServerFixture(t)
	g := &dedicatedServerGate{runtime: r, limiter: newDedicatedRateLimiter(), now: time.Now, deadline: time.Nanosecond, admission: make(chan struct{}, 2)}
	q := httptest.NewRequest("POST", "https://fixture.invalid/session/login", strings.NewReader(`{"Name":"admin","Password":"fixture-password"}`))
	q.Header.Set("Origin", "https://fixture.invalid")
	q.Header.Set("Content-Type", "application/json")
	q.RemoteAddr = "127.0.0.1:12345"
	w := httptest.NewRecorder()
	g.ServeHTTP(w, q)
	if w.Code != 504 || len(w.Result().Cookies()) != 0 || len(r.auth.store.sessions) != 0 {
		t.Fatal("expired auth deadline issued cookie")
	}
}
